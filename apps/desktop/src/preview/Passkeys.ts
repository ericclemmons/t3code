// oxlint-disable effecttsgo/global-timers -- Ceremonies settle inside IPC handlers, outside an Effect runtime.
// @effect-diagnostics nodeBuiltinImport:off -- The security key PIN prompt runs the native macOS dialog through osascript.
import * as NodeChildProcess from "node:child_process";

import type { IpcMainInvokeEvent, Session, WebContents, WebFrameMain } from "electron";
import { app, BrowserWindow, dialog, webContents as electronWebContents } from "electron";
import { msg } from "gt-i18n";
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";

import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import { m } from "../i18n/messages.ts";
import { PASSKEY_CREATE_CHANNEL, PASSKEY_GET_CHANNEL } from "./GuestProtocol.ts";
import type { PasskeyBackend, PasskeyCeremonyContext } from "./PasskeyBackend.ts";
import { macPasskeyBackend } from "./PasskeyBackendMac.ts";
import {
  LIBFIDO2_CANDIDATE_PATHS,
  makeUsbPasskeyBackend,
  type PinPromptRequest,
} from "./PasskeyBackendUsb.ts";
import { PASSKEY_NATIVE_FALLBACK, type PasskeyCeremonyResult } from "./PasskeyBridge.ts";

const PasskeyPackageMetadata = Schema.Struct({
  t3codeWebAuthn: Schema.optional(
    Schema.Struct({
      touchIdKeychainAccessGroup: Schema.optional(Schema.String),
      browserPasskeys: Schema.optional(Schema.Boolean),
    }),
  ),
});
const decodePasskeyPackageMetadata = Schema.decodeEffect(
  Schema.fromJsonString(PasskeyPackageMetadata),
);

export class PreviewPasskeysConfigureError extends Schema.TaggedError<PreviewPasskeysConfigureError>()(
  "PreviewPasskeysConfigureError",
  {
    keychainAccessGroup: Schema.String,
    cause: Schema.Defect(),
  },
) {
  override get message(): string {
    return `Failed to enable Touch ID passkeys for the in-app browser (keychain group ${this.keychainAccessGroup}).`;
  }
}

export class PreviewPasskeys extends Context.Service<
  PreviewPasskeys,
  {
    readonly bridgeEnabled: boolean;
    /** The bridge only routes USB security keys; platform capabilities stay native. */
    readonly bridgeSecurityKeysOnly: boolean;
    /** Runs after app ready. */
    readonly configure: Effect.Effect<void>;
    readonly installSessionHandlers: (session: Session) => void;
    readonly attachGuest: (guest: WebContents) => () => void;
  }
>()("@t3tools/desktop/preview/Passkeys/PreviewPasskeys") {}

const notAllowed: PasskeyCeremonyResult = { success: false, error: "NotAllowedError" };

const accountLabel = (account: Electron.WebAuthnAccount) =>
  account.displayName && account.name && account.displayName !== account.name
    ? `${account.displayName} (${account.name})`
    : (account.name ?? account.displayName ?? m(msg("Unnamed passkey")));

const ownerWindow = (frame: WebFrameMain | null) => {
  const contents = frame ? electronWebContents.fromFrame(frame) : undefined;
  const owner = contents?.hostWebContents ?? contents;
  return owner ? BrowserWindow.fromWebContents(owner) : null;
};

const chooseAccount = async (details: Electron.SelectWebauthnAccountDetails) => {
  const [onlyAccount] = details.accounts;
  // The Touch ID prompt that follows already asks the user to confirm.
  if (details.accounts.length === 1) return onlyAccount?.credentialId;
  const options: Electron.MessageBoxOptions = {
    type: "none",
    message: m(msg("Choose a passkey")),
    detail: details.relyingPartyId,
    buttons: [...details.accounts.map(accountLabel), m(msg("Cancel"))],
    cancelId: details.accounts.length,
    defaultId: 0,
    noLink: true,
  };
  const parent = ownerWindow(details.frame);
  const { response } = parent
    ? await dialog.showMessageBox(parent, options)
    : await dialog.showMessageBox(options);
  return details.accounts[response]?.credentialId;
};

const NATIVE_DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;
const NATIVE_MAX_TIMEOUT_MS = 60 * 60 * 1000;

// Native ceremonies can remain unsettled; match its deadline clamp with a margin.
const ceremonyDeadline = (timeout: unknown) =>
  (typeof timeout === "number" && timeout > 0
    ? Math.min(timeout, NATIVE_MAX_TIMEOUT_MS)
    : NATIVE_DEFAULT_TIMEOUT_MS) + 5_000;

const withDeadline = (ceremony: Promise<PasskeyCeremonyResult>, milliseconds: number) => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<PasskeyCeremonyResult>((resolve) => {
    timer = setTimeout(() => resolve(notAllowed), milliseconds);
  });
  return Promise.race([ceremony, deadline]).finally(() => clearTimeout(timer));
};

// macOS refuses *.localhost even though Chromium trusts it.
const isTrustworthyOrigin = (origin: string) => {
  if (!URL.canParse(origin)) return false;
  const { protocol, hostname } = new URL(origin);
  return (
    protocol === "https:" ||
    (protocol === "http:" &&
      (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]"))
  );
};

const PIN_PROMPT_SCRIPT = `on run argv
  activate
  set reply to display dialog (item 1 of argv) default answer "" with hidden answer with title "Security key PIN" buttons {"Cancel", "Continue"} default button "Continue" cancel button "Cancel" with icon caution
  return text returned of reply
end run`;

// Electron has no text-input dialog; AppleScript's hidden-answer dialog is the native one.
const promptSecurityKeyPin = (request: PinPromptRequest) =>
  new Promise<string | undefined>((resolve) => {
    const lines = [
      request.previousAttemptInvalid
        ? "Incorrect PIN. Enter your security key PIN again."
        : "Enter your security key PIN.",
      `Signing in to ${request.rpId}.`,
      ...(request.retries === undefined ? [] : [`${request.retries} attempts remaining.`]),
      "After you continue, touch your security key.",
    ];
    NodeChildProcess.execFile(
      "/usr/bin/osascript",
      ["-e", PIN_PROMPT_SCRIPT, lines.join("\n")],
      { timeout: 5 * 60 * 1000 },
      (error, stdout) => {
        const pin = stdout.replace(/\r?\n$/u, "");
        resolve(error || pin.length === 0 ? undefined : pin);
      },
    );
  });

const chooseSecurityKeyAccount = async (rpId: string, labels: readonly string[]) => {
  const options: Electron.MessageBoxOptions = {
    type: "none",
    message: "Choose an account",
    detail: rpId,
    buttons: [...labels, "Cancel"],
    cancelId: labels.length,
    defaultId: 0,
    noLink: true,
  };
  const parent = BrowserWindow.getFocusedWindow();
  const { response } = parent
    ? await dialog.showMessageBox(parent, options)
    : await dialog.showMessageBox(options);
  return response < labels.length ? response : undefined;
};

// Security keys first; anything they decline goes to the next backend, then to Chromium.
const chainBackends = (backends: readonly PasskeyBackend[]): PasskeyBackend => {
  const run = async (
    ceremony: (backend: PasskeyBackend) => Promise<PasskeyCeremonyResult>,
  ): Promise<PasskeyCeremonyResult> => {
    for (const backend of backends) {
      const result = await ceremony(backend);
      if (result.success || result.error !== PASSKEY_NATIVE_FALLBACK) return result;
    }
    return { success: false, error: PASSKEY_NATIVE_FALLBACK };
  };
  return {
    create: (publicKey, context) => run((backend) => backend.create(publicKey, context)),
    get: (publicKey, context) => run((backend) => backend.get(publicKey, context)),
  };
};

// Chromium already delegates to Windows Hello.
const backendFor = (platform: NodeJS.Platform): PasskeyBackend | undefined =>
  platform === "darwin" ? macPasskeyBackend : undefined;

const make = Effect.gen(function* () {
  const environment = yield* DesktopEnvironment.DesktopEnvironment;
  const fileSystem = yield* FileSystem.FileSystem;

  const metadata =
    environment.platform === "darwin" && environment.isPackaged
      ? yield* fileSystem
          .readFileString(environment.path.join(environment.appRoot, "package.json"))
          .pipe(
            Effect.flatMap(decodePasskeyPackageMetadata),
            Effect.map((parsed) => parsed.t3codeWebAuthn),
            Effect.orElseSucceed(() => undefined),
          )
      : undefined;
  const keychainAccessGroup = metadata?.touchIdKeychainAccessGroup;
  const platformBackend =
    metadata?.browserPasskeys === true ? backendFor(environment.platform) : undefined;
  const usbSecurityKeysDisabled = yield* Config.Boolean("T3CODE_DISABLE_USB_SECURITY_KEYS").pipe(
    Config.withDefault(false),
    Effect.orElseSucceed(() => false),
  );
  const libfido2Override = yield* Config.String("T3CODE_LIBFIDO2_PATH").pipe(
    Config.withDefault(""),
    Effect.orElseSucceed(() => ""),
  );
  const libfido2Path =
    environment.platform === "darwin" && !usbSecurityKeysDisabled
      ? yield* Effect.findFirst(
          [libfido2Override, ...LIBFIDO2_CANDIDATE_PATHS].filter((path) => path.length > 0),
          (path) => fileSystem.exists(path).pipe(Effect.orElseSucceed(() => false)),
        ).pipe(Effect.map((path) => (path._tag === "Some" ? path.value : undefined)))
      : undefined;
  const usbBackend =
    libfido2Path === undefined
      ? undefined
      : makeUsbPasskeyBackend({
          libraryPath: libfido2Path,
          promptPin: promptSecurityKeyPin,
          chooseAccount: chooseSecurityKeyAccount,
        });
  const backends = [usbBackend, platformBackend].filter(
    (candidate): candidate is PasskeyBackend => candidate !== undefined,
  );
  const backend = backends.length > 0 ? chainBackends(backends) : undefined;
  const bridgeEnabled = backend !== undefined;
  const bridgeSecurityKeysOnly = platformBackend === undefined;
  const sessionsWithHandlers = new WeakSet<Session>();

  return PreviewPasskeys.of({
    bridgeEnabled,
    bridgeSecurityKeysOnly,
    configure: Effect.gen(function* () {
      if (keychainAccessGroup === undefined) return;
      yield* Effect.try({
        try: () => app.configureWebAuthn({ touchID: { keychainAccessGroup } }),
        catch: (cause) => new PreviewPasskeysConfigureError({ keychainAccessGroup, cause }),
      }).pipe(Effect.catch((error) => Effect.logWarning(error.message, { cause: error.cause })));
    }).pipe(Effect.withSpan("desktop.previewPasskeys.configure")),
    installSessionHandlers: (session) => {
      if (sessionsWithHandlers.has(session)) return;
      sessionsWithHandlers.add(session);
      session.on("select-webauthn-account", (_event, details, callback) => {
        // The request stays pending until the callback runs, so it must run once.
        void chooseAccount(details).then(
          (credentialId) => callback(credentialId),
          () => callback(),
        );
      });
    },
    attachGuest: (guest) => {
      if (backend === undefined) return () => {};
      let ceremonyPending = false;
      const serve = async (
        event: IpcMainInvokeEvent,
        publicKey: { readonly timeout?: unknown } | undefined,
        ceremony: (context: PasskeyCeremonyContext) => Promise<PasskeyCeremonyResult>,
      ): Promise<PasskeyCeremonyResult> => {
        // Only the guest's main frame runs the bridge preload.
        const frame = event.senderFrame;
        if (!frame || frame !== guest.mainFrame) return notAllowed;
        // The page shares the preload's JS world; read the frame's committed origin before any await/navigation.
        const origin = frame.origin;
        if (!isTrustworthyOrigin(origin) || ceremonyPending || !guest.isFocused()) {
          return notAllowed;
        }
        if (typeof publicKey !== "object" || publicKey === null) {
          return { success: false, error: "TypeError" };
        }
        const host = guest.hostWebContents
          ? BrowserWindow.fromWebContents(guest.hostWebContents)
          : null;
        if (!host || host.isDestroyed()) return notAllowed;

        ceremonyPending = true;
        try {
          const result = await withDeadline(
            ceremony({ origin, nativeWindowHandle: host.getNativeWindowHandle() }),
            ceremonyDeadline(publicKey.timeout),
          );
          // A credential minted for a document that navigated away belongs to nobody.
          const sameDocument =
            !frame.isDestroyed() && frame === guest.mainFrame && frame.origin === origin;
          return sameDocument ? result : notAllowed;
        } catch {
          return notAllowed;
        } finally {
          ceremonyPending = false;
        }
      };
      const detach = () => {
        guest.ipc.removeHandler(PASSKEY_CREATE_CHANNEL);
        guest.ipc.removeHandler(PASSKEY_GET_CHANNEL);
      };
      detach();
      guest.ipc.handle(
        PASSKEY_CREATE_CHANNEL,
        (event, publicKey: PublicKeyCredentialCreationOptions) =>
          serve(event, publicKey, (context) => backend.create(publicKey, context)),
      );
      guest.ipc.handle(PASSKEY_GET_CHANNEL, (event, publicKey: PublicKeyCredentialRequestOptions) =>
        serve(event, publicKey, (context) => backend.get(publicKey, context)),
      );
      return detach;
    },
  });
}).pipe(Effect.withSpan("PreviewPasskeys.make"));

export const layer = Layer.effect(PreviewPasskeys, make);
