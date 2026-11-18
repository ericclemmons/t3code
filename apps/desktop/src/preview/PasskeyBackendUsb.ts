// oxlint-disable effecttsgo/node-builtin-import -- WebAuthn client data hashing happens outside an Effect runtime, beside the native libfido2 boundary.
// oxlint-disable effecttsgo/global-date -- The touch wait polls libfido2 outside an Effect runtime and needs a wall-clock deadline.
import * as NodeCrypto from "node:crypto";

import { getPublicSuffix } from "tldts";

import type { PasskeyBackend, PasskeyCeremonyContext } from "./PasskeyBackend.ts";
import { PASSKEY_NATIVE_FALLBACK, type PasskeyCeremonyResult } from "./PasskeyBridge.ts";

// Electron's built-in WebAuthn cannot collect a FIDO2 PIN, so PIN-protected security keys fail
// right after the touch. This backend talks CTAP2 to USB keys through libfido2 instead.

const FIDO_OK = 0;
const FIDO_OPT_OMIT = 0;
const FIDO_OPT_FALSE = 1;
const FIDO_OPT_TRUE = 2;
const FIDO_ERR_OPERATION_DENIED = 0x27;
const FIDO_ERR_KEEPALIVE_CANCEL = 0x2d;
const FIDO_ERR_NO_CREDENTIALS = 0x2e;
const FIDO_ERR_USER_ACTION_TIMEOUT = 0x2f;
const FIDO_ERR_PIN_INVALID = 0x31;
const FIDO_ERR_PIN_BLOCKED = 0x32;
const FIDO_ERR_PIN_AUTH_BLOCKED = 0x34;
const FIDO_ERR_ACTION_TIMEOUT = 0x3a;
const MAX_DEVICES = 16;
const DEFAULT_TIMEOUT_MS = 2 * 60 * 1000;
const MAX_TIMEOUT_MS = 10 * 60 * 1000;
const MAX_PIN_ATTEMPTS = 3;
const TOUCH_POLL_MS = 100;

export const LIBFIDO2_CANDIDATE_PATHS = [
  "/opt/homebrew/lib/libfido2.1.dylib",
  "/usr/local/lib/libfido2.1.dylib",
];

export interface PinPromptRequest {
  readonly retries: number | undefined;
  readonly previousAttemptInvalid: boolean;
}

/**
 * The user-facing side of one sign-in, in Chrome's order: insert and touch a key, enter its PIN,
 * then touch it again. Each `cancel` stops whatever the key is waiting for.
 */
export interface SecurityKeyPrompt {
  readonly waitForKey: (cancel: () => void) => void;
  /** Resolves undefined when the user cancels. */
  readonly requestPin: (request: PinPromptRequest) => Promise<string | undefined>;
  readonly waitForTouchAgain: (cancel: () => void) => void;
  readonly close: () => void;
}

export interface UsbPasskeyBackendOptions {
  readonly libraryPath: string;
  readonly openPrompt: (context: PasskeyCeremonyContext, rpId: string) => SecurityKeyPrompt;
  /** Resolves the chosen index, or undefined when the user cancels. */
  readonly chooseAccount: (rpId: string, labels: readonly string[]) => Promise<number | undefined>;
}

type Pointer = unknown;

interface Fido {
  readonly devicePaths: () => string[];
  readonly openDevice: (path: string) => Pointer | undefined;
  readonly closeDevice: (device: Pointer) => void;
  readonly isFido2: (device: Pointer) => boolean;
  readonly hasPin: (device: Pointer) => boolean;
  readonly pinRetries: (device: Pointer) => number | undefined;
  readonly setTimeout: (device: Pointer, milliseconds: number) => void;
  readonly cancel: (device: Pointer) => void;
  /** Starts a request that completes on a touch, without using any credential. */
  readonly touchBegin: (device: Pointer) => number;
  /** Waits up to `milliseconds` for the touch requested by touchBegin. */
  readonly touchStatus: (
    device: Pointer,
    milliseconds: number,
  ) => Promise<{ readonly code: number; readonly touched: boolean }>;
  readonly getAssertion: (
    device: Pointer,
    request: {
      readonly rpId: string;
      readonly clientDataHash: Buffer;
      readonly allowCredentials: readonly Buffer[];
      readonly userPresence: boolean;
      readonly pin: string | undefined;
    },
  ) => Promise<{ readonly code: number; readonly assertions: readonly Assertion[] }>;
}

interface Assertion {
  readonly credentialId: Buffer;
  readonly authenticatorData: Buffer;
  readonly signature: Buffer;
  readonly userHandle: Buffer;
  readonly userName: string | undefined;
  readonly userDisplayName: string | undefined;
}

const loadFido = async (libraryPath: string): Promise<Fido> => {
  const { DataType, arrayConstructor, load, open, restorePointer, wrapPointer, isNullPointer } =
    await import("ffi-rs");
  const library = "t3-libfido2";
  open({ library, path: libraryPath });
  const call = <T>(
    funcName: string,
    retType: number,
    paramsType: readonly number[] = [],
    paramsValue: readonly unknown[] = [],
  ) =>
    load({
      library,
      funcName,
      retType,
      paramsType: [...paramsType],
      paramsValue: [...paramsValue],
    } as never) as T;
  const callInThread = <T>(
    funcName: string,
    retType: number,
    paramsType: readonly number[],
    paramsValue: readonly unknown[],
  ) =>
    load({
      library,
      funcName,
      retType,
      paramsType: [...paramsType],
      paramsValue: [...paramsValue],
      runInNewThread: true,
    } as never) as unknown as Promise<T>;
  const { External, I32, U64, U8Array, String: CString, Boolean: CBool, Void } = DataType;
  const isNull = (pointer: Pointer) => isNullPointer(pointer as never);
  const bytes = (pointer: Pointer, length: number) => {
    if (length === 0 || isNull(pointer)) return Buffer.alloc(0);
    const [value] = restorePointer({
      retType: [arrayConstructor({ type: U8Array, length })],
      paramsValue: wrapPointer([pointer as never]),
    }) as unknown as [ArrayLike<number>];
    return Buffer.from(Uint8Array.from(value));
  };
  const text = (pointer: Pointer) => {
    if (isNull(pointer)) return undefined;
    const [value] = restorePointer({
      retType: [CString],
      paramsValue: wrapPointer([pointer as never]),
    }) as unknown as [string];
    return value || undefined;
  };
  // Frees libfido2 objects allocated by *_new through their **ptr destructors.
  const free = (funcName: string, pointer: Pointer) => {
    call(funcName, Void, [External], [wrapPointer([pointer as never])[0]]);
  };

  call("fido_init", Void, [I32], [0]);

  return {
    devicePaths: () => {
      const list = call<Pointer>("fido_dev_info_new", External, [U64], [MAX_DEVICES]);
      const found = Buffer.alloc(8);
      try {
        if (
          call<number>(
            "fido_dev_info_manifest",
            I32,
            [External, U64, U8Array],
            [list, MAX_DEVICES, found],
          ) !== FIDO_OK
        ) {
          return [];
        }
        const count = Number(found.readBigUInt64LE());
        return Array.from({ length: count }, (_, index) => {
          const info = call<Pointer>("fido_dev_info_ptr", External, [External, U64], [list, index]);
          return call<string>("fido_dev_info_path", CString, [External], [info]);
        }).filter((path) => path.length > 0);
      } finally {
        call(
          "fido_dev_info_free",
          Void,
          [External, U64],
          [wrapPointer([list as never])[0], MAX_DEVICES],
        );
      }
    },
    openDevice: (path) => {
      const device = call<Pointer>("fido_dev_new", External);
      if (isNull(device)) return undefined;
      if (call<number>("fido_dev_open", I32, [External, CString], [device, path]) !== FIDO_OK) {
        free("fido_dev_free", device);
        return undefined;
      }
      return device;
    },
    closeDevice: (device) => {
      call("fido_dev_close", I32, [External], [device]);
      free("fido_dev_free", device);
    },
    isFido2: (device) => call<boolean>("fido_dev_is_fido2", CBool, [External], [device]),
    hasPin: (device) => call<boolean>("fido_dev_has_pin", CBool, [External], [device]),
    pinRetries: (device) => {
      const retries = Buffer.alloc(4);
      return call<number>(
        "fido_dev_get_retry_count",
        I32,
        [External, U8Array],
        [device, retries],
      ) === FIDO_OK
        ? retries.readInt32LE()
        : undefined;
    },
    setTimeout: (device, milliseconds) => {
      call("fido_dev_set_timeout", I32, [External, I32], [device, milliseconds]);
    },
    // Sends CTAPHID_CANCEL; a pending fido_dev_get_assert then fails with KEEPALIVE_CANCEL.
    cancel: (device) => {
      call("fido_dev_cancel", I32, [External], [device]);
    },
    touchBegin: (device) => call<number>("fido_dev_get_touch_begin", I32, [External], [device]),
    touchStatus: async (device, milliseconds) => {
      const touched = Buffer.alloc(4);
      const code = await callInThread<number>(
        "fido_dev_get_touch_status",
        I32,
        [External, U8Array, I32],
        [device, touched, milliseconds],
      );
      return { code, touched: touched.readInt32LE() !== 0 };
    },
    getAssertion: async (device, request) => {
      const assert = call<Pointer>("fido_assert_new", External);
      try {
        const check = (code: number) => {
          if (code !== FIDO_OK) throw new Error(`libfido2 setup failed (${code})`);
        };
        check(call("fido_assert_set_rp", I32, [External, CString], [assert, request.rpId]));
        check(
          call(
            "fido_assert_set_clientdata_hash",
            I32,
            [External, U8Array, U64],
            [assert, request.clientDataHash, request.clientDataHash.length],
          ),
        );
        for (const credential of request.allowCredentials) {
          check(
            call(
              "fido_assert_allow_cred",
              I32,
              [External, U8Array, U64],
              [assert, credential, credential.length],
            ),
          );
        }
        check(
          call(
            "fido_assert_set_up",
            I32,
            [External, I32],
            [assert, request.userPresence ? FIDO_OPT_TRUE : FIDO_OPT_FALSE],
          ),
        );
        check(call("fido_assert_set_uv", I32, [External, I32], [assert, FIDO_OPT_OMIT]));
        const code =
          request.pin === undefined
            ? await callInThread<number>(
                "fido_dev_get_assert",
                I32,
                [External, External, U64],
                [device, assert, 0],
              )
            : await callInThread<number>(
                "fido_dev_get_assert",
                I32,
                [External, External, CString],
                [device, assert, request.pin],
              );
        if (code !== FIDO_OK) return { code, assertions: [] };
        const count = call<number>("fido_assert_count", U64, [External], [assert]);
        const field = (name: string, index: number) =>
          bytes(
            call<Pointer>(`fido_assert_${name}_ptr`, External, [External, U64], [assert, index]),
            call<number>(`fido_assert_${name}_len`, U64, [External, U64], [assert, index]),
          );
        const assertions = Array.from({ length: count }, (_, index) => ({
          credentialId: field("id", index),
          authenticatorData: field("authdata_raw", index),
          signature: field("sig", index),
          userHandle: field("user_id", index),
          userName: text(
            call<Pointer>("fido_assert_user_name", External, [External, U64], [assert, index]),
          ),
          userDisplayName: text(
            call<Pointer>(
              "fido_assert_user_display_name",
              External,
              [External, U64],
              [assert, index],
            ),
          ),
        }));
        return { code, assertions };
      } finally {
        free("fido_assert_free", assert);
      }
    },
  };
};

const notAllowed: PasskeyCeremonyResult = { success: false, error: "NotAllowedError" };
const nativeFallback: PasskeyCeremonyResult = { success: false, error: PASSKEY_NATIVE_FALLBACK };

const isPublicSuffix = (domain: string) =>
  domain !== "localhost" && getPublicSuffix(domain, { allowPrivateDomains: true }) === domain;

/** WebAuthn §5.1.4.1: the RP ID must be the caller's host or a registrable suffix of it. */
export const validRpId = (origin: string, requested: unknown): string | undefined => {
  const host = new URL(origin).hostname;
  if (requested === undefined) return host;
  if (typeof requested !== "string" || requested.length === 0) return undefined;
  const rpId = requested.toLowerCase();
  if (rpId !== host && !host.endsWith(`.${rpId}`)) return undefined;
  if (isPublicSuffix(rpId)) return undefined;
  return rpId;
};

const toBuffer = (value: unknown): Buffer | undefined => {
  if (value instanceof ArrayBuffer) return Buffer.from(new Uint8Array(value));
  if (ArrayBuffer.isView(value)) {
    return Buffer.from(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
  }
  return undefined;
};

const ceremonyTimeout = (timeout: unknown) =>
  typeof timeout === "number" && timeout > 0
    ? Math.min(timeout, MAX_TIMEOUT_MS)
    : DEFAULT_TIMEOUT_MS;

const accountLabel = (assertion: Assertion) =>
  assertion.userDisplayName &&
  assertion.userName &&
  assertion.userDisplayName !== assertion.userName
    ? `${assertion.userDisplayName} (${assertion.userName})`
    : (assertion.userName ?? assertion.userDisplayName ?? "Unnamed account");

const errorForCode = (code: number): string =>
  code === FIDO_ERR_NO_CREDENTIALS ||
  code === FIDO_ERR_OPERATION_DENIED ||
  code === FIDO_ERR_KEEPALIVE_CANCEL ||
  code === FIDO_ERR_USER_ACTION_TIMEOUT ||
  code === FIDO_ERR_ACTION_TIMEOUT ||
  code === FIDO_ERR_PIN_BLOCKED ||
  code === FIDO_ERR_PIN_AUTH_BLOCKED
    ? "NotAllowedError"
    : "UnknownError";

export const makeUsbPasskeyBackend = (options: UsbPasskeyBackendOptions): PasskeyBackend => {
  let fidoPromise: Promise<Fido> | undefined;
  const fido = () => (fidoPromise ??= loadFido(options.libraryPath));

  const withDevices = async <A>(
    use: (devices: readonly Pointer[], api: Fido) => Promise<A>,
  ): Promise<A | undefined> => {
    const api = await fido();
    const devices = api
      .devicePaths()
      .map((path) => api.openDevice(path))
      .filter((device): device is Pointer => device !== undefined);
    if (devices.length === 0) return undefined;
    try {
      return await use(devices, api);
    } finally {
      for (const device of devices) api.closeDevice(device);
    }
  };

  // Like Chrome, a touch picks the key before any PIN is asked for. Resolves the touched key,
  // or undefined on cancel, timeout or when no key can wait for a touch.
  const waitForKeyTouch = async (
    api: Fido,
    devices: readonly Pointer[],
    timeoutMs: number,
    isCancelled: () => boolean,
  ): Promise<Pointer | undefined> => {
    let waiting = devices.filter((device) => api.touchBegin(device) === FIDO_OK);
    let touched: Pointer | undefined;
    const deadline = Date.now() + timeoutMs;
    try {
      while (touched === undefined && waiting.length > 0 && !isCancelled()) {
        if (Date.now() > deadline) return undefined;
        for (const device of waiting) {
          const status = await api.touchStatus(device, TOUCH_POLL_MS);
          if (status.code !== FIDO_OK) {
            waiting = waiting.filter((candidate) => candidate !== device);
          } else if (status.touched) {
            touched = device;
            break;
          }
        }
      }
      return touched;
    } finally {
      for (const device of waiting) if (device !== touched) api.cancel(device);
    }
  };

  return {
    // Registration stays on Electron's built-in path; sign-in is what PINs break.
    create: async () => nativeFallback,
    get: async (publicKey, context: PasskeyCeremonyContext): Promise<PasskeyCeremonyResult> => {
      const rpId = validRpId(context.origin, publicKey.rpId);
      if (rpId === undefined) return { success: false, error: "SecurityError" };
      const challenge = toBuffer(publicKey.challenge);
      if (challenge === undefined) return { success: false, error: "TypeError" };
      const allowList = Array.isArray(publicKey.allowCredentials) ? publicKey.allowCredentials : [];
      const transports = allowList.flatMap((credential) =>
        Array.isArray(credential?.transports) ? credential.transports : [],
      );
      // Platform or phone passkeys only: leave those to the native stack.
      if (transports.length > 0 && !transports.includes("usb")) return nativeFallback;
      const allowCredentials = allowList
        .filter((credential) => credential?.type === "public-key")
        .map((credential) => toBuffer(credential.id))
        .filter((id): id is Buffer => id !== undefined && id.length > 0);

      const clientDataJSON = Buffer.from(
        JSON.stringify({
          type: "webauthn.get",
          challenge: challenge.toString("base64url"),
          origin: context.origin,
          crossOrigin: false,
        }),
      );
      const clientDataHash = NodeCrypto.createHash("sha256").update(clientDataJSON).digest();
      const timeout = ceremonyTimeout(publicKey.timeout);

      const outcome = await withDevices(async (devices, api): Promise<PasskeyCeremonyResult> => {
        for (const device of devices) api.setTimeout(device, timeout);
        const wantsVerification = publicKey.userVerification !== "discouraged";
        const needsPin = (device: Pointer) =>
          wantsVerification && api.isFido2(device) && api.hasPin(device);

        const prompt = options.openPrompt(context, rpId);
        try {
          const [onlyDevice] = devices;
          let device: Pointer | undefined = onlyDevice;
          // A single key without a PIN signs on its first touch, as in Chrome.
          const selectFirst =
            devices.length > 1 || (onlyDevice !== undefined && needsPin(onlyDevice));
          if (selectFirst) {
            let cancelled = false;
            prompt.waitForKey(() => {
              cancelled = true;
            });
            device = await waitForKeyTouch(api, devices, timeout, () => cancelled);
          }
          if (device === undefined) return notAllowed;
          const usePin = needsPin(device);
          if (publicKey.userVerification === "required" && !usePin) return notAllowed;

          let previousAttemptInvalid = false;
          for (let attempt = 0; attempt < MAX_PIN_ATTEMPTS; attempt++) {
            let pin: string | undefined;
            if (usePin) {
              pin = await prompt.requestPin({
                retries: api.pinRetries(device),
                previousAttemptInvalid,
              });
              if (pin === undefined) return notAllowed;
            }
            const pending = device;
            if (selectFirst) prompt.waitForTouchAgain(() => api.cancel(pending));
            else prompt.waitForKey(() => api.cancel(pending));
            const result = await api.getAssertion(device, {
              rpId,
              clientDataHash,
              allowCredentials,
              userPresence: true,
              pin,
            });
            if (result.code === FIDO_ERR_PIN_INVALID) {
              previousAttemptInvalid = true;
              continue;
            }
            if (result.code !== FIDO_OK)
              return { success: false, error: errorForCode(result.code) };
            const assertions = result.assertions;
            let index = 0;
            if (assertions.length > 1) {
              prompt.close();
              const chosen = await options.chooseAccount(rpId, assertions.map(accountLabel));
              if (chosen === undefined) return notAllowed;
              index = chosen;
            }
            const assertion = assertions[index];
            if (!assertion || assertion.authenticatorData.length === 0) return notAllowed;
            // CTAP2 may omit the credential ID when the allow list has exactly one entry.
            const credentialId =
              assertion.credentialId.length > 0 ? assertion.credentialId : allowCredentials[0];
            if (!credentialId) return notAllowed;
            if (
              allowCredentials.length > 0 &&
              !allowCredentials.some((allowed) => allowed.equals(credentialId))
            ) {
              return notAllowed;
            }
            return {
              success: true,
              data: {
                credentialId: credentialId.toString("base64url"),
                clientDataJSON: clientDataJSON.toString("base64url"),
                authenticatorData: assertion.authenticatorData.toString("base64url"),
                signature: assertion.signature.toString("base64url"),
                userHandle: assertion.userHandle.toString("base64url"),
              },
            } satisfies PasskeyCeremonyResult;
          }
          return notAllowed;
        } finally {
          prompt.close();
        }
      });
      // No security key attached: Touch ID and phone passkeys still work natively.
      return outcome ?? nativeFallback;
    },
  };
};
