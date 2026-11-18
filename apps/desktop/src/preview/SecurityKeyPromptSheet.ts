import { BrowserWindow, nativeTheme } from "electron";

import type { SecurityKeyPrompt } from "./PasskeyBackendUsb.ts";

// A sheet on the T3 window that follows Chrome's "Passkeys & Security Keys" dialog, in its look,
// wording and steps. It renders in its own sandboxed renderer so the page under the preview can
// never read the PIN, and reports back by navigating to RESULT_SCHEME URLs, which the main
// process intercepts and cancels.
const RESULT_SCHEME = "t3-security-key:";
const WIDTH = 440;
const HEIGHTS = { key: 188, pin: 260, touch: 188 } as const;
const MIN_PIN_LENGTH = 4;

type SheetState =
  | { readonly kind: "key"; readonly rpId: string }
  | {
      readonly kind: "pin";
      readonly rpId: string;
      readonly retries: number | undefined;
      readonly invalid: boolean;
    }
  | { readonly kind: "touch"; readonly rpId: string };

const SECURITY_KEY_ICON = `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><rect x="7" y="2.5" width="10" height="13" rx="2"/><rect x="9.5" y="15.5" width="5" height="6" rx="0.8"/><circle cx="12" cy="9" r="1.6"/></svg>`;

const SHEET_HTML = `<!doctype html>
<html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<style>
  :root { color-scheme: light dark; --bg:#fff; --fg:#1f1f1f; --muted:#474747; --divider:#c7c7c7;
    --field:#747775; --focus:#0b57d0; --error:#b3261e;
    --tonal-bg:#d3e3fd; --tonal-fg:#0842a0; --primary-bg:#0b57d0; --primary-fg:#fff; }
  @media (prefers-color-scheme: dark) { :root { --bg:#1f1f1f; --fg:#e3e3e3; --muted:#c4c7c5;
    --divider:#444746; --field:#8e918f; --focus:#a8c7fa; --error:#f2b8b5;
    --tonal-bg:#004a77; --tonal-fg:#c2e7ff; --primary-bg:#a8c7fa; --primary-fg:#062e6f; } }
  * { box-sizing: border-box; }
  html, body { margin:0; height:100%; background:var(--bg); color:var(--fg);
    font: 13px/20px -apple-system, BlinkMacSystemFont, system-ui, sans-serif; -webkit-user-select:none; }
  .view { display:flex; flex-direction:column; height:100%; padding:20px 24px; margin:0; }
  h1 { margin:0 0 16px; font-size:15px; line-height:22px; font-weight:500; }
  .row { display:flex; gap:16px; align-items:flex-start; }
  .icon { width:20px; height:20px; flex:none; margin-top:1px; color:var(--muted); }
  .row strong { display:block; font-weight:500; }
  .row span, .muted { color:var(--muted); }
  label { display:block; margin:12px 0 4px; font-size:12px; color:var(--muted); }
  input { width:100%; height:36px; padding:0 12px; border-radius:4px; border:1px solid var(--field);
    background:transparent; color:var(--fg); font:inherit; font-size:14px; outline:none; }
  input:focus { border:2px solid var(--focus); padding:0 11px; }
  .error { color:var(--error); min-height:20px; margin-top:4px; font-size:12px; }
  .spacer { flex:1; }
  footer { display:flex; justify-content:flex-end; gap:8px; }
  button { height:36px; padding:0 16px; border-radius:18px; border:none; font:inherit; font-weight:500; cursor:default; }
  .tonal { background:var(--tonal-bg); color:var(--tonal-fg); }
  .primary { background:var(--primary-bg); color:var(--primary-fg); }
  .primary:disabled { opacity:0.38; }
  button:focus-visible { outline:2px solid var(--focus); outline-offset:2px; }
  [hidden] { display:none !important; }
</style></head>
<body>
<section id="key-view" class="view" hidden>
  <h1>Passkeys &amp; Security Keys</h1>
  <div class="row">${SECURITY_KEY_ICON}<div><strong>Use your security key</strong><span>Insert and touch your security key to use it for <span class="rp"></span></span></div></div>
  <div class="spacer"></div>
  <footer><button type="button" class="tonal cancel">Cancel</button></footer>
</section>
<form id="pin-view" class="view" hidden>
  <h1>PIN required</h1>
  <div class="muted">Enter the PIN for your security key</div>
  <label for="pin">PIN</label>
  <input id="pin" type="password" autocomplete="off" spellcheck="false" maxlength="63">
  <div id="pin-error" class="error" role="alert"></div>
  <div class="spacer"></div>
  <footer><button type="button" class="tonal cancel">Cancel</button><button type="submit" class="primary" id="pin-next" disabled>Next</button></footer>
</form>
<section id="touch-view" class="view" hidden>
  <h1>Passkeys &amp; Security Keys</h1>
  <div class="row">${SECURITY_KEY_ICON}<div><strong>Use your security key</strong><span>Touch your security key again to complete the request.</span></div></div>
  <div class="spacer"></div>
  <footer><button type="button" class="tonal cancel">Cancel</button></footer>
</section>
<script>
  const $ = (id) => document.getElementById(id);
  const send = (path) => { location.href = ${JSON.stringify(RESULT_SCHEME)} + path; };
  const cancel = () => send("cancel");
  const minLength = ${MIN_PIN_LENGTH};
  for (const button of document.querySelectorAll(".cancel")) button.addEventListener("click", cancel);
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") cancel(); });
  $("pin").addEventListener("input", () => { $("pin-next").disabled = $("pin").value.length < minLength; });
  $("pin-view").addEventListener("submit", (event) => {
    event.preventDefault();
    if ($("pin").value.length >= minLength) send("pin?value=" + encodeURIComponent($("pin").value));
  });
  window.t3SetState = (state) => {
    for (const kind of ["key", "pin", "touch"]) $(kind + "-view").hidden = kind !== state.kind;
    for (const element of document.querySelectorAll(".rp")) element.textContent = state.rpId;
    if (state.kind === "pin") {
      $("pin").value = "";
      $("pin-next").disabled = true;
      const remaining = state.retries === undefined ? "" : state.retries === 1
        ? " You have one attempt remaining." : " You have " + state.retries + " attempts remaining.";
      $("pin-error").textContent = state.invalid ? "Incorrect PIN." + remaining : "";
      $("pin").focus();
    }
  };
</script>
</body></html>`;

/** One sheet per ceremony, moving through Chrome's steps until close(). */
export function openSecurityKeyPromptSheet(
  parent: BrowserWindow | null,
  rpId: string,
): SecurityKeyPrompt {
  let window: BrowserWindow | null = null;
  let ready: Promise<void> | null = null;
  let pendingPin: ((pin: string | undefined) => void) | null = null;
  let onCancelWait: (() => void) | null = null;

  const settlePin = (pin: string | undefined) => {
    const resolve = pendingPin;
    pendingPin = null;
    resolve?.(pin);
  };
  const cancelled = () => {
    settlePin(undefined);
    const cancelWait = onCancelWait;
    onCancelWait = null;
    cancelWait?.();
  };

  const ensureWindow = () => {
    if (window && !window.isDestroyed()) return ready ?? Promise.resolve();
    const usableParent = parent && !parent.isDestroyed() ? parent : null;
    window = new BrowserWindow({
      ...(usableParent ? { parent: usableParent, modal: true } : {}),
      width: WIDTH,
      height: HEIGHTS.key,
      useContentSize: true,
      show: false,
      resizable: false,
      minimizable: false,
      maximizable: false,
      fullscreenable: false,
      title: "Passkeys & Security Keys",
      backgroundColor: nativeTheme.shouldUseDarkColors ? "#1f1f1f" : "#ffffff",
      webPreferences: {
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        javascript: true,
        spellcheck: false,
      },
    });
    const contents = window.webContents;
    contents.setWindowOpenHandler(() => ({ action: "deny" }));
    contents.on("will-navigate", (event, url) => {
      event.preventDefault();
      if (!url.startsWith(RESULT_SCHEME)) return;
      const result = new URL(url);
      if (result.pathname === "pin") {
        const pin = result.searchParams.get("value") ?? "";
        if (pin.length >= MIN_PIN_LENGTH) settlePin(pin);
      } else {
        cancelled();
      }
    });
    window.on("closed", () => {
      window = null;
      ready = null;
      cancelled();
    });
    ready = contents
      .loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(SHEET_HTML)}`)
      .then(() => undefined);
    return ready;
  };

  const show = async (state: SheetState) => {
    await ensureWindow();
    const current = window;
    if (!current || current.isDestroyed()) return;
    await current.webContents.executeJavaScript(`window.t3SetState(${JSON.stringify(state)})`);
    current.setContentSize(WIDTH, HEIGHTS[state.kind]);
    if (!current.isVisible()) current.show();
    current.focus();
  };

  const waitFor = (kind: "key" | "touch", cancel: () => void) => {
    settlePin(undefined);
    onCancelWait = cancel;
    void show({ kind, rpId }).catch(() => undefined);
  };

  return {
    waitForKey: (cancel) => waitFor("key", cancel),
    requestPin: (request) =>
      new Promise((resolve) => {
        settlePin(undefined);
        onCancelWait = null;
        pendingPin = resolve;
        show({
          kind: "pin",
          rpId,
          retries: request.retries,
          invalid: request.previousAttemptInvalid,
        }).catch(() => settlePin(undefined));
      }),
    waitForTouchAgain: (cancel) => waitFor("touch", cancel),
    close: () => {
      pendingPin = null;
      onCancelWait = null;
      const current = window;
      window = null;
      if (current && !current.isDestroyed()) current.close();
    },
  };
}
