import { BrowserWindow, nativeTheme } from "electron";

import type { SecurityKeyPrompt } from "./PasskeyBackendUsb.ts";

// A sheet on the T3 window, rendered in its own sandboxed renderer so the page under the
// preview can never read the PIN. It reports back by navigating to RESULT_SCHEME URLs,
// which the main process intercepts and cancels.
const RESULT_SCHEME = "t3-security-key:";
const WIDTH = 400;
const HEIGHT = 236;

type SheetState =
  | {
      readonly kind: "pin";
      readonly rpId: string;
      readonly retries: number | undefined;
      readonly invalid: boolean;
    }
  | { readonly kind: "touch"; readonly rpId: string };

const SHEET_HTML = `<!doctype html>
<html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<style>
  :root { color-scheme: light dark; --bg:#fbfbfc; --fg:#18181b; --muted:#71717a; --border:#e4e4e7;
    --input:#d4d4d8; --primary:oklch(0.488 0.217 264); --error:#dc2626; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0b0b0c; --fg:#f1f3f7; --muted:#a3a3a3;
    --border:rgb(255 255 255 / 8%); --input:rgb(255 255 255 / 18%); --primary:oklch(0.571 0.21 264); --error:#f87171; } }
  * { box-sizing: border-box; }
  html, body { margin:0; height:100%; background:var(--bg); color:var(--fg);
    font: 13px/1.45 -apple-system, BlinkMacSystemFont, "Inter", system-ui, sans-serif; -webkit-user-select:none; }
  main { display:flex; flex-direction:column; height:100%; padding:20px 20px 16px; }
  .view { display:flex; flex-direction:column; gap:10px; flex:1; min-height:0; margin:0; }
  .view > p { margin-top:-4px; }
  h1 { margin:0; font-size:15px; font-weight:600; letter-spacing:-0.01em; display:flex; align-items:center; gap:8px; }
  p { margin:0; color:var(--muted); }
  code { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; color:var(--fg); }
  input { width:100%; height:34px; padding:0 10px; border-radius:8px; border:1px solid var(--input);
    background:transparent; color:var(--fg); font:inherit; font-size:14px; outline:none; letter-spacing:0.15em; }
  input:focus { border-color:var(--primary); box-shadow:0 0 0 3px color-mix(in oklch, var(--primary) 25%, transparent); }
  .error { color:var(--error); }
  .spacer { flex:1; }
  footer { display:flex; justify-content:flex-end; gap:8px; }
  button { height:30px; padding:0 14px; border-radius:8px; font:inherit; font-weight:500; cursor:default; }
  .secondary { background:transparent; color:var(--fg); border:1px solid var(--input); }
  .primary { background:var(--primary); color:#fff; border:1px solid transparent; }
  .primary:disabled { opacity:0.5; }
  .key { width:18px; height:18px; flex:none; }
  .pulse { width:10px; height:10px; border-radius:50%; background:var(--primary); animation:pulse 1.2s ease-in-out infinite; }
  @keyframes pulse { 0%,100% { opacity:0.25; transform:scale(0.8); } 50% { opacity:1; transform:scale(1); } }
  [hidden] { display:none !important; }
</style></head>
<body>
<main>
  <form id="pin-view" class="view" hidden>
    <h1><svg class="key" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m10.85 12.15 8.65-8.65M18 5l2 2M15 8l2 2"/></svg>Enter your security key PIN</h1>
    <p>Signing in to <code id="pin-rp"></code>.</p>
    <input id="pin" type="password" autocomplete="off" spellcheck="false" maxlength="63" aria-label="Security key PIN">
    <p id="pin-hint"></p>
    <div class="spacer"></div>
    <footer><button type="button" class="secondary" id="pin-cancel">Cancel</button><button type="submit" class="primary" id="pin-submit" disabled>Continue</button></footer>
  </form>
  <section id="touch-view" class="view" hidden>
    <h1><span class="pulse"></span>Touch your security key</h1>
    <p>Signing in to <code id="touch-rp"></code>. Tap the metal contact or button on your key.</p>
    <div class="spacer"></div>
    <footer><button type="button" class="secondary" id="touch-cancel">Cancel</button></footer>
  </section>
</main>
<script>
  const $ = (id) => document.getElementById(id);
  const send = (path) => { location.href = ${JSON.stringify(RESULT_SCHEME)} + path; };
  const cancel = () => send("cancel");
  $("pin").addEventListener("input", () => { $("pin-submit").disabled = $("pin").value.length < 4; });
  $("pin-view").addEventListener("submit", (event) => {
    event.preventDefault();
    if ($("pin").value.length >= 4) send("pin?value=" + encodeURIComponent($("pin").value));
  });
  $("pin-cancel").addEventListener("click", cancel);
  $("touch-cancel").addEventListener("click", cancel);
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") cancel(); });
  window.t3SetState = (state) => {
    const pin = state.kind === "pin";
    $("pin-view").hidden = !pin;
    $("touch-view").hidden = pin;
    if (pin) {
      $("pin-rp").textContent = state.rpId;
      $("pin").value = "";
      $("pin-submit").disabled = true;
      const remaining = state.retries === undefined ? "" : " " + state.retries + (state.retries === 1 ? " attempt" : " attempts") + " left before the key locks.";
      $("pin-hint").textContent = state.invalid ? "That PIN is incorrect." + remaining : "Then touch your key when asked." + (state.retries !== undefined && state.retries <= 3 ? remaining : "");
      $("pin-hint").className = state.invalid ? "error" : "";
      $("pin").focus();
    } else {
      $("touch-rp").textContent = state.rpId;
      $("touch-cancel").focus();
    }
  };
</script>
</body></html>`;

/** One sheet per ceremony: PIN entry, then "touch your key", until close(). */
export function openSecurityKeyPromptSheet(
  parent: BrowserWindow | null,
  rpId: string,
): SecurityKeyPrompt {
  let window: BrowserWindow | null = null;
  let ready: Promise<void> | null = null;
  let pendingPin: ((pin: string | undefined) => void) | null = null;
  let onCancelTouch: (() => void) | null = null;

  const settlePin = (pin: string | undefined) => {
    const resolve = pendingPin;
    pendingPin = null;
    resolve?.(pin);
  };
  const cancelled = () => {
    settlePin(undefined);
    const cancelTouch = onCancelTouch;
    onCancelTouch = null;
    cancelTouch?.();
  };

  const ensureWindow = () => {
    if (window && !window.isDestroyed()) return ready ?? Promise.resolve();
    const usableParent = parent && !parent.isDestroyed() ? parent : null;
    window = new BrowserWindow({
      ...(usableParent ? { parent: usableParent, modal: true } : {}),
      width: WIDTH,
      height: HEIGHT,
      show: false,
      resizable: false,
      minimizable: false,
      maximizable: false,
      fullscreenable: false,
      title: "Security key",
      backgroundColor: nativeTheme.shouldUseDarkColors ? "#0b0b0c" : "#fbfbfc",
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
        if (pin.length >= 4) settlePin(pin);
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
    if (!current.isVisible()) current.show();
    current.focus();
  };

  return {
    requestPin: (request) =>
      new Promise((resolve) => {
        settlePin(undefined);
        pendingPin = resolve;
        show({
          kind: "pin",
          rpId,
          retries: request.retries,
          invalid: request.previousAttemptInvalid,
        }).catch(() => settlePin(undefined));
      }),
    waitForTouch: (cancel) => {
      onCancelTouch = cancel;
      void show({ kind: "touch", rpId }).catch(() => undefined);
    },
    close: () => {
      pendingPin = null;
      onCancelTouch = null;
      const current = window;
      window = null;
      if (current && !current.isDestroyed()) current.close();
    },
  };
}
