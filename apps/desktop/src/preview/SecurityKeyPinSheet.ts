import { BrowserWindow, nativeTheme } from "electron";
import { msg } from "gt-i18n";

import { m } from "../i18n/messages.ts";

// A sheet on the T3 window that asks for a security key's PIN when Chromium needs one
// ('collect-webauthn-pin'). It renders in its own sandboxed renderer, so the page that asked
// can never read the PIN, and reports back by navigating to RESULT_SCHEME URLs, which the main
// process intercepts and cancels. The layout and wording follow Chrome's "PIN required" dialog.
const RESULT_SCHEME = "t3-security-key-pin:";
const WIDTH = 440;
const HEIGHT = 260;

export interface SecurityKeyPinRequest {
  readonly relyingPartyId: string;
  readonly error: string | null;
  readonly minPinLength: number;
  readonly attemptsRemaining: number | null;
}

const errorText = (request: SecurityKeyPinRequest): string => {
  switch (request.error) {
    case null:
      return "";
    case "wrong-pin":
      return request.attemptsRemaining === null
        ? m(msg("Incorrect PIN."))
        : m(msg("Incorrect PIN. Attempts remaining: {count}"), {
            count: String(request.attemptsRemaining),
          });
    case "too-short":
      return m(msg("The PIN must be at least {count} characters."), {
        count: String(request.minPinLength),
      });
    case "invalid-characters":
      return m(msg("The PIN contains characters your security key can't use."));
    case "internal-uv-locked":
      return m(msg("Your security key's fingerprint check is locked. Enter its PIN instead."));
    default:
      return m(msg("Something went wrong. Try again."));
  }
};

const sheetHtml = (request: SecurityKeyPinRequest) => {
  const text = {
    title: m(msg("PIN required")),
    description: m(msg("Enter the PIN for your security key for {site}"), {
      site: request.relyingPartyId,
    }),
    label: m(msg("PIN")),
    error: errorText(request),
    cancel: m(msg("Cancel")),
    next: m(msg("Next", { $context: "button, submits a security key PIN" })),
  };
  const json = (value: unknown) => JSON.stringify(value).replaceAll("<", "\\u003c");
  return `<!doctype html>
<html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<style>
  :root { color-scheme: light dark; --bg:#fff; --fg:#1f1f1f; --muted:#474747; --field:#747775;
    --focus:#0b57d0; --error:#b3261e; --tonal-bg:#d3e3fd; --tonal-fg:#0842a0;
    --primary-bg:#0b57d0; --primary-fg:#fff; }
  @media (prefers-color-scheme: dark) { :root { --bg:#1f1f1f; --fg:#e3e3e3; --muted:#c4c7c5;
    --field:#8e918f; --focus:#a8c7fa; --error:#f2b8b5; --tonal-bg:#004a77; --tonal-fg:#c2e7ff;
    --primary-bg:#a8c7fa; --primary-fg:#062e6f; } }
  * { box-sizing: border-box; }
  html, body { margin:0; height:100%; background:var(--bg); color:var(--fg);
    font: 13px/20px -apple-system, BlinkMacSystemFont, system-ui, sans-serif; -webkit-user-select:none; }
  form { display:flex; flex-direction:column; height:100%; padding:20px 24px; margin:0; }
  h1 { margin:0 0 16px; font-size:15px; line-height:22px; font-weight:500; }
  p { margin:0; color:var(--muted); }
  label { display:block; margin:12px 0 4px; font-size:12px; color:var(--muted); }
  input { width:100%; height:36px; padding:0 12px; border-radius:4px; border:1px solid var(--field);
    background:transparent; color:var(--fg); font:inherit; font-size:14px; outline:none; }
  input:focus { border:2px solid var(--focus); padding:0 11px; }
  .error { color:var(--error); min-height:20px; margin-top:4px; font-size:12px; }
  .spacer { flex:1; }
  footer { display:flex; justify-content:flex-end; gap:8px; }
  button { height:36px; padding:0 16px; border-radius:18px; border:none; font:inherit; font-weight:500; }
  .tonal { background:var(--tonal-bg); color:var(--tonal-fg); }
  .primary { background:var(--primary-bg); color:var(--primary-fg); }
  .primary:disabled { opacity:0.38; }
</style></head>
<body>
<form id="form">
  <h1 id="title"></h1>
  <p id="description"></p>
  <label for="pin" id="label"></label>
  <input id="pin" type="password" autocomplete="off" spellcheck="false" maxlength="63">
  <div id="error" class="error" role="alert"></div>
  <div class="spacer"></div>
  <footer><button type="button" class="tonal" id="cancel"></button><button type="submit" class="primary" id="next" disabled></button></footer>
</form>
<script>
  const text = ${json(text)};
  const minLength = ${json(Math.max(1, request.minPinLength))};
  const $ = (id) => document.getElementById(id);
  for (const id of ["title", "description", "label", "error", "cancel", "next"]) $(id).textContent = text[id];
  const send = (path) => { location.href = ${json(RESULT_SCHEME)} + path; };
  $("cancel").addEventListener("click", () => send("cancel"));
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") send("cancel"); });
  $("pin").addEventListener("input", () => { $("next").disabled = $("pin").value.length < minLength; });
  $("form").addEventListener("submit", (event) => {
    event.preventDefault();
    if ($("pin").value.length >= minLength) send("pin?value=" + encodeURIComponent($("pin").value));
  });
  $("pin").focus();
</script>
</body></html>`;
};

/** Resolves the entered PIN, or undefined when the user cancels or the sheet closes. */
export function askForSecurityKeyPin(
  parent: BrowserWindow | null,
  request: SecurityKeyPinRequest,
): Promise<string | undefined> {
  return new Promise((resolve) => {
    let settled = false;
    const usableParent = parent && !parent.isDestroyed() ? parent : null;
    const window = new BrowserWindow({
      ...(usableParent ? { parent: usableParent, modal: true } : {}),
      width: WIDTH,
      height: HEIGHT,
      useContentSize: true,
      show: false,
      resizable: false,
      minimizable: false,
      maximizable: false,
      fullscreenable: false,
      title: m(msg("PIN required")),
      backgroundColor: nativeTheme.shouldUseDarkColors ? "#1f1f1f" : "#ffffff",
      webPreferences: {
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        spellcheck: false,
      },
    });
    const settle = (pin: string | undefined) => {
      if (settled) return;
      settled = true;
      resolve(pin);
      if (!window.isDestroyed()) window.close();
    };
    const contents = window.webContents;
    contents.setWindowOpenHandler(() => ({ action: "deny" }));
    contents.on("will-navigate", (event, url) => {
      event.preventDefault();
      if (!url.startsWith(RESULT_SCHEME)) return;
      const result = new URL(url);
      settle(
        result.pathname === "pin" ? (result.searchParams.get("value") ?? undefined) : undefined,
      );
    });
    window.on("closed", () => settle(undefined));
    window.once("ready-to-show", () => window.show());
    contents
      .loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(sheetHtml(request))}`)
      .catch(() => settle(undefined));
  });
}
