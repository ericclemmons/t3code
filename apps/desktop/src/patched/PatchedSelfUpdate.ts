// oxlint-disable effecttsgo/global-timers -- Local "T3 Code (Patched)" builds poll their updater outside the Effect runtime.
// oxlint-disable effecttsgo/global-console -- Failures here are logged and ignored; Effect logging is not in scope.
// oxlint-disable effecttsgo/node-builtin-import -- This local-only helper drives the t3-patched script with Node.
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";

import { app, Notification } from "electron";

// Only re-signed "T3 Code (Patched)" builds carry T3PatchedTool in Info.plist; official builds skip all of this.
const CHECK_INTERVAL_MS = 4 * 60 * 60 * 1000;
const STAGED_POLL_MS = 60 * 1000;
const STATE_DIR = NodePath.join(
  NodeOS.homedir(),
  "Library",
  "Application Support",
  "t3code-patched",
);

const readInfoPlistKey = (key: string): string | undefined => {
  const plist = NodePath.resolve(NodePath.dirname(process.execPath), "..", "Info.plist");
  try {
    const value = NodeChildProcess.execFileSync(
      "/usr/bin/plutil",
      ["-extract", key, "raw", plist],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      },
    ).trim();
    return value.length > 0 ? value : undefined;
  } catch {
    return undefined;
  }
};

const readState = (name: string) => {
  try {
    return NodeFS.readFileSync(NodePath.join(STATE_DIR, name), "utf8").trim();
  } catch {
    return "";
  }
};

export function startPatchedSelfUpdate(): void {
  // A local convenience must never break startup.
  try {
    startUnsafe();
  } catch (error) {
    console.warn("T3 Code (Patched) self-update disabled", error);
  }
}

function startUnsafe(): void {
  // oxlint-disable-next-line t3code/no-global-process-runtime -- Local patched builds run outside Effect and only exist on macOS.
  if (process.platform !== "darwin" || !app?.isPackaged) return;
  const tool = readInfoPlistKey("T3PatchedTool");
  const runningVersion = readInfoPlistKey("T3PatchedVersion");
  if (!tool || !runningVersion || !NodeFS.existsSync(tool)) return;

  const runTool = (args: readonly string[]) => {
    // Detached so a build in progress survives quitting the app.
    const child = NodeChildProcess.spawn(tool, [...args], {
      detached: true,
      stdio: "ignore",
      env: { ...process.env, T3_PATCHED_FROM_APP: "1" },
    });
    child.unref();
  };

  let notifiedVersion = "";
  let installScheduled = false;
  const stagedVersion = () => {
    const staged = readState("staged-version");
    return staged && staged !== runningVersion ? staged : "";
  };
  const installOnExit = (relaunch: boolean) => {
    if (installScheduled || !stagedVersion()) return;
    installScheduled = true;
    runTool(["apply", "--wait-pid", String(process.pid), ...(relaunch ? ["--relaunch"] : [])]);
  };
  const announceStaged = () => {
    const version = stagedVersion();
    if (!version || version === notifiedVersion || !Notification.isSupported()) return;
    notifiedVersion = version;
    const notification = new Notification({
      title: "T3 Code (Patched) update ready",
      body: `${version} is built. Click to restart now, or it installs when you quit.`,
    });
    notification.on("click", () => {
      installOnExit(true);
      app.quit();
    });
    notification.show();
  };

  app.on("will-quit", () => installOnExit(false));
  process.on("exit", () => installOnExit(false));

  const check = () => runTool(["update"]);
  check();
  setInterval(check, CHECK_INTERVAL_MS).unref();
  setInterval(announceStaged, STAGED_POLL_MS).unref();
  announceStaged();
}
