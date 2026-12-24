/**
 * Foreground-window editable input cycler (Windows UI Automation, zero npm deps).
 * Strictly operates ONLY inside the current foreground window (never pulls background
 * windows forward or steals focus across apps).
 */
import { spawn } from "node:child_process";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PS_SCRIPT_PATH = path.join(__dirname, "focus-cycler.ps1");

export class ForegroundFocusCycler {
  constructor() {
    this.child = null;
    this.rl = null;
    this.readyPromise = null;
    this.queue = Promise.resolve();
    this.pendingResolve = null;
    this.disposed = false;
  }

  /**
   * Cycle editable inputs inside the current foreground window.
   * @param {1 | -1} direction
   */
  async cycle(direction) {
    return this._sendCommand(direction < 0 ? "-1" : "1");
  }

  async listWindows() {
    return this._sendCommand("LIST_FULL");
  }

  async activateWindow(hwnd) {
    const clean = String(hwnd || "").trim();
    if (!/^-?\d+$/.test(clean)) return { ok: false, reason: "invalid_hwnd" };
    return this._sendCommand(`ACTIVATE ${clean}`);
  }

  async _sendCommand(cmdLine) {
    if (this.disposed) return { ok: false, reason: "disposed" };
    if (process.platform !== "win32") {
      return { ok: false, reason: "unsupported_platform" };
    }
    const run = this.queue.then(() => this._execLine(cmdLine));
    this.queue = run.catch(() => undefined);
    return run;
  }

  async dispose() {
    this.disposed = true;
    const c = this.child;
    this.child = null;
    this.readyPromise = null;
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    if (this.pendingResolve) {
      const r = this.pendingResolve;
      this.pendingResolve = null;
      r({ ok: false, reason: "disposed" });
    }
    if (c) {
      try {
        c.stdin?.write("QUIT\n");
      } catch {
        // ignore
      }
      try {
        c.kill();
      } catch {
        // ignore
      }
    }
  }

  async _ensureStarted() {
    if (this.readyPromise) return this.readyPromise;
    this.readyPromise = new Promise((resolve, reject) => {
      const child = spawn(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Sta", "-File", PS_SCRIPT_PATH],
        {
          stdio: ["pipe", "pipe", "pipe"],
          windowsHide: true,
        },
      );
      this.child = child;
      const rl = readline.createInterface({ input: child.stdout });
      this.rl = rl;

      let settled = false;
      const startupTimer = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.readyPromise = null;
          try {
            child.kill();
          } catch {
            // ignore
          }
          reject(new Error("focus_helper_timeout"));
        }
      }, 8000);

      rl.on("line", (line) => {
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          return;
        }
        if (!settled && parsed && parsed.ready) {
          settled = true;
          clearTimeout(startupTimer);
          resolve();
          return;
        }
        if (this.pendingResolve) {
          const done = this.pendingResolve;
          this.pendingResolve = null;
          done(parsed);
        }
      });

      child.on("exit", () => {
        clearTimeout(startupTimer);
        if (!settled) {
          settled = true;
          reject(new Error("focus_helper_exited"));
        }
        this.child = null;
        this.readyPromise = null;
        if (this.pendingResolve) {
          const done = this.pendingResolve;
          this.pendingResolve = null;
          done({ ok: false, reason: "helper_exited" });
        }
      });
    });
    return this.readyPromise;
  }

  async _execLine(cmdLine) {
    try {
      await this._ensureStarted();
    } catch (err) {
      return { ok: false, reason: err instanceof Error ? err.message : "helper_unavailable" };
    }
    if (!this.child || !this.child.stdin) return { ok: false, reason: "helper_unavailable" };

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (this.pendingResolve) {
          this.pendingResolve = null;
          resolve({ ok: false, reason: "timeout" });
        }
      }, 3000);

      this.pendingResolve = (res) => {
        clearTimeout(timer);
        resolve(res);
      };

      try {
        this.child.stdin.write(`${cmdLine}\n`);
      } catch {
        clearTimeout(timer);
        this.pendingResolve = null;
        resolve({ ok: false, reason: "write_failed" });
      }
    });
  }
}
