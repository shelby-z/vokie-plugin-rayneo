/**
 * Outbound Public Relay Client for Vokie RayNeo iO Plugin.
 * Connects outbound to wss://liuyisync.top/vokie-relay (zero inbound firewall ports,
 * zero self-signed certificates, zero phone trust popups on cold glasses launch).
 */
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { validateVokieAudioFrame } from "./lan-server.mjs";
import { connectWebSocket } from "./ws-lite.mjs";

export const DEFAULT_RELAY_URL = "wss://liuyisync.top/vokie-relay";
export const SUBPROTOCOL = "vokie-rayneo.v1";
const COMMAND_DEDUPE_MS = 350;
const RECONNECT_DELAYS_MS = [1000, 2000, 4000, 8000, 15000];
const RELAY_PING_MS = 20_000;
const SUPPORTED_MODES = ["ptt", "handsfree-ptt", "command"];
const DEFAULT_CRED_PATH = path.join(os.homedir(), ".vokie-rayneo-link", "relay-credentials.json");

export class RelayLinkClient extends EventEmitter {
  /**
   * @param {{
   *   relayUrl?: string,
   *   roomId?: string,
   *   pairToken?: string,
   *   persistCredentials?: boolean,
   *   credentialsPath?: string,
   *   postStopEnterGuardMs?: number,
   *   focusCycler?: { cycle: (dir: 1 | -1) => Promise<any>, listWindows?: () => Promise<any>, activateWindow?: (hwnd: string) => Promise<any>, dispose?: () => Promise<void> }
   * }} [opts]
   */
  constructor(opts = {}) {
    super();
    this.relayUrl = opts.relayUrl || DEFAULT_RELAY_URL;
    this.persistCredentials = opts.persistCredentials ?? true;
    this.credentialsPath = opts.credentialsPath || DEFAULT_CRED_PATH;
    this.postStopEnterGuardMs = opts.postStopEnterGuardMs ?? 2000;
    this.focusCycler = opts.focusCycler || null;
    this.hostName = os.hostname() || "Desktop-PC";

    this.roomId = opts.roomId || `rn_${crypto.randomBytes(6).toString("hex")}`;
    this.pairToken = opts.pairToken || crypto.randomBytes(18).toString("base64url");
    this.lastRotateNonce = null;

    if (this.persistCredentials) {
      this._loadCredentials();
      this._saveCredentials();
    }

    this.running = false;
    this.vokieStarted = false;
    this.ws = null;
    this.relayConnected = false;
    this.clientConnected = false;
    this.clientDeviceName = null;
    this.lastError = null;

    this.reconnectAttempt = 0;
    this.reconnectTimer = null;
    this.pingTimer = null;

    this.activeSession = null;
    this.lastCommand = { command: null, atMs: 0 };
    this.lastStopAtMs = 0;
    this.pendingEnterTimer = null;
  }

  getPairingInfo() {
    const qrPayload = {
      v: 2,
      url: this.relayUrl,
      roomId: this.roomId,
      pairToken: this.pairToken,
      hostName: this.hostName,
    };
    return {
      mode: "relay",
      relayUrl: this.relayUrl,
      wssUrl: this.relayUrl,
      roomId: this.roomId,
      pairToken: this.pairToken,
      hostName: this.hostName,
      relayConnected: this.relayConnected,
      clientConnected: this.clientConnected,
      clientDeviceName: this.clientDeviceName,
      activeSessionMode: this.activeSession ? this.activeSession.mode : null,
      framesForwarded: this.activeSession ? this.activeSession.framesForwarded : 0,
      qrPayload,
      qrPayloadJson: JSON.stringify(qrPayload),
      lastError: this.lastError,
    };
  }

  setVokieStarted(started) {
    this.vokieStarted = Boolean(started);
    if (this.relayConnected && this.clientConnected) {
      this._sendJson({
        type: "status_sync",
        vokieReady: this.vokieStarted,
        supportedModes: SUPPORTED_MODES,
      });
    }
  }

  async start() {
    if (this.running) return;
    this.running = true;
    this.reconnectAttempt = 0;
    void this._connectLoop();
    this.emit("status_changed");
  }

  async reconfigure({ relayUrl, rotateTokenNonce }) {
    const urlChanged = typeof relayUrl === "string" && relayUrl.trim() && relayUrl.trim() !== this.relayUrl;
    const shouldRotate =
      typeof rotateTokenNonce === "number" &&
      Number.isFinite(rotateTokenNonce) &&
      rotateTokenNonce !== this.lastRotateNonce;

    if (urlChanged) this.relayUrl = relayUrl.trim();
    if (shouldRotate) {
      this.roomId = `rn_${crypto.randomBytes(6).toString("hex")}`;
      this.pairToken = crypto.randomBytes(18).toString("base64url");
      this.lastRotateNonce = rotateTokenNonce;
      this._saveCredentials();
    }

    if ((urlChanged || shouldRotate) && this.running) {
      this._teardownSocket("reconfigured");
      this.reconnectAttempt = 0;
      void this._connectLoop();
    }
    this.emit("status_changed");
  }

  async stop() {
    this.running = false;
    this._clearTimers();
    this._clearPendingEnter();
    this._teardownSocket("server_stopping");
    if (this.focusCycler && typeof this.focusCycler.dispose === "function") {
      try {
        await this.focusCycler.dispose();
      } catch {
        // ignore
      }
    }
    this.emit("status_changed");
  }

  notifyHostSessionAccepted(requestId, sessionId, mode) {
    if (!this.activeSession || this.activeSession.requestId !== requestId) return;
    this.activeSession.accepted = true;
    this.activeSession.sessionId = sessionId;
    if (this.relayConnected && this.clientConnected) {
      this._sendJson({
        type: "session_accepted",
        requestId,
        sessionId,
        mode,
      });
    }
    this.emit("status_changed");
  }

  notifyHostSessionRejected(requestId, reason) {
    if (this.activeSession && this.activeSession.requestId === requestId) {
      this.activeSession = null;
    }
    if (this.relayConnected && this.clientConnected) {
      this._sendJson({
        type: "session_rejected",
        requestId,
        reason,
      });
    }
    this.emit("status_changed");
  }

  async _connectLoop() {
    if (!this.running) return;
    this._clearReconnectTimer();

    let ws;
    try {
      ws = await connectWebSocket(this.relayUrl, {
        protocols: [SUBPROTOCOL],
        rejectUnauthorized: true,
        timeoutMs: 8000,
      });
    } catch (err) {
      if (!this.running) return;
      this.relayConnected = false;
      this.clientConnected = false;
      this.lastError = `中继连接失败：${err instanceof Error ? err.message : String(err)}`;
      this.emit("status_changed");
      this._scheduleReconnect();
      return;
    }

    if (!this.running) {
      ws.close(1000, "stopped");
      return;
    }

    this.ws = ws;
    this.lastError = null;

    ws.on("message", ({ isBinary, data }) => {
      if (this.ws !== ws) return;
      if (isBinary) {
        this._handleBinary(data);
      } else {
        this._handleText(data);
      }
    });

    ws.on("close", () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this._clearPingTimer();
      this.relayConnected = false;
      this._handlePeerDisconnected("relay_disconnected");
      this.emit("status_changed");
      if (this.running) {
        this._scheduleReconnect();
      }
    });

    ws.on("error", (err) => {
      if (this.ws !== ws) return;
      this.lastError = err instanceof Error ? err.message : String(err);
    });

    // Register room with relay
    this._sendJson({
      type: "relay_register",
      roomId: this.roomId,
      roomSecret: this.pairToken,
      hostName: this.hostName,
    });
  }

  _handleText(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    switch (msg.type) {
      case "relay_registered": {
        this.relayConnected = true;
        this.reconnectAttempt = 0;
        this.lastError = null;
        this._startRelayPing();
        this.emit("status_changed");
        return;
      }
      case "relay_peer_online": {
        // Peer joined; wait for client_hello
        this.emit("status_changed");
        return;
      }
      case "relay_peer_offline": {
        this._handlePeerDisconnected("device_disconnected");
        this.emit("status_changed");
        return;
      }
      case "relay_pong": {
        return;
      }
      case "auth_rejected": {
        this.lastError = "中继拒绝房间令牌，请刷新配对码";
        this.emit("status_changed");
        return;
      }
      case "client_hello": {
        const token = typeof msg.pairToken === "string" ? msg.pairToken.trim() : "";
        const a = Buffer.from(this.pairToken, "utf8");
        const b = Buffer.from(token, "utf8");
        const ok = a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
        if (!ok) {
          this._sendJson({ type: "auth_rejected", reason: "invalid_token" });
          return;
        }
        this.clientConnected = true;
        this.clientDeviceName =
          typeof msg.deviceName === "string" && msg.deviceName.trim()
            ? msg.deviceName.trim().slice(0, 40)
            : "RayNeo iO";
        this._sendJson({
          type: "server_welcome",
          hostName: this.hostName,
          supportedModes: SUPPORTED_MODES,
          vokieReady: this.vokieStarted,
        });
        this.emit("status_changed");
        return;
      }
      case "ping": {
        this._sendJson({
          type: "pong",
          timestampMs: typeof msg.timestampMs === "number" ? msg.timestampMs : Date.now(),
        });
        return;
      }
      case "session_start": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        const mode = typeof msg.mode === "string" ? msg.mode.trim() : "";
        if (!requestId || !SUPPORTED_MODES.includes(mode)) {
          this._sendJson({
            type: "session_rejected",
            requestId: requestId || "unknown",
            reason: !requestId ? "invalid_request" : "unsupported_mode",
          });
          return;
        }
        if (!this.vokieStarted) {
          this._sendJson({ type: "session_rejected", requestId, reason: "disabled" });
          return;
        }
        if (this.activeSession) {
          this._sendJson({ type: "session_rejected", requestId, reason: "busy" });
          return;
        }
        this._clearPendingEnter();
        this.activeSession = {
          requestId,
          mode,
          accepted: false,
          nextSeq: 0,
          framesForwarded: 0,
        };
        this.emit("device_session_start", {
          requestId,
          mode,
          timestampMs: typeof msg.timestampMs === "number" ? msg.timestampMs : Date.now(),
        });
        return;
      }
      case "session_stop": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        if (!this.activeSession || this.activeSession.requestId !== requestId) return;
        this.activeSession = null;
        this.lastStopAtMs = Date.now();
        this.emit("device_session_stop", {
          requestId,
          timestampMs: typeof msg.timestampMs === "number" ? msg.timestampMs : Date.now(),
          reason: typeof msg.reason === "string" ? msg.reason : "device",
        });
        this.emit("status_changed");
        return;
      }
      case "session_cancel": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        if (!this.activeSession || this.activeSession.requestId !== requestId) return;
        this.activeSession = null;
        this.emit("device_session_cancel", {
          requestId,
          timestampMs: typeof msg.timestampMs === "number" ? msg.timestampMs : Date.now(),
          reason: typeof msg.reason === "string" ? msg.reason : "user",
        });
        this.emit("status_changed");
        return;
      }
      case "command": {
        const command = msg.command;
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        if (!requestId || (command !== "send_enter" && command !== "undo_last_output")) {
          this._sendJson({
            type: "command_ack",
            requestId: requestId || "unknown",
            ok: false,
            reason: "invalid_command",
          });
          return;
        }
        if (!this.vokieStarted) {
          this._sendJson({ type: "command_ack", requestId, ok: false, reason: "disabled" });
          return;
        }
        const now = Date.now();
        if (this.lastCommand.command === command && now - this.lastCommand.atMs < COMMAND_DEDUPE_MS) {
          this._sendJson({ type: "command_ack", requestId, ok: true, deduped: true });
          return;
        }
        this.lastCommand = { command, atMs: now };

        const sinceStop = this.lastStopAtMs > 0 ? now - this.lastStopAtMs : Infinity;
        if (command === "send_enter" && this.postStopEnterGuardMs > 0 && sinceStop < this.postStopEnterGuardMs) {
          const waitMs = Math.max(50, this.postStopEnterGuardMs - sinceStop);
          this._clearPendingEnter();
          this.pendingEnterTimer = setTimeout(() => {
            this.pendingEnterTimer = null;
            if (!this.vokieStarted || this.activeSession) return;
            this.emit("device_command", { command, requestId, timestampMs: Date.now() });
          }, waitMs);
          this._sendJson({ type: "command_ack", requestId, ok: true, delayedMs: waitMs });
          return;
        }

        if (command === "undo_last_output") {
          this._clearPendingEnter();
        }
        this.emit("device_command", {
          command,
          requestId,
          timestampMs: typeof msg.timestampMs === "number" ? msg.timestampMs : now,
        });
        this._sendJson({ type: "command_ack", requestId, ok: true });
        return;
      }
      case "list_windows": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        if (!this.focusCycler || typeof this.focusCycler.listWindows !== "function") {
          this._sendJson({ type: "windows_list", requestId, ok: false, windows: [] });
          return;
        }
        void this.focusCycler.listWindows().then((res) => {
          this._sendJson({ type: "windows_list", requestId, ...(res || { ok: false, windows: [] }) });
        });
        return;
      }
      case "activate_window": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        const hwnd = typeof msg.hwnd === "string" ? msg.hwnd.trim() : "";
        if (!this.focusCycler || typeof this.focusCycler.activateWindow !== "function" || !hwnd) {
          this._sendJson({ type: "focus_result", requestId, ok: false, reason: "unsupported" });
          return;
        }
        void this.focusCycler.activateWindow(hwnd).then((res) => {
          this._sendJson({ type: "focus_result", requestId, ...(res || { ok: false, reason: "unknown" }) });
        });
        return;
      }
      case "cycle_focus": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        const dir = msg.direction === -1 ? -1 : 1;
        if (!this.focusCycler) {
          this._sendJson({ type: "focus_result", requestId, ok: false, reason: "unsupported" });
          return;
        }
        void this.focusCycler.cycle(dir).then((res) => {
          this._sendJson({ type: "focus_result", requestId, ...(res || { ok: false, reason: "unknown" }) });
        });
        return;
      }
      default:
        return;
    }
  }

  _handleBinary(dataBuf) {
    if (!this.clientConnected || !this.activeSession || !this.activeSession.accepted) {
      return;
    }
    const check = validateVokieAudioFrame(
      dataBuf,
      this.activeSession.requestId,
      this.activeSession.nextSeq,
    );
    if (!check.ok) {
      console.error(`[rayneo-plugin] dropped audio frame: ${check.reason}`);
      return;
    }
    this.activeSession.nextSeq = check.header.sequence + 1;
    this.activeSession.framesForwarded += 1;
    this.emit("device_audio_frame", dataBuf);
  }

  _handlePeerDisconnected(reason) {
    this._clearPendingEnter();
    this.clientConnected = false;
    this.clientDeviceName = null;
    if (this.activeSession) {
      const reqId = this.activeSession.requestId;
      this.activeSession = null;
      this.emit("device_session_cancel", {
        requestId: reqId,
        timestampMs: Date.now(),
        reason,
      });
    }
  }

  _teardownSocket(reason) {
    this._clearPingTimer();
    const s = this.ws;
    this.ws = null;
    this.relayConnected = false;
    this._handlePeerDisconnected(reason);
    if (s) {
      try {
        s.close(1000, reason);
      } catch {
        // ignore
      }
    }
  }

  _scheduleReconnect() {
    this._clearReconnectTimer();
    const idx = Math.min(this.reconnectAttempt++, RECONNECT_DELAYS_MS.length - 1);
    const delay = RECONNECT_DELAYS_MS[idx];
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.running) void this._connectLoop();
    }, delay);
  }

  _startRelayPing() {
    this._clearPingTimer();
    this.pingTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === 1) {
        this._sendJson({ type: "relay_ping", timestampMs: Date.now() });
      }
    }, RELAY_PING_MS);
  }

  _clearPendingEnter() {
    if (this.pendingEnterTimer) {
      clearTimeout(this.pendingEnterTimer);
      this.pendingEnterTimer = null;
    }
  }

  _clearReconnectTimer() {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  _clearPingTimer() {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  _clearTimers() {
    this._clearReconnectTimer();
    this._clearPingTimer();
  }

  _sendJson(obj) {
    if (!this.ws || this.ws.readyState !== 1) return;
    try {
      this.ws.sendText(JSON.stringify(obj));
    } catch {
      // ignore
    }
  }

  _loadCredentials() {
    try {
      if (!fs.existsSync(this.credentialsPath)) return;
      const raw = JSON.parse(fs.readFileSync(this.credentialsPath, "utf8"));
      if (!raw || typeof raw !== "object") return;
      if (typeof raw.roomId === "string" && /^[a-zA-Z0-9_-]{6,64}$/.test(raw.roomId)) {
        this.roomId = raw.roomId;
      }
      if (typeof raw.pairToken === "string" && raw.pairToken.trim().length >= 12) {
        this.pairToken = raw.pairToken.trim();
      }
      if (typeof raw.lastRotateNonce === "number" && Number.isFinite(raw.lastRotateNonce)) {
        this.lastRotateNonce = raw.lastRotateNonce;
      }
    } catch {
      // ignore corrupted file
    }
  }

  _saveCredentials() {
    if (!this.persistCredentials) return;
    try {
      fs.mkdirSync(path.dirname(this.credentialsPath), { recursive: true });
      fs.writeFileSync(
        this.credentialsPath,
        JSON.stringify(
          {
            roomId: this.roomId,
            pairToken: this.pairToken,
            lastRotateNonce: this.lastRotateNonce,
          },
          null,
          2,
        ),
        { encoding: "utf8", mode: 0o600 },
      );
    } catch {
      // non-fatal
    }
  }
}
