/**
 * LAN WSS server for RayNeo iO rApp.
 * Owns self-signed TLS certificate, pairing token, binary PCM frame validation,
 * command deduplication, and client disconnect cleanup.
 */
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { generateSelfSignedCert } from "./cert.mjs";
import { acceptWebSocketUpgrade } from "./ws-lite.mjs";

export const DEFAULT_LAN_PORT = 37443;
export const WS_PATH = "/vokie-rayneo";
export const SUBPROTOCOL = "vokie-rayneo.v1";
const MAX_HEADER_BYTES = 16384;
const COMMAND_DEDUPE_MS = 350;
const DEFAULT_CRED_PATH = path.join(os.homedir(), ".vokie-rayneo-link", "credentials.json");

const SUPPORTED_MODES = ["ptt", "handsfree-ptt", "command"];

export function listLanIpv4Addresses() {
  const nets = os.networkInterfaces();
  const candidates = [];
  for (const [ifaceName, list] of Object.entries(nets)) {
    if (!list) continue;
    for (const item of list) {
      if (item.family !== "IPv4" || item.internal) continue;
      if (item.address.startsWith("169.254.")) continue;
      candidates.push({
        address: item.address,
        iface: ifaceName,
        priority: scoreIpv4(item.address, ifaceName),
      });
    }
  }
  candidates.sort((a, b) => b.priority - a.priority);
  const addrs = candidates.map((c) => c.address);
  return addrs.length > 0 ? addrs : ["127.0.0.1"];
}

function scoreIpv4(addr, iface) {
  let score = 0;
  if (addr.startsWith("192.168.")) score += 30;
  else if (addr.startsWith("10.")) score += 20;
  else if (/^172\.(1[6-9]|2\d|3[01])\./.test(addr)) score += 15;
  const lower = iface.toLowerCase();
  if (lower.includes("wi-fi") || lower.includes("wlan") || lower.includes("ethernet") || lower.includes("en0")) {
    score += 20;
  }
  if (lower.includes("vethernet") || lower.includes("docker") || lower.includes("wsl") || lower.includes("vmware") || lower.includes("virtual")) {
    score -= 25;
  }
  return score;
}

export function formatFingerprintShort(fp) {
  const s = String(fp || "").toLowerCase();
  if (s.length < 12) return s || "—";
  return `${s.slice(0, 4)}·${s.slice(4, 8)}·…·${s.slice(-4)}`;
}

/**
 * Validate a Vokie native binary audio frame:
 * uint32be(headerUtf8ByteLength) || headerUtf8 || pcm
 * @param {Buffer} frameBuf
 * @param {string} expectedRequestId
 * @param {number} expectedMinSequence
 */
export function validateVokieAudioFrame(frameBuf, expectedRequestId, expectedMinSequence) {
  if (!Buffer.isBuffer(frameBuf) || frameBuf.length < 8) {
    return { ok: false, reason: "frame_too_short" };
  }
  const headerLen = frameBuf.readUInt32BE(0);
  if (headerLen <= 0 || headerLen > MAX_HEADER_BYTES || 4 + headerLen >= frameBuf.length) {
    return { ok: false, reason: "invalid_header_length" };
  }
  const pcmLen = frameBuf.length - 4 - headerLen;
  if (pcmLen <= 0 || pcmLen % 2 !== 0) {
    return { ok: false, reason: "invalid_pcm_length" };
  }

  let header;
  try {
    header = JSON.parse(frameBuf.subarray(4, 4 + headerLen).toString("utf8"));
  } catch {
    return { ok: false, reason: "invalid_header_json" };
  }

  if (!header || typeof header !== "object") return { ok: false, reason: "invalid_header_json" };
  if (header.type !== "audio") return { ok: false, reason: "invalid_type" };
  if (header.requestId !== expectedRequestId) return { ok: false, reason: "request_id_mismatch" };
  if (
    typeof header.sequence !== "number" ||
    !Number.isInteger(header.sequence) ||
    header.sequence < expectedMinSequence
  ) {
    return { ok: false, reason: "invalid_sequence" };
  }
  if (header.sampleRate !== 16000 || header.channels !== 1 || header.format !== "pcm_s16le") {
    return { ok: false, reason: "invalid_audio_format" };
  }

  return { ok: true, header, pcmLen };
}

export class LanWssServer extends EventEmitter {
  /**
   * @param {{ port?: number, bindHost?: string, advertisedHost?: string, pairToken?: string, persistCredentials?: boolean, credentialsPath?: string, postStopEnterGuardMs?: number, focusCycler?: { cycle: (dir: 1 | -1) => Promise<any>, dispose?: () => Promise<void> } }} [opts]
   */
  constructor(opts = {}) {
    super();
    this.requestedPort = opts.port ?? DEFAULT_LAN_PORT;
    this.actualPort = this.requestedPort;
    this.bindHost = opts.bindHost || "0.0.0.0";
    this.lanAddresses = listLanIpv4Addresses();
    this.advertisedHost = opts.advertisedHost || this.lanAddresses[0] || "127.0.0.1";
    this.persistCredentials = opts.persistCredentials ?? (opts.port !== 0);
    this.credentialsPath = opts.credentialsPath || DEFAULT_CRED_PATH;
    this.postStopEnterGuardMs = opts.postStopEnterGuardMs ?? 2000;
    this.pairToken = opts.pairToken || crypto.randomBytes(18).toString("base64url");
    this.hostName = os.hostname() || "Desktop-PC";
    this.focusCycler = opts.focusCycler || null;
    this.cert = null;
    this.certSanHosts = [];
    this.lastRotateNonce = null;
    this.server = null;

    if (this.persistCredentials) {
      this._loadPersistedCredentials();
    }

    this.client = null;
    this.clientAuthenticated = false;
    this.clientDeviceName = null;
    this.vokieStarted = false;

    this.activeSession = null; // { requestId, mode, accepted, nextSeq, framesForwarded }
    this.lastCommand = { command: null, atMs: 0 };
    this.lastStopAtMs = 0;
    this.pendingEnterTimer = null;
  }

  getPairingInfo() {
    const wssUrl = `wss://${this.advertisedHost}:${this.actualPort}${WS_PATH}`;
    const certificateSha256 = this.cert ? this.cert.certificateSha256 : "";
    const qrPayload = {
      v: 1,
      url: wssUrl,
      certificateSha256,
      pairToken: this.pairToken,
      hostName: this.hostName,
    };
    return {
      wssUrl,
      certificateSha256,
      fingerprintShort: formatFingerprintShort(certificateSha256),
      pairToken: this.pairToken,
      hostName: this.hostName,
      port: this.actualPort,
      advertisedHost: this.advertisedHost,
      lanAddresses: this.lanAddresses,
      qrPayload,
      qrPayloadJson: JSON.stringify(qrPayload),
      clientConnected: Boolean(this.client && this.clientAuthenticated),
      clientDeviceName: this.clientDeviceName,
      activeSessionMode: this.activeSession ? this.activeSession.mode : null,
      framesForwarded: this.activeSession ? this.activeSession.framesForwarded : 0,
    };
  }

  setVokieStarted(started) {
    this.vokieStarted = Boolean(started);
    if (this.client && this.clientAuthenticated) {
      this._sendClientJson(this.client, {
        type: "status_sync",
        vokieReady: this.vokieStarted,
        supportedModes: SUPPORTED_MODES,
      });
    }
  }

  rotateToken() {
    this.pairToken = crypto.randomBytes(18).toString("base64url");
    this._savePersistedCredentials();
    if (this.client) {
      this._disconnectClient("token_rotated", 4001);
    }
    this.emit("status_changed");
  }

  _loadPersistedCredentials() {
    try {
      if (!fs.existsSync(this.credentialsPath)) return;
      const raw = JSON.parse(fs.readFileSync(this.credentialsPath, "utf8"));
      if (!raw || typeof raw !== "object") return;
      if (typeof raw.pairToken === "string" && raw.pairToken.trim()) {
        this.pairToken = raw.pairToken.trim();
      }
      if (typeof raw.lastRotateNonce === "number" && Number.isFinite(raw.lastRotateNonce)) {
        this.lastRotateNonce = raw.lastRotateNonce;
      }
      if (
        typeof raw.keyPem === "string" &&
        typeof raw.certPem === "string" &&
        typeof raw.certificateSha256 === "string" &&
        /^[0-9a-f]{64}$/.test(raw.certificateSha256)
      ) {
        this.cert = {
          keyPem: raw.keyPem,
          certPem: raw.certPem,
          certificateSha256: raw.certificateSha256,
        };
        this.certSanHosts = Array.isArray(raw.sanHosts) ? raw.sanHosts : [];
      }
    } catch {
      // ignore corrupted credentials file and regenerate cleanly
    }
  }

  _savePersistedCredentials() {
    if (!this.persistCredentials || !this.cert) return;
    try {
      fs.mkdirSync(path.dirname(this.credentialsPath), { recursive: true });
      fs.writeFileSync(
        this.credentialsPath,
        JSON.stringify(
          {
            keyPem: this.cert.keyPem,
            certPem: this.cert.certPem,
            certificateSha256: this.cert.certificateSha256,
            sanHosts: this.certSanHosts,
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

  async start() {
    if (this.server) return;
    this.lanAddresses = listLanIpv4Addresses();
    if (!this.lanAddresses.includes(this.advertisedHost) && this.advertisedHost !== "127.0.0.1") {
      this.advertisedHost = this.lanAddresses[0] || "127.0.0.1";
    }

    const sanHosts = Array.from(new Set([...this.lanAddresses, this.advertisedHost, "127.0.0.1", "localhost"]));
    const certCoversHost = this.cert && this.certSanHosts.includes(this.advertisedHost);
    if (!this.cert || !certCoversHost) {
      this.cert = generateSelfSignedCert({
        commonName: `Vokie-RayNeo-${this.hostName}`,
        sanHosts,
      });
      this.certSanHosts = sanHosts;
      this._savePersistedCredentials();
    }

    const server = https.createServer({
      key: this.cert.keyPem,
      cert: this.cert.certPem,
    });

    server.on("request", (_req, res) => {
      res.writeHead(426, { "Content-Type": "text/plain" });
      res.end("Upgrade Required: connect via WebSocket at " + WS_PATH);
    });

    server.on("upgrade", (req, socket, head) => {
      const urlPath = (req.url || "").split("?")[0];
      if (urlPath !== WS_PATH) {
        socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      const ws = acceptWebSocketUpgrade(req, socket, head, {
        expectedProtocol: SUBPROTOCOL,
        maxPayloadBytes: 65544,
      });
      if (!ws) return;
      this._attachClient(ws);
    });

    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.requestedPort, this.bindHost, () => {
        server.off("error", reject);
        const addr = server.address();
        this.actualPort = typeof addr === "object" && addr ? addr.port : this.requestedPort;
        resolve();
      });
    });

    this.server = server;
    this.emit("status_changed");
  }

  async reconfigure({ port, advertisedHost, rotateTokenNonce }) {
    const needRestart =
      (port !== undefined && port !== this.requestedPort) ||
      (advertisedHost !== undefined && advertisedHost !== this.advertisedHost);

    const shouldRotate =
      typeof rotateTokenNonce === "number" &&
      Number.isFinite(rotateTokenNonce) &&
      rotateTokenNonce !== this.lastRotateNonce;

    if (port !== undefined) this.requestedPort = port;
    if (advertisedHost !== undefined) this.advertisedHost = advertisedHost;
    if (shouldRotate) {
      this.pairToken = crypto.randomBytes(18).toString("base64url");
      this.lastRotateNonce = rotateTokenNonce;
      this._savePersistedCredentials();
    }

    if (needRestart && this.server) {
      await this.stop();
      if (!this.certSanHosts.includes(this.advertisedHost)) {
        this.cert = null; // regenerate SAN only if new host isn't already covered
      }
      await this.start();
    } else if (shouldRotate && this.client) {
      this._disconnectClient("token_rotated", 4001);
    }
    this.emit("status_changed");
  }

  async stop() {
    this._disconnectClient("server_stopping", 1001);
    if (this.focusCycler && typeof this.focusCycler.dispose === "function") {
      try {
        await this.focusCycler.dispose();
      } catch {
        // ignore
      }
    }
    const srv = this.server;
    this.server = null;
    if (!srv) return;
    await new Promise((resolve) => {
      srv.close(() => resolve());
    });
    this.emit("status_changed");
  }

  notifyHostSessionAccepted(requestId, sessionId, mode) {
    if (!this.activeSession || this.activeSession.requestId !== requestId) return;
    this.activeSession.accepted = true;
    this.activeSession.sessionId = sessionId;
    if (this.client && this.clientAuthenticated) {
      this._sendClientJson(this.client, {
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
    if (this.client && this.clientAuthenticated) {
      this._sendClientJson(this.client, {
        type: "session_rejected",
        requestId,
        reason,
      });
    }
    this.emit("status_changed");
  }

  _attachClient(ws) {
    // Only one paired RayNeo client active at a time
    if (this.client && this.client !== ws) {
      this._disconnectClient("replaced_by_new_connection", 1000);
    }
    this.client = ws;
    this.clientAuthenticated = false;
    this.clientDeviceName = null;

    const authTimeout = setTimeout(() => {
      if (this.client === ws && !this.clientAuthenticated) {
        ws.close(4001, "auth_timeout");
      }
    }, 5000);

    ws.on("message", ({ isBinary, data }) => {
      if (this.client !== ws) return;
      if (isBinary) {
        this._handleClientBinary(ws, data);
      } else {
        this._handleClientText(ws, data, authTimeout);
      }
    });

    ws.on("close", () => {
      clearTimeout(authTimeout);
      if (this.client !== ws) return;
      this.client = null;
      this.clientAuthenticated = false;
      this.clientDeviceName = null;
      if (this.activeSession) {
        const reqId = this.activeSession.requestId;
        this.activeSession = null;
        this.emit("device_session_cancel", { requestId: reqId, reason: "device_disconnected" });
      }
      this.emit("status_changed");
    });

    ws.on("error", () => {
      // close event handles cleanup
    });
  }

  _handleClientText(ws, raw, authTimeout) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (!this.clientAuthenticated) {
      if (msg.type !== "client_hello") {
        ws.close(4001, "auth_required");
        return;
      }
      const token = typeof msg.pairToken === "string" ? msg.pairToken.trim() : "";
      const expected = Buffer.from(this.pairToken, "utf8");
      const provided = Buffer.from(token, "utf8");
      const match =
        expected.length === provided.length && crypto.timingSafeEqual(expected, provided);
      if (!match) {
        this._sendClientJson(ws, { type: "auth_rejected", reason: "invalid_token" });
        ws.close(4001, "invalid_token");
        return;
      }
      clearTimeout(authTimeout);
      this.clientAuthenticated = true;
      this.clientDeviceName =
        typeof msg.deviceName === "string" && msg.deviceName.trim()
          ? msg.deviceName.trim().slice(0, 40)
          : "RayNeo iO";
      this._sendClientJson(ws, {
        type: "server_welcome",
        hostName: this.hostName,
        supportedModes: SUPPORTED_MODES,
        vokieReady: this.vokieStarted,
      });
      this.emit("status_changed");
      return;
    }

    switch (msg.type) {
      case "ping": {
        this._sendClientJson(ws, {
          type: "pong",
          timestampMs: typeof msg.timestampMs === "number" ? msg.timestampMs : Date.now(),
        });
        return;
      }
      case "session_start": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        const mode = typeof msg.mode === "string" ? msg.mode.trim() : "";
        if (!requestId || !SUPPORTED_MODES.includes(mode)) {
          this._sendClientJson(ws, {
            type: "session_rejected",
            requestId: requestId || "unknown",
            reason: !requestId ? "invalid_request" : "unsupported_mode",
          });
          return;
        }
        if (!this.vokieStarted) {
          this._sendClientJson(ws, {
            type: "session_rejected",
            requestId,
            reason: "disabled",
          });
          return;
        }
        if (this.activeSession) {
          this._sendClientJson(ws, {
            type: "session_rejected",
            requestId,
            reason: "busy",
          });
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
          this._sendClientJson(ws, {
            type: "command_ack",
            requestId: requestId || "unknown",
            ok: false,
            reason: "invalid_command",
          });
          return;
        }
        if (!this.vokieStarted) {
          this._sendClientJson(ws, {
            type: "command_ack",
            requestId,
            ok: false,
            reason: "disabled",
          });
          return;
        }
        const now = Date.now();
        if (this.lastCommand.command === command && now - this.lastCommand.atMs < COMMAND_DEDUPE_MS) {
          this._sendClientJson(ws, { type: "command_ack", requestId, ok: true, deduped: true });
          return;
        }
        this.lastCommand = { command, atMs: now };

        // 防抢跑回车：如果刚结束录音不到 postStopEnterGuardMs（Vokie 仍在云端识别并粘贴），自动延后敲回车
        const sinceStop = this.lastStopAtMs > 0 ? now - this.lastStopAtMs : Infinity;
        if (command === "send_enter" && this.postStopEnterGuardMs > 0 && sinceStop < this.postStopEnterGuardMs) {
          const waitMs = Math.max(50, this.postStopEnterGuardMs - sinceStop);
          this._clearPendingEnter();
          this.pendingEnterTimer = setTimeout(() => {
            this.pendingEnterTimer = null;
            if (!this.vokieStarted || this.activeSession) return;
            this.emit("device_command", {
              command,
              requestId,
              timestampMs: Date.now(),
            });
          }, waitMs);
          this._sendClientJson(ws, { type: "command_ack", requestId, ok: true, delayedMs: waitMs });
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
        this._sendClientJson(ws, { type: "command_ack", requestId, ok: true });
        return;
      }
      case "list_windows": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        if (!this.focusCycler || typeof this.focusCycler.listWindows !== "function") {
          this._sendClientJson(ws, {
            type: "windows_list",
            requestId,
            ok: false,
            windows: [],
          });
          return;
        }
        void this.focusCycler.listWindows().then((res) => {
          if (this.client === ws && this.clientAuthenticated) {
            this._sendClientJson(ws, {
              type: "windows_list",
              requestId,
              ...(res || { ok: false, windows: [] }),
            });
          }
        });
        return;
      }
      case "activate_window": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        const hwnd = typeof msg.hwnd === "string" ? msg.hwnd.trim() : "";
        if (!this.focusCycler || typeof this.focusCycler.activateWindow !== "function" || !hwnd) {
          this._sendClientJson(ws, {
            type: "focus_result",
            requestId,
            ok: false,
            reason: "unsupported",
          });
          return;
        }
        void this.focusCycler.activateWindow(hwnd).then((res) => {
          if (this.client === ws && this.clientAuthenticated) {
            this._sendClientJson(ws, {
              type: "focus_result",
              requestId,
              ...(res || { ok: false, reason: "unknown" }),
            });
          }
        });
        return;
      }
      case "cycle_focus": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId.trim() : "";
        const dir = msg.direction === -1 ? -1 : 1;
        if (!this.focusCycler) {
          this._sendClientJson(ws, {
            type: "focus_result",
            requestId,
            ok: false,
            reason: "unsupported",
          });
          return;
        }
        void this.focusCycler.cycle(dir).then((res) => {
          if (this.client === ws && this.clientAuthenticated) {
            this._sendClientJson(ws, {
              type: "focus_result",
              requestId,
              ...(res || { ok: false, reason: "unknown" }),
            });
          }
        });
        return;
      }
      default:
        return;
    }
  }

  _handleClientBinary(_ws, dataBuf) {
    if (!this.clientAuthenticated || !this.activeSession || !this.activeSession.accepted) {
      // Strictly drop unaccepted audio (never forward before session_accepted)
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
    if (this.activeSession.framesForwarded === 1) {
      console.error(`[rayneo-plugin] first PCM audio frame forwarded (${check.pcmLen}B)`);
    }
    this.emit("device_audio_frame", dataBuf);
  }

  _clearPendingEnter() {
    if (this.pendingEnterTimer) {
      clearTimeout(this.pendingEnterTimer);
      this.pendingEnterTimer = null;
    }
  }

  _disconnectClient(reason, code = 1000) {
    this._clearPendingEnter();
    const c = this.client;
    this.client = null;
    this.clientAuthenticated = false;
    this.clientDeviceName = null;
    if (this.activeSession) {
      const reqId = this.activeSession.requestId;
      this.activeSession = null;
      this.emit("device_session_cancel", { requestId: reqId, reason });
    }
    if (c) {
      try {
        c.close(code, reason);
      } catch {
        // ignore
      }
    }
  }

  _sendClientJson(ws, obj) {
    try {
      ws.sendText(JSON.stringify(obj));
    } catch {
      // ignore
    }
  }
}
