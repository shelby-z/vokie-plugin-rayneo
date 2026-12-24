/**
 * Vokie Host External-Device Protocol Client.
 * Strictly implements vokie-plugin-creator/references/protocol.md:
 * - Exact manifest echo in plugin_hello (omitting installer-only worker field)
 * - Clean exit on 1008 manifest_mismatch (no retry with stale one-time token)
 * - Idempotent initialize / start / stop / configuration_changed / shutdown handlers
 * - No Vokie work before Host sends start
 * - No audio sent before Host replies session_accepted
 * - Plugin-specific data strictly inside state.extensions
 */
import { EventEmitter } from "node:events";
import { connectWebSocket } from "./ws-lite.mjs";

const STREAM_AUDIO_SOURCE = {
  type: "stream",
  format: "pcm_s16le",
  sampleRate: 16000,
  channels: 1,
};

/**
 * Strip installer-only fields (`worker`) so wire manifest matches Host authority.
 */
export function buildWireManifest(manifest) {
  const wire = {
    id: manifest.id,
    name: manifest.name,
    version: manifest.version,
    apiVersion: manifest.apiVersion,
    platforms: manifest.platforms,
    transports: manifest.transports,
    capabilities: manifest.capabilities,
    permissions: manifest.permissions,
  };
  if (manifest.icon) wire.icon = manifest.icon;
  if (manifest.ui && manifest.ui.entrypoint) {
    wire.ui = { entrypoint: manifest.ui.entrypoint };
  }
  return wire;
}

/**
 * Validate opaque Plugin config sent via configuration_changed.
 */
export function validatePluginConfig(config) {
  if (config === undefined || config === null) return { ok: true, parsed: {} };
  if (typeof config !== "object" || Array.isArray(config)) {
    return { ok: false, error: "config must be a JSON object" };
  }
  const parsed = {};
  if (config.port !== undefined) {
    if (
      typeof config.port !== "number" ||
      !Number.isInteger(config.port) ||
      (config.port !== 0 && (config.port < 1024 || config.port > 65535))
    ) {
      return { ok: false, error: "port must be 0 or an integer between 1024 and 65535" };
    }
    parsed.port = config.port;
  }
  if (config.advertisedHost !== undefined) {
    if (typeof config.advertisedHost !== "string" || !config.advertisedHost.trim()) {
      return { ok: false, error: "advertisedHost must be a non-empty string" };
    }
    parsed.advertisedHost = config.advertisedHost.trim();
  }
  if (config.relayUrl !== undefined) {
    if (
      typeof config.relayUrl !== "string" ||
      (!config.relayUrl.trim().startsWith("wss://") && !config.relayUrl.trim().startsWith("ws://"))
    ) {
      return { ok: false, error: "relayUrl must start with wss:// or ws://" };
    }
    parsed.relayUrl = config.relayUrl.trim();
  }
  if (config.rotateTokenNonce !== undefined) {
    if (typeof config.rotateTokenNonce !== "number" || !Number.isFinite(config.rotateTokenNonce)) {
      return { ok: false, error: "rotateTokenNonce must be a finite number" };
    }
    parsed.rotateTokenNonce = config.rotateTokenNonce;
  }
  return { ok: true, parsed };
}

export class VokiePluginBridge extends EventEmitter {
  /**
   * @param {{
   *   wsUrl: string,
   *   token: string,
   *   manifest: Record<string, any>,
   *   lanServer: import('./lan-server.mjs').LanWssServer
   * }} opts
   */
  constructor(opts) {
    super();
    this.wsUrl = opts.wsUrl;
    this.token = opts.token;
    this.manifest = opts.manifest;
    this.lanServer = opts.lanServer;

    this.hostWs = null;
    this.connectionId = null;
    this.handshakeDone = false;
    this.initialized = false;
    this.started = false;
    this.stopped = false;
    this.destroyed = false;
    this.lastRotateNonce = null;
    this.runtimeConfig = {};
    this.activeSessionId = null;
    this.activeRequestId = null;

    this._wireLanEvents();
  }

  async connect() {
    const ws = await connectWebSocket(this.wsUrl);
    this.hostWs = ws;

    ws.on("message", ({ isBinary, data }) => {
      if (isBinary) return;
      void this._handleHostText(data);
    });

    ws.on("close", ({ code, reason }) => {
      this._handleHostClosed(code, reason);
    });

    ws.on("error", (err) => {
      this.emit("error", err);
    });

    // First message MUST be plugin_hello
    this._sendHostJson({
      type: "plugin_hello",
      token: this.token,
      manifest: buildWireManifest(this.manifest),
    });
  }

  async shutdown() {
    if (this.destroyed) return;
    this.destroyed = true;
    this.started = false;
    this.lanServer.setVokieStarted(false);

    if (this.activeRequestId) {
      const reqId = this.activeRequestId;
      this.activeRequestId = null;
      this.activeSessionId = null;
      this._sendHostJson({
        type: "session_cancel",
        requestId: reqId,
        timestampMs: Date.now(),
        reason: "shutdown",
      });
    }

    await this.lanServer.stop();
    if (this.hostWs) {
      const ws = this.hostWs;
      this.hostWs = null;
      try {
        ws.close(1000, "shutdown");
      } catch {
        // ignore
      }
    }
    this.emit("terminated", { code: 0, reason: "shutdown" });
  }

  _wireLanEvents() {
    this.lanServer.on("device_session_start", ({ requestId, mode, timestampMs }) => {
      if (!this.started || !this.hostWs) {
        this.lanServer.notifyHostSessionRejected(requestId, "disabled");
        return;
      }
      this.activeRequestId = requestId;
      this._sendHostJson({
        type: "session_start",
        requestId,
        mode,
        timestampMs,
        options: { audioSource: STREAM_AUDIO_SOURCE },
      });
    });

    this.lanServer.on("device_audio_frame", (frameBuf) => {
      if (!this.started || !this.hostWs || !this.activeSessionId) return;
      this.hostWs.sendBinary(frameBuf);
    });

    this.lanServer.on("device_session_stop", ({ requestId, timestampMs, reason }) => {
      if (this.activeRequestId === requestId) {
        this.activeRequestId = null;
        this.activeSessionId = null;
      }
      this._sendHostJson({
        type: "session_stop",
        requestId,
        timestampMs,
        reason,
      });
      this._publishState();
    });

    this.lanServer.on("device_session_cancel", ({ requestId, timestampMs, reason }) => {
      if (this.activeRequestId === requestId) {
        this.activeRequestId = null;
        this.activeSessionId = null;
      }
      this._sendHostJson({
        type: "session_cancel",
        requestId,
        timestampMs,
        reason,
      });
      this._publishState();
    });

    this.lanServer.on("device_command", ({ command, requestId, timestampMs }) => {
      if (!this.started || !this.hostWs) return;
      this._sendHostJson({
        type: "command",
        command,
        requestId,
        timestampMs,
      });
    });

    this.lanServer.on("status_changed", () => {
      if (this.handshakeDone && !this.destroyed) {
        this._publishState();
      }
    });
  }

  async _handleHostText(raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    switch (msg.type) {
      case "handshake_ok": {
        this.handshakeDone = true;
        this.connectionId = msg.connectionId || null;
        this._publishState("starting");
        this.emit("handshake_ok", msg);
        return;
      }
      case "initialize": {
        if (!this.initialized) {
          this.initialized = true;
        }
        this._sendHostJson({ type: "initialized" });
        return;
      }
      case "configuration_changed":
      case "configure": {
        const requestId = typeof msg.requestId === "string" ? msg.requestId : undefined;
        const validation = validatePluginConfig(msg.config);
        if (!validation.ok) {
          this._sendHostJson({
            type: "configuration_rejected",
            ...(requestId ? { requestId } : {}),
            error: validation.error,
          });
          return;
        }
        const { port, advertisedHost, relayUrl, rotateTokenNonce } = validation.parsed;
        try {
          await this.lanServer.reconfigure({
            port,
            advertisedHost,
            relayUrl,
            rotateTokenNonce,
          });
          this.runtimeConfig = { ...this.runtimeConfig, ...validation.parsed };
          this._sendHostJson({
            type: "configured",
            ...(requestId ? { requestId } : {}),
          });
          this._publishState();
        } catch (err) {
          this._sendHostJson({
            type: "configuration_rejected",
            ...(requestId ? { requestId } : {}),
            error: err instanceof Error ? err.message : String(err),
          });
        }
        return;
      }
      case "start": {
        if (!this.started) {
          try {
            await this.lanServer.start();
            this.started = true;
            this.stopped = false;
            this.lanServer.setVokieStarted(true);
            this._sendHostJson({ type: "ready" });
            this._publishState();
          } catch (err) {
            this._publishState("error", err instanceof Error ? err.message : String(err));
            this._sendHostJson({
              type: "error",
              code: "lifecycle_failed",
              message: err instanceof Error ? err.message : String(err),
            });
          }
        } else {
          this._sendHostJson({ type: "ready" });
        }
        return;
      }
      case "stop": {
        this.started = false;
        this.stopped = true;
        this.lanServer.setVokieStarted(false);
        await this.lanServer.stop();
        this._sendHostJson({ type: "stopped" });
        this._publishState("stopped");
        return;
      }
      case "shutdown": {
        this._sendHostJson({ type: "destroyed" });
        await this.shutdown();
        return;
      }
      case "session_accepted": {
        const reqId = typeof msg.requestId === "string" ? msg.requestId : "";
        const sesId = typeof msg.sessionId === "string" ? msg.sessionId : "";
        const mode = typeof msg.mode === "string" ? msg.mode : "ptt";
        if (reqId && this.activeRequestId === reqId) {
          this.activeSessionId = sesId || "active";
          this.lanServer.notifyHostSessionAccepted(reqId, this.activeSessionId, mode);
          this._publishState("recording");
        }
        return;
      }
      case "session_rejected": {
        const reqId = typeof msg.requestId === "string" ? msg.requestId : "";
        const reason = typeof msg.reason === "string" ? msg.reason : "busy";
        if (reqId && this.activeRequestId === reqId) {
          this.activeRequestId = null;
          this.activeSessionId = null;
          this.lanServer.notifyHostSessionRejected(reqId, reason);
          this._publishState();
        }
        return;
      }
      default:
        return;
    }
  }

  _handleHostClosed(code, reason) {
    this.hostWs = null;
    const isMismatch = code === 1008 && String(reason).includes("manifest_mismatch");
    this.started = false;
    this.lanServer.setVokieStarted(false);
    void this.lanServer.stop().finally(() => {
      if (!this.destroyed) {
        this.destroyed = true;
        this.emit("terminated", {
          code: isMismatch ? 2 : 0,
          reason: isMismatch ? "manifest_mismatch" : reason || "host_closed",
        });
      }
    });
  }

  _publishState(forcedState, lastError = null) {
    if (!this.hostWs || this.hostWs.readyState !== 1) return;
    const info = this.lanServer.getPairingInfo();
    let coreState = forcedState;
    if (!coreState) {
      if (this.stopped) coreState = "stopped";
      else if (!this.started) coreState = "starting";
      else if (this.activeSessionId) coreState = "recording";
      else if (info.clientConnected) coreState = "connected";
      else coreState = "ready";
    }
    this._sendHostJson({
      type: "state",
      state: coreState,
      extensions: {
        ...info,
        lastError,
        config: this.runtimeConfig,
      },
    });
  }

  _sendHostJson(obj) {
    if (!this.hostWs || this.hostWs.readyState !== 1) return;
    try {
      this.hostWs.sendText(JSON.stringify(obj));
    } catch {
      // ignore
    }
  }
}
