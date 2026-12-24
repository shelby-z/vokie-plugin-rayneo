/**
 * Pure-Node RFC 6455 WebSocket Client + Server (zero npm dependencies).
 * Supports text/binary frames, ping/pong, close codes, masking, and fragmented messages.
 */
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import http from "node:http";
import https from "node:https";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export const OPCODE = {
  CONTINUATION: 0x0,
  TEXT: 0x1,
  BINARY: 0x2,
  CLOSE: 0x8,
  PING: 0x9,
  PONG: 0xa,
};

function computeAccept(key) {
  return crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
}

function buildFrame(opcode, payload, mask) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const len = data.length;
  let headerLen = 2;
  if (len >= 126 && len < 65536) headerLen += 2;
  else if (len >= 65536) headerLen += 8;
  if (mask) headerLen += 4;

  const frame = Buffer.allocUnsafe(headerLen + len);
  frame[0] = 0x80 | (opcode & 0x0f);
  let offset = 2;
  const maskBit = mask ? 0x80 : 0x00;

  if (len < 126) {
    frame[1] = maskBit | len;
  } else if (len < 65536) {
    frame[1] = maskBit | 126;
    frame.writeUInt16BE(len, 2);
    offset = 4;
  } else {
    frame[1] = maskBit | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
    offset = 10;
  }

  if (mask) {
    const maskKey = crypto.randomBytes(4);
    maskKey.copy(frame, offset);
    offset += 4;
    for (let i = 0; i < len; i++) {
      frame[offset + i] = data[i] ^ maskKey[i & 3];
    }
  } else {
    data.copy(frame, offset);
  }
  return frame;
}

export class LiteWebSocket extends EventEmitter {
  /**
   * @param {import('node:net').Socket} socket
   * @param {{ isServer: boolean, maxPayloadBytes?: number }} opts
   */
  constructor(socket, opts) {
    super();
    this.socket = socket;
    this.isServer = opts.isServer;
    this.maxPayloadBytes = opts.maxPayloadBytes ?? 1024 * 1024;
    this.readyState = 1; // OPEN
    this.buffer = Buffer.alloc(0);
    this.fragOpcode = null;
    this.fragChunks = [];
    this.fragTotal = 0;
    this.closed = false;

    socket.setNoDelay(true);
    socket.on("data", (chunk) => this._onData(chunk));
    socket.on("error", (err) => {
      if (!this.closed) this.emit("error", err);
    });
    socket.on("end", () => {
      if (!this.closed) {
        this.closed = true;
        this.readyState = 3;
        try {
          socket.end();
        } catch {
          // ignore
        }
        this.emit("close", { code: 1006, reason: "" });
      }
    });
    socket.on("close", () => {
      if (!this.closed) {
        this.closed = true;
        this.readyState = 3;
        this.emit("close", { code: 1006, reason: "" });
      }
    });
  }

  sendText(str) {
    if (this.readyState !== 1) return false;
    this.socket.write(buildFrame(OPCODE.TEXT, Buffer.from(str, "utf8"), !this.isServer));
    return true;
  }

  sendBinary(buf) {
    if (this.readyState !== 1) return false;
    const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
    this.socket.write(buildFrame(OPCODE.BINARY, data, !this.isServer));
    return true;
  }

  ping(data = Buffer.alloc(0)) {
    if (this.readyState !== 1) return false;
    this.socket.write(buildFrame(OPCODE.PING, data, !this.isServer));
    return true;
  }

  close(code = 1000, reason = "") {
    if (this.closed) return;
    this.readyState = 2;
    try {
      const reasonBuf = Buffer.from(String(reason).slice(0, 120), "utf8");
      const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
      payload.writeUInt16BE(code, 0);
      reasonBuf.copy(payload, 2);
      this.socket.write(buildFrame(OPCODE.CLOSE, payload, !this.isServer));
      this.socket.end();
    } catch {
      // ignore
    }
    this.closed = true;
    this.readyState = 3;
    this.emit("close", { code, reason });
  }

  terminate() {
    if (this.closed) return;
    this.closed = true;
    this.readyState = 3;
    try {
      this.socket.destroy();
    } catch {
      // ignore
    }
    this.emit("close", { code: 1006, reason: "terminated" });
  }

  _onData(chunk) {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const big = this.buffer.readBigUInt64BE(2);
        if (big > BigInt(this.maxPayloadBytes)) {
          this.close(1009, "message_too_big");
          return;
        }
        payloadLen = Number(big);
        offset = 10;
      }

      if (payloadLen > this.maxPayloadBytes) {
        this.close(1009, "message_too_big");
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (this.buffer.length < offset + maskLen + payloadLen) return;

      let maskKey = null;
      if (masked) {
        maskKey = this.buffer.subarray(offset, offset + 4);
        offset += 4;
      }

      const payload = Buffer.from(this.buffer.subarray(offset, offset + payloadLen));
      this.buffer = this.buffer.subarray(offset + payloadLen);

      if (masked && maskKey) {
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= maskKey[i & 3];
        }
      }

      this._handleFrame(fin, opcode, payload);
      if (this.closed) return;
    }
  }

  _handleFrame(fin, opcode, payload) {
    if (opcode === OPCODE.PING) {
      if (this.readyState === 1) {
        this.socket.write(buildFrame(OPCODE.PONG, payload, !this.isServer));
      }
      return;
    }
    if (opcode === OPCODE.PONG) {
      this.emit("pong", payload);
      return;
    }
    if (opcode === OPCODE.CLOSE) {
      let code = 1005;
      let reason = "";
      if (payload.length >= 2) {
        code = payload.readUInt16BE(0);
        reason = payload.subarray(2).toString("utf8");
      }
      if (!this.closed) {
        try {
          const reply = Buffer.allocUnsafe(2);
          reply.writeUInt16BE(code === 1005 ? 1000 : code, 0);
          this.socket.write(buildFrame(OPCODE.CLOSE, reply, !this.isServer));
        } catch {
          // ignore
        }
        this.closed = true;
        this.readyState = 3;
        this.socket.end();
        this.emit("close", { code, reason });
      }
      return;
    }

    if (opcode === OPCODE.CONTINUATION) {
      if (this.fragOpcode === null) {
        this.close(1002, "unexpected_continuation");
        return;
      }
      this.fragChunks.push(payload);
      this.fragTotal += payload.length;
      if (this.fragTotal > this.maxPayloadBytes) {
        this.close(1009, "message_too_big");
        return;
      }
      if (fin) {
        const merged = Buffer.concat(this.fragChunks);
        const op = this.fragOpcode;
        this.fragOpcode = null;
        this.fragChunks = [];
        this.fragTotal = 0;
        this._dispatchMessage(op, merged);
      }
      return;
    }

    if (opcode === OPCODE.TEXT || opcode === OPCODE.BINARY) {
      if (!fin) {
        this.fragOpcode = opcode;
        this.fragChunks = [payload];
        this.fragTotal = payload.length;
        return;
      }
      this._dispatchMessage(opcode, payload);
    }
  }

  _dispatchMessage(opcode, payload) {
    if (opcode === OPCODE.TEXT) {
      this.emit("message", { isBinary: false, data: payload.toString("utf8") });
    } else if (opcode === OPCODE.BINARY) {
      this.emit("message", { isBinary: true, data: payload });
    }
  }
}

/**
 * Connect as an RFC 6455 WebSocket client over ws:// or wss://.
 * @param {string} urlStr
 * @param {{ protocols?: string[], rejectUnauthorized?: boolean, ca?: string, timeoutMs?: number }} [opts]
 * @returns {Promise<LiteWebSocket>}
 */
export function connectWebSocket(urlStr, opts = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const isSecure = parsed.protocol === "wss:";
    const mod = isSecure ? https : http;
    const key = crypto.randomBytes(16).toString("base64");
    const expectedAccept = computeAccept(key);

    const headers = {
      Connection: "Upgrade",
      Upgrade: "websocket",
      "Sec-WebSocket-Key": key,
      "Sec-WebSocket-Version": "13",
    };
    if (opts.protocols && opts.protocols.length > 0) {
      headers["Sec-WebSocket-Protocol"] = opts.protocols.join(", ");
    }

    const reqOpts = {
      hostname: parsed.hostname,
      port: parsed.port || (isSecure ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: "GET",
      headers,
      agent: false,
      timeout: opts.timeoutMs ?? 8000,
    };
    if (isSecure) {
      reqOpts.rejectUnauthorized = opts.rejectUnauthorized ?? true;
      if (opts.ca) reqOpts.ca = opts.ca;
    }

    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = mod.request(reqOpts);
    req.on("error", fail);
    req.on("timeout", () => {
      req.destroy(new Error("WebSocket handshake timeout"));
    });
    req.on("response", (res) => {
      fail(new Error(`Unexpected HTTP status ${res.statusCode} during WebSocket upgrade`));
      res.resume();
    });
    req.on("upgrade", (res, socket, head) => {
      const accept = res.headers["sec-websocket-accept"];
      if (accept !== expectedAccept) {
        socket.destroy();
        fail(new Error("Invalid Sec-WebSocket-Accept header"));
        return;
      }
      settled = true;
      const ws = new LiteWebSocket(socket, { isServer: false });
      if (head && head.length > 0) {
        ws._onData(head);
      }
      resolve(ws);
    });
    req.end();
  });
}

/**
 * Upgrade an incoming HTTP/HTTPS request to a LiteWebSocket server socket.
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:net').Socket} socket
 * @param {Buffer} head
 * @param {{ expectedProtocol?: string, maxPayloadBytes?: number }} [opts]
 * @returns {LiteWebSocket | null}
 */
export function acceptWebSocketUpgrade(req, socket, head, opts = {}) {
  const upgrade = String(req.headers.upgrade || "").toLowerCase();
  const key = req.headers["sec-websocket-key"];
  if (upgrade !== "websocket" || typeof key !== "string" || !key) {
    socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return null;
  }

  const accept = computeAccept(key.trim());
  const lines = [
    "HTTP/1.1 101 Switching Protocols",
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Accept: ${accept}`,
  ];

  const reqProto = String(req.headers["sec-websocket-protocol"] || "");
  if (opts.expectedProtocol && reqProto.split(",").map((s) => s.trim()).includes(opts.expectedProtocol)) {
    lines.push(`Sec-WebSocket-Protocol: ${opts.expectedProtocol}`);
  }

  lines.push("", "");
  socket.write(lines.join("\r\n"));

  const ws = new LiteWebSocket(socket, {
    isServer: true,
    maxPayloadBytes: opts.maxPayloadBytes ?? 65544,
  });
  if (head && head.length > 0) {
    ws._onData(head);
  }
  return ws;
}
