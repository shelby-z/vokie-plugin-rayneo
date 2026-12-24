import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { generateSelfSignedCert } from "../worker/cert.mjs";
import { buildWireManifest, validatePluginConfig, VokiePluginBridge } from "../worker/host-client.mjs";
import { LanWssServer, SUBPROTOCOL, validateVokieAudioFrame } from "../worker/lan-server.mjs";
import { RelayLinkClient } from "../worker/relay-client.mjs";
import { acceptWebSocketUpgrade, connectWebSocket } from "../worker/ws-lite.mjs";
import { createRelayServer } from "../../vokie-relay/server.mjs";

// Directly import RayNeo rApp protocol.ts using Node 26 native TypeScript support
import {
  applySoftMicGain,
  encodeVokieAudioFrame,
  normalizePcmTo16kMono,
  parsePairingPayload,
} from "../../vokie_voice_link/src/domain/protocol.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");

function createFakeHostServer() {
  const receivedText = [];
  const receivedBinary = [];
  let clientWs = null;
  const waiters = [];

  const server = http.createServer((_req, res) => {
    res.writeHead(426);
    res.end();
  });

  server.on("upgrade", (req, socket, head) => {
    const ws = acceptWebSocketUpgrade(req, socket, head);
    if (!ws) return;
    clientWs = ws;
    ws.on("message", ({ isBinary, data }) => {
      if (isBinary) {
        receivedBinary.push(data);
      } else {
        const parsed = JSON.parse(data);
        receivedText.push(parsed);
      }
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i].pred()) {
          const w = waiters.splice(i, 1)[0];
          clearTimeout(w.timer);
          w.resolve();
        }
      }
    });
  });

  return {
    server,
    receivedText,
    receivedBinary,
    getWs: () => clientWs,
    send(obj) {
      assert.ok(clientWs, "host clientWs not connected");
      clientWs.sendText(JSON.stringify(obj));
    },
    waitFor(pred, timeoutMs = 4000) {
      if (pred()) return Promise.resolve();
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(
            new Error(
              `waitFor timed out (receivedText=${JSON.stringify(receivedText.map((m) => `${m.type}:${m.state || m.requestId || m.command || ""}`))}, binary=${receivedBinary.length})`,
            ),
          );
        }, timeoutMs);
        waiters.push({ pred, resolve, timer });
      });
    },
    async start() {
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const addr = server.address();
      return `ws://127.0.0.1:${addr.port}`;
    },
    async close() {
      if (clientWs) clientWs.close(1000, "test_done");
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

test("1. Manifest validation & package self-containment", () => {
  const manifestPath = path.join(PLUGIN_ROOT, "vokie.plugin.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.match(
    manifest.id,
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    "id must be UUID v4",
  );
  assert.equal(manifest.apiVersion, "1");
  assert.deepEqual(manifest.transports, ["wifi"]);
  assert.deepEqual(manifest.permissions, ["network-lan", "accessibility"]);
  assert.equal(manifest.capabilities.ptt, true);
  assert.equal(manifest.capabilities.handsfree, true);
  assert.equal(manifest.capabilities.command, true);
  assert.equal(manifest.capabilities.sendEnter, true);
  assert.equal(manifest.capabilities.undoLastOutput, true);

  for (const rel of [manifest.icon, manifest.ui.entrypoint, manifest.worker.entrypoint]) {
    const resolved = path.resolve(PLUGIN_ROOT, rel);
    assert.ok(resolved.startsWith(PLUGIN_ROOT), `${rel} must stay inside package`);
    assert.ok(fs.existsSync(resolved), `${rel} must exist`);
  }

  const wire = buildWireManifest(manifest);
  assert.equal("worker" in wire, false, "wire manifest must omit installer-only worker field");
  assert.equal(wire.id, manifest.id);

  // Verify UI page references local SDK and does not mention Worker
  const uiHtml = fs.readFileSync(path.join(PLUGIN_ROOT, "ui/index.html"), "utf8");
  assert.ok(uiHtml.includes("../assets/vokie-plugin-sdk.js"));
  assert.ok(uiHtml.includes("vokiePlugin.getState"));
  assert.ok(uiHtml.includes("vokiePlugin.configure"));
  assert.equal(uiHtml.includes("Worker"), false, "UI copy must not expose Worker implementation detail");
});

test("2. Self-signed X.509 cert parses with Node X509Certificate and matches SHA-256 fingerprint", () => {
  const cert = generateSelfSignedCert({
    commonName: "Vokie-Test",
    sanHosts: ["127.0.0.1", "192.168.1.50"],
  });
  const parsed = new crypto.X509Certificate(cert.certPem);
  const expectedFp = parsed.fingerprint256.replace(/:/g, "").toLowerCase();
  assert.equal(cert.certificateSha256, expectedFp);
  assert.match(cert.certificateSha256, /^[0-9a-f]{64}$/);
  assert.ok(parsed.subjectAltName.includes("IP Address:127.0.0.1"));
  assert.ok(parsed.subjectAltName.includes("IP Address:192.168.1.50"));
});

test("3. Offline QR generator matches official ISO 18004 qrcode matrix pixel-for-pixel", async () => {
  const qrModule = await import("../assets/qrcode-lite.js");
  const qrApi = qrModule.default || globalThis.VokieQrLite;
  const { createRequire } = await import("node:module");
  const req = createRequire(import.meta.url);
  const QRCodeRef = req("../../vokie_voice_link/node_modules/qrcode");

  const samplePayload = JSON.stringify({
    v: 1,
    url: "wss://192.168.0.196:37443/vokie-rayneo",
    certificateSha256: "0123456789abcdef".repeat(4),
    pairToken: "tok_test_1234567890abcdef",
    hostName: "Yuchen-PC",
  });
  const mat = qrApi.buildMatrix(samplePayload);

  // Read back mask pattern from top-left format info bits
  let fmtRead = 0;
  for (let i = 0; i <= 5; i++) fmtRead |= mat.modules[i][8] << i;
  fmtRead |= mat.modules[7][8] << 6;
  fmtRead |= mat.modules[8][8] << 7;
  fmtRead |= mat.modules[8][7] << 8;
  for (let i = 9; i < 15; i++) fmtRead |= mat.modules[8][14 - i] << i;
  const maskUsed = ((fmtRead ^ 0x5412) >>> 10) & 0x7;

  const ref = QRCodeRef.create([{ data: samplePayload, mode: "byte" }], {
    errorCorrectionLevel: "L",
    version: mat.version,
    maskPattern: maskUsed,
  });
  assert.equal(mat.version, ref.version);
  assert.equal(mat.size, ref.modules.size);

  let diffs = 0;
  const sampleDiffs = [];
  for (let r = 0; r < mat.size; r++) {
    for (let c = 0; c < mat.size; c++) {
      const a = mat.modules[r][c];
      const b = ref.modules.get(r, c);
      if (a !== b) {
        diffs++;
        if (sampleDiffs.length < 10) sampleDiffs.push({ r, c, a, b });
      }
    }
  }
  assert.equal(diffs, 0, `QR matrix differs from ISO 18004 reference: ${JSON.stringify(sampleDiffs)}`);

  const svg = qrApi.renderQrSvg(samplePayload, { border: 4 });
  assert.ok(svg.startsWith("<svg "));
  assert.ok(svg.includes('shape-rendering="crispEdges"'));
});

test("4. RayNeo protocol.ts downsampling (48kHz stereo -> 16kHz mono) & binary frame validation", () => {
  // 48kHz stereo: 480 frames = 10ms -> 16kHz mono = 160 samples = 320 bytes
  const stereo48k = new Uint8Array(480 * 2 * 2);
  const dv = new DataView(stereo48k.buffer);
  for (let i = 0; i < 480; i++) {
    const val = Math.round(Math.sin((2 * Math.PI * 440 * i) / 48000) * 12000);
    dv.setInt16(i * 4, val, true);
    dv.setInt16(i * 4 + 2, val, true);
  }
  const pcm16k = normalizePcmTo16kMono(stereo48k, 48000, 2);
  assert.equal(pcm16k.byteLength, 320);

  const frame = Buffer.from(encodeVokieAudioFrame("ses-1", 0, pcm16k));
  const ok = validateVokieAudioFrame(frame, "ses-1", 0);
  assert.equal(ok.ok, true);
  assert.equal(ok.pcmLen, 320);

  // Soft mic gain boosts quiet voice cleanly and soft-limits loud peaks without clipping
  const quietPcm = new Uint8Array(4);
  const qv = new DataView(quietPcm.buffer);
  qv.setInt16(0, 100, true);     // quiet office voice
  qv.setInt16(2, 15000, true);   // loud voice -> 15000 * 6 = 90000 must soft-limit below 31800
  const boosted = applySoftMicGain(quietPcm, 6.0);
  const bv = new DataView(boosted.buffer);
  assert.equal(bv.getInt16(0, true), 600);
  assert.ok(bv.getInt16(2, true) > 22000 && bv.getInt16(2, true) < 31800);

  // Odd-byte PCM must be rejected locally
  const badOdd = Buffer.concat([frame, Buffer.from([0x01])]);
  assert.equal(validateVokieAudioFrame(badOdd, "ses-1", 0).ok, false);
  // Out-of-order sequence must be rejected
  assert.equal(validateVokieAudioFrame(frame, "ses-1", 1).ok, false);
});

test("5. Config validation rejects invalid ports and keeps valid schema", () => {
  assert.equal(validatePluginConfig({ port: 37443, advertisedHost: "192.168.1.20" }).ok, true);
  assert.equal(validatePluginConfig({ port: 80 }).ok, false);
  assert.equal(validatePluginConfig({ port: 70000 }).ok, false);
  assert.equal(validatePluginConfig("not-an-object").ok, false);
});

test("6. Full end-to-end: RayNeo rApp protocol <-> LAN WSS <-> Plugin Bridge <-> Fake Vokie Host", async () => {
  const host = createFakeHostServer();
  const hostWsUrl = await host.start();
  const manifest = JSON.parse(fs.readFileSync(path.join(PLUGIN_ROOT, "vokie.plugin.json"), "utf8"));
  const fakeCycler = {
    idx: 0,
    async cycle(dir) {
      this.idx = (this.idx + dir + 3) % 3;
      return { ok: true, index: this.idx + 1, total: 3, label: `Box${this.idx + 1}`, app: "TestApp" };
    },
    async listWindows() {
      return {
        ok: true,
        activeIndex: 0,
        total: 3,
        windows: [
          { hwnd: "101", label: "Antigravity" },
          { hwnd: "102", label: "微信" },
          { hwnd: "103", label: "飞书" },
        ],
      };
    },
    async activateWindow(hwnd) {
      return { ok: true, hwnd, label: hwnd === "103" ? "飞书" : "微信" };
    },
    async dispose() {},
  };
  const lanServer = new LanWssServer({
    port: 0,
    bindHost: "127.0.0.1",
    advertisedHost: "127.0.0.1",
    postStopEnterGuardMs: 120,
    focusCycler: fakeCycler,
  });
  const bridge = new VokiePluginBridge({
    wsUrl: hostWsUrl,
    token: "one-time-test-token",
    manifest,
    lanServer,
  });

  try {
    await bridge.connect();

    // First message must be plugin_hello
    await host.waitFor(() => host.receivedText.length >= 1);
    assert.equal(host.receivedText[0].type, "plugin_hello");
    assert.equal(host.receivedText[0].token, "one-time-test-token");
    assert.equal(host.receivedText[0].manifest.id, manifest.id);

    // Host lifecycle: handshake_ok -> initialize -> configuration_changed (bad + good) -> start
    host.send({ type: "handshake_ok", pluginId: manifest.id, connectionId: "conn-1" });
    host.send({ type: "initialize" });
    await host.waitFor(() => host.receivedText.some((m) => m.type === "initialized"));

    // Invalid config rejected cleanly
    host.send({ type: "configuration_changed", requestId: "cfg-bad", config: { port: 22 } });
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "configuration_rejected" && m.requestId === "cfg-bad"),
    );

    // Valid config acknowledged with matching requestId
    host.send({ type: "configuration_changed", requestId: "cfg-ok", config: {} });
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "configured" && m.requestId === "cfg-ok"),
    );

    host.send({ type: "start" });
    await host.waitFor(() => host.receivedText.some((m) => m.type === "ready"));

    // Grab latest state.extensions containing QR pairing payload
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "state" && m.state === "ready" && m.extensions?.qrPayloadJson),
    );
    const readyStateMsg = [...host.receivedText]
      .reverse()
      .find((m) => m.type === "state" && m.extensions?.qrPayloadJson);
    assert.ok(readyStateMsg);

    // Parse QR payload using the exact RayNeo rApp parser!
    const parsedQr = parsePairingPayload(readyStateMsg.extensions.qrPayloadJson);
    assert.equal(parsedQr.ok, true, "RayNeo rApp must parse plugin QR payload cleanly");

    // Wrong token must be rejected
    const badClient = await connectWebSocket(parsedQr.config.url, {
      protocols: [SUBPROTOCOL],
      rejectUnauthorized: false,
    });
    const badClosed = new Promise((resolve) => badClient.once("close", resolve));
    badClient.sendText(JSON.stringify({ type: "client_hello", v: 1, pairToken: "wrong-token" }));
    const closeInfo = await badClosed;
    assert.equal(closeInfo.code, 4001);

    // Valid RayNeo client connects over TLS and verifies peer cert SHA-256 matches QR!
    const rayneoClient = await connectWebSocket(parsedQr.config.url, {
      protocols: [SUBPROTOCOL],
      rejectUnauthorized: false,
    });
    const peerCert = rayneoClient.socket.getPeerCertificate(true);
    const peerFp = crypto.createHash("sha256").update(peerCert.raw).digest("hex");
    assert.equal(peerFp, parsedQr.config.certificateSha256, "TLS peer cert must match QR SHA-256");

    const clientMsgs = [];
    rayneoClient.on("message", ({ isBinary, data }) => {
      if (!isBinary) clientMsgs.push(JSON.parse(data));
    });

    rayneoClient.sendText(
      JSON.stringify({
        type: "client_hello",
        v: 1,
        pairToken: parsedQr.config.pairToken,
        deviceName: "RayNeo iO Test",
      }),
    );

    await host.waitFor(() => clientMsgs.some((m) => m.type === "server_welcome"));
    const welcome = clientMsgs.find((m) => m.type === "server_welcome");
    assert.equal(welcome.vokieReady, true);

    // Start PTT session
    rayneoClient.sendText(
      JSON.stringify({ type: "session_start", requestId: "ses-e2e-1", mode: "ptt", timestampMs: Date.now() }),
    );
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "session_start" && m.requestId === "ses-e2e-1"),
    );

    // Attempt sending audio BEFORE session_accepted -> MUST be dropped!
    const samplePcm = new Uint8Array(640); // 20ms @ 16kHz mono
    const earlyFrame = encodeVokieAudioFrame("ses-e2e-1", 0, samplePcm);
    rayneoClient.sendBinary(earlyFrame);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(host.receivedBinary.length, 0, "Zero audio frames may reach Host before session_accepted");

    // Host accepts session
    host.send({ type: "session_accepted", requestId: "ses-e2e-1", sessionId: "host-ses-99", mode: "ptt" });
    await host.waitFor(() => clientMsgs.some((m) => m.type === "session_accepted"));

    // Send 3 valid frames + 1 odd-byte corrupted frame
    for (let seq = 0; seq < 3; seq++) {
      rayneoClient.sendBinary(encodeVokieAudioFrame("ses-e2e-1", seq, samplePcm));
    }
    rayneoClient.sendBinary(Buffer.concat([Buffer.from(encodeVokieAudioFrame("ses-e2e-1", 3, samplePcm)), Buffer.from([0x7f])]));

    await host.waitFor(() => host.receivedBinary.length >= 3);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(host.receivedBinary.length, 3, "Only the 3 valid binary PCM frames must reach Host");

    // Stop session cleanly
    rayneoClient.sendText(
      JSON.stringify({ type: "session_stop", requestId: "ses-e2e-1", timestampMs: Date.now(), reason: "device" }),
    );
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "session_stop" && m.requestId === "ses-e2e-1"),
    );

    // Rapid duplicate send_enter commands within 350ms right after session_stop -> delayed by guard & deduped to 1!
    rayneoClient.sendText(JSON.stringify({ type: "command", command: "send_enter", requestId: "c1", timestampMs: Date.now() }));
    rayneoClient.sendText(JSON.stringify({ type: "command", command: "send_enter", requestId: "c2", timestampMs: Date.now() }));
    await host.waitFor(() => host.receivedText.some((m) => m.type === "command" && m.command === "send_enter"));

    rayneoClient.sendText(JSON.stringify({ type: "command", command: "undo_last_output", requestId: "c3", timestampMs: Date.now() }));
    await host.waitFor(() => host.receivedText.some((m) => m.type === "command" && m.command === "undo_last_output"));
    await new Promise((r) => setTimeout(r, 60));
    const enters = host.receivedText.filter((m) => m.type === "command" && m.command === "send_enter");
    const undos = host.receivedText.filter((m) => m.type === "command" && m.command === "undo_last_output");
    assert.equal(enters.length, 1, "Duplicate send_enter within dedupe window must not duplicate on Host");
    assert.equal(undos.length, 1);

    // Test foreground input focus cycling via knob rotation
    const focusPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("focus_result timed out")), 3000);
      const onMsg = ({ isBinary, data }) => {
        if (isBinary) return;
        const m = JSON.parse(data);
        if (m.type === "focus_result" && m.requestId === "foc-1") {
          clearTimeout(timer);
          rayneoClient.off("message", onMsg);
          resolve(m);
        }
      };
      rayneoClient.on("message", onMsg);
    });
    rayneoClient.sendText(JSON.stringify({ type: "cycle_focus", requestId: "foc-1", direction: 1 }));
    const focusRes = await focusPromise;
    assert.equal(focusRes.ok, true);
    assert.equal(focusRes.total, 3);

    // Test crown-style window list + activate_window
    const winListPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("windows_list timed out")), 3000);
      const onMsg = ({ isBinary, data }) => {
        if (isBinary) return;
        const m = JSON.parse(data);
        if (m.type === "windows_list" && m.requestId === "win-1") {
          clearTimeout(timer);
          rayneoClient.off("message", onMsg);
          resolve(m);
        }
      };
      rayneoClient.on("message", onMsg);
    });
    rayneoClient.sendText(JSON.stringify({ type: "list_windows", requestId: "win-1" }));
    const winList = await winListPromise;
    assert.equal(winList.ok, true);
    assert.equal(winList.windows.length, 3);

    const actPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("activate_window timed out")), 3000);
      const onMsg = ({ isBinary, data }) => {
        if (isBinary) return;
        const m = JSON.parse(data);
        if (m.type === "focus_result" && m.requestId === "act-1") {
          clearTimeout(timer);
          rayneoClient.off("message", onMsg);
          resolve(m);
        }
      };
      rayneoClient.on("message", onMsg);
    });
    rayneoClient.sendText(JSON.stringify({ type: "activate_window", requestId: "act-1", hwnd: "103" }));
    const actRes = await actPromise;
    assert.equal(actRes.ok, true);
    assert.equal(actRes.label, "飞书");

    // Mid-session abrupt disconnect -> Host receives session_cancel!
    rayneoClient.sendText(
      JSON.stringify({ type: "session_start", requestId: "ses-drop-2", mode: "command", timestampMs: Date.now() }),
    );
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "session_start" && m.requestId === "ses-drop-2"),
    );
    host.send({ type: "session_accepted", requestId: "ses-drop-2", sessionId: "host-ses-100", mode: "command" });
    await host.waitFor(() => clientMsgs.some((m) => m.type === "session_accepted" && m.requestId === "ses-drop-2"));

    rayneoClient.terminate();
    await host.waitFor(() =>
      host.receivedText.some((m) => m.type === "session_cancel" && m.requestId === "ses-drop-2"),
    );

    // Host stop + shutdown
    host.send({ type: "stop", reason: "user" });
    await host.waitFor(() => host.receivedText.some((m) => m.type === "stopped"));
    host.send({ type: "shutdown" });
    await host.waitFor(() => host.receivedText.some((m) => m.type === "destroyed"));
  } finally {
    await bridge.shutdown();
    await host.close();
  }
});

test("7. Real Worker process starts cleanly without Electron and exits cleanly on 1008 manifest_mismatch", async () => {
  const host = createFakeHostServer();
  const hostWsUrl = await host.start();
  const entry = path.join(PLUGIN_ROOT, "worker/index.mjs");

  try {
    const child = spawn(process.execPath, [entry], {
      cwd: PLUGIN_ROOT,
      env: {
        ...process.env,
        VOKIE_PLUGIN_WS_URL: hostWsUrl,
        VOKIE_PLUGIN_TOKEN: "spawn-token-1",
        VOKIE_PLUGIN_ID: "6bb9af58-b1d6-480f-84c6-5db6f2a1146c",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    await host.waitFor(() => host.receivedText.length >= 1);
    assert.equal(host.receivedText[0].type, "plugin_hello");

    // Simulate Host rejecting with 1008 manifest_mismatch
    host.getWs().close(1008, "manifest_mismatch");

    const exitCode = await new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        child.kill();
        reject(new Error("worker did not exit on manifest_mismatch"));
      }, 4000);
      child.once("exit", (code) => {
        clearTimeout(t);
        resolve(code);
      });
    });

    assert.equal(exitCode, 2, "worker must exit cleanly with code 2 on manifest_mismatch without retrying");
  } finally {
    await host.close();
  }
});

test("8. Persisted TLS certificate & pairToken survive plugin restarts cleanly", async () => {
  const os = await import("node:os");
  const tmpFile = path.join(os.tmpdir(), `vokie-rayneo-cred-test-${Date.now()}.json`);
  try {
    const s1 = new LanWssServer({
      port: 0,
      bindHost: "127.0.0.1",
      advertisedHost: "127.0.0.1",
      persistCredentials: true,
      credentialsPath: tmpFile,
    });
    await s1.start();
    const info1 = s1.getPairingInfo();
    await s1.stop();

    const s2 = new LanWssServer({
      port: 0,
      bindHost: "127.0.0.1",
      advertisedHost: "127.0.0.1",
      persistCredentials: true,
      credentialsPath: tmpFile,
    });
    await s2.start();
    const info2 = s2.getPairingInfo();
    await s2.stop();

    assert.equal(info2.certificateSha256, info1.certificateSha256, "certificate fingerprint must persist across restarts");
    assert.equal(info2.pairToken, info1.pairToken, "pairToken must persist across restarts");
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
});

test("9. Full end-to-end Public Relay (v2): RayNeo rApp <-> vokie-relay <-> RelayLinkClient <-> Fake Vokie Host", async () => {
  const relay = createRelayServer({ host: "127.0.0.1", port: 0, relayPath: "/vokie-relay" });
  const { port: relayPort } = await relay.start();
  const relayWsUrl = `ws://127.0.0.1:${relayPort}/vokie-relay`;

  const host = createFakeHostServer();
  const hostWsUrl = await host.start();
  const manifest = JSON.parse(fs.readFileSync(path.join(PLUGIN_ROOT, "vokie.plugin.json"), "utf8"));
  const fakeCycler = {
    async cycle() {
      return { ok: true, index: 1, total: 2, label: "微信", app: "WeChat" };
    },
    async listWindows() {
      return {
        ok: true,
        activeIndex: 0,
        total: 2,
        windows: [
          { hwnd: "201", label: "Antigravity" },
          { hwnd: "202", label: "微信" },
        ],
      };
    },
    async activateWindow(hwnd) {
      return { ok: true, hwnd, label: hwnd === "202" ? "微信" : "Antigravity" };
    },
    async dispose() {},
  };

  const relayClient = new RelayLinkClient({
    relayUrl: relayWsUrl,
    persistCredentials: false,
    postStopEnterGuardMs: 120,
    focusCycler: fakeCycler,
  });
  const bridge = new VokiePluginBridge({
    wsUrl: hostWsUrl,
    token: "relay-e2e-host-token",
    manifest,
    lanServer: relayClient,
  });

  try {
    // Check health endpoint
    const healthRes = await fetch(`http://127.0.0.1:${relayPort}/vokie-relay/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);

    await bridge.connect();
    await host.waitFor(() => host.receivedText.some((m) => m.type === "plugin_hello"));
    host.send({ type: "handshake_ok", pluginId: manifest.id, connectionId: "conn-relay" });
    host.send({ type: "initialize" });
    await host.waitFor(() => host.receivedText.some((m) => m.type === "initialized"));
    host.send({ type: "start" });
    await host.waitFor(() =>
      host.receivedText.some(
        (m) => m.type === "state" && m.state === "ready" && m.extensions?.relayConnected === true && m.extensions?.qrPayloadJson,
      ),
    );

    const readyStateMsg = [...host.receivedText]
      .reverse()
      .find((m) => m.type === "state" && m.extensions?.relayConnected === true);
    assert.ok(readyStateMsg);
    const rawQr = JSON.parse(readyStateMsg.extensions.qrPayloadJson);
    assert.equal(rawQr.v, 2);
    assert.ok(rawQr.roomId);
    assert.ok(rawQr.pairToken);

    // Verify RayNeo rApp protocol.ts accepts v2 QR payload over wss:// without certificateSha256
    const prodQrText = JSON.stringify({ ...rawQr, url: "wss://liuyisync.top/vokie-relay" });
    const parsedQr = parsePairingPayload(prodQrText);
    assert.equal(parsedQr.ok, true, "RayNeo rApp must parse v2 relay QR payload without fingerprint");
    assert.equal(parsedQr.config.roomId, rawQr.roomId);
    assert.equal(parsedQr.config.certificateSha256, "");

    // Wrong roomSecret must be rejected by relay with 4001
    const badClient = await connectWebSocket(relayWsUrl, { protocols: [SUBPROTOCOL] });
    const badClosed = new Promise((resolve) => badClient.once("close", resolve));
    badClient.sendText(JSON.stringify({ type: "relay_join", roomId: rawQr.roomId, roomSecret: "wrong-secret-123456" }));
    const badCloseInfo = await badClosed;
    assert.equal(badCloseInfo.code, 4001);

    // Valid RayNeo glasses client joins relay room
    const glassesWs = await connectWebSocket(relayWsUrl, { protocols: [SUBPROTOCOL] });
    const glassesMsgs = [];
    const glassesWaiters = [];
    glassesWs.on("message", ({ isBinary, data }) => {
      if (!isBinary) glassesMsgs.push(JSON.parse(data));
      for (let i = glassesWaiters.length - 1; i >= 0; i--) {
        if (glassesWaiters[i].pred()) {
          const w = glassesWaiters.splice(i, 1)[0];
          clearTimeout(w.timer);
          w.resolve();
        }
      }
    });
    const waitGlasses = (pred, timeoutMs = 4000) => {
      if (pred()) return Promise.resolve();
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("waitGlasses timed out")), timeoutMs);
        glassesWaiters.push({ pred, resolve, timer });
      });
    };

    glassesWs.sendText(
      JSON.stringify({ type: "relay_join", roomId: rawQr.roomId, roomSecret: rawQr.pairToken }),
    );
    await waitGlasses(() => glassesMsgs.some((m) => m.type === "relay_joined" && m.peerOnline === true));

    glassesWs.sendText(
      JSON.stringify({
        type: "client_hello",
        v: 1,
        pairToken: rawQr.pairToken,
        deviceName: "RayNeo iO Relay Test",
      }),
    );
    await waitGlasses(() => glassesMsgs.some((m) => m.type === "server_welcome" && m.vokieReady === true));

    // Voice session over relay: early audio dropped, accepted audio forwarded
    glassesWs.sendText(
      JSON.stringify({ type: "session_start", requestId: "ses-rel-1", mode: "ptt", timestampMs: Date.now() }),
    );
    await host.waitFor(() => host.receivedText.some((m) => m.type === "session_start" && m.requestId === "ses-rel-1"));

    const pcm = new Uint8Array(640);
    glassesWs.sendBinary(encodeVokieAudioFrame("ses-rel-1", 0, pcm));
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(host.receivedBinary.length, 0, "No audio before session_accepted");

    host.send({ type: "session_accepted", requestId: "ses-rel-1", sessionId: "host-rel-1", mode: "ptt" });
    await waitGlasses(() => glassesMsgs.some((m) => m.type === "session_accepted" && m.requestId === "ses-rel-1"));

    for (let seq = 0; seq < 3; seq++) {
      glassesWs.sendBinary(encodeVokieAudioFrame("ses-rel-1", seq, pcm));
    }
    await host.waitFor(() => host.receivedBinary.length === 3);

    glassesWs.sendText(
      JSON.stringify({ type: "session_stop", requestId: "ses-rel-1", timestampMs: Date.now(), reason: "device" }),
    );
    await host.waitFor(() => host.receivedText.some((m) => m.type === "session_stop" && m.requestId === "ses-rel-1"));

    // Immediate send_enter right after stop -> delayed by guard & deduped
    glassesWs.sendText(JSON.stringify({ type: "command", command: "send_enter", requestId: "rc1", timestampMs: Date.now() }));
    glassesWs.sendText(JSON.stringify({ type: "command", command: "send_enter", requestId: "rc2", timestampMs: Date.now() }));
    await host.waitFor(() => host.receivedText.some((m) => m.type === "command" && m.command === "send_enter"));
    assert.equal(host.receivedText.filter((m) => m.type === "command" && m.command === "send_enter").length, 1);

    // Window list & activate through relay
    glassesWs.sendText(JSON.stringify({ type: "list_windows", requestId: "rw-1" }));
    await waitGlasses(() => glassesMsgs.some((m) => m.type === "windows_list" && m.requestId === "rw-1"));
    glassesWs.sendText(JSON.stringify({ type: "activate_window", requestId: "ra-1", hwnd: "202" }));
    await waitGlasses(() => glassesMsgs.some((m) => m.type === "focus_result" && m.requestId === "ra-1" && m.label === "微信"));

    // Abrupt glasses drop mid-session -> relay notifies PC -> PC cancels session on Host
    glassesWs.sendText(
      JSON.stringify({ type: "session_start", requestId: "ses-rel-drop", mode: "command", timestampMs: Date.now() }),
    );
    await host.waitFor(() => host.receivedText.some((m) => m.type === "session_start" && m.requestId === "ses-rel-drop"));
    host.send({ type: "session_accepted", requestId: "ses-rel-drop", sessionId: "host-rel-2", mode: "command" });
    await waitGlasses(() => glassesMsgs.some((m) => m.type === "session_accepted" && m.requestId === "ses-rel-drop"));

    glassesWs.terminate();
    await host.waitFor(() => host.receivedText.some((m) => m.type === "session_cancel" && m.requestId === "ses-rel-drop"));
  } finally {
    await bridge.shutdown();
    await host.close();
    await relay.stop();
  }
});
