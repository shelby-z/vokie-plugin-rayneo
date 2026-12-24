/**
 * Vokie External-Device Plugin Entrypoint for RayNeo iO Glasses (v2.0 Public Relay).
 * Connects outbound to wss://liuyisync.top/vokie-relay for zero-popup cold glasses launch.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ForegroundFocusCycler } from "./focus-cycler.mjs";
import { VokiePluginBridge } from "./host-client.mjs";
import { RelayLinkClient } from "./relay-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const manifestPath = path.resolve(__dirname, "../vokie.plugin.json");

function loadManifest() {
  return JSON.parse(fs.readFileSync(manifestPath, "utf8"));
}

async function main() {
  const wsUrl = process.env.VOKIE_PLUGIN_WS_URL;
  const token = process.env.VOKIE_PLUGIN_TOKEN;
  if (!wsUrl || !token) {
    console.error("[rayneo-plugin] Missing VOKIE_PLUGIN_WS_URL or VOKIE_PLUGIN_TOKEN");
    process.exit(1);
  }

  const manifest = loadManifest();
  const focusCycler = new ForegroundFocusCycler();
  const relayClient = new RelayLinkClient({ focusCycler });
  const bridge = new VokiePluginBridge({
    wsUrl,
    token,
    manifest,
    lanServer: relayClient,
  });

  bridge.on("terminated", ({ code, reason }) => {
    if (reason === "manifest_mismatch") {
      console.error("[rayneo-plugin] Host rejected handshake: manifest_mismatch");
    }
    process.exit(code);
  });

  bridge.on("error", (err) => {
    console.error("[rayneo-plugin] Transport error:", err instanceof Error ? err.message : String(err));
  });

  const cleanExit = () => {
    void bridge.shutdown().finally(() => process.exit(0));
  };
  process.on("SIGINT", cleanExit);
  process.on("SIGTERM", cleanExit);

  try {
    await bridge.connect();
  } catch (err) {
    console.error("[rayneo-plugin] Failed to connect to Vokie Host:", err instanceof Error ? err.message : String(err));
    await relayClient.stop();
    process.exit(1);
  }
}

void main();
