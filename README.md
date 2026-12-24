# Vokie Plugin · RayNeo iO Voice Link / 雷鸟 iO 语音链路插件

Turn **RayNeo iO** AI glasses into a hands-free desktop voice peripheral for **[Vokie](https://vokie.ai)** over encrypted LAN WebSocket (`WSS`), with zero external runtime dependencies.

将 **雷鸟 iO** 智能眼镜变成电脑端 **Vokie** 的免手持语音外设：局域网加密直连、扫码一次永久配对、零外部依赖，开箱即用。

---

## Features / 核心特性

- **Zero-dependency standalone Vokie Plugin**: Pure Node.js ESM (`transports: ["wifi"]`), no `npm install` required.
- **Fingerprint-pinned LAN WSS**: Auto-generates and persists a self-signed ECDSA P-256 TLS certificate + pairing token (`~/.vokie-rayneo-link/credentials.json`), displayed as an offline QR code in Vokie's plugin settings page.
- **Direct 16 kHz PCM streaming**: Forwards RayNeo iO `microphone.24h` enhanced-voice PCM (`16 kHz / mono / pcm_s16le`) directly to Vokie for ASR, refinement, pasting, and history archiving.
- **Smart Send (Enter) & Undo**: Supports `send_enter` (with built-in 2.0 s post-stop paste guard so pressing Send immediately after speaking works reliably) and `undo_last_output` with rapid-tap deduplication.
- **Crown-style desktop window switcher (Windows only)**: Rotate the RayNeo iO knob in idle state to scrub across all open Windows apps (including minimized taskbar windows), pause 1.2 s or tap to bring the target window to front and focus its primary input.
  - *Note: macOS supports voice input, Send, and Undo; knob window switching is currently Windows-only.*

---

## Installation / 安装步骤

1. Download the latest **`vokie-plugin-rayneo-v1.1.0.zip`** from [Releases](https://github.com/shelby-z/vokie-plugin-rayneo/releases) and extract it (keep the folder intact).
2. Open **Vokie Desktop** → **External Device Plugins（外设插件）** → **Import / Install Plugin Folder（导入插件目录）** → select the extracted `vokie-plugin-rayneo` folder and enable it.
3. Open the plugin settings page inside Vokie to view the **pairing QR code** (default LAN port `37443`; allow Windows Firewall prompt on Private network if asked).
4. Install **Vokie Voice Link（Vokie 语音输入）** from the RayNeo App Store, open it on your phone (on the same Wi-Fi), tap **Scan QR Code（扫码配对）**, and scan the QR code in Vokie.

---

## RayNeo iO Controls / 眼镜端操作说明

- **Idle (screen dark / transparent)**:
  - **Tap knob**: Start voice input immediately.
  - **Rotate knob (Windows)**: Scrub open desktop windows (`‹ 3/6 · App ›`), pause 1.2 s or tap to switch & focus.
- **Recording (minimal top-edge strip)**:
  - **Tap knob**: Stop recording and transcribe.
  - **Rotate right → Tap**: Cancel current recording.
- **After speaking (minimal top-edge strip)**:
  - **Tap knob**: Send (`Enter`, auto-waits for paste to finish).
  - **Rotate → Tap**: Continue speaking (`继续说`), Undo (`撤回`), or switch Mode (`模式`: PTT / Hands-free / Command).

---

## Local Verification / 本地自测

Requires Node.js 22+:

```bash
node --test tests/plugin.test.mjs
```

---

## License

MIT — Contact: `zhouyuchen_zh@outlook.com`
