# V0.14 · Native ChromeOS Integration

Branch `v0.14-chromeos`.

## Architecture & Native Integration (Level 4 Target)

- **ChromeOS MV3 Extension ([chromeos/extension/](../chromeos/extension/manifest.json)):**
  - Uses Manifest V3 (`minimum_chrome_version: 116`) with `offscreen`, `clipboardRead`, `clipboardWrite`, `storage`, and `alarms`.
  - [service_worker.js](../chromeos/extension/service_worker.js) maintains an authenticated WebSocket connection (`20s` `ping`/`pong` keepalive to preserve Chrome 116+ service worker lifetime) and implements `uclip-v1` pairing (`pair_request`..`pair_confirm`, 6-digit SAS), `sync_hello`/`sync_ack`/`sync_ready`, `clipboard_event` + `clipboard_receipt`, pause/resume, Private Copy Mode, and device revocation.
  - [offscreen.js](../chromeos/extension/offscreen.js) uses an offscreen document (`Reason.CLIPBOARD`) to monitor and write the ChromeOS system clipboard (500ms digest polling with own-write echo suppression).
  - [chacha20poly1305.js](../chromeos/extension/crypto/chacha20poly1305.js) and [protocol.js](../chromeos/extension/crypto/protocol.js) implement RFC 8439 ChaCha20-Poly1305 + WebCrypto Ed25519/X25519/HKDF-SHA256 with zero external npm dependencies.
- **Authenticated WebSocket Bridge ([ws_server.py](../src/uclip/network/ws_server.py)):**
  - Opt-in (`--enable-ws-bridge`, default port `47832`) pure-stdlib RFC 6455 WebSocket server wired into `ApplicationController`, enforcing `16 KiB` pre-auth bounds, `800 KiB` text-profile bounds, Ed25519 identity binding, 6-digit SAS pairing, ChaCha20-Poly1305 E2EE, and `clipboard_pull_v1`.

## ChromeOS Subsystem Scope & Limitations

- ChromeOS unifies its system clipboard across **browser tabs**, **ChromeOS system apps**, **Android apps (ARCVM)**, and **Linux (Crostini)** (with standard Android/password-manager restrictions).
- **Physical verification pending:** Whether background `offscreen` `CLIPBOARD` polling captures copies from ARCVM/Crostini/system apps without foreground focus on target ChromeOS releases requires physical Chromebook testing.
- **Transport note:** Chrome MV3 service workers cannot open raw TCP sockets or accept self-signed `wss://` certificates without manual trust; application-layer `uclip-v1` ChaCha20-Poly1305 E2EE + Ed25519 identity binding protects all payloads over `ws://`.

## Installation & Testing on ChromeOS

1. On Windows or Linux, start Universal Clipboard with the WebSocket bridge enabled:
   ```bash
   uclip daemon --enable-ws-bridge --pair-pin 123456
   ```
2. On ChromeOS, open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** → select `chromeos/extension/`.
3. Click the Universal Clipboard extension icon, enter the peer IPv4, port (`47832`), and PIN, verify the 6-digit SAS, and confirm.
4. Test ordinary `Ctrl+C` / `Ctrl+V` across ChromeOS browser tabs, Files/system apps, Android apps, and Crostini Linux apps without keeping the popup open.
