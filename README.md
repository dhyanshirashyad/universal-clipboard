# Universal Clipboard

V0.10 adds a native Android companion for encrypted text transfer with Windows over the local network. Use Windows **Add Device → Show Android QR** and open the Android app to receive. On Android, tap **Apply received text** to paste elsewhere, or send from the clipboard or Android share sheet. See the [build and install guide](docs/BUILD_AND_INSTALL_V010.md) and the [physical validation checklist](docs/PHYSICAL_VALIDATION_V010.md).

An educational, security-first, modular prototype for Windows-to-Windows local-network encrypted multi-device clipboard synchronization (plain text, HTML/RTF rich text, lossless PNG/DIB images, and streamed files/folders) and **encrypted persistent clipboard history & content management**, grounded directly in the project's foundational research (*Clipboard Project — Foundational Research and Technical Education*, Dec 8, 2026).

> **Verified Platform Scope (v0.8.0)**: **Comprehensive Performance Engineering (`bin_aead_v1` zero-base64 binary AEAD transport, `ft_batch_v1` small-file batching, `256 KiB` file streaming at `89.03 MB/s`, `80.1×` PNG sync speedup at `21.36 ms`, `HistoryStore` `SCHEMA_VERSION = 2` covering index + stats cache, `0.0%` idle tray CPU)** alongside V0.7 Encrypted History Vault (`HistoryView`, `QuickHistoryDialog`), V0.6 multi-device direct P2P mesh (tested to 20 loopback nodes / 190 TLS links), V0.5 PySide6 Design System, V0.4 `CF_HDROP` transfers, V0.3 rich text & images, V0.2.3 system tray & sleep/wake resilience, and standalone Windows executable (`dist/UniversalClipboard.exe`) are **verified on Windows 11 (`x86_64`)** (full suite + 1k–100k history & 2–20 node benchmarks). Physical multi-laptop Wi-Fi testing and third-party desktop app paste compatibility await user validation using [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](docs/PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md). Secondary OS adapters (Linux/macOS/mobile) remain **untested**.

---

V0.9 adds [private copy, device permissions, Privacy Lock, encrypted backups, and a security activity log](docs/PRIVACY_AND_SECURITY_V090.md). V0.8 performance measurements below describe the previous build.

## Key Capabilities (v0.8.0)

- **High-Throughput, Low-Latency Synchronization Engine (New in v0.8.0 — [Performance Report](docs/PERFORMANCE_ENGINEERING.md))**:
  - **Feature-Negotiated Zero-Base64 Binary AEAD (`bin_aead_v1`)**: Negotiated inside the encrypted `sync_ready` handshake (`0x02` binary wire framing + 47-byte structured `ChaCha20-Poly1305` AAD header sharing monotonic replay counters, seamlessly falling back to legacy JSON for V0.7.0 peers), raising bulk AEAD/framing throughput from `13.77 MB/s` to **`667.92 MB/s`** and accelerating lossless `800×450` PNG sync **80.1×** (`1,710.31 ms` -> **`21.36 ms`**).
  - **Streaming File Transfers at `89.03 MB/s` + Small-File Batching (`ft_batch_v1`)**: Streams files in **256 KiB** binary AEAD chunks (`6.089 s / 10.50 MB/s` -> **`0.718 s / 89.03 MB/s`** on `64 MiB` with **`+0.91 MB`** WorkingSet delta & **`7.6×`** less CPU), bundles consecutive small files (`<= 32 KiB`, up to 64 files/batch -> `2.42×` faster for 200 files), cuts mid-stream text preemption **6.5×** (`19.27 ms`), and caches staging disk usage (`4.53 ms` -> **`0.09 ms`**).
  - **History `SCHEMA_VERSION = 2`, Mesh Scaling & `0.0%` Idle Tray CPU**: Covering SQLite index + write-invalidated `HistoryStats` cache (`420.4 ms` -> **`20.8 ms`** cold / `< 0.01 ms` cached at `100k` entries), `6.2×` faster `snapshot()` (`67.1 us`), lazy CLI imports, `8 ms` Win32 settle coalesce, `SettingsView` diffing, and pausing `UniversalClipboardWindow._refresh_timer` when hidden to tray (`0.0%` idle CPU).

- **Encrypted Persistent Clipboard History & Content Management (New in v0.7.0 — [User Guide](docs/CLIPBOARD_HISTORY_USER_GUIDE.md))**:
  - **Multi-Format Vault & Deduplicated CAS Storage**: Captures plain text, HTML, RTF, URLs (with domain extraction), lossless images (with pure-stdlib encrypted PNG thumbnails), file/folder selections (detecting moved/deleted `UNAVAILABLE_FILES`), and source app executable (`GetClipboardOwner`/`GetForegroundWindow`), stored in SQLite WAL (`SCHEMA_VERSION = 1`) + refcounted content-addressed blobs under `%LOCALAPPDATA%\UniversalClipboard\default\history\`.
  - **At-Rest Encryption & Blinded Search**: Encrypts metadata rows and all blobs/thumbnails via `ChaCha20-Poly1305` with HKDF subkeys from a DPAPI-protected 256-bit `history_master_key_v1` — leaving **zero plaintext** in `history.db` — paired with a two-pass keyed `HMAC-SHA256` blinded token `WITHOUT ROWID` index (`~3.69 ms` search at 10k items, `~31.07 ms` at 50k items).
  - **Virtualized `HistoryView` (`Ctrl+H`/`Ctrl+6`) & Quick Picker (`Ctrl+Alt+V`)**: `QListView` + `QAbstractListModel` renders 10k–50k items cleanly; full search (`Ctrl+F`), facet filters, sorting, script-safe HTML/image inspector, tags, collections, custom non-mutating labels, pin/favorite/reusable snippets, plain-text extraction, loop-free recall, and Win32 `RegisterHotKey` popup (`Ctrl+Alt+V` default, never hijacking `Win+V`) + tray menu action with optional opt-in direct paste.
  - **Privacy Exclusions, Retention & Opt-In Incremental History Sync**: Supports app exclusions (`keepass.exe`), category exclusions, OS password-manager privacy markers, heuristic sensitive filters across HTML/RTF/text, entry/byte/age retention caps (preserving pinned items by default), DB corruption quarantine recovery, and **opt-in** incremental `hist_item`/`hist_meta`/`hist_delete` sync (off by default, never dumps existing history on pairing, never overwrites active live clipboards, LWW metadata convergence, and unpinned remote purge on revocation).

- **Multi-Device Peer-to-Peer Mesh & Fleet Controls (New in v0.6.0)**:
  - **Authenticated Non-Forwarding Mesh (Tested to 10 Nodes / 45 Links)**: Connect multiple Windows PCs directly without central coordinators or relays while preserving strict zero transitive trust (`A <-> B <-> C` never relays `A` to `C`).
  - **`O(1)` Shared Multi-Peer Fanout (`wire_cache_saves`, `shared_walk_saves`)**: Clipboard events serialize/compress/chunk once across all eligible recipients before per-session AEAD encryption, and multi-device `CF_HDROP` selections stat & SHA-256 hash once per batch while preserving per-peer approval, rejection, and cancellation isolation.
  - **Fault Isolation & Live Device Controls**: Slow/backlogged peers transition to **Degraded** (`queue_depth` / `degraded_rtt_ms`) without delaying healthy peers; toggle **Send/Receive** or **Suspend sync** live on open TLS sessions without reconnecting; persistently **Block** compromised peers across restarts (`schema v2` DPAPI store) or **Unblock** (requiring fresh PIN pairing); and converge deterministically across concurrent cluster bursts via `(lamport_clock, origin_device_id)`.
  - **V0.6 Fleet Management UI**: Live health summary pills, device search box (`>= 4` peers or blocked entries), per-device queue & active transfer indicators, **Blocked Devices** management panel, and multi-peer telemetry inside Developer Console.

- **Flagship PySide6 Interface & Design System ([docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md), v0.5.0)**:
  - **Original "Clipboard Continuity" Visual Identity & Cohesive Design Tokens (`src/uclip/ui/`)**: Custom cobalt-to-teal twin-sheet geometric emblem across vector SVG sidebar chrome, regenerated `uclip.ico`, and live state tray icons (`connected`, `ready`, `paused`, `error`). Supports **Light**, **Dark**, and **System** (`AppsUseLightTheme` registry detection) with native Windows 10/11 DWM titlebar synchronization (`dwmapi.dll`) and reduced-motion detection (`SPI_GETCLIENTAREAANIMATION`).
  - **Five Modular Views + Keyboard Shortcuts (`Ctrl+1..5`, `Ctrl+,`, `Ctrl+P`, `Ctrl+D`)**:
    - **Overview (`DashboardView`)**: Hero sync status & explicit security posture (`TLS 1.3 + DPAPI Protected`), prominent Pause/Resume CTA, quick Pair/Send Files actions, 3-metric strip, responsive preview cards (`780x540` min width without clipping).
    - **Devices (`DevicesView`)**: Cryptographic trust guarantee banner, per-device Physical vs Simulated cards, Send/Receive toggle switches, Disconnect/Reconnect, and two-step inline **Revoke Trust -> Confirm Revoke** flow.
    - **Activity & Inbox (`ActivityView`)**: Filter pills (`All`, `Pending Approval`, `Applied`), format chips (`Text`, `HTML`, `RTF`, `PNG`), safe plaintext preview (zero script execution), Apply/Dismiss approvals.
    - **File Transfers (`TransfersView`)**: Dedicated queue with smooth `AnimatedProgressBar`, MB/s, MiB progress, ETA, Accept/Decline/Cancel, Copy to Clipboard, Open Staging Folder, Clear Staged cache.
    - **Settings (`SettingsView`)**: Grouped Appearance (`Light`/`Dark`/`System`), Sync, File Transfer caps, Privacy & Security (with honest heuristic limitation callout), System Tray/Autostart, Notifications, and Device Identity.
  - **Themed Guided Modals**: 4-step `GuidedPairingDialog` (`Mode -> Locate -> Verify PIN -> Connected + 6-digit SAS + Cert Fingerprint`), `DeveloperDialog` (telemetry, synthetic testing, filterable redacted logs), and `NetworkHelpDialog`.
  - **Pure MVVM Boundary (`src/uclip/ui/viewmodels.py`)**: Projects `AppStatusSnapshot` cleanly with zero Qt dependencies.

- **Encrypted Streaming File & Folder Transfers (`CF_HDROP`, New in v0.4.0)**:
  - **Native Explorer Copy & Paste**: Captures single files, multi-file selections, nested folders, empty folders, zero-byte files, and Unicode filenames (`Ctrl+C` -> `CF_HDROP`) over TLS 1.3 + ChaCha20-Poly1305 AEAD, preserving original source files (`DROPEFFECT_MOVE` never deletes origins; receiver always writes `Preferred DropEffect = DROPEFFECT_COPY (1)`).
  - **Bounded `O(chunk)` Streaming & Priority Preemption**: Streams files in **128 KiB** slices across a bounded 8-chunk queue + 16-chunk ack window without loading entire files into RAM (`+3.77 MiB` WorkingSet delta measured on a **256 MiB** loopback transfer), while `ActivePeerSession._write_loop()` strictly prioritizes ordinary text/image clipboard updates so text syncs stay responsive mid-stream.
  - **Hardened Staging & Verification**: Enforces manifest SHA-256 commitment + per-file streaming SHA-256 verification, rejects directory traversal, drive/UNC injection, Win32 reserved device names, and symlinks/junctions (`FILE_ATTRIBUTE_REPARSE_POINT`), validates free disk space (`64 MiB` reserve), stages atomically via `.incomplete/<id>/*.part` -> `os.replace` -> `ready/<id>/` with collision-safe naming (`name (1).ext`), cleans orphans on startup, and never auto-executes received files.
  - **UI & Controls**: Live **File & Folder Transfers** card on the main window (progress %, MB/s, ETA, Accept/Decline when auto-accept is off, Cancel, Copy to Clipboard, Open Folder, Clear Finished) plus transfer toggles, max transfer size cap (default `512 MiB`), and **Clear Staged Files** in **`⚙ Settings`**.

- **Multi-Format Rich Text & Lossless Image Sync (New in v0.3.0)**:
  - **Formatted Rich Text (`HTML Format` & `Rich Text Format`)**: Preserves bold, italic, underline, font sizes/colors, hyperlinks, lists, tables, and paragraphs alongside `CF_UNICODETEXT` fallback; strips `<script>`, `<iframe>`, `on*=`, and unsafe URIs, rebuilds exact 10-digit UTF-8 `CF_HTML` byte offsets, validates RTF braces, and scans extracted visible text against sensitive heuristics.
  - **Lossless Images & Screenshots (`PNG`, `CF_DIBV5`, `CF_DIB`)**: Captures `"PNG"` verbatim when present and losslessly converts `CF_DIBV5`/`CF_DIB` via pure-stdlib [image_codec.py](src/uclip/clipboard/image_codec.py) (`max 16,384×16,384` / `36M` pixels). Publishes `PNG` + `CF_DIBV5` + `CF_DIB` atomically on receive so both modern browsers/editors (with alpha transparency) and classic GDI apps like Paint paste cleanly.
  - **Lossless Compression & AEAD Chunked Streaming**: Compresses text/HTML/RTF representations (`zlib`, e.g., **`8.61×`** on styled HTML/RTF tables) and automatically splits large encrypted payloads (`<= 16 MiB` raw limit) across AEAD-authenticated **256 KiB** chunks (`clipboard_event_chunk`) with zero temporary disk writes and immediate cleanup on dropped connections.

- **Background Operation, Native System Tray & Autostart (New in v0.2.3)**:
  - **Continuous Background Sync (`hide_to_tray_on_close`)**: Minimizing or clicking `X` hides Universal Clipboard cleanly into the Windows notification area while keeping TLS 1.3 sessions, `AddClipboardFormatListener`, and automatic reconnection live without restarting the sync engine. Double-click the tray icon (or launch the app again) to bring back the main window; use **Exit App** (footer) or **Exit Universal Clipboard** (tray menu) for full termination.
  - **Native Win32 System Tray (`WindowsSystemTray`)**: Pure `Shell_NotifyIconW` icon with visual badges (`Connected`, `Ready`, `Paused`, `Auth Error`), `TaskbarCreated` Explorer-restart recovery, and native menu (*Open Universal Clipboard*, *Status*, *Connected Devices* submenu, *Pause/Resume Synchronization*, *Settings...*, *Exit Universal Clipboard*).
  - **Opt-In User Autostart (`WindowsStartupManager`)**: Optional toggle in **`⚙ Settings`** registers `--background` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (off by default, zero administrator privileges required), protected against startup/manual races by `SingleInstanceGuard`.
  - **Nonintrusive Windows Notifications**: Optional `NIF_INFO` notices for pairing confirmation, unexpected disconnects/reconnections, and security authentication errors—never triggered for routine copies and never exposing clipboard text.

- **Reliability, Single-Instance & Lifecycle Resilience (New in v0.2.2)**:
  - **Per-User Single-Instance Mutex (`SingleInstanceGuard`)**: Uses Win32 `Local\UniversalClipboard_<hash>` named mutex with automatic OS crash reclamation and top-level `HWND` window focus (zero unauthenticated local IPC sockets), while keeping `--allow-multiple-instances` and isolated `--data-dir` profiles available for developers and automated tests.
  - **Windows Power, Sleep/Wake & Lock-Screen Handling (`WindowsPowerMonitor`)**: Hidden Win32 `WS_EX_TOOLWINDOW` receiver for `WM_POWERBROADCAST` (suspend, wake/Modern Standby, Battery Saver) and `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK` / `UNLOCK`). Cleanly closes sockets and rejects inbound wake races during sleep, pauses local capture & holds remote updates in Inbox while screen-locked (`pause_on_screen_lock`, enabled by default), verifies clipboard listener health (`ensure_listener_alive()`), and performs immediate + staged `+2.5 s` post-wake recovery without re-pairing.
  - **Explicit 12-State Connection Machine & Jittered Backoff**: `PeerConnectionStateTracker` distinguishes `Discovering`, `Connecting`, `Authenticating`, `Connected`, `Reconnecting`, `Peer Unavailable`, `Auth Failed`, `Sync Paused`, and `Disconnected (Temporary)` with `±25%` jitter, `2×` Battery Saver scaling, zero retry storms on auth failures, and hard respect for manual disconnect/pause/revoke.
  - **Non-Forwarding Loop Freedom & Crash-Safe Config Recovery**: Verified across 3-node chains (`A <-> B <-> C`), privacy-first offline discard policy (zero silent stale replay after disconnect), and automatic `.json.tmp` cleanup on startup.
- **Hardened Security Architecture (v0.2.1)**: Fail-closed Ed25519/DPAPI identity & trust store validation preventing silent replacement, strict **16 KiB** pre-auth handshake ceiling (`OP_NO_COMPRESSION`, TLS 1.3-only), concurrent socket cap (`32`), per-IP auth failure throttling, serialized pairing handshake lock, mutual **Responder + Initiator 6-digit SAS** & certificate SHA-256 verification, Inbox purge on peer removal, and **Temporary Disconnect** vs. **Pause Sync** vs. **Permanent Remove** controls.
- **Standalone Windows Executable (`UniversalClipboard.exe`)**: Packaged cleanly with custom app icon (`packaging/assets/uclip.ico`), honest PE VersionInfo metadata, zero external runtime dependencies, zero embedded keys/credentials, automatic `%LOCALAPPDATA%\UniversalClipboard\default` storage, and persistent `settings.json` preferences.
- **Reliable Physical Two-PC Networking**:
  - `ifaddr`-powered LAN IPv4 ranking (`discovery/network_info.py`) that skips APIPA (`169.254.*`) links, prioritizes same-subnet Wi-Fi/Ethernet IPs over WSL/Hyper-V/VPN adapters, and adds read-only Windows Defender Firewall profile inspection (*Public* vs. *Private*).
  - Fixed default listen port **`47831`** with automatic ephemeral fallback if busy locally, plus `TCP_NODELAY`, `SO_KEEPALIVE`, background wake/IP-change detection, and **Network & Firewall Help** dialog.
- **Session Lamport Alignment (`sync_ready`) & Stale Guard Fix**: Resolved `stale_relative_to_newer_clipboard` false positives triggered during initial pairing (after prior local copies) or peer restarts, while preserving 3-second simultaneous local conflict protection.
- **Simplified Light & Dark Desktop Interface (`uclip gui`)**: Minimalist main screen (`Pause Sync` / `Resume Sync`, accurate security banner, paired device cards, **Clipboard Inbox**, **Network Help**, **`+ Add Device`** guided 3-step PIN wizard, **`⚙ Settings`**, and **`>_ Dev`** Developer Mode).

- **Native Windows Win32 Clipboard Listener**: Event-driven `HWND_MESSAGE` + `AddClipboardFormatListener` (`WM_CLIPBOARDUPDATE`) using `ctypes`, `OpenClipboard` contention retries, `CF_UNICODETEXT` Unicode preservation, and Windows exclusion marker compliance (`ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard`, `CanIncludeInClipboardHistory`).
- **Authenticated Pairing & End-to-End Encryption**:
  - Permanent **Ed25519** device identity (`device_id = SHA-256(pub)`) + self-signed X.509 certificate.
  - **Windows DPAPI** (`CryptProtectData`) encrypting private keys and paired-peer shared secrets at rest.
  - **6-digit one-time PIN pairing** binding TLS certificate fingerprints, ephemeral **X25519**, Ed25519 signatures, and **HMAC-SHA256** (120 s TTL, 3-attempt lockout) + 6-digit SAS.
  - **TLS 1.3** transport + directional **ChaCha20-Poly1305** AEAD (`HKDF-SHA256`, monotonic replay counter, authenticated AAD metadata).
- **Distributed Sync Guarantees**:
  - **Lamport logical clocks** (immune to wall-clock skew).
  - **Generation + SHA-256 `LoopGuard`** (prevents infinite ping-pong loops without blind sleep timers, including Win11 post-`CloseClipboard()` sequence shifts).
  - **Fresh-Local-Copy Protection + Inbox**: concurrent remote items never silently overwrite a fresh local copy (`< 3.0 s`), holding them safely in the Inbox for one-click manual Apply.
  - **Idempotent retries**, exponential-backoff reconnection, per-peer send/receive toggles, instant peer revocation, and **zero clipboard plaintext in logs by default**.

---

## Standalone Windows Executable (Two Physical PCs — Zero Python Needed)

See **[WINDOWS_INSTALLATION_GUIDE.md](docs/WINDOWS_INSTALLATION_GUIDE.md)** and **[PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](docs/PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md)** for full non-technical instructions!

To rebuild the standalone `.exe` and portable zip from source:
```powershell
.\.venv\Scripts\python.exe -m pip install -r .\packaging\windows-build-lock.txt
powershell -ExecutionPolicy Bypass -File .\packaging\build_windows.ps1
```
Output artifacts (ignored by Git, audited for zero bundled secrets):
- `dist\UniversalClipboard.exe` (`--onefile --windowed`, launches GUI cleanly on double-click; supports `gui --background` for silent tray start)
- `dist\UniversalClipboard-v0.10.0-win64-portable.zip` (executable and guides), `SHA256SUMS.txt`, and `windows-build-sbom.json`

---

## Quick Start for Developers (Windows PowerShell)

### 1. Create / Activate Virtual Environment & Install Dependencies
```powershell
cd C:\Users\dshir\.gemini\antigravity\scratch\universal-clipboard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PYTHONPATH = "$PWD\src"
```
*(The repository's `.venv` already has dependencies installed and `src/` wired via `.venv\Lib\site-packages\universal_clipboard.pth`.)*

### 2. Run the Automated Test Suite
```powershell
.\.venv\Scripts\pytest.exe tests -v -s -rs
```
Expected result in a standard Windows desktop session: **`81 passed`** (all v0.1–v0.7 regression suites + 6 new V0.8 binary AEAD, file-batch, 10k history, 16-node mesh, soak & tray efficiency tests). *(Inside restricted sandboxes, Win32 clipboard write tests skip cleanly with `winerror=5`.)*

### 3. Run the Self-Contained Dual-Instance Loopback Demo
```powershell
.\.venv\Scripts\python.exe -m uclip demo-sync
```
Runs two isolated virtual-clipboard instances over localhost TLS 1.3 with synthetic Unicode text (`café ✓ 🎯`) without touching your real Windows clipboard.

### 4. Run Two Interactive GUI Windows Side-by-Side on One Windows PC
Terminal 1 (attached to your **real Windows OS clipboard**):
```powershell
.\.venv\Scripts\python.exe -m uclip gui --name WinHost --backend windows
```
Terminal 2 (isolated **Virtual Peer** simulator window in Dark theme so both apps don't fight over one OS clipboard):
```powershell
.\.venv\Scripts\python.exe -m uclip gui --name SimPeer --backend virtual --theme dark
```
1. On **WinHost**, click **+ Add Device** -> **This device will share a PIN** (generates a 6-digit PIN).
2. On **SimPeer**, click **+ Add Device** -> **Connect to a device showing a PIN** -> select **WinHost** in *Nearby Devices Found* (or expand *Advanced: Enter IP Address & Port Manually* for `127.0.0.1` + WinHost's TLS port), enter the 6-digit PIN, and click **Pair Devices** -> **Done**.
3. Open **⚙ Settings** on either window to customize automatic sync, Send/Receive, Auto-Apply vs. Clipboard Inbox hold, sensitive-content protection, Light/Dark theme, or per-device permissions/removal.
4. Press `Ctrl+C` in Notepad on Windows -> **SimPeer** receives it! To inject synthetic copies or inspect Lamport clocks, OS sequence numbers, RTT latency, and redacted logs, click **>_ Dev** to open **Developer Mode**.

*(Across two separate Windows PCs on the same Wi-Fi, run `--backend windows` on both!)*

### 5. UI Screenshots (v0.5.0 – v0.7.0)

| Clipboard History (Light, v0.7.0) | Clipboard History (Dark, v0.7.0) | Quick Picker `Ctrl+Alt+V` (Dark, v0.7.0) | Settings: History & Retention (v0.7.0) |
| :---: | :---: | :---: | :---: |
| [![History Light v0.7](docs/screenshots/14_v070_history_light.png)](docs/screenshots/14_v070_history_light.png) | [![History Dark v0.7](docs/screenshots/15_v070_history_dark.png)](docs/screenshots/15_v070_history_dark.png) | [![Quick History v0.7](docs/screenshots/16_v070_quick_history_dark.png)](docs/screenshots/16_v070_quick_history_dark.png) | [![Settings History v0.7](docs/screenshots/17_v070_settings_history_light.png)](docs/screenshots/17_v070_settings_history_light.png) |

| Multi-Device Fleet (Light, v0.6.0) | Fleet Overview (Dark, v0.6.0) | Mesh Developer Console (Dark, v0.6.0) |
| :---: | :---: | :---: |
| [![Devices Fleet v0.6](docs/screenshots/11_v060_devices_fleet_light.png)](docs/screenshots/11_v060_devices_fleet_light.png) | [![Overview Fleet v0.6](docs/screenshots/12_v060_overview_fleet_dark.png)](docs/screenshots/12_v060_overview_fleet_dark.png) | [![Developer Mesh v0.6](docs/screenshots/13_v060_developer_mesh_dark.png)](docs/screenshots/13_v060_developer_mesh_dark.png) |

| Overview (Light) | Overview (Dark) | Devices (Light) | Activity & Inbox (Light) | Transfers Queue (Dark) | Settings (Light) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| [![Overview Light](docs/screenshots/01_main_light.png)](docs/screenshots/01_main_light.png) | [![Overview Dark](docs/screenshots/02_main_dark.png)](docs/screenshots/02_main_dark.png) | [![Devices Light](docs/screenshots/03_devices_light.png)](docs/screenshots/03_devices_light.png) | [![Activity Light](docs/screenshots/04_activity_light.png)](docs/screenshots/04_activity_light.png) | [![Transfers Dark](docs/screenshots/05_transfers_dark.png)](docs/screenshots/05_transfers_dark.png) | [![Settings Light](docs/screenshots/06_settings_light.png)](docs/screenshots/06_settings_light.png) |

| Guided Pairing (Dark) | Developer Console (Dark) | Network Diagnostics (Light) | Compact 780x540 (Light) |
| :---: | :---: | :---: | :---: |
| [![Pairing Wizard](docs/screenshots/07_pairing_dark.png)](docs/screenshots/07_pairing_dark.png) | [![Developer Console](docs/screenshots/08_developer_dark.png)](docs/screenshots/08_developer_dark.png) | [![Network Diagnostics](docs/screenshots/09_network_light.png)](docs/screenshots/09_network_light.png) | [![Compact](docs/screenshots/10_compact_780x540_light.png)](docs/screenshots/10_compact_780x540_light.png) |

### 6. Headless CLI Daemon Mode
```powershell
.\.venv\Scripts\python.exe -m uclip daemon --name NodeA --backend virtual --pair-pin 123456
```
Type `help` in the daemon console for commands (`pair`, `peers`, `inbox`, `apply`, `copy`, `pause`, `resume`, `revoke`, `status`, `quit`).

---

## Project Layout & Documentation Index

- **Source Code (`src/uclip/`)**:
  - `config.py`, `logging_setup.py`, `__main__.py`
  - `storage/` — `secret_store.py` (Win32 DPAPI), `trust_store.py`, `settings_store.py`
  - `crypto/` — `identity.py`, `pairing.py`, `e2ee.py`
  - `clipboard/` — `base.py`, `windows_win32.py`, `win_files.py`, `image_codec.py`, `rich_text.py`, `virtual.py`, `linux_adapter.py`, `macos_adapter.py`, `factory.py`
  - `history/` — `models.py`, `crypto_vault.py` (ChaCha20-Poly1305 + DPAPI key + HMAC search), `thumbnails.py`, `store.py` (SQLite WAL + CAS blobs), `manager.py` (non-blocking worker, exclusions, opt-in incremental sync)
  - `files/` — `models.py`, `security.py`, `staging.py`, `manager.py` (dedicated streaming file/folder transfer subsystem)
  - `sync/` — `models.py`, `policy.py`, `loop_guard.py`, `engine.py`
  - `discovery/` — `mdns.py`, `network_info.py`
  - `network/` — `framing.py`, `state_machine.py`, `transport.py`
  - `ui/` — `tokens.py`, `icons.py`, `components.py`, `viewmodels.py`, `main_window.py`, `views/{dashboard,devices,activity,history,transfers,settings}_view.py`, `dialogs/{pairing,developer,network_help,quick_history}_dialog.py`
  - `app/` — `controller.py`, `cli.py`, `gui.py` (PySide6 entry wrapper), `hotkey.py`, `single_instance.py`, `power_monitor.py`, `tray_icon.py`, `startup.py`
- **Windows Packaging (`packaging/`)**:
  - `make_icon.py`, `win_entry.py`, `universal_clipboard.spec`, `file_version_info.txt`, `build_windows.ps1`, `assets/uclip.ico`
- **Automated Tests (`tests/`)**:
  - `test_crypto_and_storage.py`, `test_sync_engine.py`, `test_network_and_e2e.py`, `test_multiprocess_ipc.py`, `test_gui_v011.py`, `test_v02_networking_and_packaging.py`, `test_security_audit_v021.py`, `test_reliability_v022.py`, `test_background_tray_v023.py`, `test_multiformat_v030.py`, `test_physical_regressions_v031.py`, `test_file_transfers_v040.py`, `test_ui_v050.py`, `test_multidevice_v060.py`, `test_history_v070.py`, `test_performance_v080.py`
- **Deliverable Documentation (`docs/`)**:
  - [PERFORMANCE_ENGINEERING.md](docs/PERFORMANCE_ENGINEERING.md) — Before/After V0.8 benchmarks (`64 MiB` at `89.03 MB/s`, `100k` history, `20`-node mesh, packaged EXE startup/RAM) & 72h soak procedure
  - [CLIPBOARD_HISTORY_USER_GUIDE.md](docs/CLIPBOARD_HISTORY_USER_GUIDE.md) — Search, pinning, snippets, collections, exclusions, encrypted vault, `Ctrl+Alt+V` picker & opt-in sync guide
  - [DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md) — Frontend framework evaluation, Design System tokens, component library, ViewModels & keyboard shortcuts
  - [FILE_TRANSFER_ARCHITECTURE.md](docs/FILE_TRANSFER_ARCHITECTURE.md) — `CF_HDROP` + `Preferred DropEffect` design, bounded streaming, AEAD priority scheduler, staging & threat mitigations
  - [CLIPBOARD_FORMATS_AND_COMPATIBILITY.md](docs/CLIPBOARD_FORMATS_AND_COMPATIBILITY.md) — Supported formats, PNG<->DIB & CF_HTML internals, delayed rendering notes & app compatibility matrix
  - [RELIABILITY_ENGINEERING.md](docs/RELIABILITY_ENGINEERING.md) — Educational guide & Mermaid diagrams for single-instance mutexes, Win32 power/lock hooks, 12-state lifecycle, jittered backoff & 3-node loop freedom
  - [MASTER_FEATURE_BACKLOG.md](docs/MASTER_FEATURE_BACKLOG.md) — Persistent catalog across all long-term desktop, rich-content, security & cross-platform areas
  - [SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) — Complete educational security guide + Mermaid diagrams for trust, pairing, TLS 1.3 + AEAD & revocation
  - [SECURITY_AUDIT_V021.md](docs/SECURITY_AUDIT_V021.md) — Severity-rated findings, dependency OSV audit, SmartScreen investigation & V0.2 vs. V0.2.1 metrics
  - [WINDOWS_INSTALLATION_GUIDE.md](docs/WINDOWS_INSTALLATION_GUIDE.md) — Non-technical installation, first-run firewall, upgrade & removal
  - [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](docs/PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md) — Two-PC pairing walkthrough, troubleshooting & printable physical test checklist
  - [DEPENDENCIES_AND_TECH.md](docs/DEPENDENCIES_AND_TECH.md) — Runtime, libraries, licenses, OS APIs, and protocols
  - [ARCHITECTURE.md](docs/ARCHITECTURE.md) — System & Three-Gate Mermaid architecture diagrams + concurrency model
  - [SEQUENCE_DIAGRAMS.md](docs/SEQUENCE_DIAGRAMS.md) — Copy-to-paste, pairing, conflict, and reconnect sequences
  - [ADR.md](docs/ADR.md) — Architecture Decision Record across all 13 design dimensions
  - [THREAT_MODEL.md](docs/THREAT_MODEL.md) — Preliminary security threat model & remaining gaps
  - [PLATFORM_COMPATIBILITY.md](docs/PLATFORM_COMPATIBILITY.md) — Six-platform capability & mobile constraint analysis
  - [TESTING_AND_VALIDATION_REPORT.md](docs/TESTING_AND_VALIDATION_REPORT.md) — Verified test cases, latency & resource metrics
  - [CODEBASE_WALKTHROUGH.md](docs/CODEBASE_WALKTHROUGH.md) — Beginner-to-technical educational guide
  - [EXERCISES.md](docs/EXERCISES.md) — Guided hands-on experiments
  - [LIMITATIONS_AND_OPEN_PROBLEMS.md](docs/LIMITATIONS_AND_OPEN_PROBLEMS.md) — Honest scope boundaries & open engineering issues
  - [RESEARCH_TRACEABILITY.md](docs/RESEARCH_TRACEABILITY.md) — Traceability matrix to the foundational Google Doc
  - [ROADMAP.md](docs/ROADMAP.md) — Staged future roadmap & engineering vs. innovation split
