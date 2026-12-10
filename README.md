# Universal Clipboard — Preliminary Prototype (v0.1.1)

An educational, security-first, modular prototype for cross-platform local-network plain-text clipboard synchronization, grounded directly in the project's foundational research (*Clipboard Project — Foundational Research and Technical Education*, Dec 8, 2026).

> **Verified Platform Scope (v0.1.1)**: Native clipboard monitoring, Windows DPAPI key protection, TLS 1.3 + ChaCha20-Poly1305 sync, mDNS discovery, multi-process IPC, and the simplified Light/Dark Tkinter frontend are **tested and verified on Windows 11 (`x86_64`)**. Secondary prototype adapters for **Linux** and **macOS** are included as **untested skeletons**; mobile clients (**Android / iOS / iPadOS**) are documented in the compatibility matrix and roadmap rather than implemented in Python.

---

## Key Capabilities (v0.1.1)

- **Simplified Light & Dark Desktop Interface (`uclip gui`)**: Minimalist main screen displaying status hero (`Pause Sync` / `Resume Sync`), accurate security indicator (End-to-End Encrypted vs. Waiting for Peer / Offline vs. Sync Paused), paired devices (`Simulated` vs. physical badge), and a clean **Clipboard Inbox** for manual approval.
- **Guided 3-Step Device Pairing (`+ Add Device`)**: Choose PIN host or joiner, pick from mDNS-discovered LAN devices (with collapsible *Advanced: Enter IP Address & Port Manually* fallback), enter the 6-digit PIN, and confirm matching 6-digit SAS.
- **Accessible Settings & Privacy Controls (`⚙ Settings`)**: Toggles for automatic sync, sending, receiving, auto-apply incoming items vs. Clipboard Inbox hold, sensitive-content protection (enabled by default, with explicit caveat that detection cannot guarantee catching every secret), Light/Dark theme, and per-device Send/Receive/Remove controls.
- **Preserved Developer Mode (`>_ Dev`)**: Dedicated 3-tab engineering window exposing Lamport logical clocks, OS clipboard sequence numbers, full device IDs, TLS SHA-256 fingerprints, host/port, `[SIMULATED]` vs. `[PHYSICAL]` markers, Tx/Rx/Echo/Dedup/RTT telemetry, synthetic copy triggers, Virtual Clipboard simulator, and redacted pipeline logs.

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

## Quick Start (Windows PowerShell)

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
Expected result in a standard Windows desktop session: **`18 passed`**. *(Inside restricted sandboxes, `test_windows_win32_clipboard_adapter_live` skips cleanly with `winerror=5`.)*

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

### 5. UI Screenshots (v0.1.1)

| Main Window (Light) | Main Window (Dark) | Guided Pairing Wizard | Settings Dialog | Developer Mode |
| :---: | :---: | :---: | :---: | :---: |
| [![Main Light](docs/screenshots/01_main_light.png)](docs/screenshots/01_main_light.png) | [![Main Dark](docs/screenshots/02_main_dark.png)](docs/screenshots/02_main_dark.png) | [![Pairing](docs/screenshots/03_pairing_wizard.png)](docs/screenshots/03_pairing_wizard.png) | [![Settings](docs/screenshots/04_settings_dialog.png)](docs/screenshots/04_settings_dialog.png) | [![Dev Mode](docs/screenshots/05_developer_mode.png)](docs/screenshots/05_developer_mode.png) |

### 6. Headless CLI Daemon Mode
```powershell
.\.venv\Scripts\python.exe -m uclip daemon --name NodeA --backend virtual --pair-pin 123456
```
Type `help` in the daemon console for commands (`pair`, `peers`, `inbox`, `apply`, `copy`, `pause`, `resume`, `revoke`, `status`, `quit`).

---

## Project Layout & Documentation Index

- **Source Code (`src/uclip/`)**:
  - `config.py`, `logging_setup.py`, `__main__.py`
  - `storage/` — `secret_store.py` (Win32 DPAPI), `trust_store.py`
  - `crypto/` — `identity.py`, `pairing.py`, `e2ee.py`
  - `clipboard/` — `base.py`, `windows_win32.py`, `virtual.py`, `linux_adapter.py`, `macos_adapter.py`, `factory.py`
  - `sync/` — `models.py`, `policy.py`, `loop_guard.py`, `engine.py`
  - `discovery/` — `mdns.py`
  - `network/` — `framing.py`, `transport.py`
  - `app/` — `controller.py`, `cli.py`, `gui.py`, `theme.py`, `pairing_dialog.py`, `settings_dialog.py`, `developer_window.py`
- **Automated Tests (`tests/`)**:
  - `test_crypto_and_storage.py`, `test_sync_engine.py`, `test_network_and_e2e.py`, `test_multiprocess_ipc.py`, `test_gui_v011.py`
- **Deliverable Documentation (`docs/`)**:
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
