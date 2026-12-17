# V0.15 Universal Interoperability Matrix & Status

**Branch:** `v0.15-universal-interoperability`  
**Milestone:** V0.15 — Host-Independent Universal Interoperability  

## 1. Platform Status Matrix

| Platform | Target Level | Implemented | Compiled | Protocol-Tested | Runtime-Tested | Physically Verified | Notes / Restrictions |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Windows** (Python / Win32 / Qt) | Level 4 | Yes | Yes (`.exe` v0.10) | Yes | Yes (Win32 + Virtual) | Yes (v0.2–v0.10) | Unicode text, `CF_HTML`, RTF, PNG/`CF_DIBV5`, `CF_HDROP` files/folders (`256 KiB` AEAD streaming). |
| **Linux** (Python / X11 / Wayland) | Level 4 (X11, KDE/Sway/Hyprland) / Level 1 (GNOME Mutter) | Yes (`v0.18`) | N/A (Python) | Yes | Mocked / Virtual (`test_linux_v013.py`, `test_rich_content_v018.py`) | **Pending** | Unicode text, sanitized `text/html`, validated `image/png` (`xclip` / `wl-paste`/`wl-copy`); live X11/Wayland execution pending WSL/Linux display. |
| **ChromeOS** (MV3 Extension + WS Bridge) | Level 4 (Browser/OS-bridge scope) | Yes | N/A (JS MV3) | Yes (KAT + WS bridge) | Yes (Desktop Chromium `msedge.exe` CDP E2E) | **Pending** | Physical Chromebook testing pending. Extension clipboard access is subject to ChromeOS/Android/Crostini app-boundary limits and lacks OS sensitive-content markers. |
| **macOS** (`ClipboardCore` + `UniversalClipboardMac`) | Level 4 (`NSPasteboard` + `SMAppService`) | Yes | **Pending** (blocked by GH Actions billing / no Mac) | Shared `v1-text-vectors.json` only | **Pending** | **Pending** | Peer-symmetric `PeerServer` + `PeerClient` implemented in Swift; compilation & runtime validation pending Mac/CI access. |
| **iOS / iPadOS** (SwiftUI + `ControlWidget` + Shortcuts) | Level 2 (Control Center / Shortcuts fallback) | Yes | Prior unsigned build passed (`v0.11E`); final Swift test rerun blocked by CI billing | `v0.11` Swift tests + Windows interop | **Pending** (Simulator) | **Pending** (Physical iPhone) | Background continuous clipboard sync restricted by iOS; Control Center & Shortcuts fallback + `clipboard_pull_v1` implemented. |
| **Android** (Kotlin Companion + FGS + Tiles + Optional IME) | Level 4 Receive / Level 2–4 Send | Yes (`v0.16.1`) | Yes (`app-debug.apk`, Gradle 9.3.1, JDK 17) | Yes (`WireTest` live Python interop + `PullProtocolTest`) | Emulator Android 15 API 35 (5/5 `ClipboardInstrumentedTest` incl. `connectedDevice` FGS + background write) | **Pending** | `connectedDevice` FGS, background metadata-unavailable safety, Quick Settings tiles, `clipboard_pull_v1`, and fail-closed optional IME verified on Android 15 emulator. |

---

## 2. Cross-Platform Pairwise Interoperability

| Pair | Transport | Status |
| :--- | :--- | :--- |
| **Windows ↔ Windows** | TLS 1.3 TCP (`47831`) | Runtime-tested + Physically verified (`v0.2–v0.10`). |
| **Windows ↔ Windows (Remote / Blind Relay)** | Direct Remote / `RelayServer` (`TLS 1.3` + `SessionCipher`) | **Runtime-tested** (`test_remote_connectivity_v017.py`: direct-first fallback, bidirectional E2EE over relay, zero plaintext at relay, revocation). |
| **Windows ↔ Linux** | TLS 1.3 TCP (`47831`) | Runtime-tested with virtual clipboard (`test_universal_interop_v015.py`); live X11/Wayland pending. |
| **Linux ↔ Linux** | TLS 1.3 TCP (`47831`) | Runtime-tested with virtual clipboard (`test_universal_interop_v015.py`); live X11/Wayland pending. |
| **Windows ↔ ChromeOS** | WebSocket + AEAD (`ws_server.py`) | **Runtime-tested with actual unpacked MV3 extension in headless Chromium (`msedge.exe` CDP)** + Python bridge tests. Physical Chromebook pending. |
| **Linux ↔ ChromeOS** | WebSocket + AEAD (`ws_server.py`) | **Runtime-tested without Windows** (`test_linux_host_and_chromeos_interoperability_without_windows`). Live Linux clipboard pending. |
| **Windows ↔ Android** | TLS 1.3 TCP (`47831`) | Protocol-tested + Android 15 emulator tested (`v0.10`); physical Android pending. |
| **Windows ↔ iOS / iPadOS** | TLS 1.3 TCP (`47831`) | Protocol-tested (`v0.11`); final Swift CI rerun, simulator, and physical iPhone pending. |
| **Windows ↔ macOS** | TLS 1.3 TCP (`47831`) | Implemented (`v0.12`); macOS compile/runtime pending Mac/CI. |
| **macOS ↔ Linux / Android / iOS** | TLS 1.3 TCP (`47831`) | Implemented (`PeerServer`/`PeerClient` in Swift); macOS compile/runtime pending Mac/CI. |

---

## 3. V0.15 Key Changes

1. **Deferred ChromeOS Pairing Trust (`pair_commit` / `pair_abort`)**:
   - Fixed [`ws_server.py`](../src/uclip/network/ws_server.py) so peer trust is **not** persisted when `pair_confirm` is sent; the server waits for explicit `pair_commit` (after the user confirms the mutual SAS codes in the extension popup) before persisting to `TrustedPeerStore` and returning `pair_committed`.
   - Updated [`service_worker.js`](../chromeos/extension/service_worker.js), [`popup.html`](../chromeos/extension/popup.html), and [`popup.js`](../chromeos/extension/popup.js) to keep the pairing socket open across SAS confirmation and emit `pair_commit` or `pair_abort`.
2. **Host-Independent & Multi-Platform Mesh Verification**:
   - Verified Linux ↔ ChromeOS pairing and bidirectional sync with **no Windows node present**, plus 3-node multi-platform non-forwarding mesh convergence (`tests/test_universal_interop_v015.py`).
3. **Real Chromium MV3 Extension E2E Test**:
   - Verified actual unpacked extension loading, `pair_start` → SAS → `pair_commit`, and clipboard transfer to the host via CDP in headless Chromium (`msedge.exe`).

---

## 4. Preserved Outstanding Validation Backlog

- **V0.11E:** Final Swift interoperability CI rerun (blocked by GitHub Actions billing), iOS simulator & physical iPhone validation.
- **V0.12 / V0.12.1:** macOS compilation, runtime validation, and Apple Continuity bridge experiment (no Mac / CI billing limit).
- **V0.13.1:** Live Linux X11 and Wayland (`wl-paste --watch`, KDE/Sway/Hyprland/GNOME) execution (no local Linux environment).
- **V0.14.1:** Physical Chromebook validation across ChromeOS/Android/Crostini boundaries.
- **V0.19 (Reliability & Perf):** Direct 20-item & relayed 10-item latency benchmarks, zero-leak shutdown (`loop_exceptions == 0`), and 5-node rapid burst convergence verified (`test_reliability_perf_v019.py`). Audit-ready for V0.20; physical/WSL/Apple validations remain open below.
- **V0.13.1 (Linux):** Live X11/Wayland execution in WSL 2 / Ubuntu (requires user Admin UAC approval for `wsl --install -d Ubuntu`).

---

## 5. Consolidated Pending Platform Validation Commands

- **Android (when JDK 17 + Android SDK/Emulator available):**
  ```powershell
  cd android
  .\gradlew.bat testDebugUnitTest assembleDebug
  .\gradlew.bat connectedDebugAndroidTest
  ```
- **macOS & iOS Swift (when Mac or GitHub Actions macOS runner available):**
  ```bash
  swift test --package-path apple/ClipboardCore
  xcodebuild test -project apple/UniversalClipboard.xcodeproj -scheme UniversalClipboardMac -destination "platform=macOS"
  ```
- **Linux X11 / Wayland (when WSL/Linux desktop display available):**
  ```bash
  PYTHONPATH=src pytest tests/test_linux_v013.py -v
  ```
