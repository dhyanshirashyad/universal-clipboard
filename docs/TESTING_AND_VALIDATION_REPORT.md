# Testing and Validation Report (Versions 0.1.0 – 0.2.1)

This report records actual test executions observed on **Windows 11 (`win32`, Python `3.13.17`, OpenSSL `3.5.9`)** after the final code edit. Every test used **synthetic clipboard strings only** (no personal clipboard contents or credentials were accessed or transmitted).

---

## 1. Test Environment & Verification Scope Distinction

| Verification Layer | What Was Executed Here | What Remains Unverified / Simulated |
| :--- | :--- | :--- |
| **Native Windows OS Integration** | Live Win32 `HWND_MESSAGE`, `AddClipboardFormatListener`, `WM_CLIPBOARDUPDATE`, `GetClipboardSequenceNumber`, `CF_UNICODETEXT`, Win11 privacy formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard`), and Windows DPAPI `CryptProtectData` on real Windows 11 host (`BypassSandbox: true`). | Multi-PC physical Wi-Fi testing across two separate Windows machines; Windows Cloud Clipboard / Phone Link simultaneous interference. |
| **Independent Process & Loopback Network** | Two separate Python OS processes (`uclip daemon`) and two async controllers over real TLS 1.3 TCP sockets (`127.0.0.1`), plus live `AsyncZeroconf` mDNS discovery on host NIC (`10.2.201.133`). | Physical cross-router Wi-Fi, AP client isolation, and multi-subnet packet loss. |
| **Simulated / Virtual Peer Clipboard** | `VirtualClipboardAdapter` used for deterministic fault injection (`BUSY_LOCKED`), multi-node dual-process testing on one PC, and unit tests. | Physical macOS (`NSPasteboard`), Linux (`X11` / `Wayland`), Android, iOS, and iPadOS devices (`UNTESTED`). |

---

## 2. Suite Summary (Observed After Final v0.2.1 Edit)

- **Host Windows Session (`.\.venv\Scripts\pytest.exe tests -v -s -rs`)**: Executed across all **27** automated test items (`tests/test_crypto_and_storage.py`, `test_sync_engine.py`, `test_network_and_e2e.py`, `test_multiprocess_ipc.py`, `test_gui_v011.py`, `test_v02_networking_and_packaging.py`, and `test_security_audit_v021.py`): **`27 passed in 17.85s`** (`0 failed`, `0 skipped`).
  - Observed benchmark metric during run: **`[METRIC] Loopback TLS1.3+E2EE 20-item latency: p50=31.15ms p95=32.12ms`**.
- **V0.2.1 Resource & Dependency Audit (`audit_and_baseline.py`)**:
  - Live OSV.dev vulnerability query across all **19** installed Python packages: **`0` known advisories**.
  - Static AST + literal secret scan (`src/uclip`, `packaging`): **`0` findings**.
  - Two-node probe: startup **`100.22 ms`**, pairing **`29.51 ms`**, idle RAM **`51.92 MiB RSS` (`30.57 MiB Private`, `+0.43 MiB` net above runtime base)**, idle CPU **`0.00 ms`**.
- **Two Physical Windows PC Cross-Machine Execution**: **NOT EXECUTED HERE** (user confirmed prior V0.2 two-laptop sync worked; V0.2.1 physical re-validation awaits user execution via [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md)).
- **Previous Checkpoints**: v0.2.0 (`22 passed`), v0.1.1 (`18 passed in 12.92s`), v0.1.0 (`17 passed in 5.22s`).
- **Visual Screenshot Verification**: All 6 UI windows (`01_main_light.png`–`06_network_help.png` in `docs/screenshots/`) visually verified cleanly.

---

## 3. Detailed Test Cases (Section 10 Coverage)

### TC-01: Basic Clipboard Synchronization (Win32 <-> Virtual & Virtual <-> Virtual)
- **Objective**: Verify automatic detection of copied text, encrypted transmission, and clipboard update on receiving instance.
- **Procedure**: Run `test_windows_win32_clipboard_adapter_live` (`WindowsClipboardAdapter` paired over TLS 1.3 with `VirtualClipboardAdapter`) and `uclip demo-sync`.
- **Expected Result**: Writing synthetic text to Win32 triggers `WM_CLIPBOARDUPDATE`, syncs over TLS 1.3 + ChaCha20-Poly1305, and updates `VirtualClipboardAdapter` identically.
- **Actual Result**: Passed (`17 passed` run). `VirtualClipboardAdapter` matched `Win32_Live_To_SimPeer café 🎯` and `SimPeer` reply updated the real Windows clipboard to `SimPeer_To_Win32_Live ✓`.
- **Status**: **PASS** (Win32 <-> Virtual on single Windows host; cross-machine physical sync **UNTESTED**).
- **Identified Problems**: Initial prototype called `OpenClipboard(None)`, causing `SetClipboardData` to fail with `winerror=5`. Fixed by passing a non-NULL owner `HWND`.
- **Potential Improvements**: Add multi-machine test harness running on two separate LAN laptops.

### TC-02: Bidirectional Communication Across Two Independent OS Processes
- **Objective**: Verify two independent OS processes (`Popen`) pair over TLS 1.3 and synchronize both directions.
- **Procedure**: Run `test_two_independent_os_processes_bidirectional_sync` launching `ProcA` and `ProcB` via `python -u -m uclip daemon`, pair with PIN `741852`, and issue `copy` commands both ways.
- **Expected Result**: Both processes log `outcome=applied_to_os` and report `tx=1 rx=1` in `status`.
- **Actual Result**: Passed after two real bug fixes: (1) Windows child process `sys.stdin` defaulted to `cp1252` on piped UTF-8 (`café`/`✓`) — fixed via `stream.reconfigure(encoding="utf-8")` in `cli.py`; (2) `ProcB` finished `connect_sync_peer` milliseconds before `ProcA` registered the session — test now waits for `Authenticated E2EE sync session active` on `ProcA`.
- **Status**: **PASS**
- **Identified Problems**: Events copied *during* the tiny pre-session window or while disconnected are not queued offline in v0.1.
- **Potential Improvements**: Add a bounded persistent/in-memory outbox queue for transient disconnects.

### TC-03: Duplicate Clipboard Events & Idempotent Retries
- **Objective**: Verify duplicate rapid local copies are debounced and retried remote deliveries with the same `event_id` do not rewrite the OS clipboard.
- **Procedure**: Run `test_idempotent_retry_deduplication_and_duplicate_debounce`.
- **Expected Result**: Two rapid identical local copies emit 1 event (`suppressed_duplicates == 1`); delivering the same `ClipboardEvent` twice returns `ALREADY_PROCESSED` on retry without advancing clipboard sequence number.
- **Actual Result**: Passed (`suppressed_duplicates == 1`, `seq_after_r1` unchanged on `r2`, `r2.outcome == ALREADY_PROCESSED`).
- **Status**: **PASS**
- **Identified Problems**: Deduplication LRU lives in RAM only (cleared on full restart).
- **Potential Improvements**: Persist recent event IDs in SQLite in v0.2.

### TC-04: Infinite Synchronization Loop Prevention
- **Objective**: Ensure writing a received clip to the OS clipboard does not re-broadcast an echo, while immediately allowing subsequent distinct local copies.
- **Procedure**: Run `test_loop_prevention_and_rapid_distinct_local_copy` and `test_windows_win32_clipboard_adapter_live`.
- **Expected Result**: Applying remote text increments `suppressed_echoes >= 1`, emits `0` outbound echoes, and writing a distinct string 1 ms later emits normally.
- **Actual Result**: Passed (`suppressed_echoes == 1`, `emitted == 1`). On live Win32, initially observed `GetClipboardSequenceNumber()` returning `1195` before `CloseClipboard()` while `WM_CLIPBOARDUPDATE` observed `1198`; reading `seq_after` *after* `CloseClipboard()` yielded exact match (`1203 == 1203`), plus `LoopGuard` keeps a 1.0s `+0..+4` hash tolerance.
- **Status**: **PASS**
- **Identified Problems**: None remaining for single-writer Win32 + `uclip`; concurrent third-party cloud clipboards remain unverified.
- **Potential Improvements**: Add integration testing alongside active Windows `Win+V` / Cloud Clipboard toggle.

### TC-05: Rapid Successive & Simultaneous Clipboard Updates
- **Objective**: Verify 10 rapid sequential updates converge cleanly and concurrent bidirectional copies protect fresh local copies without looping or crashing.
- **Procedure**: Run `test_e2e_bidirectional_unicode_rapid_and_simultaneous` and `test_fresh_local_copy_conflict_protection_and_manual_inbox_apply`.
- **Expected Result**: Rapid `rapid-item-1..10` arrives with final item `rapid-item-10`; concurrent `L=1` remote event arriving within 3s of a local `L=1` copy is held in Inbox (`HELD_IN_INBOX`, `applied_to_os=False`), preserving local clipboard until manually applied.
- **Actual Result**: Passed. Both `apply_inbox_item` and simultaneous bidirectional runs completed cleanly with `suppressed_echoes >= 1`.
- **Status**: **PASS**
- **Identified Problems**: Simultaneous copy intentionally leaves nodes diverged until user clicks Apply or performs a newer copy (safety-first trade-off).
- **Potential Improvements**: Add toast notification when an item is held in Inbox due to conflict guard.

### TC-06: Network Disconnections & Automatic Reconnection
- **Objective**: Verify clean disconnect detection and automatic exponential-backoff reconnection when a paired peer restarts.
- **Procedure**: Run `test_disconnect_and_automatic_reconnection` (stop Node B, verify disconnect, restart Node B on same port with persisted DPAPI identity/trust store).
- **Expected Result**: Node A detects loss, reconnects automatically, and resumes syncing `reconnected-sync-ok`.
- **Actual Result**: Passed. (Also uncovered and fixed a subtle shutdown edge case in `trust_store.update_endpoint` performing unnecessary DPAPI re-writes when `(host, port)` hadn't changed.)
- **Status**: **PASS**
- **Identified Problems**: If the restarted peer binds a brand new ephemeral port without mDNS active, the other peer needs mDNS or manual re-connect to learn the new port.
- **Potential Improvements**: Default stable listen port (`47831`) in desktop installations + mDNS updates.

### TC-07: Unauthorized Connection Attempts, Revocation & Malformed Messages
- **Objective**: Verify unpaired peers, revoked peers, and malformed/oversized frames are rejected safely without harming healthy sessions.
- **Procedure**: Run `test_unauthorized_peer_revocation_and_malformed_frames` sending zero-length frame, `99,999,999`-byte frame prefix, invalid UTF-8 JSON, JSON missing `type`, unpaired Node C `connect_sync_peer`, and post-revocation sync from Node B.
- **Expected Result**: All rejected cleanly with logged warnings; Node A<->B sync stays healthy before revocation and blocks Node B immediately upon `revoke_peer`.
- **Actual Result**: Passed (`Zero-length frame is not permitted`, `Incoming frame length 99999999 exceeds limit 2097152`, `Malformed UTF-8 JSON payload`, `Rejected unpaired peer`, and post-revocation clip blocked).
- **Status**: **PASS**

### TC-08: Encryption, DPAPI, AEAD Tampering, Replay & PIN Lockout
- **Objective**: Verify DPAPI tamper detection, Ed25519 signing, ChaCha20-Poly1305 AAD/ciphertext integrity, monotonic replay protection, and 3-attempt pairing lockout.
- **Procedure**: Run `tests/test_crypto_and_storage.py` (5 test functions).
- **Expected Result**: Flipping a byte in `.dpapi` raises `SecretStoreError`; replaying `msg_counter=1` raises `ReplayError`; tampering unencrypted `lamport_clock` AAD raises `CipherError`; 3 bad PINs clear the challenge.
- **Actual Result**: All 5 tests passed.
- **Status**: **PASS**

### TC-09: Unicode, Multiline Text & Privacy Markers / Log Redaction
- **Objective**: Verify exact preservation of NFC/NFD accents, emoji, CJK, CRLF/LF multiline strings, Windows exclusion markers, heuristic secret filtering, and redacted logs.
- **Procedure**: Run `test_policy_ttl_size_sensitive_filters_and_log_redaction`, `test_e2e_bidirectional_unicode_rapid_and_simultaneous`, and `test_windows_win32_clipboard_adapter_live`.
- **Expected Result**: `cafe\u0301 ✓ 🎯\r\n日本語テスト\nLine 3` arrives byte-for-byte identical; PEM/GitHub PATs and Win32 `ExcludeClipboardContentFromMonitorProcessing` / `CanUploadToCloudClipboard=0` items are blocked; zero plaintext appears in `TraceRingBuffer`.
- **Actual Result**: Passed (`SENSITIVE_EXCLUDED` verified live on Windows 11 for both exclusion formats; zero sentinel leaks in logs).
- **Status**: **PASS**

### TC-10: Synchronization Latency Measurement
- **Objective**: Measure end-to-end synthetic copy-to-apply latency over localhost TLS 1.3 + ChaCha20-Poly1305.
- **Procedure**: Run `test_latency_measurement_synthetic_20_items` (20 sequential transfers between two controllers on `127.0.0.1`).
- **Expected Result**: Sub-100 ms loopback latency.
- **Actual Result**: Passed: **`p50 = 30.97 ms`**, **`p95 = 31.94 ms`** (across 20-item poll-wait harness; single-event wire RTT reported by `SyncReceipt` in `demo-sync` and daemon runs was **`1.0 ms – 1.73 ms`**, with local OS apply **`0.03 ms – 0.40 ms`**).
- **Status**: **PASS** (Loopback verified; real Wi-Fi LAN & congested-network latency **UNTESTED**).

### TC-11: Resource Consumption Measurement
- **Objective**: Measure idle CPU, active CPU across 20 transfers, and memory working set.
- **Procedure**: Run dedicated resource probe script hosting **two** active TLS 1.3 + E2EE `ApplicationController` instances over 2s idle + 20 transfers (`GetProcessMemoryInfo` + `time.process_time` + `tracemalloc`).
- **Expected Result**: Near-zero idle CPU and modest RAM footprint.
- **Actual Result**: **`rss_idle = 46.67 MiB`**, **`priv_idle = 26.86 MiB`**, **`cpu_2s_idle = 0.00 ms`** (0% CPU), **`rss_after = 46.72 MiB`**, **`cpu_20tx = 46.88 ms`** (~2.3 ms total CPU per round-trip across both nodes), **`py_peak = 1507.6 KiB`**, **`rx_b = 20`**.
- **Status**: **PASS** (Measured on dual-controller virtual backend; Tkinter UI + long-duration Win32 session soak **UNTESTED**).

### TC-12: LAN mDNS Discovery (`AsyncZeroconf`)
- **Objective**: Verify two nodes advertise and discover `_uclip._tcp.local.` on the host network.
- **Procedure**: Run `MdnsDiscoveryService` probe on two nodes (`NodeA`, `NodeB`).
- **Expected Result**: Both nodes resolve each other's `device_id`, host IP, and port.
- **Actual Result**: **Blocked in sandbox** (`d1_saw=[]` due to sandbox multicast filter); **Passed on host Windows NIC** (`host='10.2.201.133'`, ports `49101`/`49102` mutually discovered in <2s).
- **Status**: **PASS (Host) / Blocked (Sandbox)**

### TC-13: Secondary & Mobile Platforms (Linux, macOS, Android, iOS, iPadOS)
- **Objective**: Cross-device real-OS testing on non-Windows hardware.
- **Actual Result**: Not executed; only `LinuxClipboardAdapter` and `MacOSClipboardAdapter` unit capability flags (`verified_in_current_env == False`) were checked.
- **Status**: **UNTESTED** (No physical Linux/macOS/Android/iOS/iPadOS hardware available).

### TC-14: v0.1.1 Simplified Frontend Dual-Instance Flows (`tests/test_gui_v011.py`)
- **Objective**: Verify simplified Light/Dark UI, accurate offline vs. E2EE security status banner, Pause/Resume control, Guided Pairing Wizard (`Choose Role` -> `Discover/Manual` -> `Enter PIN` -> `Confirmed`), two-instance sync & Clipboard Inbox approval/dismissal, Settings privacy toggle & per-peer Send/Receive/Remove, and Developer Mode telemetry/simulator/log preservation.
- **Procedure**: Run `pytest tests/test_gui_v011.py` spawning `UniversalClipboardGUI` (`WinUI` vs. `SimUI` virtual controllers) connected over TLS 1.3 + ChaCha20-Poly1305.
- **Expected Result**: All UI views, state transitions, theme switches, manual Inbox approval/dismissal, guided wizard pairing, peer revocation, and telemetry/log panels function without blocking the main loop or emitting Tk cleanup warnings.
- **Actual Result**: Passed with zero warnings (`PytestUnraisableExceptionWarning` resolved by setting `master=self.win` on child dialog `tk.BooleanVar`/`tk.StringVar` instances). Verified visually via `docs/screenshots/01_main_light.png`–`06_network_help.png`.
- **Status**: **PASS** (Dual virtual controllers in-process; cross-PC multi-monitor DPI drag remains **UNTESTED**).

### TC-15: v0.2.0 Lamport Alignment, LAN Ranking, Settings Persistence & Standalone EXE (`tests/test_v02_networking_and_packaging.py`)
- **Objective**: Verify `stale_relative_to_newer_clipboard` fix across pre-pairing local copies and peer restarts, `ifaddr` APIPA/virtual/VPN filtering and same-subnet matching, `settings.json` non-secret persistence, and standalone PyInstaller EXE launch/isolation.
- **Procedure**: Run `pytest tests/test_v02_networking_and_packaging.py` plus isolated execution of `dist/UniversalClipboard.exe` from a temporary directory with `PYTHONPATH` unset and isolated `%LOCALAPPDATA%`.
- **Expected Result**: Pre-pairing copies (`L=4..6`) and restarts do not trigger `stale_relative_to_newer_clipboard`; `169.254.*` & `WSL`/`Tailscale` IPs rank below same-subnet Wi-Fi IPs; `settings.json` persists toggles without secrets; `UniversalClipboard.exe` binds TLS 1.3 `:47831` cleanly, rejects unpaired peers, and generates independent DPAPI keys per profile.
- **Actual Result**: Automated tests and isolated EXE launch checks passed cleanly. Actual two-PC cross-machine transfer remains **PENDING USER VALIDATION** on a second physical Windows machine per the checklist in [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md).
- **Status**: **PASS (Single-Host + Packaged EXE) / PENDING (Two Physical PCs)**

### TC-16: v0.2.1 Adversarial Security Audit Suite (`tests/test_security_audit_v021.py`)
- **Objective**: Verify TLS 1.2 downgrade rejection, 16 KiB pre-auth frame cap, inactive/impersonated/concurrent pairing rejection, Responder+Initiator matching SAS, sliding-window IP rate-limiting after repeated auth failures, fail-closed identity & DPAPI trust store checks against silent replacement/corruption, temporary `Disconnect` vs. permanent `Remove` (with Inbox purge), and zero plaintext log leakage.
- **Procedure**: Execute `pytest tests/test_security_audit_v021.py` (`5` tests) inside full 27-test suite.
- **Expected Result**: Every adversarial attack/fuzz fails closed safely while legitimate pairing, reconnection, and revocation workflows pass cleanly.
- **Actual Result**: All 5 adversarial tests passed (`27 passed in 17.85s` full suite); also uncovered and resolved an event-loop reentrancy edge case on synchronous controller revocation (`on_peer_revoked` wired to `SyncEngine.purge_peer_state`).
- **Status**: **PASS**
