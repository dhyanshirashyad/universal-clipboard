# Testing and Validation Report (Versions 0.1.0 – 0.5.0)

This report records actual test executions observed on **Windows 11 (`win32`, Python `3.13.17`, OpenSSL `3.5.9`)** after the final code edit. Every test used **synthetic clipboard strings only** (no personal clipboard contents or credentials were accessed or transmitted).

---

## 1. Test Environment & Verification Scope Distinction

| Verification Layer | What Was Executed Here | What Remains Unverified / Simulated |
| :--- | :--- | :--- |
| **Native Windows OS Integration** | Live Win32 `HWND_MESSAGE`, `AddClipboardFormatListener`, `WM_CLIPBOARDUPDATE`, `GetClipboardSequenceNumber`, multi-format atomic `CF_UNICODETEXT` + `HTML Format` + `Rich Text Format` + `PNG` + `CF_DIBV5` + `CF_HDROP` round-trips, Win11 privacy formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard`), Windows DPAPI `CryptProtectData`, PySide6 `UniversalClipboardWindow` + DWM dark/light titlebars (`dwmapi.dll`) + `QT_SCALE_FACTOR=1.5` DPI scaling on real Windows 11 host (`BypassSandbox: true`). | Multi-PC physical Wi-Fi testing across two separate Windows laptops; interactive pasting inside Microsoft Word, Excel, PowerPoint, Edge, Chrome, Paint, Snipping Tool, Google Docs, Google Sheets, VS Code, and File Explorer; Windows Cloud Clipboard simultaneous interference. |
| **Independent Process & Loopback Network** | Two separate Python OS processes (`uclip daemon`), dual GUI/headless controllers, and packaged `UniversalClipboard.exe` vs headless controller over TLS 1.3 TCP sockets (`127.0.0.1`), plus live `AsyncZeroconf` mDNS discovery. | Physical cross-router Wi-Fi, AP client isolation, and multi-subnet packet loss. |
| **Simulated / Virtual Peer Clipboard** | `VirtualClipboardAdapter` used for deterministic fault injection (`BUSY_LOCKED`), multi-node dual-process testing on one PC, ViewModel projections, and UI screenshot verification across Light/Dark/Compact views. | Physical macOS (`NSPasteboard`), Linux (`X11` / `Wayland`), Android, iOS, and iPadOS devices (`UNTESTED`). |

---

## 2. Suite Summary & Before/After Metrics (Version 0.5.0)

- **Automated V0.5.0 UI, Design System & Regression Suite (`tests/test_ui_v050.py` + all 12 prior test modules)**: Covers **63 passed tests** across crypto/storage, sync engine, E2E loopback, multi-process IPC, background tray, reliability/power states, rich-text/images, V0.3.1 physical regressions, V0.4.0 streaming file transfers, packaged `0.5.0.0` `UniversalClipboard.exe` smoke & E2E tests, WCAG 2.1 AA color contrast ratios, ViewModels, `QT_SCALE_FACTOR=1.5` subprocess geometry, keyboard focus & `accessibleName` checks.
- **Packaged Executable Comparison (Before V0.4.0 Tkinter vs. After V0.5.0 PySide6)**:
  - **V0.4.0 Baseline (`dist/UniversalClipboard.exe`, Tkinter)**: `16.95 MB` EXE, `4156.04 ms` warm startup, `70.85 MiB` WorkingSet (`74,289,152 B`), `36.73 MiB` Private (`38,518,784 B`).
  - **V0.5.0 Redesigned (`dist/UniversalClipboard.exe`, Slimmed PySide6 QtCore/Gui/Widgets/Svg)**: `50.11 MB` EXE (`49.82 MB` ZIP), `7450.64 ms` cold first-run / `3675.72 ms` warm startup to HWND+Tray ready, `108.14 MiB` WorkingSet (`113,389,568 B`), `56.60 MiB` Private (`59,346,944 B`), `1.22 s` CPU at launch, zero bundled credentials/secrets.
- **Previous Checkpoints**: v0.4.0 (`58 passed`, `+3.77 MiB` RAM delta on `256 MiB` loopback file stream, `~135.6 ms` text preemption mid-stream), v0.3.1 (`48 passed`), v0.3.0 (`43 passed`), v0.2.3 (`39 passed`), v0.2.2 (`36 passed`), v0.2.1 (`27 passed`), v0.2.0 (`22 passed`), v0.1.1 (`18 passed`), v0.1.0 (`17 passed`).
- **Two Physical Windows PC Cross-Machine Execution**: **NOT EXECUTED HERE** (Live visual UI verification, two-laptop Wi-Fi pairing, clipboard rich/image/file continuity, and real monitor multi-DPI drag-between-screens await user validation with [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md)).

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
- **Procedure**: Execute `pytest tests/test_security_audit_v021.py` (`5` tests) inside full suite.
- **Expected Result**: Every adversarial attack/fuzz fails closed safely while legitimate pairing, reconnection, and revocation workflows pass cleanly.
- **Actual Result**: All 5 adversarial tests passed (`36 passed in 23.51s` full V0.2.2 suite); also uncovered and resolved an event-loop reentrancy edge case on synchronous controller revocation (`on_peer_revoked` wired to `SyncEngine.purge_peer_state`).
- **Status**: **PASS**

### TC-17: v0.2.2 Single-Instance Mutex, Race, Profile Isolation & Duplicate Executable (`test_reliability_v022.py` + `bench_v022.py`)
- **Objective**: Enforce one running synchronization engine per Windows user profile while allowing explicit dev isolation (`--data-dir` / `--allow-multiple-instances`), reclaim cleanly after crash, and exit cleanly on duplicate packaged `.exe` launches.
- **Procedure**: Run 6-thread mutex race (`test_single_instance_mutex_race_crash_and_profile_isolation`), two live daemon subprocesses (`test_single_instance_subprocess_duplicate_exits_cleanly`), and live packaged `UniversalClipboard.exe` duplicate GUI launch (`bench_v022.py`).
- **Expected Result**: Strictly 1 thread/process acquires the mutex per `data_dir`; duplicate CLI/EXE exits `0` without spawning extra workers; distinct `--data-dir` acquires independently.
- **Actual Result**: Passed (`rc=0`, duplicate packaged GUI finished in `2735.19 ms`, process tree stayed at `2`). Note: physical interactive taskbar/foreground focus restoration depends on Windows foreground lock timeout and remains user-verifiable on desktop.
- **Status**: **PASS**

### TC-18: v0.2.2 Simulated Windows Power-State, Screen-Lock, Listener Recovery & Connection State Machine
- **Objective**: Verify `WM_POWERBROADCAST` suspend/wake/Battery Saver, `WM_WTSSESSION_CHANGE` screen-lock privacy pause, Win32 `AddClipboardFormatListener` liveness check, and all 12 `PeerConnectionState` transitions + backoff jitter.
- **Procedure**: Run `test_connection_state_machine_and_jittered_backoff`, `test_power_sleep_wake_lock_unlock_and_sync_recovery`, and `test_win32_clipboard_adapter_listener_liveness_recovery` + UI verification (`test_gui_v022_lock_status_settings_and_peer_state_badges`).
- **Expected Result**: Screen lock stops outgoing sync & holds incoming items in Inbox (`screen_locked_held`); sleep closes TCP sockets cleanly without re-accepting wake races; wake auto-restores sync without re-pairing; Win32 listener reports alive and recovers cleanly.
- **Actual Result**: Passed. During initial test execution, discovered and fixed a real sleep-race bug where sleeping Laptop B accepted a new inbound connection from still-awake Laptop A (`_handle_incoming_connection` now checks `self._suspended`). Actual physical ACPI/Modern Standby sleep on two laptops remains **PENDING USER VALIDATION**.
- **Status**: **PASS (Simulated Power + Live Win32 Listener) / PENDING (Physical Two-Laptop Sleep/Wake)**

### TC-19: v0.2.2 Multi-Node Loop Freedom (`A <-> B <-> C`), Offline Discard, Restart & Crash Recovery
- **Objective**: Prove remote inserts never re-broadcast across a 3-node chain, offline copies do not replay silently upon reconnect, peer restarts on changed ports auto-reconnect without overriding temporary disconnect, and truncated `settings.json` / `.tmp` files recover safely.
- **Procedure**: Run `test_three_node_chain_non_forwarding_and_offline_discard`, `test_reconnection_respects_temp_disconnect_and_recovers_after_peer_restart`, and `test_settings_store_crash_tmp_cleanup_and_corruption_fallback`.
- **Expected Result**: Node B `local_events_emitted == 0` when bridging A and C; offline copy on A stays blocked after C reconnects; restarted peer recovers cleanly while `TEMPORARILY_DISCONNECTED` stays disconnected; stray `.tmp` cleaned up cleanly.
- **Actual Result**: Passed (`36 passed in 23.51s`).
- **Status**: **PASS**

### TC-20: v0.2.2 Packaged EXE Idle Resource Footprint, 50-Item Stress Burst & 15s Soak Benchmark
- **Objective**: Measure packaged `UniversalClipboard.exe` cold startup, idle GUI RSS/Private RAM & CPU%, 50-item rapid transfer latency (`p50`/`p95`/worst), and sustained soak memory/thread stability.
- **Procedure**: Execute `bench_v022.py` across 3 packaged GUI cold starts, 10s idle sampling, 50 rapid encrypted sends, and a 15.91s bidirectional soak (`30` alternating clips).
- **Expected Result**: Low idle CPU (`<0.5%`), sub-50ms loopback sync latency, zero leaked threads, zero unbounded memory growth.
- **Actual Result**: Packaged GUI startup median `3940.47 ms`, idle RSS `68.73 MiB` (`35.58 MiB` Private across bootloader + app), idle CPU `0.0%`; 50-item burst `p50=1.61 ms`, `p95=13.84 ms`, worst `15.02 ms`; 15.91 s soak delta `+0.04 MiB` Private, `1 -> 1` active threads. Physical two-laptop LAN latency & 24h soak remain **UNTESTED here**.
- **Status**: **PASS (Single-Host Packaged EXE + Loopback Soak)**

### TC-21: v0.2.3 Background Sync, Win32 System Tray Lifecycle, Single-Instance Unhide & Nonintrusive Notifications (`test_background_tray_v023.py`)
- **Objective**: Verify `WindowsSystemTray` HICON creation, state mapping (`connected`/`ready`/`paused`/`error`), hiding window `[X]` to tray without interrupting active TLS sync sessions, restoring hidden window via duplicate `SingleInstanceGuard` launch, clean full shutdown via `exit_application()`, and privacy-preserving `NIF_INFO` notifications.
- **Procedure**: Run `test_tray_icon_rendering_and_status_model` and `test_background_sync_hide_to_tray_single_instance_restore_and_clean_exit`.
- **Expected Result**: All 4 PNG/HICON states render distinctly; closing window withdraws Tk cleanly while preserving `session_id`; bidirectional sync succeeds while hidden; duplicate launch restores main window via `tray_hwnd`; notifications fire on pairing but never trigger or leak text on routine clipboard copies.
- **Actual Result**: Passed (`39 passed in 31.58s`). Also uncovered and fixed a Python 3.13 cross-thread `_tkinter` bug where background tray threads calling `winfo_exists()` or `after()` outside `mainloop()` raised `RuntimeError` — resolved cleanly via `queue.SimpleQueue` + `after` dispatch in `_dispatch_tk`.
- **Status**: **PASS (Single-Host Real Win32 Tray + Loopback E2EE) / PENDING (Physical Desktop Mouse Clicks)**

### TC-22: v0.2.3 Optional Windows Sign-In Startup (`WindowsStartupManager`) & `--background` Packaged Footprint (`bench_v023.py`)
- **Objective**: Verify standard-user `HKCU` registry startup toggle (strictly opt-in default `False`, persisted in `settings.json`, clean disable removal) and measure packaged `UniversalClipboard.exe gui --background` footprint & duplicate launch guard.
- **Procedure**: Run `test_windows_startup_manager_and_preference_persistence` using an isolated temporary `HKCU\Software\UniversalClipboard\TestRun_<id>` subkey, plus `bench_v023.py` launching `UniversalClipboard.exe gui --background`.
- **Expected Result**: Startup entry formats `"<exe>" gui --background`, cleans up cleanly, and packaged background EXE boots with `tray_hwnd > 0`, blocks duplicates, and holds low idle CPU.
- **Actual Result**: Passed (`bg_startup=[4633.79, 2965.34] ms`, `tray_hwnd_recorded=True`, `dup_rc=0` in `1765.01 ms`, `bg_idle_rss=69.27 MiB`, `bg_idle_priv=36.18 MiB`, `cpu=0.0%`). Actual Windows sign-in reboot execution remains **PENDING USER VALIDATION**.
- **Status**: **PASS (Isolated Registry + Packaged `--background` EXE) / PENDING (Real Windows Sign-In Reboot)**

### TC-23: v0.3.0 Pure-Stdlib PNG <-> Win32 `CF_DIBV5`/`CF_DIB` Lossless Image Codec & Decompression-Bomb Defense (`test_multiformat_v030.py`)
- **Objective**: Verify pixel-exact lossless round-trip encoding/decoding across RGB `24-bpp CF_DIB` and transparent RGBA `32-bpp BI_BITFIELDS CF_DIBV5` + `PNG`, including top-down/bottom-up DIB headers and decompression-bomb rejection.
- **Procedure**: Run `test_image_codec_lossless_rgb_rgba_and_bomb_protection`, inspecting synthetic transparent PNG dimensions/alpha bytes, converting `PNG -> (CF_DIBV5, CF_DIB) -> PNG`, testing negative-height top-down DIBs, and probing forged `99,999x99,999` IHDR PNG and oversized `biWidth/biHeight` DIB headers.
- **Expected Result**: Pixel RGBA bytes match losslessly; oversized dimensions and corrupted CRCs raise `ValueError` immediately before allocating pixel buffers.
- **Actual Result**: Passed (`4 passed in 2.08s`). Zero external imaging dependency required.
- **Status**: **PASS**

### TC-24: v0.3.0 HTML/RTF Sanitization, Sensitive-Content Policy & Native Windows 11 6-Format Atomic Round-Trip (`test_multiformat_v030.py`)
- **Objective**: Verify `HTML Format` active-script/handler removal with valid 10-digit UTF-8 byte offsets, RTF structural brace enforcement, rich-text password/token redaction scanning, and live Win32 `WindowsClipboardAdapter` capture/apply of `CF_UNICODETEXT` + `HTML Format` + `Rich Text Format` + `PNG` + `CF_DIBV5` + `CF_DIB`.
- **Procedure**: Run `test_rich_text_sanitization_and_secret_policy` and `test_live_windows_win32_multiformat_roundtrip` on the Windows 11 host clipboard (`hwnd` message loop).
- **Expected Result**: `<script>`, `<iframe>`, `onload=`, and `javascript:` URIs are stripped while bold/italic/underline/font-color/lists/tables/hyperlinks survive with accurate `StartHTML`/`EndFragment` byte offsets; malformed RTF (`{{{\rtf1`) is rejected; Win32 captures and rewrites multi-format rich text and PNG/DIB bundles atomically with working `Win11` privacy format detection and `LoopGuard` suppression.
- **Actual Result**: Passed on real Windows 11 clipboard (`BypassSandbox: true`). Live visual pasting into desktop GUI apps (Word/Excel/Paint/Chrome) remains **UNTESTED here**.
- **Status**: **PASS (Native Win32 APIs) / PENDING (Third-Party App UI Pasting)**

### TC-25: v0.3.0 TLS 1.3 Chunked Image Transfer, Security Rejections, Interrupted Assembly Cleanup & Non-Rendering Inbox (`test_multiformat_v030.py`)
- **Objective**: Verify bidirectional TLS 1.3 rich-text synchronization (`zlib+b64`), AEAD-authenticated 256 KiB chunked transfer (`clipboard_event_chunk`) for a `>150 KiB` RGBA PNG, security rejection of wire decompression bombs, immediate buffer cleanup on interrupted mid-stream socket closes, and safe Inbox display (no raw HTML/image rendering).
- **Procedure**: Run `test_e2e_rich_text_chunked_large_png_and_security_rejections` with `chunk_size_bytes = 65_536`, testing rich-text transfer, chunked RGBA PNG delivery, injected bomb payload rejection, abrupt mid-chunk TCP drop, and `UniversalClipboardGUI` Inbox staging.
- **Expected Result**: Both multi-format bundles sync byte-accurately; tampered/bomb payloads fail closed; mid-chunk disconnect frees `_pending_chunks` (`len == 0`); Inbox rows display concise badges (`Rich Text + Plain` / `Image + Plain`) without executing markup.
- **Actual Result**: Passed over live loopback TLS 1.3 sockets (`4 passed in 2.08s`); cross-router physical Wi-Fi transfers remain **PENDING USER VALIDATION**.
- **Status**: **PASS (Loopback TLS 1.3 + GUI Inbox) / PENDING (Physical Two-Laptop Wi-Fi)**

### TC-26: v0.3.1 Win32 GUI `WM_CLOSE` Hide-to-Tray Background Sync & Packaged `.exe` Verification (`test_physical_regressions_v031.py`)
- **Objective**: Reproduce and verify fixing Bug #1 (clicking `[X]` / `WM_CLOSE` stopping background sync on Windows due to `EmptyClipboard()`/`WM_CLIPBOARDUPDATE` `EMPTY: Clipboard has no formats` / `ERROR_CLIPBOARD_NOT_OPEN=1418` race and dual background loop calls).
- **Procedure**: Run `test_win32_gui_wm_close_preserves_live_clipboard_sync_and_tray` and `test_packaged_executable_wm_close_sync_and_no_offline_replay` sending genuine Win32 `WM_CLOSE` (`0x0010`) to visible GUI & packaged `UniversalClipboard.exe` windows and writing multiple sequential clipboard strings from independent OS processes.
- **Expected Result**: Window withdraws cleanly to active `tray_hwnd`, clipboard listener remains active, all sequential copies sync A->B and B->A reliably, and zero offline copies replay on peer restart.
- **Actual Result**: Passed (`4 passed in 11.81s` + packaged `.exe` test `1 passed in 10.62s`); two-laptop physical revalidation remains **PENDING USER VALIDATION**.
- **Status**: **PASS (Native Win32 + Packaged EXE) / PENDING (Physical Two-Laptop Retest)**

### TC-27: v0.3.1 Offline Clipboard Replay Blocking & Expanded Sensitive-Content Filtering (`test_physical_regressions_v031.py`)
- **Objective**: Verify offline copies (disconnect, pause, sleep, peer crash, stale outbound queue) never replay on reconnect, and expanded API-key/auth-header/credential patterns block dummy keys without false-blocking benign text/code/URLs.
- **Procedure**: Run `test_offline_clipboard_replay_blocked_across_disconnect_pause_restart_and_queue_expiry` and `test_expanded_sensitive_credential_detection_and_low_false_positives`.
- **Expected Result**: All offline, baseline-re-fire, paused, sleeping, and >3s aged queued items never reach Peer B while post-reconnect new copies sync; 9 dummy API key variants fail closed in plain & rich HTML+PNG bundles with zero trace leakage and 5 benign prose/code/URL/UUID/SHA samples sync cleanly.
- **Actual Result**: Passed (`4 passed in 11.81s`).
- **Status**: **PASS (Loopback TLS 1.3 + Policy)**

### TC-28: v0.3.1 Main-Window & Settings `Revoke Trust` UI E2E + Persistent Block (`test_physical_regressions_v031.py`)
- **Objective**: Verify the visible `Revoke Trust` control on both the Main Window (`Paired Devices` card) and `Settings` (`Revoke Trust`), immediate active session teardown, connection rejection, and persistence across DPAPI store restarts.
- **Procedure**: Run `test_gui_main_window_and_settings_revoke_trust_e2e`, invoking the rendered `Revoke Trust` button and attempting post-revoke TLS reconnection and controller reload.
- **Expected Result**: Active session terminates immediately, `TransportAuthError` rejects subsequent reconnects, and `trust_store.list_peers()` remains empty on restart.
- **Actual Result**: Passed (`4 passed in 11.81s`).
- **Status**: **PASS (GUI + DPAPI Persistence) / PENDING (Physical Two-Laptop Retest)**

### TC-29: v0.4.0 File Path Sanitization, Symlink/Junction Blocking, Collision Naming, Manifest Commitment & Disk Reserve (`test_file_transfers_v040.py`)
- **Objective**: Verify all filesystem security guards before any remote file or manifest reaches staging.
- **Procedure**: Execute `test_file_security_paths_symlinks_collisions_manifests_and_disk_space`, probing `..`, `/etc/passwd`, backslashes, `C:\...`, `\\server\share`, Windows reserved names (`CON`, `NUL`, `LPT1`), control characters, OS symlinks/Win32 junctions (`mklink /J`), tampered `manifest_sha256` commitments, collision-safe `report (1).txt` / `report (2).txt`, and impossible disk space requests (`10^18 B`).
- **Expected Result**: Every unsafe path/symlink/manifest raises `FileSecurityError`, insufficient disk raises `TransferLimitError`, and collision resolution preserves originals untouched.
- **Actual Result**: Passed cleanly.
- **Status**: **PASS**

### TC-30: v0.4.0 Win32 `CF_HDROP` / `Preferred DropEffect` & Native Windows 11 Round-Trip (`test_file_transfers_v040.py`)
- **Objective**: Verify `DROPFILES` binary encoding/decoding, malformed header bounds, and live Win32 `WindowsClipboardAdapter.write_file_selection` / `read_file_selection` with Unicode filenames and `DROPEFFECT_COPY = 1`.
- **Procedure**: Run `test_cf_hdrop_binary_and_live_win32_file_clipboard_roundtrip` on the Windows 11 host clipboard (`finally:` restores prior clipboard contents).
- **Expected Result**: Exact Unicode path tuples round-trip via Win32 `CF_HDROP` with `DROPEFFECT_COPY`, malformed buffers raise `DropFilesError`, and source items remain intact.
- **Actual Result**: Passed on real Windows 11 Win32 clipboard. Live cross-PC File Explorer `Ctrl+C`/`Ctrl+V` remains **PENDING USER VALIDATION**.
- **Status**: **PASS (Native Win32 APIs) / PENDING (Physical Explorer Two-Laptop Test)**

### TC-31: v0.4.0 Encrypted File/Folder Streaming, Priority Text Preemption, Manual Approval, Failure Aborts & Offline No-Replay (`test_file_transfers_v040.py`)
- **Objective**: Validate end-to-end TLS 1.3 + ChaCha20-Poly1305 file transfers across single/multiple files, nested & empty folders, zero-byte & Unicode files, `20 MiB` large file (> 16 MiB clipboard limit) with `tracemalloc` bounded RAM (`< 14 MiB`), simultaneous bidirectional streams + mid-stream text preemption, `DROPEFFECT_MOVE` source preservation, manual Accept/Reject, SHA-256 mismatch abort + `.incomplete` cleanup, mid-stream source mutation abort, cancellation, peer trust revocation, offline `CF_HDROP` no-replay, startup orphan cleanup, GUI File Transfers card, `SettingsDialog` persistence, and packaged `UniversalClipboard.exe` streaming to real Win32 `CF_HDROP`.
- **Procedure**: Run `test_file_transfers_v040.py` + full regression suite across all prior modules (`pytest tests -v -s -rs`).
- **Expected Result**: Byte-identical SHA-256 staged copies, bounded streaming memory, immediate preemption of ordinary text, fail-closed integrity/trust aborts, and clean packaged `.exe` execution.
- **Actual Result**: **`58 passed in 108.02s`** across the full V0.1–V0.4.0 automated suite (`pytest tests -v -s -rs`), including all 10 tests in `tests/test_file_transfers_v040.py` (`test_packaged_executable_file_transfer` verified real `UniversalClipboard.exe` `v0.4.0.0` streaming a Unicode + nested + empty folder to native Win32 `CF_HDROP`, and `test_interrupted_transfer_recovery_duplicate_names_disk_full_and_spoofed_frames` verified duplicate-basename selection, empty-folder-only transfer, orphan-root manifest block, E2E insufficient disk rejection, spoofed/traversal frame rejection, and mid-stream socket interruption + cleanup + recovery). Two-laptop physical Wi-Fi Explorer `Ctrl+C`/`Ctrl+V` tests remain **PENDING USER VALIDATION**.
- **Status**: **PASS (Loopback + Win32 + Packaged EXE) / PENDING (Physical Two-Laptop Wi-Fi)**

### TC-32: v0.4.0 Loopback File Streaming Throughput, Memory Ceiling & Text Preemption Benchmarks (`bench_v040.py`)
- **Objective**: Measure real initiation latency, throughput (`MB/s`), WorkingSet/Private memory delta (`GetProcessMemoryInfo`), CPU utilization, SHA-256 / AEAD primitive baselines, and mid-stream plain-text preemption RTT on loopback Windows 11.
- **Procedure**: Stream 200 small 4 KiB files (`800 KiB`), a 28-level deep nested folder, a `16 MiB` file with mid-stream text copy, a `64 MiB` file, and a `256 MiB` file between two loopback `ApplicationController` TLS 1.3 nodes (`file_chunk_bytes = 131_072`, idle baseline `WorkingSet = 48.01 MiB`, `Private = 28.12 MiB`).
- **Expected Result**: Memory delta remains `O(chunk)` (`<< file size`), SHA-256 adds minimal CPU cost, and plain-text copies preempt active multi-MB streams cleanly.
- **Actual Result** *(Loopback Measurements Only — physical Wi-Fi throughput depends on router/NIC speed)*:
  - **256 MiB single file**: `26.69 s` (`9.59 MB/s`), init `266.20 ms`, peak memory delta **`+3.77 MiB` WorkingSet / `+3.76 MiB` Private** (`98.9%` of 1 core on loopback hosting both TLS endpoints).
  - **64 MiB single file**: `7.09 s` (`9.03 MB/s`), init `96.18 ms`, peak memory delta **`+3.40 MiB` WS / `+4.77 MiB` Private**.
  - **16 MiB single file + concurrent text copy**: `1.96 s` (`8.17 MB/s`), init `51.90 ms`, peak memory delta **`+3.88 MiB` WS / `+3.79 MiB` Private**, **mid-stream text preemption RTT = `135.57 ms`**.
  - **200 small files × 4 KiB (`800 KiB`, 5 folders)**: `2.17 s` (`0.36 MB/s`), init `1598.75 ms` (per-file walk/SHA-256 + atomic `.part`/`os.replace` NTFS overhead), `+1.38 MiB` WS, `30.9%` CPU.
  - **28-level nested folder + empty folder**: `0.43 s`, init `267.37 ms`, `+0.29 MiB` WS.
  - **Primitive Baselines**: `SHA-256` = **`1688.97 MB/s`** (`0.038 s` for 64 MiB); `ChaCha20-Poly1305 + base64 JSON` = **`87.55 MB/s`** (`0.183 s` for 16 MiB).
- **Status**: **PASS (Single-Host Loopback Benchmarks) / PENDING (Two-Laptop LAN Wi-Fi Measurements)**

---

### TC-33: v0.6.0 Multi-Device Peer Mesh, Non-Forwarding & 10-Node Fanout (`test_multidevice_v060.py`)
- **Objective**: Validate direct P2P TLS 1.3 mesh pairing across 5 live-paired nodes (`5×4/2 = 10` links), strict zero-transitive-trust (`A <-> B <-> C` non-forwarding to 6th node paired only with Node 0), `wire_cache_saves`, 10-node cluster fanout (`90` directional endpoints / `45` duplex TLS links), and deterministic `(lamport_clock, origin_device_id)` conflict convergence across out-of-order deliveries.
- **Expected Result**: All paired nodes converge cleanly, 6th un-paired node receives 0 forwarded copies, `wire_cache_saves >= N-2`, and passive observers converge identically regardless of delivery arrival order.
- **Actual Result**: Passed cleanly (`69 passed in 110.78s` total suite).
- **Status**: **PASS (Single-Host Virtual Loopback Mesh) / PENDING (3+ Physical Laptops on LAN)**

### TC-34: v0.6.0 Live Permissions, Suspend/Resume, Slow-Peer Isolation & Persistent Blocklist (`test_multidevice_v060.py`)
- **Objective**: Verify live `allow_send`/`allow_receive` toggles without session drop, per-device `Suspend sync` (blocking transmission and preventing offline replay upon resume), `DEGRADED` state isolation when one peer socket stalls (`queue_depth >= 2`), `O(1)` shared filesystem walk (`shared_walk_saves >= 2`) during multi-peer file transfers where 2 recipients reject/cancel cleanly while a 3rd completes, persistent DPAPI `BlockedPeer` (`schema v2`) across restarts, and `max_paired_peers` cap enforcement.
- **Expected Result**: Healthy nodes stay sub-second responsive while the stalled link transitions to `DEGRADED`; rejected/cancelled file transfers leave healthy peer intact; blocked peers cannot reconnect or pair even with a valid PIN until explicitly unblocked and freshly paired.
- **Actual Result**: Passed cleanly. Also caught and fixed a delayed Windows TCP SYN-retransmit tiebreak swap bug in `PeerTransportManager._register_session` & `connect_sync_peer` that previously tore down an active transfer socket on slow simultaneous reconnects.
- **Status**: **PASS (Loopback + DPAPI Persistence)**

### TC-35: v0.6.0 Multi-Device Fleet UI, ViewModels & Packaged V0.6.0 EXE Verification (`test_multidevice_v060.py`, `test_ui_v050.py`, `test_file_transfers_v040.py`, `test_physical_regressions_v031.py`)
- **Objective**: Validate `DevicesView` fleet health pills, search filter, `Suspend sync` toggles, `Block -> Confirm Block`, `Unblock`, active transfer summaries, narrow `780x540` geometry without horizontal overflow, `DeveloperDialog` multi-peer counters, and standalone packaged `UniversalClipboard.exe` (`v0.6.0.0`, `50.12 MB`, `SHA-256: 69fb6eb79e8f50ba9c8a309d14d239e1b8fcdda10d1738ce1af5e2b6933cbdf4`) running native Win32 background `WM_CLOSE` sync and `CF_HDROP` file transfer tests.
- **Actual Result**: **`69 passed, 0 failed, 0 skipped in 110.78s`** (`pytest tests -v -rs`).
- **Status**: **PASS (Packaged V0.6.0 EXE + Win32 + PySide6 UI) / PENDING (Physical Multi-PC Validation)**

### TC-36: v0.6.0 Multi-Device Loopback Scaling Benchmarks (`scripts/benchmark_multidevice.py`)
- **Objective**: Measure mesh establishment time, sync p50/p95 propagation latency, delivery rate, `wire_cache_saves`, `shared_walk_saves`, single-link reconnect latency, concurrent `2 MiB` file fanout throughput, WorkingSet RSS delta (`GetProcessMemoryInfo`), and CPU utilization across 2, 3, 5, and 10 virtual instances on Windows 11.
- **Actual Result** *(Single-Host Virtual Loopback Benchmarks)*:

| Nodes | Active TLS Links | Connect (ms) | Sync Success | Sync p50 (ms) | Sync p95 (ms) | Wire Cache Saves | Reconnect (ms) | 2 MiB Fanout (s / Agg MB/s) | Shared Walk Saves | Process RSS Total / Delta (MiB) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **2** | 1 | 123.7 | 100.0% | 15.02 | 16.01 | 0 | 31.5 | 0.219 s / 9.11 | 0 | 50.65 / +7.45 |
| **3** | 3 | 158.1 | 100.0% | 5.26 | 15.02 | 10 | 30.3 | 0.381 s / 10.49 | 1 | 54.16 / +6.39 |
| **5** | 10 | 352.2 | 100.0% | 3.08 | 5.83 | 30 | 75.8 | 0.789 s / 10.14 | 3 | 63.36 / +15.04 |
| **10** | 45 | 812.0 | 100.0% | 5.09 | 18.37 | 80 | 33.8 | 1.725 s / 10.44 | 8 | 105.78 / +55.67 |

- **Status**: **PASS (Loopback Benchmark) / PENDING (Physical Multi-PC Wi-Fi Benchmarks)**

---

### TC-37: v0.7.0 Multi-Format History Capture, Restart Persistence & ChaCha20-Poly1305 Vault Verification (`tests/test_history_v070.py`)
- **Objective**: Verify plain text, URL links (with domain), sanitized HTML, RTF, transparent PNG images (with downsampled encrypted thumbnails), `CF_HDROP` file/folder metadata, restart durability, `UNAVAILABLE_FILES` detection when source files disappear, and absence of plaintext inside `history.db`, `blobs/*.uclipenc`, and `thumbs/*.uclipenc`.
- **Actual Result**: Passed cleanly on Windows 11. Caught and fixed a real `SharingPolicy.sensitive_reason` missing-method bug silently trapped in background worker logs plus `VirtualClipboardAdapter.set_local_bundle` state update bug.
- **Status**: **PASS (Loopback + Automated Security Check)**

### TC-38: v0.7.0 Organization, Blinded Search, Exclusions, DB Corruption Recovery & Opt-In Multi-Device Sync (`tests/test_history_v070.py`)
- **Objective**: Verify partial-word/tag/collection/snippet search, `promote`/`skip`/`allow` dedupe, non-mutating custom rename, app/type/pause/sensitive exclusions, entry-count pruning with pinned immunity, `.tmp` orphan cleanup, `history.db` header corruption quarantine & rebuild (`_connect()` handle close fix), opt-in incremental `hist_item`/`hist_meta`/`hist_delete` sync without pre-existing archive dumps or live clipboard overwrites, `(meta_clock, updated_at_ms)` LWW protection, unpinned remote purge on trust revocation, CAS blob deduplication, and `parse_hotkey_chord` `Win+V` refusal.
- **Actual Result**: All assertions passed cleanly (`6/6` V0.7 tests). Caught and resolved missing outbound `on_history_message` session hook in `PeerTransportManager` plus 64-bit Win32 `CreateWindowExW.argtypes` overflow inside `Win32HotkeyListener`.
- **Status**: **PASS (Automated Loopback + Win32 UI + Virtualized List Model)**

### TC-39: v0.7.0 Virtualized UI, Quick Picker & V0.5–V0.7 Visual Audit (`tests/test_history_v070.py`, `scripts/capture_v070_screenshots.py`)
- **Objective**: Verify virtualized `HistoryView` (`HistoryListModel` with 1,200 injected records), `QuickHistoryDialog` keyboard search & selection, `SettingsView` History controls accessibility parity, and inspect Light/Dark screenshots (`14_v070_history_light.png` – `17_v070_settings_history_light.png`).
- **Actual Result**: Passed cleanly; visual inspection caught and resolved default dark `QListView` viewport background in Light Mode and splitter line contrast.
- **Status**: **PASS (PySide6 UI + Visual Verification) / PENDING (Physical Multi-Laptop History & System-Wide Hotkey Test)**

### TC-40: v0.7.0 History Scalability & Concurrency Latency Benchmarks (`scripts/benchmark_history.py`)
- **Objective**: Measure bulk insert, single incremental insert, cold reopen, recent 200 query, blinded HMAC search, retention prune, disk growth, WorkingSet RSS (`K32GetProcessMemoryInfo`), and live sync latency while 10,000 encrypted history entries are active.
- **Actual Result** *(Single-Host Windows 11 NVMe/SSD Loopback Measurements)*:

| Entries | Bulk Insert (ms) | Single Insert (ms) | Cold Reopen (ms) | Recent 200 Query (ms) | Blinded Search (ms) | Retention Prune Half (ms) | Total Disk (MB) | Process RSS (MiB) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **100** | 32.43 | 3.43 | 12.01 | 2.29 | 0.29 | 5.48 | 0.35 | 44.04 |
| **1,000** | 308.33 | 3.49 | 23.52 | 4.73 | 1.12 | 48.57 | 2.77 | 50.20 |
| **10,000** | 3192.21 | 6.67 | 78.68 | 2.28 | 3.69 | 372.55 | 27.61 | 59.36 |
| **50,000** | 21778.80 | 7.18 | 648.70 | 4.05 | 31.07 | 3044.47 | 140.01 | 90.69 |

- **Live Sync Impact Under 10,000 Active History Items**: Average **`15.16 ms`** (max `15.62 ms`) across 5 simulated clipboard copies (`0.09–0.22 ms` Stage 10 apply; `2.1–2.5 ms` receipt RTT).
- **Status**: **PASS (Scalability & Latency Targets Exceeded on Single Host) / PENDING (Physical Two-PC Confirmation)**

---

### TC-41: v0.8.0 Binary AEAD Security, Fallback & Small-File Batch Verification (`tests/test_performance_v080.py`)
- **Objective**: Verify shared monotonic replay-counter protection across mixed JSON/`0x02` binary frames, tampered header/ciphertext/type-code `CipherError` rejection, automatic legacy JSON fallback with V0.7 peers, `120`-item `ft_batch` integrity (with zero-byte & Unicode files), staging byte-cache coherence, and path-traversal rejection inside forged `ft_batch` payloads.
- **Actual Result**: All assertions passed cleanly (`tests/test_performance_v080.py`).
- **Status**: **PASS (Automated Security, Interoperability & Loopback Integration)**

### TC-42: v0.8.0 History `100k` Scale, `16`-Node Mesh, `100`-Copy Soak & Tray Efficiency (`tests/test_performance_v080.py`, `scripts/benchmark_v080.py`)
- **Objective**: Benchmark V0.7.0 vs V0.8.0 across microbenchmarks, clipboard formats, `64 MiB` + `200`-file transfers, `1k`–`100k` history tables, `2`–`20` P2P TLS nodes (`190` links), hidden-to-tray `_refresh_timer` pause, packaged `--onefile` EXE startup/RAM, and `100`-copy burst soak leak checks.
- **Actual Result**: Recorded **`667.92 MB/s`** bulk binary AEAD, **`21.36 ms`** PNG sync (`80.1×`), **`89.03 MB/s`** (`0.718 s`, `+0.91 MB` WS delta) `64 MiB` file transfer (`8.48×`), **`19.27 ms`** mid-stream preemption (`6.53×`), **`20.80 ms`** cold `100k` history `stats()` (`<0.01 ms` cached), **`0` leaked asyncio tasks** / `<8 MiB` `tracemalloc` delta in 100-copy soak, **`0.0%` idle CPU** in controller & packaged tray (`114.48 MB` WS / `55.25 MB` Private, `3,952.5 ms` warm boot). See [PERFORMANCE_ENGINEERING.md](PERFORMANCE_ENGINEERING.md).
- **Status**: **PASS (Loopback / Automated Single-Host Benchmarks) / PENDING (Physical Two-Laptop Wi-Fi + 72h Extended Soak Validation)**
