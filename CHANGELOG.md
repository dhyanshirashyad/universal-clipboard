# Changelog

## [0.2.1] - 2026-12-09

### Security Hardening & Fixes
- **Fail-Closed Identity & Trust Store Integrity (`src/uclip/crypto/identity.py`, `src/uclip/storage/trust_store.py`)**: Refused silently regenerating a fresh Ed25519 identity when existing certs or trusted peers exist without a private key (`IdentityError`), deterministically rebuilt `device_cert.pem` from existing valid private keys if missing, enforced `SHA-256(ed25519_pub) == device_id` and 32-byte key validation on every store load/upsert (`TrustStoreError`), blocked silent certificate fingerprint replacement, and preserved `allow_send`/`allow_receive` flags during authorized re-pairing.
- **Network Pre-Auth Bounds, Concurrency Caps & Rate Limiting (`src/uclip/config.py`, `src/uclip/network/transport.py`)**: Enforced `max_handshake_frame_bytes = 16_384` on unauthenticated handshakes (`128x` lower than the `2 MiB` sync frame cap), capped inbound connections (`max_concurrent_inbound_connections = 32`), added sliding-window per-IP failure throttling (`auth_failure_limit_per_ip = 12` per `30s`), serialized responder pairing via `_pairing_lock` to reject concurrent pairing races cleanly, enabled `ssl.OP_NO_COMPRESSION`, and pruned stale `_pending_sent_times` entries.
- **Mutual SAS + Fingerprint Display & Temporary Disconnect Controls (`src/uclip/crypto/pairing.py`, `src/uclip/app/{pairing_dialog,settings_dialog,gui,controller}.py`)**: Displayed identical 6-digit SAS and 16-char SHA-256 peer cert fingerprint prefixes on both Initiator and Responder confirmation screens; added explicit temporary `Disconnect` / `Reconnect` per-device controls alongside global `Pause Sync` and permanent `Remove` (with automatic Inbox purge of revoked peer items via `purge_peer_state`).
- **Privacy & Cryptographic Hygiene (`src/uclip/crypto/e2ee.py`, `src/uclip/sync/policy.py`, `src/uclip/app/controller.py`)**: Suppressed chained JSON/tag decode tracebacks (`from None`), zero-scrubbed temporary `bytearray` buffers in `finally`, cleared in-memory `Inbox` on clean exit (`stop_async`), expanded token heuristics (`sk-proj-`, `sk-ant-`, `xox*`, `ASIA*`), and added Windows PE VersionInfo (`packaging/file_version_info.txt`).

### Added
- **Security Test Suite (`tests/test_security_audit_v021.py`)**: Added 5 automated adversarial/regression tests (TLS 1.2 downgrade block, 16 KiB pre-auth ceiling, impersonation/concurrent pairing race, IP failure rate-limiting, fail-closed storage/anti-replacement, and Temp Disconnect vs. Pause vs. Revoke + Inbox purge).
- **Security Architecture & Audit Deliverables (`docs/SECURITY_ARCHITECTURE.md`, `docs/SECURITY_AUDIT_V021.md`)**: Documented trust boundaries, protocol sequence diagrams, OSV.dev 19-package audit (`0` advisories), static AST audit (`0` hits), `Get-AuthenticodeSignature` SmartScreen root-cause analysis, and V0.2.0 vs. V0.2.1 benchmark comparison.

## [0.2.0] - 2026-12-09

### Added
- **Standalone Windows Executable & Reproducible Build (`packaging/`)**: Added `make_icon.py` (multi-size `packaging/assets/uclip.ico`), `win_entry.py` (Win32 DPI-aware frozen entrypoint defaulting zero-arg launches to `gui`), `universal_clipboard.spec`, `requirements-build.txt`, and `build_windows.ps1` producing `dist/UniversalClipboard.exe` (`16.74 MB`) and `dist/UniversalClipboard-v0.2.0-win64-portable.zip` with automated secret-leakage verification.
- **Per-User AppData Isolation & Persistent Preferences (`src/uclip/config.py`, `src/uclip/storage/settings_store.py`)**: Frozen Windows builds persist identities/peers under `%LOCALAPPDATA%\UniversalClipboard\default`; non-secret UI/sync toggles and Light/Dark theme persist cleanly in `settings.json`.
- **Multi-NIC LAN Selection & Read-Only Firewall Diagnostics (`src/uclip/discovery/network_info.py`, `src/uclip/app/network_help_dialog.py`)**: Filtered out APIPA (`169.254.*`) links, ranked physical Wi-Fi/Ethernet LAN subnets above WSL/Hyper-V/VPN adapters in mDNS advertising & peer resolution, added read-only Windows Defender Firewall profile detection (`Public` vs. `Private`), displayed manual fallback `IP:port` on the PIN screen, and added a dedicated **Network Help** window with one-click connection refresh.
- **Physical Device Guides & Security Review**: Added `docs/WINDOWS_INSTALLATION_GUIDE.md`, `docs/PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md` (with physical two-PC testing checklist), updated `docs/THREAT_MODEL.md` Section 4, `docs/ADR.md` (ADR-15 & ADR-16), and `tests/test_v02_networking_and_packaging.py`.

### Fixed
- **`stale_relative_to_newer_clipboard` During Initial Pairing & Restarts (`src/uclip/sync/engine.py`, `src/uclip/network/transport.py`)**: Prevented unshared local pre-pairing copies from poisoning `_last_applied_order`, scoped out-of-order staleness checks to per-origin active sessions, and exchanged each peer's Lamport clock inside the encrypted `sync_ready` proof (`on_peer_session_ready`) so newly paired and restarted peers immediately align their logical clock floors without weakening the 3-second `fresh_local_copy_protected` guard.
- **Resilience & Hardening (`transport.py`, `controller.py`)**: Defaulted desktop GUI to stable port `47831` with graceful fallback to ephemeral port `0` when occupied locally, enabled `TCP_NODELAY` + `SO_KEEPALIVE`, added background wake/IP-change network watcher, restarted exponential backoff immediately when a peer's discovered endpoint changes, and rejected pairing handshakes early unless a PIN window is open.

## [0.1.1] - 2026-12-09

### Added
- **Minimalist Desktop Interface (`src/uclip/app/gui.py`, `src/uclip/app/theme.py`)**: Redesigned the primary Tkinter window around an everyday consumer utility layout with Light and Dark themes (`--theme light|dark` CLI option + header theme switcher), prominent `Pause Sync` / `Resume Sync` button, accurate connection security banner (distinguishing `End-to-End Encrypted`, `Offline / Waiting for paired devices`, and `Sync Paused`), paired device list with `Simulated` vs. physical indicators, and a clean Clipboard Inbox for items held for approval (`Apply to Clipboard` / `Dismiss`).
- **Guided 3-Step Pairing Wizard (`src/uclip/app/pairing_dialog.py`)**: Replaced exposed raw pairing inputs with a step-by-step dialog (`Choose Role` -> `Show PIN` or `Discover & Select Nearby Device` + collapsible `Advanced: Enter IP Address & Port Manually` -> `Enter PIN` -> `Confirmed` with 6-digit SAS verification).
- **Scrollable Settings Dialog (`src/uclip/app/settings_dialog.py`)**: Consolidated toggles for automatic sync, sending, receiving, auto-apply incoming items vs. Inbox hold, sensitive clipboard protection (preserving OS exclusion formats & heuristic secret filtering with explicit caveat text), Light/Dark theme selection, and per-device `Send`/`Receive`/`Remove` permissions.
- **Dedicated Developer Mode Window (`src/uclip/app/developer_window.py`)**: Preserved all v0.1.0 engineering diagnostics behind `>_ Dev` across 3 tabs: *Telemetry & Connections* (Lamport clocks, OS sequence counters, full `device_id`, TLS SHA-256 fingerprint, host/port, `[SIMULATED]` vs. `[PHYSICAL]` classification, Tx/Rx/Echo/Dedup counters, last RTT latency), *Testing & Simulator* (synthetic copy dispatch & Virtual Clipboard simulator), and *Pipeline & Security Logs*.
- **Backend UI Metadata & Helper Hooks**: Added `is_simulated` and `platform_family` propagation across pairing/mDNS discovery without altering cryptographic transcript `T`, `dismiss_inbox_item()` in `SyncEngine`/`ApplicationController`, live `set_respect_privacy_formats()` toggle in `WindowsClipboardAdapter`, and `last_receipt_rtt_ms` tracking.
- **GUI & Screenshot Verification**: Added `tests/test_gui_v011.py` covering dual-instance Tkinter UI behavior and captured screenshots in `docs/screenshots/`.

### Fixed
- Resolved Tkinter background variable finalization warning during test cleanup by explicitly binding `master=self.win` on all `tk.BooleanVar`/`tk.StringVar` instances in `SettingsDialog` and `DeveloperModeWindow`.
- Adjusted header badge padding in `UniversalClipboardGUI` so the `v0.1.1` version pill cleanly clears the theme switcher button across DPI scales.

## [0.1.0] - 2026-12-09
### Added
- Initial educational preliminary prototype of Universal Clipboard (`uclip`) grounded in the December 8, 2026 foundational research reference.
- Windows native `ctypes` clipboard adapter (`HWND_MESSAGE` + `AddClipboardFormatListener` + `WM_CLIPBOARDUPDATE`, `OpenClipboard` retry loop, `CF_UNICODETEXT`, Windows exclusion marker support).
- `VirtualClipboardAdapter` for single-PC multi-instance testing and fault injection, plus clearly marked untested prototype skeletons for Linux (`xclip`/`xsel`/`wl-clipboard`) and macOS (`AppKit.NSPasteboard`/`pbcopy`).
- Windows DPAPI (`CryptProtectData`) secret storage and DPAPI-backed `TrustedPeerStore`.
- Ed25519 device identity + self-signed X.509 certificate, TLS 1.3 transport (`PeerTransportManager`), 6-digit PIN pairing with channel-bound X25519 + HMAC-SHA256 and 3-attempt lockout, and directional `ChaCha20-Poly1305` E2EE envelopes with monotonic replay protection.
- `SyncEngine` with Lamport logical clocks, generation + SHA-256 `LoopGuard`, duplicate suppression, fresh-local-copy protection (`Inbox`), and redacted structured logging.
- mDNS LAN discovery (`_uclip._tcp.local.` via `zeroconf`) with graceful direct `host:port` fallback.
- Tkinter desktop GUI, headless/interactive CLI (`gui`, `daemon`, `demo-sync`), 17 automated tests, and full architectural/educational documentation suite.

### Empirical Fixes During Validation
- Passed a valid non-NULL owner `HWND` to `OpenClipboard` when writing (`OpenClipboard(None)` caused Win32 `SetClipboardData` `winerror=5`).
- Read `GetClipboardSequenceNumber()` *after* `CloseClipboard()` to align with Windows 11 `WM_CLIPBOARDUPDATE` sequence increments (`1195 -> 1198` observation) and added small-delta hash fallback in `LoopGuard`.
- Switched TLS server verify mode to `CERT_NONE` with explicit `tls-server-end-point` channel binding + Ed25519 signatures because OpenSSL aborts `CERT_OPTIONAL` on un-CA'd self-signed peer certs.
- Reconfigured child daemon `stdin`/`stdout`/`stderr` to UTF-8 on Windows to prevent `cp1252` pipe failures on Unicode payloads, and avoided redundant DPAPI writes in `TrustedPeerStore.update_endpoint`.
