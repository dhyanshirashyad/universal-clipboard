# Future Development Roadmap

Consistent with **Section 13** and **Part VIII–IX** of the foundational research, Universal Clipboard v0.1 establishes a verified Windows LAN plain-text baseline. The roadmap below sequences future milestones while distinguishing **ordinary engineering work** from **genuine technical innovation opportunities**.

---

## Staged Development Plan

| Version | Target Milestone | Scope & Key Deliverables |
| :--- | :--- | :--- |
| **v0.1 – v0.1.1** | **Preliminary Prototype & Simplified UI (Verified Loopback + Win32)** | Win32 `HWND_MESSAGE` listener, DPAPI secrets, TLS 1.3 + X25519 + ChaCha20-Poly1305, 6-digit PIN pairing, Lamport + LoopGuard + Conflict Inbox, mDNS, Light/Dark simplified UI, guided pairing wizard, settings, and Developer Mode. |
| **v0.2** | **Windows Standalone Packaging & Physical Two-PC Readiness** | Standalone PyInstaller `UniversalClipboard.exe` + custom `.ico`, `%LOCALAPPDATA%` identity/settings isolation, `ifaddr` LAN IPv4 ranking (APIPA/VPN/WSL filtering), `stale_relative_to_newer_clipboard` fix + `sync_ready` Lamport clock sync, deterministic port `47831` with fallback, sleep/wake IP monitor, Network & Firewall Help dialog, and physical two-PC installation & troubleshooting guides. |
| **v0.2.1** | **Security Audit, Hardening & Adversarial Validation** | Fail-closed identity/trust validation preventing silent replacement, 16 KiB pre-auth frame ceiling, connection cap (32) & sliding-window IP throttling, serialized pairing lock, mutual Responder+Initiator SAS/fingerprint display, temporary `Disconnect` vs. `Pause` vs. permanent `Remove` (with Inbox purge), PE VersionInfo metadata, live OSV dependency & AST audit, and `tests/test_security_audit_v021.py`. |
| **v0.2.2** | **Reliability, Resilience & Synchronization Engineering** | Per-user Win32 named-mutex single-instance guard + safe `HWND` focus, `WM_POWERBROADCAST` / `WM_WTSSESSION_CHANGE` native sleep/wake/lock/Battery Saver handling, clipboard listener liveness check/recovery, explicit 12-state connection machine + `±25%` jittered backoff, suspend-time inbound race guard, non-forwarding 3-node loop freedom, offline privacy discard policy, atomic settings crash `.tmp` recovery, persistent [Master Feature Backlog](MASTER_FEATURE_BACKLOG.md), and [Reliability Engineering](RELIABILITY_ENGINEERING.md). |
| **v0.2.3** | **Background Operation, System Tray & Sign-In Startup** | Native `Shell_NotifyIconW` tray icon & context menu (open, status, connected devices, pause/resume, settings, exit), multi-state PNG-backed HICONs (`connected`, `ready`, `paused`, `error`), close-to-tray background sync without restarting engine, `gui --background` CLI & opt-in standard-user `HKCU\...\Run` startup toggle, nonintrusive `NIF_INFO` connection/security notifications (zero clipboard leakage), and hidden-tray single-instance window wake. |
| **v0.3 – v0.3.1 (Current)** | **Rich Text, Images, Formats & Physical Validation Fixes** | Simultaneous multi-format capture & reconstruction (`CF_UNICODETEXT`, `HTML Format`, `Rich Text Format`, `PNG`, `CF_DIBV5`, `CF_DIB`), sanitized `CF_HTML` & RTF validation, pure-stdlib lossless PNG<->DIB codec, lossless `zlib` compression + 256 KiB AEAD chunked transfer (`16 MiB` limit), Win32 `WM_CLOSE` transient-empty race & coalesce fixes, offline replay prevention + reconnect baseline, expanded credential heuristics, direct **Revoke Trust** UX, and [CLIPBOARD_FORMATS_AND_COMPATIBILITY.md](CLIPBOARD_FORMATS_AND_COMPATIBILITY.md). |
| **v0.4** | **File Handoff, Encrypted History & Privacy Polish** | Explicit user-confirmed file/folder handoff (`CF_HDROP` staged streaming), opt-in searchable encrypted clipboard history, per-app exclusion list (`GetForegroundWindow`), Windows MSI/Inno installer, and background memory pass (<30 MB RAM). |
| **v0.4** | **Rich Text, Images, History & Installer UX** | Bounded `image/png` screenshots and sanitized `text/html`/`CF_RTF`, opt-in encrypted local clipboard history, Windows MSI/Inno installer, GitHub Actions x64+ARM64 CI/CD, and **explicit user-confirmed file/folder handoff** (`CF_HDROP`). |
| **v0.5** | **Workspaces, QR/Windows Hello & Signed Auto-Updater** | Snippets/pinned workspaces, QR camera pairing, Windows Hello verification for sensitive items, Authenticode signing + signed auto-updates, device group profiles, and **Internet Hybrid Relay / NAT hole punching** (`[P11]` model). |
| **v0.6 – v1.0** | **Cross-Platform Expansion (macOS, Linux, Mobile) & Security Audit** | Validate macOS (`NSPasteboard`, Keychain), Linux (`XFixes`, `ext-data-control-v1`, `libsecret`), Android & iOS companion apps speaking v1 E2EE wire protocol, MLS group rotation, extension sandbox, and external third-party audit. See [MASTER_FEATURE_BACKLOG.md](MASTER_FEATURE_BACKLOG.md) for all 30+ tracked areas. |

---

## Ordinary Engineering Challenges vs. Genuine Innovation Opportunities

### Ordinary Engineering Challenges (Solved Patterns, Execution & Testing Work)
1. **Packaging & Auto-Start Integration**: Building signed Windows MSIX / macOS `.dmg` / Linux `.deb`/Flatpak bundles, tray icons, and login-item registration (`SMAppService`, `systemd --user`).
2. **Rich Format Translation & Chunking**: Converting `CF_DIB`/`CF_HDROP` <-> `PNG`/URI lists, streaming large chunks with backpressure, and writing unit/compatibility test fixtures.
3. **NAT Traversal & E2EE Staging Relays**: Wiring standard ICE/STUN/TURN (`RFC 8445`) or encrypted WebSocket staging queues (`[P11]`).
4. **OS Keystore Adapters**: Wrapping `Security.framework` Keychain (macOS/iOS), `libsecret` Secret Service (Linux), and Android Keystore behind `SecretStore`.
5. **Cross-Language Core Reuse**: Moving `sync/` and `crypto/` into a shared Rust library (`PyO3`/`UniFFI`) once protocol stabilizes.

### Genuine Technical Innovation Opportunities (Where Product Differentiation Matters)
1. **Intent-Preserving Conflict & Race Arbitration**: Moving beyond naive "last writer overwrites clipboard" toward **context-aware arbitration** (e.g., detecting when a user is mid-paste or holding a fresh OTP/password locally, surfacing non-destructive quick-pick choices or "Hold in Inbox" without breaking ordinary `Ctrl+V` when there is no conflict).
2. **Privacy-Aware Sensitive Content Classification Without Cloud Leakage**: On-device lightweight classification (combining OS exclusion markers, active foreground application context, entropy/structure cues, and fast TTL decay) to suppress credentials locally while keeping false-positive friction low for normal developer text (API docs, UUIDs, terminal snippets).
3. **Graceful Cross-Platform Capability Negotiation ("Three-Gate Honesty")**: Instead of promising broken "magic invisible sync" on locked-down Wayland compositors (`Mutter`) or suspended iOS devices, inventing friction-minimal explicit handoffs (one-tap `UIPasteControl`, keyboard quick-send, Share Sheet target, and clear actionable status telling the user *which gate* stopped a copy and giving one-click recovery).
4. **Competing-Sync Coexistence**: Solving feedback-loop interactions when users run multiple clipboard managers or OS cloud clipboards simultaneously (e.g., Windows Cloud Clipboard + Phone Link + third-party sync, seen in UniClipboard `#2248`), via cryptographic provenance tags or adaptive conflict signatures.
