# Future Development Roadmap

Consistent with **Section 13** and **Part VIII–IX** of the foundational research, Universal Clipboard v0.1 establishes a verified Windows LAN plain-text baseline. The roadmap below sequences future milestones while distinguishing **ordinary engineering work** from **genuine technical innovation opportunities**.

---

## Staged Development Plan

| Version | Target Milestone | Scope & Key Deliverables |
| :--- | :--- | :--- |
| **v0.1 – v0.1.1** | **Preliminary Prototype & Simplified UI (Verified Loopback + Win32)** | Win32 `HWND_MESSAGE` listener, DPAPI secrets, TLS 1.3 + X25519 + ChaCha20-Poly1305, 6-digit PIN pairing, Lamport + LoopGuard + Conflict Inbox, mDNS, Light/Dark simplified UI, guided pairing wizard, settings, and Developer Mode. |
| **v0.2** | **Windows Standalone Packaging & Physical Two-PC Readiness** | Standalone PyInstaller `UniversalClipboard.exe` + custom `.ico`, `%LOCALAPPDATA%` identity/settings isolation, `ifaddr` LAN IPv4 ranking (APIPA/VPN/WSL filtering), `stale_relative_to_newer_clipboard` fix + `sync_ready` Lamport clock sync, deterministic port `47831` with fallback, sleep/wake IP monitor, Network & Firewall Help dialog, and physical two-PC installation & troubleshooting guides. |
| **v0.2.1 (Current)** | **Security Audit, Hardening & Adversarial Validation** | Fail-closed identity/trust validation preventing silent replacement, 16 KiB pre-auth frame ceiling, connection cap (32) & sliding-window IP throttling, serialized pairing lock, mutual Responder+Initiator SAS/fingerprint display, temporary `Disconnect` vs. `Pause` vs. permanent `Remove` (with Inbox purge), PE VersionInfo metadata, live OSV dependency & AST audit, and `tests/test_security_audit_v021.py`. |
| **v0.2.x / v0.3-prep** | **Cross-Platform Desktop Validation (Linux & macOS)** | Validate `LinuxClipboardAdapter` on real X11 (`XFixes`) and Wayland (`ext-data-control-v1` on KWin/Sway vs Mutter fallback UX); validate `MacOSClipboardAdapter` on macOS 15+ (`AppKit.NSPasteboard` + `TN3179` local-network privacy + Keychain `SecItemAdd`); add Secret Service (`libsecret`) on Linux; persist dedup cache across restarts (SQLite); add optional Windows System Tray minimize behavior. |
| **v0.3** | **Rich Text, Images, and Explicit File Handoff** | Support bounded `image/png` (compressed/hashed, max size cap) and sanitized `text/html` alongside `text/plain`; implement **explicit user-confirmed file handoff** (streaming chunked `CF_HDROP` / file bytes via LocalSend-style accept prompt rather than blind silent file copying). |
| **v0.4** | **Internet-Based Sync & Hybrid Relay** | Add ICE/STUN/TURN or NAT-hole-punching P2P transport + optional untrusted E2EE temporary staging relay (UniClipboard `[P11]` model: server holds ciphertext TTL blobs only until peer receipt, zero plaintext key access). |
| **v0.5** | **Mobile Integration (Android & iOS/iPadOS)** | Native **Kotlin** Android app (Share Sheet receiver, foreground/keyboard explicit copy sender, background receive test matrix across API 29–37 & OEMs, Android Keystore) and native **Swift** iOS/iPadOS companion (`UIPasteControl`, Share Extension, App Intents/Shortcuts, Inbox UI, APNs wake hints, Keychain). All speaking the shared v1/v2 E2EE wire protocol. |
| **v0.6** | **Improved Device Management & Group Security** | QR-code pairing for mobile cameras; multi-device group key rotation / **epoch-based forward & post-compromise secrecy** (e.g., MLS RFC 9420 `[S5]` or pairwise rekeying on revocation); per-device clipboard history window & remote clear-pending option. |
| **v0.7** | **Performance Optimization & UX Polish** | Optional core migration of crypto/sync/framing into a shared **Rust** FFI crate (`uniffi` / PyO3) for mobile + desktop parity; system tray / menu-bar native icons (`SMAppService`, Windows startup toggle); per-source-app exclusion list (e.g., ignore password manager windows via `GetForegroundWindow` + process allow/deny list). |
| **v1.0** | **Security Hardening, Packaging & Distribution** | Independent security audit of pairing & E2EE state machine; signed/notarized desktop installers (MSIX/InnoSetup, `.dmg` notarized, AppImage/Flatpak); App Store / Play Store policy compliance verification. |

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
