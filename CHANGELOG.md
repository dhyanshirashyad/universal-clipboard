# Changelog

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
