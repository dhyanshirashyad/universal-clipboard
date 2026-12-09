# Research Traceability Matrix

This document connects design and code decisions in **Universal Clipboard v0.1** directly back to the foundational research document:
- **Primary Reference**: *Clipboard Project — Foundational Research and Technical Education* (December 8, 2026), Google Doc ID `1IUk9QoA0NjYIaktGnb2SV24gEvJOdzK3RFXFCxZrM8E` ([view source doc](https://docs.google.com/document/d/1IUk9QoA0NjYIaktGnb2SV24gEvJOdzK3RFXFCxZrM8E/edit)).

---

## 1. Traceability Mapping (Foundational Research -> Prototype Implementation)

| Research Section & Finding | Concrete Decision / Implementation in v0.1 | Exact Files / Symbols |
| :--- | :--- | :--- |
| **Part I & Figure 1 ("Three Gates: Access, Delivery, Write")** | Modeled capture, transport, and local apply as separate explicit milestones; failures degrade cleanly without pretending paste succeeded. | `sync/models.py` (`EventOutcome`), `sync/engine.py`, `logging_setup.py` (`stage` tags) |
| **Part I & Part IX ("Desktop plain text strongest baseline")** | Scoped v0.1 to plain UTF-8 text on awake desktop LAN peers; avoided unverified cross-OS rich/mobile promises. | `config.py`, `clipboard/windows_win32.py`, `docs/PLATFORM_COMPATIBILITY.md` |
| **Part II.1 ("Missing vs empty vs invalid text; Unicode preservation")** | Explicit `ClipboardReadStatus` enum (`OK`, `EMPTY`, `UNSUPPORTED_FORMAT`, `SENSITIVE_EXCLUDED`, `BUSY_LOCKED`); no automatic NFC/NFKC normalization `[N8]`. | `clipboard/base.py` (`ClipboardReadStatus`), `sync/models.py` (`ClipboardEvent`) |
| **Part II.1 & Part III Windows ("OpenClipboard contention & HWND_MESSAGE / AddClipboardFormatListener")** | Dedicated Win32 `HWND_MESSAGE` thread (`WM_CLIPBOARDUPDATE`), 6-retry `OpenClipboard` backoff, non-NULL `owner_hwnd` for `EmptyClipboard`/`SetClipboardData` `[W1, W2]`. | `clipboard/windows_win32.py` (`WindowsClipboardAdapter`) |
| **Part II.2 ("Do NOT run interactive clipboard watcher in Session 0")** | Runs strictly as an interactive user-session desktop GUI or daemon process (`[W5]`). | `app/gui.py`, `app/cli.py`, `docs/ADR.md` (ADR-12) |
| **Part II.3 ("Discovery vs Identity vs Reachability; mDNS limits")** | `device_id` derived from SHA-256 of Ed25519 pubkey (decoupled from IP); mDNS (`_uclip._tcp.local.`) treated as untrusted candidate discovery with direct `host:port` fallback `[N3]`. | `crypto/identity.py`, `discovery/mdns.py`, `network/transport.py` |
| **Part II.4 ("Lamport logical clocks, no wall-clock ordering")** | Causal ordering via `LamportClock` (`L = max(L, L_remote) + 1`) + `(L, origin_device_id, event_id)` tie-breaker; wall clock bounded strictly for TTL `[N7]`. | `sync/engine.py` (`SyncEngine`), `sync/policy.py` |
| **Part II.4 ("Feedback loop suppression beyond sleep timers")** | `LoopGuard` registers `begin_own_write(sha256)` pre-write and `finish_own_write(seq_after, sha256)` post-`CloseClipboard()`, suppressing echoes without blocking rapid distinct local copies. | `sync/loop_guard.py` (`LoopGuard`) |
| **Part II.4 ("Idempotent retry after lost receipt")** | Bounded LRU cache of `(origin_device_id, event_id) -> SyncReceipt` returning `ALREADY_PROCESSED` without rewriting OS clipboard. | `sync/loop_guard.py`, `sync/engine.py` |
| **Part II.4 & Part V ("Simultaneous copy race protecting user intent")** | Fresh-Local-Copy Guard (`local_copy_guard_seconds = 3.0`) keeps recent local clipboard intact and holds concurrent remote clip in `Inbox` (`HELD_IN_INBOX`). | `sync/engine.py`, `app/gui.py` (Inbox + manual Apply) |
| **Part II.5 ("Pairing ceremony, TLS + E2EE AEAD, DPAPI, log redaction")** | 6-digit PIN + X25519 + Ed25519 + TLS cert fingerprint channel binding `[S8]`; TLS 1.3 `[S1]` + directional ChaCha20-Poly1305 AEAD `[S2]`; Windows DPAPI `[S10]`; SHA-256 log redaction `[S7]`. | `crypto/pairing.py`, `crypto/e2ee.py`, `storage/secret_store.py`, `logging_setup.py` |
| **Part II.5 & Part III Windows ("OS exclusion markers")** | Checks `ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard`, `CanIncludeInClipboardHistory` before reading text `[W3]`. | `clipboard/windows_win32.py` (`_is_sensitive_excluded`) |
| **Part III & Part IX ("Wayland compositor variance, macOS changeCount, mobile rules")** | Documented secondary adapters honestly (`LinuxClipboardAdapter`, `MacOSClipboardAdapter`) without claiming untested compatibility or bypassing Android/iOS restrictions. | `clipboard/linux_adapter.py`, `clipboard/macos_adapter.py`, `docs/PLATFORM_COMPATIBILITY.md` |
| **Part IV ("KDE Connect, UniClipboard, ClipCascade, LocalSend, Syncthing")** | Adopted Syncthing-style pubkey-hash `device_id` `[P27]`, KDE Connect 500ms macOS `changeCount` pattern `[P2]`, UniClipboard Engine crypto/wire boundary separation `[P30, P31]`, and LocalSend-style explicit accept/inbox semantics `[P17]` — writing 100% clean-room Python code with zero GPL/AGPL code copied. | `crypto/identity.py`, `clipboard/macos_adapter.py`, `network/`, `sync/`, `docs/DEPENDENCIES_AND_TECH.md` |

---

## 2. Verification Findings, Corrections, and Gaps Identified During Implementation

1. **Microsoft Learn Format Name Discrepancy (`CanUploadToCloudClipboard`)**:
   - *Foundational Research*: Part II.5 / `[W3]` referred to Windows cloud opt-out controls conceptually as "cloud opt-out formats".
   - *Official Docs Verification (`learn.microsoft.com`)*: Microsoft's documented Win32 format string is **`CanUploadToCloudClipboard`** (with some external references writing `CanUploadClipboardDataToCloud`). `WindowsClipboardAdapter` checks both plus `ExcludeClipboardContentFromMonitorProcessing` and `CanIncludeInClipboardHistory`.
2. **Win32 `OpenClipboard(NULL)` + `SetClipboardData` Error (`winerror=5`)**:
   - *Gap identified in implementation*: Microsoft's `EmptyClipboard()` / `SetClipboardData()` requires a valid non-NULL `HWND` owner (calling `OpenClipboard(None)` causes `SetClipboardData` to fail with `ERROR_ACCESS_DENIED`). Fixed by passing `self._hwnd` or an ephemeral message-only `STATIC` `HWND`.
3. **Win32 `GetClipboardSequenceNumber()` Post-`CloseClipboard()` Shift (`1195 -> 1198`)**:
   - *Practical discovery not noted in desk research*: Reading `GetClipboardSequenceNumber()` *before* `CloseClipboard()` yielded a stale sequence number (`1195`) compared to the `WM_CLIPBOARDUPDATE` event (`1198`) fired after `CloseClipboard()` committed the formats. Fixed by reading `seq_after` *after* `CloseClipboard()` AND adding a 1-second small-delta hash fallback in `LoopGuard`.
4. **Python `ssl.SSLContext` Self-Signed Client Certs (`CERT_OPTIONAL` Rejection)**:
   - *Practical discovery*: OpenSSL aborts TLS 1.3 handshakes on `CERT_OPTIONAL` when a client sends a self-signed cert without a trusted CA (`X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT`). Resolved cleanly using TLS 1.3 server-cert `tls-server-end-point` channel binding + Ed25519 signed `sync_hello` mutual authentication.
5. **External Tools Requested in Prompt vs. Environment**:
   - The prompt mentioned GitHub, Firecrawl, and Scite plugins; none were installed in this Antigravity environment. Supplemental verification was performed using `search_web` against `learn.microsoft.com` and PyPI/official docs, and the primary research document was read directly via the newly installed `gdocs` plugin (`1IUk9QoA0NjYIaktGnb2SV24gEvJOdzK3RFXFCxZrM8E`).
