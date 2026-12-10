# System Architecture

Universal Clipboard v0.7 separates **OS clipboard integration**, **synchronization logic**, **cryptographic trust**, **multi-device TLS 1.3 mesh transport**, **LAN discovery**, **chunked file transfers**, **encrypted persistent clipboard history**, and the **PySide6 user interface** behind explicit module boundaries. This structure directly implements the architectural vocabulary from **Part II.6**, the **Three Gates** model from **Part V**, V0.6 multi-device peer-mesh design, and V0.7 content management.

---

## 1. High-Level Layered Architecture

```mermaid
flowchart TD
    UI["User Interfaces (Tkinter GUI / Interactive CLI)"]
    CTRL["ApplicationController (Lifecycle & Asyncio Coordinator)"]

    subgraph Core["Platform-Independent Core"]
        SYNC["SyncEngine (Lamport Clock, Conflict Guard, Inbox)"]
        POLICY["SharingPolicy (Size Caps, TTL, Heuristic Secret Filter)"]
        LOOP["LoopGuard (Own-Write Generation + SHA-256 + Dedup LRU)"]
        CRYPTO["Crypto Layer (Ed25519 Identity, X25519 Pairing, ChaCha20-Poly1305 AEAD)"]
    end

    subgraph IO["Network & Discovery"]
        TRANS["PeerTransportManager (TLS 1.3 Server/Client, Reconnect Supervisor)"]
        FRAME["Length-Prefixed JSON Wire Framing (2 MiB Bound)"]
        MDNS["MdnsDiscoveryService (_uclip._tcp.local. via AsyncZeroconf)"]
    end

    subgraph Adapters["Platform-Specific Adapters"]
        WIN["WindowsClipboardAdapter (Win32 HWND_MESSAGE + WM_CLIPBOARDUPDATE)"]
        VIRT["VirtualClipboardAdapter (Isolated In-Memory Simulator)"]
        NIX["LinuxClipboardAdapter & MacOSClipboardAdapter (Untested Skeletons)"]
        SEC["SecretStore (Windows DPAPI CryptProtectData / POSIX Fallback)"]
        TRUST["TrustedPeerStore (Paired Peer Registry)"]
    end

    UI --> CTRL
    CTRL --> SYNC
    CTRL --> TRANS
    CTRL --> MDNS
    SYNC --> POLICY
    SYNC --> LOOP
    SYNC --> WIN
    SYNC --> VIRT
    SYNC --> NIX
    TRANS --> CRYPTO
    TRANS --> FRAME
    CRYPTO --> SEC
    CRYPTO --> TRUST
    TRANS --> TRUST
```

---

## 2. Three-Gate Data Pipeline (Research Part V Alignment)

Every clipboard transfer must clear three independent gates. Failure at any gate degrades safely without crashing or leaking clipboard plaintext into logs:

```mermaid
flowchart LR
    G1["Gate 1: Source Access"] --> G2["Gate 2: Authenticated Delivery"] --> G3["Gate 3: Destination Write"] --> PASTE["Target App Paste (OS-Mediated)"]

    G1 -->|Blocked: Busy / Sensitive / Unsupported| F1["Skip Safely & Log Redacted Reason"]
    G2 -->|Stalled: Offline / Unpaired / Tampered| F2["Reconnect with Backoff / Reject Auth / Expire TTL"]
    G3 -->|Conflict: Fresh Local Copy / Manual Mode| F3["Hold in Received Inbox for Explicit Apply"]
```

---

## 3. Component Responsibilities

| Package / Module | Responsibility | Platform-Specific? |
| :--- | :--- | :--- |
| `uclip.config` | Runtime limits (`max_text_bytes`, `default_ttl_seconds`, `local_copy_guard_seconds`), privacy switches. | No |
| `uclip.logging_setup` | Redacted summaries (`<redacted chars=... bytes=... sha256=...>`) and `TraceRingBuffer` for UI/CLI visibility. | No |
| `uclip.storage.secret_store` | Encrypts sensitive blobs at rest (`WindowsDpapiSecretStore` on Windows; `0o600` file fallback on POSIX). | **Yes** |
| `uclip.storage.trust_store` | Persists `PairedPeer` & `BlockedPeer` records (`schema v2`: ID, cert FP, Ed25519 pubkey, `pair_root_secret`, send/recv/suspended flags, persistent blocklist). | No (uses `SecretStore`) |
| `uclip.crypto.identity` | Generates Ed25519 keypair, derives `device_id`, builds self-signed X.509 cert & TLS 1.3 contexts. | No |
| `uclip.crypto.pairing` | One-time 6-digit PIN challenge (TTL + 3-attempt lockout), X25519 + Ed25519 + TLS cert fingerprint binding. | No |
| `uclip.crypto.e2ee` | Per-session directional `ChaCha20-Poly1305` AEAD keys (`HKDF-SHA256`), monotonic counters, AAD validation. | No |
| `uclip.clipboard.base` | Abstract `ClipboardAdapter`, `ClipboardReadStatus` (`OK`, `EMPTY`, `SENSITIVE_EXCLUDED`, `BUSY_LOCKED`, `UNSUPPORTED_FORMAT`), `AdapterCapabilities`. | Interface only |
| `uclip.clipboard.windows_win32` | Native Win32 `ctypes` message-only window (`HWND_MESSAGE`), `AddClipboardFormatListener`, `CF_UNICODETEXT`, Windows privacy marker checks. | **Yes (Windows)** |
| `uclip.clipboard.virtual` | Isolated in-memory clipboard with fault injection for dual-instance testing on 1 PC. | Test/Sim |
| `uclip.clipboard.linux_adapter` / `macos_adapter` | Secondary desktop prototypes (`xclip`/`wl-paste` and `NSPasteboard`/`pbpaste`) marked untested on physical OS. | **Yes (Linux/macOS)** |
| `uclip.sync.policy` | Size caps, TTL expiry + clock-skew check, heuristic secret patterns. | No |
| `uclip.sync.loop_guard` | Own-write provenance `(seq_after, sha256)` + in-flight tracking + duplicate debounce + `(origin, event_id)` LRU. | No |
| `uclip.sync.engine` | Lamport logical clock, conflict guard (`fresh_local_copy_protected`), Inbox management, receipt generation. | No |
| `uclip.network.framing` | 4-byte big-endian length-prefixed JSON wire protocol with strict `2 MiB` ceiling. | No |
| `uclip.network.transport` | TLS 1.3 TCP server/client, channel-bound Ed25519 auth, simultaneous-dial tie-breaking, heartbeats, exponential-backoff reconnect. | No |
| `uclip.discovery.mdns` | `_uclip._tcp.local.` mDNS advertisement & browsing with graceful fallback when multicast is blocked. | Minor network variance |
| `uclip.history.*` | Encrypted SQLite WAL + CAS vault (`HistoryStore`, `HistoryCryptoVault`), stdlib PNG thumbnails, `HistoryManager` async worker, exclusions, retention & opt-in incremental LWW history sync. | No (uses `SecretStore`) |
| `uclip.app.*` | `ApplicationController`, PySide6 `UniversalClipboardWindow` (`uclip.ui`), `WindowsSystemTray`, `Win32HotkeyListener` (`hotkey.py`), `SingleInstanceGuard`, and `cli`. | UI/Tray/Hotkey Win32 |
| `uclip.files.*` | `FileTransferManager`, `StagingManager`, `ft_batch` small-file batching, shared single-walk multi-peer `CF_HDROP` streaming & SHA-256 verification (`256 KiB` binary AEAD chunks). | Staging FS |

---

## 4. Multi-Device Peer-to-Peer Mesh Architecture (V0.6.0)

```mermaid
flowchart LR
    A["PC A (Origin)"] <-->|"TLS 1.3 + ChaCha20 (Direct)"| B["PC B (Healthy)"]
    A <-->|"TLS 1.3 + ChaCha20 (Direct)"| C["PC C (Healthy)"]
    A <-.->|"DEGRADED (Queue / Slow Link Isolated)"| D["PC D (Slow / Backlogged)"]
    B <-->|"TLS 1.3 + ChaCha20 (Explicit Pair)"| C
    A -.->|"Non-Forwarding Invariant (Never Relays)"| E["Edge PC E (Only paired w/ A)"]
```

- **Direct Authenticated Mesh vs. Coordinator/Relay**: Every device pairs explicitly via PIN + X25519 + Ed25519 + TLS cert pinning, eliminating single points of failure, relay bottlenecks, and unauthorized transitive trust (`A <-> B <-> C` never forwards `A`'s events to `C` unless `A` and `C` explicitly paired).
- **`O(1)` Shared Fanout Work**: `PeerTransportManager.broadcast_event()` serializes/compresses/chunks `_PreparedWireEvent` once per clipboard event across all `N-1` eligible peers (`wire_cache_saves`), and `FileTransferManager.submit_file_selection()` executes `walk_source_selection` (stat + SHA-256) once per batch (`shared_walk_saves`) while keeping per-peer streams, approvals, and cancellations isolated.
- **Per-Peer Isolation & Health**: Slow sockets queue into bounded 64-item clipboard / 8-chunk queues cleanly, transitioning stalled sessions to `DEGRADED` (`degraded_queue_threshold`, `degraded_rtt_ms`) without stalling healthy peers. Canonical simultaneous-dial stagger (`220 ms` in V0.8.0) and age/activity checks prevent delayed SYN retries from tearing down active transfer links.
- **V0.8.0 Zero-Base64 Binary AEAD Transport**: Inside the encrypted `sync_ready` handshake, peers negotiate `bin_aead_v1` and `ft_batch_v1`. Capable peers frame binary clipboard/file payloads (`0x02` wire prefix, 47-byte `ChaCha20-Poly1305` binary header + raw payload bytes sharing the monotonic per-session replay counter cleanly) while seamlessly falling back to V0.7 JSON-base64 for legacy peers.

---

## 5. Threading and Concurrency Model

1. **Win32 Clipboard Thread (`uclip-win32-clipboard`)**: Runs a blocking `GetMessageW` pump for the invisible `HWND_MESSAGE` window so `WM_CLIPBOARDUPDATE` arrives instantaneously without polling, coalesced over an `8 ms` Win32 settle window (`controller.py`).
2. **Asyncio Networking Thread (`uclip-asyncio`)**: Runs `PeerTransportManager`, `FileTransferManager`, `MdnsDiscoveryService`, heartbeats, encryption/decryption, and `SyncEngine` state transitions cleanly on one single-threaded event loop (preventing socket race conditions).
3. **History Background Worker (`uclip-history-worker`) & Hotkey Pump (`uclip-win32-hotkey`)**: Serializes SQLite WAL + `ChaCha20-Poly1305` disk encryption off the sync and UI threads so live clipboard sync stays unaffected, while `Win32HotkeyListener` waits on a message-only window for `WM_HOTKEY`.
4. **UI Main Thread (PySide6 Qt 6)**: Owns Qt widgets exclusively via immutable `AppStatusSnapshot` -> `uclip.ui.viewmodels` projections, virtualized `QAbstractListModel` views, `_last_render_key` widget diffing across all views (including `SettingsView`), and event-driven wakeups (`hide_to_tray()` pauses `_refresh_timer` cleanly to achieve `0.0%` idle CPU).

---

## 6. Encrypted Clipboard History & Content Management Pipeline (V0.7.0 – V0.8.0)

- **Privacy Gates First**: Capture evaluates `history_enabled`, `history_paused`, OS privacy exclusion formats, excluded source-app `.exe` names (`get_source_app_name` — skipped cleanly when history is disabled/paused in V0.8.0), excluded content categories, `LoopGuard` recall suppression (avoiding duplicates when copying an item back out of history), and `SharingPolicy.sensitive_reason` across plain text/HTML/RTF before writing any disk record.
- **Encrypted Vault (`%LOCALAPPDATA%\UniversalClipboard\<profile>\history\`)**: `HistoryStore` (`SCHEMA_VERSION = 2` with `idx_items_stats_cover`, 16 MiB SQLite cache, 64 MiB mmap, and write-invalidated `stats()` cache) stores AEAD-encrypted rows inside `history.db` + blinded 63-bit HMAC tokens inside `item_tokens` (`WITHOUT ROWID`), plus refcounted `.uclipenc` CAS blobs & thumbnails.
- **Opt-In Sync Boundary**: Enabling `history_sync_enabled` replicates only newly copied items and metadata/deletion deltas (`hist_item`/`hist_meta`/`hist_delete`), preserves existing archive privacy on initial pairing, converges deterministically via `(meta_clock, updated_at_ms)` LWW, and never mutates the recipient's live Windows clipboard.
