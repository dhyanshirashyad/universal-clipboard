# System Architecture

Universal Clipboard v0.6 separates **OS clipboard integration**, **synchronization logic**, **cryptographic trust**, **multi-device TLS 1.3 mesh transport**, **LAN discovery**, **chunked file transfers**, and the **PySide6 user interface** behind explicit module boundaries. This structure directly implements the architectural vocabulary from **Part II.6**, the **Three Gates** model from **Part V**, and the V0.6 multi-device peer-mesh design.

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
| `uclip.app.*` | `ApplicationController`, PySide6 `UniversalClipboardWindow` (`uclip.ui`), `WindowsSystemTray`, `SingleInstanceGuard`, and `cli`. | UI/Tray Win32 |
| `uclip.files.*` | `FileTransferManager`, `StagingManager`, shared single-walk multi-peer `CF_HDROP` streaming & SHA-256 verification (`128 KiB` chunks). | Staging FS |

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
- **Per-Peer Isolation & Health**: Slow sockets queue into bounded 64-item clipboard / 8-chunk queues cleanly, transitioning stalled sessions to `DEGRADED` (`degraded_queue_threshold`, `degraded_rtt_ms`) without stalling healthy peers. Canonical simultaneous-dial stagger (`35 ms`) and age/activity checks prevent delayed SYN retries from tearing down active transfer links.

---

## 5. Threading and Concurrency Model

1. **Win32 Clipboard Thread (`uclip-win32-clipboard`)**: Runs a blocking `GetMessageW` pump for the invisible `HWND_MESSAGE` window so `WM_CLIPBOARDUPDATE` arrives instantaneously without polling.
2. **Asyncio Networking Thread (`uclip-asyncio`)**: Runs `PeerTransportManager`, `FileTransferManager`, `MdnsDiscoveryService`, heartbeats, encryption/decryption, and `SyncEngine` state transitions cleanly on one single-threaded event loop (preventing socket race conditions).
3. **UI Main Thread (PySide6 Qt 6)**: Owns Qt widgets exclusively via immutable `AppStatusSnapshot` -> `uclip.ui.viewmodels` projections and dispatches controller actions via `submit_coro`.
