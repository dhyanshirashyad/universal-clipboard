# Preliminary Security Threat Model

## V0.9 trust and data boundaries

| Threat | V0.9 boundary | Residual risk |
| --- | --- | --- |
| Unknown network participant or expired guest | Short-lived pairing window, TLS certificate binding, explicit Ed25519 peer identity, session AEAD and replay checks, directional ACLs, and expiry enforcement | An authorized recipient can keep clipboard data beyond expiry. LAN discovery advertises the endpoint and device label. |
| Previously trusted or compromised peer | Current permission and expiry checks before sharing, transfer cancellation on permission changes, and trust removal before session shutdown | A peer may retain previously transmitted data. Partial transfer bytes can already have reached the endpoint before cancellation. |
| Sensitive or misattributed local copy | Windows privacy flags, one-copy and timed privacy controls, separate application and history policies, and bounded local heuristics | Windows clipboard ownership may be unknown or mediated by an unrelated process. Heuristics miss some secrets. |
| Access from an unlocked Windows session | App-level Privacy Lock, Windows Hello or app passcode, DPAPI-protected identity and vault keys, encrypted local backups | Code executing as the same Windows user can access the OS clipboard and may use DPAPI. Locking the app does not erase OS clipboard data. |
| Large or unsafe content | Authenticated bounded frames, file size and staging quotas, manifest and path validation, local verification before staging, and a bounded backup format | Trusted peers can still consume permitted CPU, memory, or disk. Target programs determine how pasted content and opened files are handled. |
| Disk and distribution exposure | Encrypted vault and privacy activity, staging cleanup, artifact SHA-256, a pinned Python build inventory, credential scan | Ready files are ordinary files on disk. Checksums need a trusted publication channel. Executable signing and independent assessment remain open. |

See [V0.9 privacy behavior and validation](PRIVACY_AND_SECURITY_V090.md).

This threat model applies the privacy and security principles from **Part II.5** and **Section 7** of the project requirements to Universal Clipboard v0.1. Clipboard data frequently holds high-value secrets (passwords, 2FA codes, tokens, recovery phrases, PII), giving it a far stricter risk profile than ordinary messaging.

---

## 1. Assets & Trust Boundaries

1. **Assets**:
   - Live clipboard text in transit and briefly in memory (`ClipboardEvent.text`, `InboxItem`).
   - Long-term `Ed25519` device private key and TLS X.509 identity (`device_ed25519_pkcs8`).
   - Per-pair shared root secrets (`pair_root_secret` inside `TrustedPeerStore`).
   - Local OS clipboard integrity (preventing unauthorized silent overwrite).
2. **Trust Boundaries**:
   - **Trusted**: Current local OS user session (`WindowsDpapiSecretStore`), explicitly paired peer devices whose `cert_fingerprint_sha256` and PIN were verified.
   - **Untrusted**: Local Wi-Fi / LAN network, mDNS broadcasts, unpaired devices, revoked devices, malformed network packets, and external links/markup inside clipboard text.

---

## 2. Threat Analysis Matrix (11 Required Risk Categories)

| # | Threat / Risk | Attack Vector & Impact | v0.1 Mitigations Implemented | Remaining Limitations / Gaps |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Passwords & authentication codes** | Copying a password or 6-digit OTP sends it over LAN or retains it in logs/history. | 1) Honors Windows exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard=0`, `CanIncludeInClipboardHistory=0`).<br>2) Heuristic filter blocks PEM keys, JWTs, GitHub PATs, AWS keys.<br>3) Short `120s` TTL.<br>4) Zero plaintext logged by default.<br>5) Pause / Allow-Send toggles. | Unlabeled arbitrary passwords and 6-digit OTP codes cannot be reliably distinguished from normal text by regex alone; already-copied secrets on a paired destination OS clipboard/history remain there until overwritten (`win+v` history outside our control). |
| **2** | **Personal information (PII)** | PII copied locally leaks to logs, discovery beacons, or unintended peers. | Redacted log summaries (`chars`, `bytes`, `sha256` prefix only); mDNS TXT contains only `v`, `id`, `name`; per-peer `allow_send` / `allow_receive` flags; Inbox-only mode option. | Any authorized paired device with `allow_send=True` receives permitted text unless paused or explicitly excluded. |
| **3** | **Unauthorized devices** | Unpaired LAN peer connects to listen port to inject or read clipboard events. | Sync connections require `peer.device_id` in `TrustedPeerStore` + matching pinned `cert_fingerprint_sha256` + live `Ed25519` signature + encrypted `sync_ready` proof (`pair_root_secret`). | During an open 120s pairing window, anyone who obtains the 6-digit PIN could attempt pairing (limited to 3 failed tries before lockout). |
| **4** | **Network interception / eavesdropping** | Passive LAN sniffer captures clipboard traffic or pairing secrets. | **TLS 1.3** (`ssl.TLSVersion.TLSv1_3`) encrypts every socket frame + inner **ChaCha20-Poly1305** E2EE using ephemeral **X25519** forward-secret keys. | Traffic timing, peer IP addresses, connection counts, and approximate packet lengths remain observable on the LAN (metadata leakage). |
| **5** | **Malicious / malformed messages** | Attacker sends 2 GB frame prefix, invalid UTF-8, corrupt JSON, or tampered ciphertext to crash/OOM receiver. | `read_frame` rejects `length == 0` or `length > 2 MiB` *before* reading body; strict JSON schema validation; AEAD `InvalidTag` drops tampered envelopes; bounded `1 MiB` text limit. | Unauthenticated TCP connections before `sync_hello` timeout (`5s`) could temporarily consume socket descriptors (no SYN-flood/rate limiter at OS firewall level). |
| **6** | **Replay attacks** | Attacker records and re-sends an earlier encrypted `ClipboardEvent` or pairing PIN proof. | 1) Strict monotonic `msg_counter > highest_recv_counter` per connection (`ReplayError`).<br>2) `(origin_device_id, event_id)` LRU deduplication.<br>3) `created_at_ms + ttl_seconds + skew` rejection.<br>4) Single-use pairing challenges consumed immediately on success. | Reconnecting across crashes resets per-session `msg_counter`, relying on fresh ephemeral `X25519` keys + `ttl_seconds` + in-memory dedup LRU (dedup LRU does not currently persist to disk across full process restarts). |
| **7** | **Device impersonation / MITM** | Rogue host spoofs a peer's mDNS name/IP or intercepts pairing TLS handshake. | 1) Identity derived from `SHA-256(Ed25519_pub)`, decoupled from IP/mDNS name.<br>2) Pairing binds actual TLS `server_cert_der` fingerprint into `Transcript` + `Ed25519` + `HMAC(PIN)`.<br>3) Sync binds `server_cert_fp` and verifies peer `Ed25519` signature + `pair_root_secret`. | On initial pairing (`CERT_NONE` on TLS socket before trust exists), an active MITM could force failed handshakes (DoS), though MITM cannot complete pairing without the 6-digit PIN. |
| **8** | **Clipboard injection** | Compromised or malicious peer overwrites clipboard right before paste (e.g., crypto address swap / command injection), or spoofs another paired peer's ID. | 1) Transport enforces `envelope.origin_device_id == authenticated_session_peer.device_id` (cannot spoof a 3rd peer).<br>2) Fresh-Local-Copy Guard prevents overwriting a fresh local copy.<br>3) Plain-text-only (`text/plain`) eliminates active HTML/file-execution payloads.<br>4) Per-peer `allow_receive` & Inbox-only modes. | If a **paired & authorized** peer is itself compromised and `auto_apply_remote=True`, it can write arbitrary plain text when no recent local copy is active. (User can switch to `Inbox-Only` mode or toggle `allow_receive=False`.) |
| **9** | **Accidental synchronization** | Infinite echo loops, duplicate copies, or syncing while screensharing/using sensitive apps. | Generation-aware + hash-aware `LoopGuard` suppresses own-write echoes; duplicate debounce coalesces double-fires; master `Sync Active` / `Allow Send` / `Allow Receive` toggles in UI & CLI. | Per-application exclusion (e.g., "never capture when KeePassXC/Bitwarden window has focus") is not yet implemented in v0.1 unless the password manager sets Windows exclusion clipboard formats. |
| **10** | **Insecure storage** | Malware or another local OS user reads device private key or `pair_root_secret` from `.uclip-data`. | On Windows, `WindowsDpapiSecretStore` encrypts keys and peer secrets via `CryptProtectData` bound to current Windows user + entropy (`[S10]`). `load_cert_chain` creates only a fleeting wiped temp file during TLS context initialization. | 1) Non-Windows `PosixFileSecretStore` falls back to `0o600` files without OS Keychain/Secret Service yet.<br>2) Same-user malware running under the logged-in Windows user account can still call `CryptUnprotectData` (inherent limit of user-scoped DPAPI without hardware HSM/PIN). |
| **11** | **Compromised or stolen devices** | A paired device is stolen or compromised after pairing. | Immediate **Unpair / Revoke** closes active sessions, deletes pinned credentials, and blocks future sync/reconnects permanently. | 1) Plaintext items *already delivered* to the stolen device or OS clipboard history before revocation cannot be remotely wiped.<br>2) Pairwise keys mean revoking Device B does not affect Device C, though a future multi-device group epoch (`MLS`) will be needed for group sync. |

---

## 3. Summary of Explicit Security Caveats for Users

- **Version 0.2.1 (see [SECURITY_AUDIT_V021.md](SECURITY_AUDIT_V021.md) & [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md)) has not undergone an external third-party security audit.**
- **Local-user compromise**: Any process executing as your own Windows user account has OS permissions to read your clipboard directly (`MITRE ATT&CK T1115 [S6]`) and invoke DPAPI as your user.
- **Plaintext in memory & Inbox**: Received clipboard items held in the in-memory `Inbox` reside in process RAM until evicted (`max 25` items), cleared via **Remove Peer** (purges that peer's queued items), or cleared on exit (`stop_async`).
- **Plaintext temp key flash**: Python's stdlib `ssl.SSLContext.load_cert_chain` requires a file path on disk; `identity.py` creates a `0o600` temp file, loads, overwrites with zeros in a scrubbed `bytearray` `finally` block, and deletes it within milliseconds at startup. On NTFS/SSD wear-leveling, zero-overwrite cannot guarantee physical flash erasure. (Future versions using `pyOpenSSL`/Rust `rustls` can load keys strictly in memory.)

---

## 4. V0.2.0 & V0.2.1 Packaging, Firewall & Hardening Review

A comprehensive audit ([SECURITY_AUDIT_V021.md](SECURITY_AUDIT_V021.md)) verified the following controls and remaining boundaries:

1. **Pairing Window & Concurrency Enforcement (`transport.py`, `pairing.py`)**: Inbound `pair_request` connections fail immediately before key allocation when no PIN challenge is active, and `_pairing_lock` prevents concurrent pairing race conditions. Both Initiator and Responder screens now display identical SAS + pinned SHA-256 fingerprint prefixes.
2. **Fail-Closed Identity & Trust Integrity (`identity.py`, `trust_store.py`)**: Refuses silently regenerating a new `device_id` when existing certs/trust stores remain without a private key, verifies `SHA-256(ed25519_pub) == device_id` and 32-byte key material on every store load/save, and blocks silent certificate replacement (`TrustStoreError`).
3. **Pre-Auth DoS & Flood Limits (`config.py`, `transport.py`)**: Restricts pre-authentication reads to `16 KiB` (`max_handshake_frame_bytes`), caps concurrent inbound sockets (`32`), and enforces sliding-window per-IP throttling after `12` failed/malformed attempts in `30s`.
4. **Packaging & Credential Hygiene (`build_windows.ps1`, `SettingsStore`)**: Non-secret preferences live cleanly in `settings.json`; PyInstaller builds are audited for 0 leaked `.dpapi`/`.pem`/secret files. See [SECURITY_AUDIT_V021.md](SECURITY_AUDIT_V021.md) for the `Get-AuthenticodeSignature Status: NotSigned` Windows SmartScreen root-cause analysis.
5. **Firewall & Network Exposure (`0.0.0.0:47831`)**: Listening on all interfaces exposes TCP port `47831` on local subnets; unpaired `sync_hello` frames fail closed (`unpaired_or_untrusted_device`). Users should allow access **only on Private networks** in Windows Defender Firewall.

---

## 5. Multi-Device Mesh Threat Model Additions (V0.6.0)

Expanding from two devices to an $N$-device mesh introduces cluster-specific risks mitigated in V0.6.0:

| Multi-Device Threat | V0.6.0 Mitigation | Residual Risk / Scope Boundary |
| :--- | :--- | :--- |
| **Unauthorized Transitive Trust / Event Forwarding** | Non-forwarding mesh invariant: `SyncEngine` never re-broadcasts remote events and transport checks `env.origin_device_id == authenticated_session_peer.device_id`. Pairing A-B and B-C never trusts A-C. | Malicious local software on an explicitly trusted Node B could independently copy local clipboard content unless Node B is suspended, revoked, or blocked. |
| **Blocked Peer Re-Entry & Persistent Ban Evasion** | `TrustedPeerStore` (`schema v2`) stores persistent DPAPI-protected `BlockedPeer` records checked on TLS accept, mDNS discovery connect, manual `pair_with_peer`, and `sync_hello` (`blocked_rejections` counter). Unblocking still requires fresh interactive PIN pairing. | Blocking relies on cryptographic Ed25519 `device_id`; re-installing with freshly generated keys on a wiped machine produces a new `device_id` (and still requires explicit PIN knowledge). |
| **Stale Permission / Suspend Race on Live Sessions** | `set_peer_permissions` and `suspend_peer_sync` immediately invoke `transport.refresh_live_peer(device_id)` on the asyncio loop, updating `session.peer` permissions/suspended flags live without requiring disconnect/reconnect. | Items already dispatched into an OS clipboard or completed file stage before suspend/revoke remain on the recipient host. |
| **Peer-Table / Discovery Memory Exhaustion** | Enforces bounded `max_paired_peers` (default `32`), `max_discovered_peers` (`128` with oldest-entry eviction), `max_file_transfer_history` (`200`), and per-session `64`-item / `8`-chunk queues transitioning overloaded peers to `DEGRADED`. | Full mesh TLS sockets scale $O(N^2)$ within the 32-peer ceiling; tested empirically through 10 nodes (45 active TLS 1.3 links). |

---

## 6. Persistent Clipboard History Vault & Sync Threat Model (V0.7.0)

Storing historical clipboard items expands the threat surface from transient in-memory data to persistent disk artifacts and opt-in delta replication:

| History / Privacy Threat | V0.7.0 Mitigation | Residual Risk / Scope Boundary |
| :--- | :--- | :--- |
| **Plaintext Disk Leakage in SQLite / Blobs / Thumbnails** | Master 256-bit `history_master_key_v1` sealed in Windows DPAPI (`SecretStore`). Every SQLite `payload_enc` row and `.uclipenc` CAS blob/thumbnail is encrypted with **ChaCha20-Poly1305** + explicit HKDF subkeys & AAD binding. Blinded 63-bit `HMAC-SHA256` search tokens store zero plaintext strings in `history.db`. | Deterministic token HMACs allow same-term co-occurrence frequency inference if an offline attacker captures `history.db` without DPAPI access. Same-user local malware can call DPAPI directly. Deletion unlinks SQLite rows/CAS blobs but cannot defeat SSD flash wear-leveling. |
| **Secret / Password Capture into Persistent Vault** | Respects `history_enabled`, `history_paused`, OS privacy exclusion markers, user-configured `.exe` exclusions (`GetClipboardOwner`/`GetForegroundWindow`), category exclusions, and `SharingPolicy.sensitive_reason` across plain text, HTML, and RTF (including on incoming `hist_item`). | Heuristic filtering cannot catch arbitrary passwords or unlabeled secrets. Executables run elevated (Admin/SYSTEM) may restrict non-elevated `OpenProcess` path queries, falling back cleanly without crashing. |
| **Script / HTML Execution & Recall Loops** | `HistoryView` renders HTML strictly inside read-only plain text controls (`QPlainTextEdit`, no QtWebEngine) and decodes PNG thumbnails safely via bounded pure-stdlib codec; `mark_recall_suppression` prevents re-recording recalled copies. | Copying recalled file/snippet text back to OS clipboard still relies on downstream target applications handling pasted data safely. |
| **Unauthorized History Sync & Bulk Archive Exposure** | `history_sync_enabled` is **OFF by default**; enabling only syncs newly captured/modified deltas (`hist_item`/`hist_meta`/`hist_delete`), never dumps pre-existing history upon initial pairing, enforces `env.origin_device_id == session.peer.device_id`, and never mutates the recipient's live Windows clipboard. Revoking a peer purges unpinned remote history entries from that device. | Items pinned locally by the user from a revoked peer intentionally remain preserved locally unless deleted by the user. |
| **DB Corruption / Crash Orphans / Disk Exhaustion** | Rejects files exceeding `history_max_item_bytes` (`16 MiB`), enforces configurable caps (`history_max_entries=5000`, `256 MiB`, age limits) protecting pinned items, cleans crashed `.tmp` files on open, and quarantines corrupted `history.db` (`history.db.corrupt.*`) while rebuilding cleanly. | Severe disk-full failures during SQLite commits cannot sync items until disk space recovers cleanly. |
