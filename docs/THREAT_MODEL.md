# Preliminary Security Threat Model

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

- **Version 0.2.0 (building on v0.1.0/v0.1.1) has not undergone an external third-party security audit.**
- **Local-user compromise**: Any process executing as your own Windows user account has OS permissions to read your clipboard directly (`MITRE ATT&CK T1115 [S6]`) and invoke DPAPI as your user.
- **Plaintext in memory & Inbox**: Received clipboard items held in the in-memory `Inbox` reside in process RAM until evicted (`max 25` items) or process exit.
- **Plaintext temp key flash**: Python's stdlib `ssl.SSLContext.load_cert_chain` requires a file path on disk; `identity.py` creates, loads, zero-fills, and deletes a temporary file within milliseconds at startup. On NTFS/SSD wear-leveling, zero-overwrite cannot guarantee physical flash erasure. (Future versions using `pyOpenSSL`/Rust `rustls` can load keys strictly in memory.)

---

## 4. V0.2.0 Packaging, Firewall & Networking Security Review

A targeted code-level security review for Windows packaging and multi-machine LAN operation verified the following controls and remaining boundaries:

1. **Pairing Window Enforcement Hardened (`transport.py`)**: Fixed responder pre-allocation in `_handle_incoming_pairing` so inbound `pair_request` connections now fail immediately **before** allocating an ephemeral X25519 keypair or sending `pair_challenge` unless a PIN challenge is actively open.
2. **Packaging & Credential Hygiene (`build_windows.ps1`, `SettingsStore`)**:
   - Separate `SettingsStore` (`%LOCALAPPDATA%\UniversalClipboard\default\settings.json`) persists non-secret booleans and UI theme only — never private keys, peer secrets, PINs, or clipboard text.
   - Build pipeline explicitly excludes `.uclip-data/`, `*.dpapi`, `*.pem`, and `trusted_peers*` and fails the build if any match inside `packaging/`, `build/`, or `dist/`.
   - First boot on each computer independently generates a fresh Ed25519 keypair under Windows DPAPI.
3. **Firewall & Network Exposure (`0.0.0.0:47831`)**:
   - Listening on all interfaces exposes TCP port `47831` on every local subnet (Wi-Fi, Ethernet, VPN, WSL). Any peer failing pinned TLS fingerprint + `Ed25519` signature + `sync_ready` is rejected cleanly (`unpaired_or_untrusted_device`).
   - Still, **no OS firewall modification is performed automatically**, and unauthenticated TLS handshake floods against `47831` are bounded only by `connect_timeout_seconds = 5.0` and frame ceilings (`2 MiB`), without per-IP rate limiting in v0.2.
   - **Operational rule**: Always choose **Private networks** (never *Public*) when allowing `UniversalClipboard.exe` in Windows Defender Firewall.
4. **Unsigned Binary / SmartScreen Trade-off**: Because the V0.2 portable `.exe` is unsigned, users must verify binary provenance locally (e.g., SHA-256 hash or local build) rather than bypassing SmartScreen blindly on arbitrary downloads.
