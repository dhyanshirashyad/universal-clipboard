# Security Architecture Guide (v0.2.1)

V0.9 preserves the TLS 1.3, Ed25519, X25519, and application AEAD design described below. It adds capture and transport privacy gates, expiring trust, independent content and direction permissions, portable authenticated backups, and a separate DPAPI-backed privacy log. A device identity rotation stops the old transport, removes existing pair trust, atomically saves the replacement key and certificate together in the protected secret store, and restarts the listener with the new identity. Review the [V0.9 data flow and validation checklist](PRIVACY_AND_SECURITY_V090.md).

This document explains how **Universal Clipboard** establishes device trust, authenticates connections, encrypts clipboard updates, protects privacy, and revokes compromised or unwanted devices—written so you can understand, maintain, and audit every security boundary yourself.

---

## 1. Security Philosophy & Trust Boundaries

Clipboard data commonly carries temporary passwords, MFA verification codes, private links, API tokens, and personal messages. Accordingly, Universal Clipboard treats the **local Wi-Fi network as completely untrusted**—meaning any other device or packet sniffer on the router must be assumed hostile until cryptographically authenticated.

```mermaid
flowchart LR
    subgraph PC1["Trusted Boundary: Computer A (Current Windows User)"]
        OS1["Win32 Clipboard\n(CF_UNICODETEXT + Exclusion Formats)"]
        LG1["LoopGuard & Privacy Policy"]
        DP1["DPAPI SecretStore\n(Ed25519 PrivKey + Peer Secrets)"]
        TLS1["TLS 1.3 + ChaCha20-Poly1305\n(PeerTransportManager)"]
        OS1 --> LG1 --> TLS1
        DP1 --> TLS1
    end

    subgraph LAN["Untrusted Boundary: Local Wi-Fi / LAN / mDNS"]
        NET["TCP :47831 (Ciphertext Only)\nmDNS _uclip._tcp.local. (No Clipboard Text)"]
    end

    subgraph PC2["Trusted Boundary: Computer B (Explicitly Paired Peer)"]
        TLS2["TLS 1.3 + ChaCha20-Poly1305"]
        DP2["DPAPI SecretStore"]
        ING2["Conflict Guard & Inbox / OS Apply"]
        OS2["Win32 Clipboard"]
        DP2 --> TLS2 --> ING2 --> OS2
    end

    TLS1 <==> NET <==> TLS2
```

### What Is Explicitly NOT Protected (Scope Honesty)
- **Compromised Local OS User Account**: Any malicious program running as your own logged-in Windows user can read the Windows clipboard (`GetClipboardData`, MITRE ATT&CK T1115) and invoke Windows DPAPI (`CryptUnprotectData`).
- **Compromised Authorized Recipient**: Once a paired peer legitimately decrypts a copied string and writes it to that PC's OS clipboard, software running on that destination PC can read its own clipboard.
- **Traffic-Analysis Metadata**: Encrypted TCP connections expose packet timing, packet counts, approximate sizes, and LAN IP addresses to local observers.

---

## 2. Cryptographic Device Identities (`crypto/identity.py`)

Every installation independently generates its own long-term identity on first launch:

1. Generates a fresh **Ed25519** asymmetric signing keypair (`Ed25519PrivateKey.generate()`).
2. Computes `device_id = SHA-256(raw_32_byte_Ed25519_public_key)` (64 lowercase hex characters).
3. Issues a self-signed **X.509 certificate** whose Subject CommonName (`CN`) equals `device_id` and SAN lists `localhost` / `127.0.0.1` / `<prefix>.uclip.local`.
4. Stores the PKCS#8 private key inside **Windows DPAPI** (`%LOCALAPPDATA%\UniversalClipboard\<profile>\secrets\device_ed25519_pkcs8.dpapi`) and the public certificate at `device_cert.pem`.

**Why never trust IP addresses, hostnames, or mDNS broadcasts alone?**  
IP addresses change dynamically over DHCP, hostnames can collide, and any device on Wi-Fi can forge an mDNS advertisement. Binding `device_id` mathematically to the Ed25519 public key ensures an impersonator cannot claim someone else's `device_id` without possessing the corresponding private key.

**Fail-Closed Storage Rule (v0.2.1)**:  
If the DPAPI private key file is corrupted or deleted while `device_cert.pem` or `trusted_peers.dpapi` already exist, Universal Clipboard raises `IdentityError` rather than silently regenerating a new identity and bypassing trust expectations.

---

## 3. Authenticated 6-Digit PIN Pairing Ceremony (`crypto/pairing.py`)

Pairing introduces two previously unknown computers without relying on a Certificate Authority or cloud server:

```mermaid
sequenceDiagram
    autonumber
    participant Resp as Computer A (Show PIN / Responder)
    participant Init as Computer B (Enter PIN / Initiator)

    Note over Resp: User clicks "+ Add Device -> Generate 6-Digit PIN"<br/>Random 6-digit PIN generated via secrets.randbelow()<br/>TTL = 120s, Max 3 wrong guesses

    Init->>Resp: TLS 1.3 Connect (port 47831) + Read Server Cert_B/Cert_A DER
    Init->>Resp: pair_request { device_id_B, cert_der_B, X25519_pub_B, nonce_B, Ed25519_sig_B }
    Note over Resp: Rejects immediately if PIN window inactive or another pairing is locked<br/>Verifies Cert_B self-signature & device_id_B == SHA256(pub_B)
    Resp->>Init: pair_challenge { device_id_A, X25519_pub_A, nonce_A, Ed25519_sig_A }

    Note over Init,Resp: Canonical Transcript T = SHA256(sorted_ids | cert_fps | X25519_pubs | nonces)<br/>shared = X25519(priv, peer_pub)<br/>auth_key = HKDF-SHA256(shared, salt=T, info="uclip-v1-pair-auth:" + PIN)<br/>pair_root_secret = HKDF-SHA256(shared, salt=T, info="uclip-v1-pair-root")<br/>SAS = HKDF-SHA256(shared, salt=T, info="uclip-v1-sas") mod 10^6

    Init->>Resp: pair_verify { HMAC(auth_key, "initiator:" + T) }
    Note over Resp: Checks PIN HMAC (constant-time compare)<br/>Wrong PIN decrements remaining_attempts -> wipes after 3 fails
    Resp->>Init: pair_confirm { HMAC(auth_key, "responder:" + T) }

    Note over Resp,Init: BOTH save peer { device_id, Ed25519_pub, cert_fp, pair_root_secret } in DPAPI<br/>BOTH display identical 6-digit SAS + Peer Cert Fingerprint prefix
```

### Security Properties of Pairing
- **Offline Brute-Force Resistance**: Because the PIN mixes into `HKDF(x25519_shared, ...)` rather than only hashing `PIN` directly, a passive observer who sniffs traffic cannot brute-force the 6-digit PIN offline.
- **Channel Binding Against MITM**: Both TLS certificate SHA-256 fingerprints (`getpeercert(binary_form=True)`) are hashed into transcript `T` and signed by both long-term Ed25519 keys. If an active MITM substitutes its own certificate in transit, `pair_verify` / `pair_confirm` fail immediately and **identical SAS comparison catches active interference**.
- **Anti-Silent-Replacement**: `TrustedPeerStore` refuses replacing an existing `device_id`'s pinned `cert_fingerprint_sha256` during pairing (`TrustStoreError`) and preserves user `allow_send` / `allow_receive` flags if the same verified hardware re-pairs.

---

## 4. Mutual Authentication & Encrypted Sync Transport (`network/transport.py`, `crypto/e2ee.py`)

Every live clipboard connection uses **defense-in-depth dual-layer encryption**:

1. **Outer Layer — TLS 1.3 Only (`ssl.TLSVersion.TLSv1_3` min & max)**:
   - Downgrade to TLS 1.2 or older is rejected (`OP_NO_COMPRESSION` enabled).
   - Pre-authentication frames (`mode_msg`, pairing, `sync_hello`/`sync_ack`/`sync_ready`) are strictly capped at `max_handshake_frame_bytes = 16 KiB`, preventing memory amplification by unauthenticated hosts.
   - Inbound sockets enforce `max_concurrent_inbound_connections = 32` and a sliding-window IP failure rate limiter (`auth_failure_limit_per_ip = 12` within `30s`).
2. **Mutual Sync Authentication**:
   - Outbound clients verify the server's live TLS X.509 DER SHA-256 fingerprint against `TrustedPeerStore`.
   - Both endpoints generate fresh **ephemeral X25519** keys + 16-byte random nonces, sign `(role | ids | cert_fps | X25519_pub | nonce)` with their **Ed25519** private keys, exchange encrypted `sync_ready` proofs carrying `lamport_clock`, and confirm possession of `pair_root_secret`.
3. **Inner E2EE Envelope — `ChaCha20-Poly1305` AEAD**:
   - `HKDF-SHA256` expands `(pair_root_secret + ephemeral_x25519_shared)` salted with sorted session nonces into **separate directional keys** (`key_low_to_high`, `key_high_to_low`), guaranteeing sender and receiver never collide on a nonce even during simultaneous bidirectional sending.
   - Each 96-bit nonce is `4-byte CSPRNG prefix || 8-byte strictly monotonic msg_counter`.
   - Every message authenticates unencrypted envelope headers as **AAD** (`protocol_version`, `msg_type`, `event_id`, `origin_device_id`, `target_device_id`, `lamport_clock`, `origin_seq`, `created_at_ms`, `ttl_seconds`, `session_id`, `msg_counter`).
   - Receivers enforce `msg_counter > highest_recv_counter` (`ReplayError`) plus a bounded `(origin_device_id, event_id)` LRU cache and TTL window.

---

## 5. End-to-End Clipboard Sync Pipeline & Loop Prevention

```mermaid
flowchart TD
    A["1. Win32 WM_CLIPBOARDUPDATE<br/>(HWND_MESSAGE Listener)"] --> B["2. Read CF_UNICODETEXT<br/>Skip OS Exclusion Formats"]
    B --> C{"3. LoopGuard Check<br/>Own-write seq + SHA256?"}
    C -- Yes --> D["Drop Own-Write Echo"]
    C -- No --> E{"4. Duplicate & Privacy Policy<br/>Heuristic Secrets / Size / Pause?"}
    E -- Blocked --> F["Drop Safely & Redact Log"]
    E -- Allowed --> G["5. Lamport Clock L = L + 1<br/>Encrypt with ChaCha20-Poly1305"]
    G --> H["6. Stream over TLS 1.3<br/>to Allowed & Connected Peers"]
    H --> I["7. Peer Verifies AAD, Counter,<br/>TTL & Content SHA-256"]
    I --> J{"8. Fresh Local Copy (<3s) or<br/>Manual Inbox Mode?"}
    J -- Hold --> K["Hold in RAM Inbox<br/>Purged on Stop or Peer Revoke"]
    J -- Auto-Apply --> L["Register Own-Write in LoopGuard<br/>Write CF_UNICODETEXT + Return SyncReceipt"]
```

---

## 6. Key Storage, Revocation & Clipboard Privacy Lifecycle

- **Windows DPAPI Encryption at Rest**: Both `device_ed25519_pkcs8.dpapi` and `trusted_peers.dpapi` are encrypted with `CryptProtectData(..., CRYPTPROTECT_UI_FORBIDDEN)` and custom entropy (`uclip-v1-dpapi-entropy`), binding decryption to the Windows user profile on that specific PC.
- **No Persistent Clipboard History on Disk**: Clipboard payloads never touch `settings.json`, `secrets/`, or log files. Logs write only character length, byte length, and a 12-character SHA-256 prefix (`<redacted chars=... bytes=... sha256=...>`). On clean exit (`stop_async`) or **Remove Peer**, held RAM Inbox items are cleared or purged immediately.
- **Three Distinct User Controls**:
  - **Pause Sync**: Stops local capture and remote delivery across all devices while keeping encrypted sessions/keys paused until resumed.
  - **Disconnect (Temporary)**: Drops one peer's TCP session and rejects reconnects for that peer while preserving its pairing credentials for one-click **Reconnect**.
  - **Remove (Permanent Revocation)**: Terminates active sockets, wipes `pair_root_secret` and pinned certificate from `trusted_peers.dpapi`, purges queued Inbox items from that device, and blocks all future `sync_hello` attempts (`unpaired_or_untrusted_device`) until explicitly re-paired with a new 6-digit PIN.

---

## 7. Authoritative References

- **RFC 8446**: Transport Layer Security (TLS) Protocol Version 1.3 ([IETF Datatracker](https://datatracker.ietf.org/doc/html/rfc8446))
- **RFC 8439**: ChaCha20 and Poly1305 for IETF Protocols ([IETF Datatracker](https://datatracker.ietf.org/doc/html/rfc8439))
- **RFC 8032 / RFC 7748 / RFC 5869**: Ed25519 Signatures, X25519 ECDH, and HKDF
- **Microsoft Learn — DPAPI & Clipboard Exclusion Formats**: [`CryptProtectData`](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [`AddClipboardFormatListener`](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-addclipboardformatlistener), [Clipboard Formats for Cloud/History Exclusion](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats)
- **PyCA `cryptography`**: [Hazardous Materials Authenticated Encryption & Key Derivation](https://cryptography.io/en/latest/)
