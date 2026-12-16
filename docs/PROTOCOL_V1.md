# Universal Clipboard wire protocol v1

V0.10 adds an authenticated text profile to protocol v1. Existing Windows peers keep the desktop v1 formats. Implementations should start with the [deterministic fixtures](../protocol/v1-text-vectors.json), then exercise a live connection in both directions.

## Transport, discovery and identity

- A frame begins with a four-byte unsigned big-endian body length. JSON frame bodies contain one UTF-8 object with a string `type`. There is no BOM or trailing delimiter. Binary desktop frames start with byte `0x02`. Base64 uses RFC 4648 standard alphabet and padding unless a field explicitly uses base64url.
- TCP uses TLS 1.3, with the server presenting one self-signed Ed25519 X.509 certificate. The lowercase hex device ID is SHA-256 of the 32-byte RFC 8032 public key. The certificate common name equals that ID. Its pin is lowercase hex SHA-256 of the complete DER certificate. Verify the date range and self-signature as well as the pinned identity. The client proves its identity at the application layer.
- DNS-SD service type is `_uclip._tcp.local.`. TXT fields are `v` (ASCII version), `id` (full device ID), `name` (UTF-8 display label), `sim` (ASCII 0 or 1) and `plat` (ASCII platform hint). Host addresses and port come from the A/AAAA and SRV data. The Android companion currently connects over IPv4. Discovery is advisory and can suggest an endpoint for a pinned peer.
- Windows defaults to a 16 KiB maximum during handshakes and a 2 MiB frame maximum after authentication. The Android text profile has a 96 KiB raw UTF-8 limit and an 800 KiB Android frame limit. Bounds are checked before allocation. The latter includes room for JSON escaping, AEAD and base64.

## Pairing and trust

The responder opens a 120-second window by default and permits three failed proofs. The Windows-to-Android invitation is `uclip-pair://v2?h=IPv4&p=port&pin=code&fp=pin`. The `fp` field is base64url of the full 32-byte certificate hash without padding. Preserve leading zeroes in the decimal one-time code. Deliver the invitation out of band, typically by scanning the Windows screen. The URI version is separate from the wire protocol version. Legacy Windows invitations use `v1` with the previous fingerprint and device-ID prefixes.

The initiator verifies the server's certificate against the invitation before sending an application frame. It sends `pair_request` with base64 DER `cert_der_b64`, `hello`, and optional `listen_port`, `platform_family` and `is_simulated`. The responder replies with `pair_challenge` and its `hello`. A hello contains `device_id`, `device_name`, `cert_fp`, `x25519_pub_b64` (32 raw bytes), `nonce_b64` (16 random bytes) and `signature_b64` (64 raw Ed25519 bytes).

Sign the following fields joined by a single ASCII pipe, including the last two fields in raw bytes.

```text
uclip-v1-pair-hello | role | own_device_id | peer_device_id | own_cert_pin | peer_cert_pin | X25519_public | nonce
```

Spaces above denote field boundaries for readability. The roles are `initiator` and `responder`. Compute transcript hash `T` as SHA-256 of the same pipe-joining of low device ID, high device ID, low pin, high pin, low ephemeral public key, high ephemeral public key, low nonce, high nonce. Low and high refer to lexicographic device ID order. With X25519 shared secret as input key material and `T` as salt, derive HKDF-SHA256 values:

| Info, ASCII | Output |
| --- | --- |
| `uclip-v1-pair-auth:` followed by the PIN | 32-byte authentication key |
| `uclip-v1-pair-root` | 32-byte pair root |
| `uclip-v1-sas` | Four bytes interpreted as an unsigned big-endian integer modulo one million. Pad to six decimal digits. |

`pair_verify.proof_b64` carries HMAC-SHA256 of ASCII `initiator:` concatenated with raw `T`. The responder returns `pair_confirm.proof_b64` using ASCII `responder:`. On success store the peer device ID, certificate pin, public key or certificate binding, pair root and endpoint in protected local storage. For the Android profile, verify the same Windows pin on every connection. Use a fresh invitation for replacement identities. Revocation removes trust, closes the socket and purges local pending state. An unknown, expired or revoked peer receives no clipboard data.

## Session handshake and capabilities

Use a new TLS connection. The initiator sends `sync_hello` with `device_id`, `x25519_pub_b64`, `nonce_b64`, `signature_b64` and optional `listen_port`. Android omits `listen_port`. The reply is `sync_ack` with the responder's fields or `sync_rejected` with a machine-readable reason. The signature uses the same field order as pairing, with prefix `uclip-v1-sync-auth` and fresh ephemeral material.

Session salt is SHA-256 of the two raw 16-byte nonces concatenated in unsigned lexicographic order. Session identifier is the first 24 lowercase hex characters of SHA-256 of the salt followed by ASCII `:uclip-sid`. HKDF-SHA256 uses input `pair_root || X25519_shared`, session salt, and info `uclip-v1-session:<low_device_id>:<high_device_id>`. The first 32 output bytes are the low-to-high ChaCha20-Poly1305 key, the next 32 the high-to-low key.

Both sides send an encrypted `sync_ready` with event ID equal to session ID, sequence 0 and TTL 60. Its payload includes `ready: true`, `device_id`, `lamport_clock` and a string array `features`. Windows advertises `clipboard_text_v1` alongside its desktop features. Android also asserts `clipboard_text_only_v1` and checks Windows support before returning its proof. A text-only connection accepts JSON text and receipts, plus heartbeat messages. A compatible desktop session continues to use its existing capability set. Old desktops require a V0.10 update before pairing can be used for Android sync.

## Authenticated frames

The outer JSON object has `type` and `envelope`. Use ChaCha20-Poly1305 with a nonce of a random four-byte per-direction prefix followed by the unsigned eight-byte big-endian counter. Counters begin at 1 and strictly increase across encrypted messages in each direction. The nonce suffix equals `msg_counter`. Authenticate before advancing the receive counter. Use a fresh session and keys on reconnect.

AAD is canonical UTF-8 JSON with compact separators and the following bytewise-sorted keys. Integers are serialized as decimal without leading zeroes. The supported text profile uses ASCII protocol tokens and lowercase hex identifiers in these headers.

```text
created_at_ms,event_id,lamport_clock,msg_counter,msg_type,origin_device_id,origin_seq,protocol_version,session_id,target_device_id,ttl_seconds
```

`protocol_version` is integer 1. `origin_device_id` and `target_device_id` bind the direction. Frame `type` matches authenticated `msg_type`. The remaining envelope fields `nonce_b64` and `ciphertext_b64` contain the nonce and encrypted bytes with the 16-byte authentication tag appended. Plaintext is one UTF-8 JSON object. Replay, integrity, size and schema failures must never write the clipboard.

## Clipboard events and acknowledgements

`clipboard_event` payloads contain `event_id` (a 16-byte UUID rendered as 32 lowercase hex characters without hyphens), `origin_device_id`, `origin_device_name`, `lamport_clock`, `origin_seq`, `created_at_ms`, `ttl_seconds`, `content_type`, `text`, `content_sha256` and `byte_length`. Duplicate metadata must match the envelope. Creation timestamps are UTC Unix epoch milliseconds. Session negotiation aligns Lamport clocks. Sequence numbers increase for locally originated copies. Text profile clients use exact UTF-8, preserve line endings and normalization, and reject embedded NUL, malformed Unicode, empty and oversized text. The MIME string is `text/plain;charset=utf-8`. Length and digest cover raw UTF-8 bytes. The text profile omits `formats`, compression, chunking, files and history.

`clipboard_receipt` refers to the original event ID and contains `responder_device_id`, `outcome`, `applied_to_os`, `responder_lamport_clock` and optional `reason`. Outcomes include `applied_to_os`, `held_in_inbox`, `already_processed`, `rejected_policy`, `rejected_expired` and `write_failed`. A held receipt confirms delivery to local memory. A clipboard write is a separate outcome. Standard `ping` and `pong` JSON frames inside TLS echo `ts`. Close on EOF, authentication failure or prolonged heartbeat timeout.

### On-demand retrieval (`clipboard_pull_v1`)

Peers that advertise `clipboard_pull_v1` in `sync_ready` support authenticated on-demand retrieval for cold-connected mobile clients. The initiator sends an encrypted `clipboard_pull_request` (`event_id` = 32-hex `request_id`, `requester_device_id`, `lamport_clock`). Windows checks peer authorization, trust expiry, `can_receive`, pause/lock/private-mode state, and its in-memory single-item Windows-origin plain-text slot (capped at 120 seconds, never backed by clipboard history or remote events). Windows replies with an encrypted `clipboard_pull_response` (`request_id`, `responder_device_id`, `status` in `available | empty | expired | rejected_policy`, `lamport_clock`) and, when `available`, immediately sends the matching `clipboard_event` for standard validation and `clipboard_receipt` acknowledgement.

Use both the session counter and a bounded recent `(origin, event_id)` set. The text profile accepts a creation time up to 120 seconds in the future, with a maximum age of the smaller of TTL and 120 seconds. Android additionally limits pending text to 60 seconds, one item per peer. Windows retains its local-copy guard and conflict policy, and Android requires explicit apply. No participant forwards a received event or queues clipboard text for offline delivery. The Windows native write provenance and Android's clipboard marker suppress echo on their respective adapters.

## Existing Windows extensions

Desktop JSON bundles use `application/x-uclip-bundle;v=3` and a `formats` array. A representation carries `format_id`, `encoding` (`raw+b64` or `zlib+b64`), `raw_bytes`, `sha256`, `data_b64` and optional image dimensions and alpha metadata. Types include UTF-8 plain text, CF_HTML, RTF, and PNG. Desktop clipboard chunks use the original event metadata, `chunk_index`, `total_chunks`, `total_wire_bytes` and `wire_sha256`. The Windows default is 256 KiB chunks and 16 MiB aggregate uncompressed clipboard bytes.

With `bin_aead_v1`, the big-endian header is `>BBQQIqI12sB`: magic, frame code, counter, Lamport, origin sequence, signed creation milliseconds, TTL, 12-byte nonce and one-byte UTF-8 event ID length. Append the event ID (1–128 bytes) and ciphertext with tag. AAD is that header plus event ID followed by ASCII `|origin|target|session`. Codes are 1 for `ft_chunk`, 2 for `ft_batch`, 3 for `clipboard_event_chunk`, 4 for `clipboard_event`. Binary chunk plaintext begins with a four-byte big-endian JSON metadata length and the UTF-8 metadata, followed by raw chunk bytes. Clipboard events can also use JSON plaintext in a single binary frame.

Windows file transfer starts with `ft_offer`, requires an accepted manifest via `ft_accept`, and uses `ft_chunk` or negotiated `ft_batch`, `ft_ack`, `ft_complete` and `ft_cancel`. The offer carries a bounded manifest of relative paths, declared sizes and SHA-256 digests. Finalization requires verified files and manifest, with staging isolated by transfer ID. The default maximum is 512 MiB per transfer. See the [file transfer specification](FILE_TRANSFER_ARCHITECTURE.md) and [Windows implementation](../src/uclip/files/manager.py) for manifest fields, windowing and limits. `hist_item`, `hist_meta` and `hist_delete` remain opt-in desktop extensions. They are ineligible in the text-only profile.
