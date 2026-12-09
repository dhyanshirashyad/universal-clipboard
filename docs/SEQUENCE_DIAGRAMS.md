# Clipboard Synchronization Sequence Diagrams

This document illustrates the exact runtime flows implemented in Universal Clipboard v0.1, grounded in **Part V** and **Part II.4–5** of the foundational research.

---

## 1. Normal Bidirectional Copy-to-Paste & Loop Prevention

```mermaid
sequenceDiagram
    actor UserA as User on Device A
    participant OS_A as Windows OS Clipboard (A)
    participant AdpA as WindowsClipboardAdapter (A)
    participant EngA as SyncEngine & LoopGuard (A)
    participant Net as TLS 1.3 + ChaCha20-Poly1305
    participant EngB as SyncEngine & LoopGuard (B)
    participant AdpB as ClipboardAdapter (B)
    participant OS_B as OS Clipboard (B)

    UserA->>OS_A: Ctrl+C ("ENG-lab café ✓")
    OS_A-->>AdpA: WM_CLIPBOARDUPDATE (seq=1203)
    AdpA->>OS_A: OpenClipboard + Check Exclusion Markers + GetClipboardData(CF_UNICODETEXT)
    OS_A-->>AdpA: "ENG-lab café ✓"
    AdpA-->>EngA: on_change(seq=1203)
    EngA->>EngA: LoopGuard check (not own write, not dup), Policy check, L = L + 1
    EngA->>Net: Encrypt ClipboardEvent (ChaCha20-Poly1305, AAD=metadata, counter=1)
    Net->>EngB: Decrypt & verify AEAD tag + monotonic counter + TTL + origin_device_id
    EngB->>EngB: Dedup check (unseen), L = max(L, remote_L) + 1
    EngB->>EngB: LoopGuard.begin_own_write(sha256)
    EngB->>AdpB: write_text("ENG-lab café ✓")
    AdpB->>OS_B: EmptyClipboard + SetClipboardData + CloseClipboard
    OS_B-->>AdpB: seq_after (post-CloseClipboard)
    EngB->>EngB: LoopGuard.finish_own_write(seq_after, sha256)
    OS_B-->>AdpB: WM_CLIPBOARDUPDATE (echo of our write)
    AdpB-->>EngB: on_change(seq_after)
    EngB->>EngB: LoopGuard.is_own_write_echo == True (SUPPRESSED - No Infinite Loop!)
    EngB->>Net: Encrypt SyncReceipt (outcome="applied_to_os", applied_to_os=True)
    Net-->>EngA: Decrypt SyncReceipt -> Record RTT & update UI
```

---

## 2. Authenticated Device Pairing Ceremony

```mermaid
sequenceDiagram
    actor UserA as User on Responder (A)
    actor UserB as User on Initiator (B)
    participant A as Node A (PairingManager & Transport)
    participant B as Node B (PairingManager & Transport)

    UserA->>A: Click "Start Pairing"
    A->>A: Generate 6-digit one-time PIN (TTL=120s, max_attempts=3)
    A-->>UserA: Display PIN (e.g., 482913)
    UserA-->>UserB: Read PIN out-of-band
    UserB->>B: Enter Host, Port, PIN -> Click "Pair Peer"

    B->>A: Connect TLS 1.3 (server sends self-signed Ed25519 X.509 cert_A)
    B->>B: Verify cert_A self-signature & extract cert_fp_A
    B->>B: Generate ephemeral X25519_B + nonce_B; sign hello with Ed25519_B
    B->>A: pair_request(hello_B, cert_der_B, listen_port_B)
    A->>A: Verify cert_der_B & hello_B signature
    A->>A: Generate ephemeral X25519_A + nonce_A; sign hello with Ed25519_A
    A-->>B: pair_challenge(hello_A, listen_port_A)

    B->>B: Compute shared = X25519(priv_B, pub_A), Transcript T, auth_key = HKDF(shared, T, PIN)
    B->>A: pair_verify(HMAC(auth_key, "initiator:" || T))
    A->>A: Compute expected auth_key with active PIN; hmac.compare_digest
    alt Invalid PIN
        A->>A: remaining_attempts -= 1 (lock out at 0)
        A-->>B: pair_error("Invalid pairing PIN")
    else Valid PIN
        A->>A: Consume one-time challenge immediately
        A->>A: Save PairedPeer (device_id, cert_fp_B, pair_root_secret) via DPAPI
        A-->>B: pair_confirm(HMAC(auth_key, "responder:" || T))
        B->>B: Verify responder HMAC -> Save PairedPeer via DPAPI
        B->>A: Immediately open authenticated sync_hello session
    end
```

---

## 3. Concurrent Copy Conflict & Fresh-Local-Copy Guard

```mermaid
sequenceDiagram
    participant A as Device A
    participant B as Device B (Fresh Local Guard = 3.0s)
    participant InboxB as Device B Inbox UI

    Note over A,B: Both start at Lamport L=1
    A->>A: User copies "article-url" -> L_A = 2 (in flight)
    B->>B: User copies "2FA-998877" -> L_B = 2 (local_copy_ts = t0)
    A-->>B: Deliver event("article-url", L=2) at t0 + 0.05s
    B->>B: Check fresh_local: (now - t0 < 3.0s) AND (remote_L=2 <= local_L=2)
    B->>B: Keep "2FA-998877" intact on OS Clipboard!
    B->>InboxB: Store "article-url" with outcome="held_in_inbox"
    B-->>A: SyncReceipt(outcome="held_in_inbox", applied_to_os=False)
    Note over B,InboxB: User pastes "2FA-998877" safely, then optionally clicks Apply in Inbox
```

---

## 4. Network Disconnect, Reconnect & Idempotent Retry

```mermaid
sequenceDiagram
    participant A as Device A
    participant B as Device B

    Note over A,B: Event E1 delivered to B; B writes OS clipboard & records E1 in Dedup LRU
    B--xA: Connection drops before A receives SyncReceipt (or during sleep)
    A->>A: Read/Write loop exits -> _on_session_closed triggers reconnect supervisor
    A->>B: Exponential backoff reconnect (0.1s..15s) -> New TLS 1.3 + X25519 session
    alt Same event E1 is re-sent by a future persistent queue / peer
        A->>B: Send ClipboardEvent(event_id=E1)
        B->>B: LoopGuard.get_processed_receipt(A, E1) hits LRU cache
        B-->>A: SyncReceipt(outcome="already_processed", applied_to_os=True) without rewriting OS!
    end
```
