# Beginner-Friendly Codebase Walkthrough

Welcome! This guide walks through **Universal Clipboard v0.1** step by step so you can understand not just *what* each file does, but *why* distributed systems, operating systems, and cryptography work together this way.

---

## 1. Big Picture: Think of a Relay Race with Three Gates

When you press `Ctrl+C` on Laptop A and `Ctrl+V` on Laptop B, it feels instant. Underneath, three separate systems have to cooperate (matching **Figure 1** in the foundational research):

1. **Gate 1 (Source Access)**: Windows tells our program *"something was copied"* -> we safely ask Windows for the text -> we check privacy rules so we don't accidentally send a password.
2. **Gate 2 (Delivery)**: We label the event with a logical timestamp, encrypt it so nobody on Wi-Fi can read or tamper with it, and send it over a verified TLS 1.3 connection to paired devices.
3. **Gate 3 (Destination Write)**: The receiving device decrypts and verifies the message, checks that it isn't a duplicate or a stale message clobbering something you just copied locally, and writes it to the destination OS clipboard (while remembering *not* to re-broadcast its own write!).

---

## 2. File-by-File Map (`src/uclip/`)

| File | Plain-English Role | Key Technical Concepts |
| :--- | :--- | :--- |
| `config.py` | Stores all limits & safety toggles in one place. | Size bounds (`1 MiB` text, `2 MiB` wire frame), TTL (`120s`), conflict window (`3.0s`). |
| `logging_setup.py` | Prints trace logs **without leaking clipboard secrets**. | SHA-256 prefix redaction, thread-safe `TraceRingBuffer` feeding GUI/CLI. |
| `storage/secret_store.py` | Locks private keys on disk so other accounts/programs can't read them casually. | Win32 **DPAPI** (`CryptProtectData` / `CryptUnprotectData` via `ctypes`), atomic temp-file replace. |
| `storage/trust_store.py` | Remembers which devices you approved and whether each may send/receive. | JSON serialized through `SecretStore`, device-ID & cert fingerprint pinning, revocation. |
| `crypto/identity.py` | Gives each device a permanent cryptographic passport. | **Ed25519** keypair, `device_id = SHA-256(public_key)`, self-signed X.509 certificate, TLS 1.3 `SSLContext`. |
| `crypto/pairing.py` | Runs the 6-digit PIN ceremony to introduce two devices securely. | Ephemeral **X25519** Diffie-Hellman, **HKDF-SHA256**, TLS cert fingerprint channel binding, 3-try lockout, 6-digit **SAS**. |
| `crypto/e2ee.py` | Wraps every clipboard item in authenticated end-to-end encryption. | **ChaCha20-Poly1305** AEAD, directional subkeys, monotonic replay counter, AAD metadata authentication. |
| `clipboard/base.py` | Defines the clean plug-in socket any OS clipboard must implement. | Explicit `ClipboardReadStatus` (`OK`, `EMPTY`, `SENSITIVE_EXCLUDED`, `BUSY_LOCKED`, `UNSUPPORTED_FORMAT`). |
| `clipboard/windows_win32.py` | Talks directly to Windows `user32.dll` & `kernel32.dll`. | Hidden `HWND_MESSAGE` window, `WM_CLIPBOARDUPDATE`, `GetClipboardSequenceNumber()`, `CF_UNICODETEXT` UTF-16LE, Win11 exclusion formats. |
| `clipboard/virtual.py` | Simulated in-memory clipboard for testing two apps on one PC. | Thread-safe generation counter + fault injection (`inject_busy_once`). |
| `clipboard/linux_adapter.py` & `macos_adapter.py` | Prototype adapters for Linux (`wl-copy`/`xclip`) and macOS (`NSPasteboard`/`pbcopy`). | Polling-based secondary prototypes clearly marked **untested on physical Linux/macOS**. |
| `sync/models.py` | Data shapes for events, receipts, and Inbox items. | SHA-256 integrity hash, `EventOutcome` milestones (`applied_to_os` vs `held_in_inbox`). |
| `sync/policy.py` | Gatekeeper deciding what is safe to send or accept. | Size caps, TTL + clock skew validation, regex secret suppressor. |
| `sync/loop_guard.py` | Stops infinite ping-pong loops and handles retried deliveries. | `begin_own_write` / `finish_own_write` generation + hash tracking, debounce, `(origin, event_id)` LRU cache. |
| `sync/engine.py` | The "brain" coordinating capture, ordering, conflicts, and Inbox. | **Lamport logical clock**, `fresh_local_copy_protected` guard, `apply_inbox_item`. |
| `discovery/mdns.py` | Finds other Universal Clipboard apps on the same Wi-Fi. | Multicast DNS (`_uclip._tcp.local.`) via `AsyncZeroconf` (no clipboard text ever put in broadcasts!). |
| `network/framing.py` | Packs/unpacks messages safely on a raw byte stream. | 4-byte length prefix (`!I`), strict `2 MiB` ceiling before memory allocation. |
| `network/transport.py` | Runs the TLS 1.3 TCP server, clients, heartbeats, and reconnects. | Channel-bound `sync_hello` verification, simultaneous-dial tie-breaker, exponential-backoff reconnect. |
| `app/controller.py` | Connects all layers together across threads. | Runs `asyncio` loop in background daemon thread, bridges Win32/Tkinter threads safely (`AppStatusSnapshot`). |
| `app/theme.py` | Centralizes Light/Dark colors, fonts, and flat button helpers. | Semantic palette dataclasses (`LIGHT_THEME`, `DARK_THEME`), `ttk` `clam` styling without external deps. |
| `app/gui.py` | Minimalist v0.1.1 primary desktop window. | Sync Hero (`Pause`/`Resume`), security banner, Paired Devices card, Clipboard Inbox (`Apply`/`Dismiss`). |
| `app/pairing_dialog.py` | Guided 3-step device pairing wizard (`+ Add Device`). | Choose Role -> PIN display / mDNS picker + collapsible manual IP/port -> PIN entry -> SAS confirmation. |
| `app/settings_dialog.py` | Scrollable user & per-device preferences (`⚙ Settings`). | Sync/Send/Recv/Auto-Apply/Privacy toggles + caveat notice, Light/Dark theme, per-peer Send/Receive/Remove. |
| `app/developer_window.py` | Preserved v0.1.0 engineering console (`>_ Dev`). | Telemetry & Connections (Lamport clocks, OS seq, RTT, `[SIMULATED]`/`[PHYSICAL]`), Virtual simulator, redacted logs. |
| `app/cli.py` | Headless terminal `daemon` & `demo-sync` launcher (`uclip gui --theme`). | Thread-safe stdin/stdout loop and CLI argument parsing. |

---

## 3. Walkthrough: What Happens When You Press `Ctrl+C`?

Let's trace a copy on Windows line by line:

1. **Windows notifies our hidden window (`clipboard/windows_win32.py`)**:
   - At startup, `WindowsClipboardAdapter.start()` spawns a thread (`uclip-win32-clipboard`) that creates an invisible message-only window (`HWND_MESSAGE = -3`) and calls `AddClipboardFormatListener(hwnd)`.
   - Windows runs a blocking `GetMessageW` loop consuming 0% CPU while idle.
   - When you press `Ctrl+C` in Notepad, Windows sends message `0x031D` (`WM_CLIPBOARDUPDATE`) to `_wnd_proc`.
2. **Thread hop (`app/controller.py`)**:
   - `_wnd_proc` grabs `GetClipboardSequenceNumber()` and notifies `_on_clipboard_changed(seq)`.
   - Because `_wnd_proc` is running on the Win32 thread (not the `asyncio` networking thread!), `ApplicationController._on_clipboard_changed` safely schedules `sync_engine.handle_local_change(seq)` onto the asyncio event loop via `loop.call_soon_threadsafe(...)`.
3. **Reading & checking privacy markers (`windows_win32.py`)**:
   - `handle_local_change` calls `clipboard.read_text()`.
   - Windows clipboards can be momentarily locked by the app that just copied into them! So `_open_clipboard_with_retry()` tries `OpenClipboard` up to 6 times with `15 ms` pauses instead of crashing.
   - Before reading text, `_is_sensitive_excluded()` checks Windows' built-in exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard == 0`, `CanIncludeInClipboardHistory == 0`). If a password manager set one, we immediately return `SENSITIVE_EXCLUDED` and stop!
   - Otherwise, we read `CF_UNICODETEXT` (UTF-16LE bytes), decode up to the NUL terminator, and return `ClipboardReadResult(OK, seq, text)`.
4. **Preventing loops & filtering (`sync/loop_guard.py`, `sync/policy.py`)**:
   - `SyncEngine` hashes the UTF-8 bytes (`sha256`).
   - `loop_guard.is_own_write_echo(seq, sha256)` checks: *"Did we ourselves write this exact hash at this OS sequence number?"* If yes -> stop!
   - `policy.evaluate_outgoing(text)` checks size (`<= 1 MiB`), non-empty, and sensitive regexes (e.g. private keys).
5. **Lamport clock & broadcast (`sync/engine.py` -> `network/transport.py`)**:
   - **Introductory concept**: Your laptop's wall clock might be 2 seconds faster than your desktop's wall clock. So instead of trusting wall clocks to decide *"which copy happened after which"*, we use a **Lamport Logical Clock**: every time we copy locally, `L = L + 1`. Every time we receive a valid event with `remote_L`, we jump ahead: `L = max(L, remote_L) + 1`.
   - `SyncEngine` constructs a `ClipboardEvent` and hands it to `PeerTransportManager.broadcast_event(event)`.
6. **Encryption & framing (`crypto/e2ee.py`, `network/framing.py`)**:
   - For each connected paired peer with `allow_send=True`, `ActivePeerSession._write_loop` wraps the event in an `EncryptedEnvelope`:
     - Increments `msg_counter += 1`, builds 96-bit nonce `random_4B || counter_8B`.
     - Computes AAD (authenticated unencrypted header metadata) and encrypts the JSON payload with `ChaCha20Poly1305` using the session's `send_key` (derived from `pair_root_secret + ephemeral X25519 shared secret`).
   - `write_frame` prepends a 4-byte length header and writes it into the **TLS 1.3** stream!

---

## 4. How Infinite Synchronization Loops Are Prevented

**Why naive timers fail**: Suppose Device B receives `"hello"` from A and writes it to B's Windows clipboard. Windows immediately fires `WM_CLIPBOARDUPDATE` on Device B! If Device B naively ignored *all* clipboard changes for 500 milliseconds:
- If the user quickly copies `"world"` 200 ms later, `"world"` would be silently dropped!
- Conversely, if Windows takes 600 ms under load to dispatch `WM_CLIPBOARDUPDATE`, the 500 ms timer expires and `"hello"` echoes back to A forever!

**How `LoopGuard` solves this properly** (and what we discovered on Windows 11):
```python
# Inside SyncEngine._apply_with_loop_guard():
self.loop_guard.begin_own_write(content_sha256)  # 1. Mark in-flight BEFORE write!
try:
    res = self.clipboard.write_text(text)        # 2. Write & read seq AFTER CloseClipboard()!
finally:
    self.loop_guard.finish_own_write(res.sequence_number, content_sha256, success=res.success)
```
1. Marking `in_flight_hashes` *before* `write_text` handles the case where `WM_CLIPBOARDUPDATE` fires on the Win32 thread before `write_text` even finishes returning.
2. In `windows_win32.py`, we read `GetClipboardSequenceNumber()` **after `CloseClipboard()`** (because during testing we observed `CloseClipboard()` itself advances the Win32 sequence counter—e.g. `1195 -> 1198`!).
3. Even if Windows Clipboard History bumps the sequence counter slightly (`+1..+4`) right after `CloseClipboard()`, `LoopGuard.is_own_write_echo` checks `(observed_seq, content_sha256)` AND a tight 1.0 s window for small positive sequence deltas *only when `content_sha256` matches*.
4. If you copy *different* text `"world"` 1 ms after receiving `"hello"`, its hash differs—so `"world"` syncs instantly!

---

## 5. How Discovery, Pairing, and Encryption Work Together

1. **Discovery (`discovery/mdns.py`)** is **untrusted**: mDNS broadcasts say *"Hi, I am `Laptop-A`, ID `dd720a35...`, listening on `192.168.1.15:54321`."* Anyone on Wi-Fi could forge an mDNS broadcast, so we *never* trust mDNS alone!
2. **Pairing (`crypto/pairing.py`)** builds trust:
   - Both sides connect over **TLS 1.3**, exchange self-signed Ed25519 X.509 certificates, and perform an ephemeral **X25519** key exchange.
   - Both compute a shared transcript hash `T` containing **both devices' IDs, TLS cert fingerprints, X25519 keys, and random nonces**.
   - Only someone who knows the **6-digit PIN** you typed across devices can produce the matching `HMAC-SHA256(HKDF(x25519_shared, T, PIN))`!
   - If an attacker tries guessing PINs, the responder locks out after **3 failed attempts**.
   - Once verified, both devices store the peer's `cert_fingerprint_sha256`, `Ed25519` public key, and `pair_root_secret` inside Windows **DPAPI** (`CryptProtectData`), so even someone reading files off disk under another account cannot extract the secrets.
3. **Sync Authentication (`network/transport.py`)**:
   - On every future connection, the client checks the server's live TLS certificate fingerprint against `TrustedPeerStore` before sending anything, and both sides sign fresh X25519 ephemeral session keys with their `Ed25519` private keys (`tls-server-end-point` channel binding) and verify an encrypted `sync_ready` proof.

---

## 6. How Errors Are Detected and Handled

- **Clipboard contention (`BUSY_LOCKED`)**: Retried 6 times with 15 ms spacing; if still locked, logged cleanly and skipped without crashing.
- **Network disconnect / laptop sleep**: `ActivePeerSession` exits cleanly on `EOFError` / heartbeat timeout (`25s`), removes the dead session, and `PeerTransportManager._reconnect_supervisor` retries with exponential backoff (`1s -> 2s -> 4s -> ... -> 15s`).
- **Malformed wire frames**: `read_frame` inspects the 4-byte length prefix *before* reading the payload and disconnects any client sending `0` bytes, `> 2 MiB`, or invalid JSON.
- **Tampered ciphertext or replayed envelopes**: `ChaCha20Poly1305.decrypt` raises `InvalidTag` (or `ReplayError` if `msg_counter <= highest_recv_counter`), dropping the packet and logging a security warning without touching the OS clipboard.
- **Simultaneous copy conflicts**: Caught by `SyncEngine` (`fresh_local_copy_protected`) and diverted safely to the **Received Inbox** so your local clipboard is never unexpectedly overwritten!
