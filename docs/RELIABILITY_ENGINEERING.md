# Universal Clipboard V0.2.2 — Reliability Engineering & Synchronization Architecture

**Version:** 0.2.2  
**Audience:** Developers and students studying Windows OS integration, distributed systems state machines, fault-tolerant networking, and defensive lifecycle management.

This document explains *why* desktop sync utilities fail in the real world (duplicate launches, laptop sleep cycles, Wi-Fi IP changes, echo loops, and conflicting edits) and *how* Universal Clipboard V0.2.2 solves each problem cleanly without compromising security.

---

## 1. Why Duplicate Application Instances Cause Problems (and How Single-Instance Works)

### The Problem
Double-clicking a standalone desktop `.exe` multiple times—or launching it from both a shortcut and a terminal—previously started competing instances. Competing instances cause:
1. **Split TCP Listeners**: Even if port `47831` conflicts and falls back to an ephemeral port, two processes end up listening on different ports with conflicting mDNS advertisements.
2. **Duplicate Clipboard Hooks**: Both processes register `AddClipboardFormatListener`, causing duplicate capture telemetry and race conditions over which instance writes incoming remote text to `OpenClipboard()`.
3. **Key & Settings Races**: Concurrent read-modify-write operations on `trusted_peers.json` or `settings.json` can overwrite changes.

### The V0.2.2 Solution: Windows Named Mutex + Safe HWND Focus (`SingleInstanceGuard`)
Implemented in [single_instance.py](file:///C:/Users/dshir/.gemini/antigravity/scratch/universal-clipboard/src/uclip/app/single_instance.py):

- **Per-User Kernel Mutex (`kernel32.CreateMutexW`)**:
  On startup, Universal Clipboard creates a named mutex scoped to the current Windows user session namespace:
  ```
  Local\UniversalClipboard_<sha256(resolved_data_dir)[:24]>
  ```
  - The `Local\` prefix enforces **per-user Windows session isolation**: User A running Universal Clipboard on a shared family PC never blocks User B in another Windows login session.
  - Keying the hash on `data_dir` prevents corrupting a profile's keys/config while intentionally allowing developers and test harnesses to run side-by-side instances using distinct `--data-dir` directories (or `--allow-multiple-instances`).
- **Crash-Safe OS Reclamation**: Windows kernel handles are automatically closed by the OS kernel when a process crashes or is killed via Task Manager—so a crash **never** leaves behind a stale lockfile that permanently blocks future launches.
- **No Unauthenticated Local IPC Socket**: Instead of opening an unauthenticated localhost command port (which local untrusted scripts could abuse), the primary instance saves only non-secret `{"pid": ..., "hwnd": ...}` in `.instance_window.json` using the top-level Win32 window handle (`GetAncestor(hwnd, GA_ROOT)`). When a second launch gets `ERROR_ALREADY_EXISTS` (`183`), it calls `ShowWindow(hwnd, SW_RESTORE)` and `SetForegroundWindow(hwnd)`, then exits cleanly with code `0`.

```mermaid
flowchart TD
    Launch["Launch UniversalClipboard.exe"] --> ParseArgs["Resolve profile data_dir"]
    ParseArgs --> Mutex["CreateMutexW(Local\\UniversalClipboard_<hash>)"]
    Mutex -->|New Mutex Owned| StartApp["Start Controller, TLS Server & GUI"]
    StartApp --> SaveHWND["Record Top-Level HWND in .instance_window.json"]
    Mutex -->|ERROR_ALREADY_EXISTS| ReadHWND["Read Existing HWND (Validate Window & PID)"]
    ReadHWND --> Focus["ShowWindow(SW_RESTORE) + SetForegroundWindow"]
    Focus --> Exit0["Exit 0 Without Starting Competing Engine"]
    StartApp -->|Normal Exit or OS Crash| OSReclaim["Kernel Closes Mutex Handle Automatically"]
```

---

## 2. How Windows Clipboard & Power-State Notifications Work

### Why `HWND_MESSAGE` Alone Is Insufficient for Power Events
Universal Clipboard uses two specialized hidden Win32 windows on dedicated lightweight Win32 threads (zero polling when idle):

1. **Clipboard Capture Window (`WindowsClipboardAdapter`)**:
   - Uses a message-only window (`HWND_MESSAGE`) registered via `AddClipboardFormatListener` to receive `WM_CLIPBOARDUPDATE` (`0x031D`).
   - Uses `GetClipboardSequenceNumber()` as a monotonic OS generation counter and retries transient `OpenClipboard` contention (`ERROR_ACCESS_DENIED` while Excel, RDP, or another app holds the clipboard) with bounded backoff (`6 × 15 ms`).
   - In V0.2.2, `is_listener_alive()` and `ensure_listener_alive()` verify thread health + `user32.IsWindow(hwnd)` after sleep/wake and lock/unlock transitions, transparently rebuilding the Win32 listener if Windows tore down window stations.

2. **Power & Lock Monitor Window (`WindowsPowerMonitor`)**:
   - Per Microsoft Learn documentation, `HWND_MESSAGE` windows do **not** receive broadcast system messages such as `WM_POWERBROADCAST`.
   - Therefore, [power_monitor.py](file:///C:/Users/dshir/.gemini/antigravity/scratch/universal-clipboard/src/uclip/app/power_monitor.py) creates a hidden `WS_EX_TOOLWINDOW` top-level window (invisible, no taskbar button, no Alt+Tab entry) and subscribes via `wtsapi32.WTSRegisterSessionNotification(..., NOTIFY_FOR_THIS_SESSION)`.
   - Events handled without disabling sleep, weakening lock security, or requiring Administrator privileges:
     - `WM_POWERBROADCAST`: `PBT_APMSUSPEND` (sleep/hibernation), `PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND` (wake / Modern Standby exit), and `PBT_APMPOWERSTATUSCHANGE` (`GetSystemPowerStatus().SystemStatusFlag & 1` for Battery Saver).
     - `WM_WTSSESSION_CHANGE`: `WTS_SESSION_LOCK` (`0x7`) and `WTS_SESSION_UNLOCK` (`0x8`).
     - `WM_QUERYENDSESSION` / `WM_ENDSESSION`: cleanly closes connections, flushes state, and releases the single-instance mutex on Windows sign-out/shutdown.

---

## 3. Explicit 12-State Connection Lifecycle & Jittered Reconnection

In V0.2.2, transport lifecycle is governed by an explicit, thread-safe state machine ([state_machine.py](file:///C:/Users/dshir/.gemini/antigravity/scratch/universal-clipboard/src/uclip/network/state_machine.py)) so the UI never displays a peer as connected unless the mutual TLS 1.3 + Ed25519 + X25519 handshake has completed.

```mermaid
stateDiagram-v2
    [*] --> DISCOVERING
    DISCOVERING --> CONNECTING: Peer address resolved
    CONNECTING --> AUTHENTICATING: TLS 1.3 TCP connected
    AUTHENTICATING --> CONNECTED: Ed25519 + X25519 verified
    AUTHENTICATING --> AUTH_FAILED: Key mismatch / Untrusted (stops retry!)
    CONNECTED --> RECONNECTING: Socket EOF / Heartbeat timeout
    RECONNECTING --> CONNECTING: Backoff timer elapsed
    RECONNECTING --> PEER_UNAVAILABLE: >= 3 failed attempts
    PEER_UNAVAILABLE --> CONNECTING: Slow bounded backoff / mDNS wake
    CONNECTED --> TEMPORARILY_DISCONNECTED: User clicks Disconnect
    DISCONNECTED --> SYNC_PAUSED: Global Pause Sync
    CONNECTED --> TRUST_REVOKED: User clicks Remove (terminal)
    CONNECTED --> SHUTTING_DOWN: App closing
```

### Bounded Exponential Backoff, Jitter, and Battery Saver Scaling
Reconnect delays follow:
$$\text{delay}(\text{attempt}) = \min(\text{max\_delay},\; \text{initial\_delay} \times 2^{\min(\text{attempt}, 8)}) \times s_{\text{battery}} \times U(0.75, 1.25)$$

- **Full ±25% Jitter**: Prevents two laptops waking simultaneously from hitting each other in lockstep ("reconnection storms").
- **Battery Saver Scaling ($s_{\text{battery}} = 2.0$)**: Doubles retry intervals when Windows Battery Saver is active (`max_delay` scales from 20 s to 40 s).
- **Hard Guarded Policies**:
  - `TEMPORARILY_DISCONNECTED`, `SYNC_PAUSED`, and `TRUST_REVOKED` **never** auto-reconnect on wake or mDNS announcements.
  - `AUTH_FAILED` halts infinite retries rather than spamming TLS handshakes against a peer whose keys no longer match; the user gets a clear banner prompting Remove & Re-pair.

### Staged Sleep/Wake & Wi-Fi Recovery Sequence

```mermaid
sequenceDiagram
    participant OS as Windows OS Power/WTS
    participant PM as WindowsPowerMonitor
    participant Ctrl as ApplicationController
    participant Clip as WindowsClipboardAdapter
    participant Tr as PeerTransportManager

    OS->>PM: WM_POWERBROADCAST (PBT_APMSUSPEND)
    PM->>Ctrl: on_suspend()
    Ctrl->>Tr: suspend_connections_for_sleep() (close TCP, cancel retries)
    Note over OS,Tr: Laptop sleeps (zero background retry churn)
    OS->>PM: PBT_APMRESUMEAUTOMATIC (Wake)
    PM->>Ctrl: on_resume()
    Ctrl->>Clip: ensure_listener_alive()
    Ctrl->>Tr: resume_after_wake() + mDNS refresh
    Note over Ctrl,Tr: Staged +2.5s retry once DHCP/Wi-Fi stabilizes
    Ctrl->>Tr: discovery.refresh() + trigger_reconnect_all()
    Tr-->>Ctrl: Mutual TLS 1.3 + E2EE restored without re-pairing
```

---

## 4. Loop Prevention, Non-Forwarding Invariant & Conflict Resolution

### Preventing Ping-Pong Echoes & Multi-Device Loops
When Device A sends an event and Device B writes it via `SetClipboardData`:
1. Windows increments `GetClipboardSequenceNumber()` and fires `WM_CLIPBOARDUPDATE` on B.
2. `SyncEngine` records `(origin_device_id, event_id, payload_sha256)` in `LoopGuard`'s bounded LRU suppression cache and stores `clipboard.write_text()`'s resulting sequence number.
3. When B observes that local change notification, `LoopGuard` matches the suppressed `(seq, content_sha256)` and silently drops local capture—Incrementing `suppressed_echoes` instead of emitting a new outgoing event.
4. **Non-Forwarding Invariant (`A <-> B <-> C`)**: Because remote insertion on B never creates an outgoing local event, B **never** forwards A's clip onward to C, preventing routing loops cleanly as future releases add multi-device sync.

### Distributed Conflict Ordering & Offline Privacy Policy
Universal Clipboard avoids relying solely on unsynchronized wall clocks:
- **Lamport Logical Clocks ($L$)**: Every outgoing local capture advances $L \leftarrow L + 1$. When receiving remote $L_{\text{remote}}$, B sets $L \leftarrow \max(L, L_{\text{remote}}) + 1$.
- **Tie-Breaking & Fresh-Copy Protection**: If a peer has a lower Lamport clock (stale item) or if the receiving user copied something locally within the `fresh_local_protection_window_seconds` (3.0 s) tie window, the incoming item is **held in Clipboard Inbox** rather than overwriting active user work (`fresh_local_copy_protected`).
- **Offline Discard Policy (Privacy First)**: Outgoing clipboard events while all peers are offline are **not** queued on disk or silently flushed hours later when a device wakes up or unlocks. Only currently active, unlocked, authorized sessions receive live copies—avoiding unexpected clipboard overwrites or accidental disclosure of old secrets.
- **Settings & Crash Recovery**: `SettingsStore` writes atomically to `settings.json.tmp` and swaps via `os.replace`, cleaning up stray `.tmp` artifacts cleanly on startup and falling back to safe defaults if `settings.json` is truncated—while `Identity` and `TrustStore` continue to **fail closed** if DPAPI cryptographic files are tampered with.

---

## 5. Authoritative References
- Microsoft Learn: *WM_POWERBROADCAST*, *WM_WTSSESSION_CHANGE*, *WTSRegisterSessionNotification*, *GetSystemPowerStatus*, *AddClipboardFormatListener*, *CreateMutexW*, *SetForegroundWindow* ([learn.microsoft.com](https://learn.microsoft.com/en-us/windows/win32/)).
- Lamport, L. (1978): *Time, Clocks, and the Ordering of Events in a Distributed System* (Communications of the ACM).
- RFC 8446 (TLS 1.3) & RFC 8439 (ChaCha20-Poly1305 AEAD).
