# Universal Clipboard V0.4.0 — File & Folder Transfer Architecture

This document explains the engineering design, protocol semantics, OS clipboard integration, memory bounds, security controls, failure handling, and trade-offs of the Universal Clipboard V0.4.0 file and folder transfer subsystem.

---

## 1. Design Goals & Architectural Overview

In V0.3.x, clipboard payloads (plain text, HTML, RTF, PNG/DIB) are serialized into single `ClipboardEvent` objects bounded by `max_clipboard_payload_bytes` (16 MiB). Extending that single-blob path to files and folders would fail catastrophically for hundreds-of-megabyte or multi-gigabyte selections by exhausting RAM, starving interactive text copies behind multi-second frames, and risking silent partial overwrites.

V0.4.0 introduces a dedicated, strictly isolated streaming subsystem (`src/uclip/files/`) that runs alongside `SyncEngine` over the same mutually authenticated **TLS 1.3 + ChaCha20-Poly1305 AEAD** transport (`PeerTransportManager`):

```mermaid
flowchart LR
    subgraph Sender["Computer A (Windows Sender)"]
        ExplorerA["Windows File Explorer (Ctrl+C)"]
        ClipWinA["WindowsClipboardAdapter (CF_HDROP + DropEffect)"]
        SyncA["SyncEngine (Baseline & LoopGuard)"]
        Walker["walk_source_selection() (Symlink Guard + Stream SHA-256)"]
        FtMgrA["FileTransferManager (Chunk Reader + Window)"]
        TxLoop["ActivePeerSession._write_loop() (Priority Scheduler + AEAD)"]
    end

    subgraph Wire["Local Network (TLS 1.3 + ChaCha20-Poly1305)"]
        Stream["ft_offer / ft_accept / ft_chunk / ft_ack / ft_complete / ft_cancel"]
    end

    subgraph Receiver["Computer B (Windows Receiver)"]
        RxLoop["ActivePeerSession._read_loop() (AEAD Decrypt + Verify)"]
        FtMgrB["FileTransferManager (Validate + Verify SHA-256)"]
        Stage["StagingManager (.incomplete -> os.replace -> ready)"]
        ClipWinB["WindowsClipboardAdapter (Publish CF_HDROP + DROPEFFECT_COPY)"]
        ExplorerB["Windows File Explorer (Ctrl+V)"]
    end

    ExplorerA --> ClipWinA --> SyncA --> Walker --> FtMgrA --> TxLoop
    TxLoop --> Stream --> RxLoop --> FtMgrB --> Stage --> ClipWinB --> ExplorerB
```

---

## 2. Native Windows File Clipboard Mechanisms

### 2.1 `CF_HDROP` (`DROPFILES`) and `Preferred DropEffect`

When a user selects files or folders in Windows File Explorer and presses **Ctrl+C**, Explorer opens the Win32 clipboard and publishes:

1. **`CF_HDROP` (clipboard format ID `15`)**: A native Win32 `DROPFILES` binary header (`<IiiII`: `pFiles` byte offset = 20, `pt.x`, `pt.y`, `fNC`, `fWide = 1`) followed by a `UTF-16LE` double-NUL-terminated list of absolute filesystem paths (`path1\0path2\0...\0\0`).
2. **`Preferred DropEffect` (registered format)**: A 4-byte little-endian unsigned DWORD indicating Explorer's intent:
   - `DROPEFFECT_COPY = 1` (**Ctrl+C**)
   - `DROPEFFECT_MOVE = 2` (**Ctrl+X**)
   - `DROPEFFECT_LINK = 4` (shortcut creation)

### 2.2 Non-Destructive Remote Semantics

Universal Clipboard enforces a strict safety rule implemented in [`win_files.py`](../src/uclip/clipboard/win_files.py) and [`windows_win32.py`](../src/uclip/clipboard/windows_win32.py):

- **Source preservation**: Even if the user pressed **Ctrl+X** (`DROPEFFECT_MOVE = 2`) on Computer A, Universal Clipboard never deletes or moves source files on Computer A and never propagates a destructive move instruction.
- **Copy-only remote paste**: When Computer B stages received files and publishes them onto Computer B's clipboard, `write_file_selection()` always sets `Preferred DropEffect = DROPEFFECT_COPY (1)` alongside `CF_HDROP`. Pressing **Ctrl+V** on Computer B always creates a clean local copy in the user's destination folder without altering source files on Computer A or deleting staged copies prematurely.

### 2.3 Trade-offs: Eager Encrypted Streaming + Local Staging vs. Delayed Rendering / Shell `IStream`

Three Windows architectural models were evaluated for V0.4.0:

| Approach | Seamless Explorer `Ctrl+V` | Memory Footprint | Complexity & Fragility | Selected for V0.4.0? |
| --- | --- | --- | --- | --- |
| **1. Eager Encrypted Streaming -> Atomic Local Staging -> `CF_HDROP`** | **Native `CF_HDROP`** (Explorer pastes cleanly as soon as staging completes) | `O(chunk)` (`128 KiB` slices, bounded queues) | Low/Moderate; standard Win32 `OpenClipboard`/`SetClipboardData` | **Yes** |
| **2. Delayed Rendering (`WM_RENDERFORMAT` on `CF_HDROP`)** | Blocks Explorer's paste thread if transfer starts only on `Ctrl+V` | `O(chunk)` | High risk of Explorer modal hangs, timeouts, or failed pastes if peer sleeps before `Ctrl+V` | Deferred (limitation documented) |
| **3. Virtual Shell `IDataObject` + `CFSTR_FILEDESCRIPTORW` / `CFSTR_FILECONTENTS` (`IStream`)** | True on-demand streaming on paste | `O(chunk)` | Requires COM OLE `OleSetClipboard` STA apartment, custom `IDataObject` + `IStream` vtable, hard to ship cleanly alongside asyncio + Tkinter | Future enhancement (`V1.3+`) |

**Why V0.4.0 selected Eager Authenticated Streaming + Local Staging:**
1. Explorer `Ctrl+V` works reliably with native Windows copy progress dialogs once staged, with zero COM/OLE apartment deadlocks.
2. Users can paste immediately offline/later even if Computer A sleeps shortly after transfer completes.
3. With `auto_accept_files=True` (default), most transfers stage smoothly in the background; when `auto_accept_files=False` or while a large multi-hundred-MB transfer is still streaming, the main window displays live speed, MB transferred, ETA, and an explicit **Copy to Clipboard** action once finalized.

**Documented Limitation:** Because `CF_HDROP` points to finalized paths in Computer B's `staging/ready/<transfer_id>/` directory, pasting via **Ctrl+V** works after transfer completion (immediately for small/medium files, or once the progress bar finishes for very large files) rather than streaming mid-paste via COM `IStream`.

---

## 3. Protocol Sequence & State Machine

All file transfer frames use the same encrypted envelope (`EncryptedEnvelope` over TLS 1.3) as regular clipboard updates:

```mermaid
sequenceDiagram
    participant AppA as Computer A (Sender)
    participant SessA as ActivePeerSession._write_loop
    participant SessB as ActivePeerSession._read_loop
    participant AppB as Computer B (Receiver)

    AppA->>AppA: walk_source_selection() [block symlinks, stream SHA-256]
    AppA->>SessA: ft_offer(manifest, manifest_sha256)
    SessA->>SessB: TLS 1.3 + ChaCha20-Poly1305(ft_offer)
    SessB->>AppB: validate_manifest_dict() + disk space check

    alt auto_accept_files=True
        AppB->>SessB: ft_accept(accepted=True)
    else auto_accept_files=False
        AppB-->>AppB: Hold in AWAITING_APPROVAL (UI Accept/Decline)
        AppB->>SessB: ft_accept(accepted=True or False)
    end

    SessB->>SessA: Encrypted ft_accept
    loop Each file in manifest (128 KiB chunks, 16-chunk window)
        AppA->>SessA: enqueue_file_chunk(ft_chunk) [bounded backpressure]
        SessA->>SessB: Encrypted ft_chunk (text copies preempt here!)
        SessB->>AppB: Write .part + update file SHA-256
        opt Every 8 chunks or file EOF
            AppB->>SessB: ft_ack(bytes_received)
            SessB->>SessA: Encrypted ft_ack
        end
        AppB->>AppB: Verify SHA-256 == entry.sha256 -> os.replace(.part -> final)
    end

    AppB->>AppB: StagingManager.finalize_transfer() -> ready/<id>/
    AppB->>AppB: Write CF_HDROP + DROPEFFECT_COPY with LoopGuard mark
    AppB->>SessB: ft_complete(success=True)
    SessB->>SessA: Encrypted ft_complete
```

### Protocol Messages (`ft_*`)
- `ft_offer`: Contains immutable `TransferManifest` (`transfer_id`, `origin_device_id`, `root_items`, ordered `entries`, `total_bytes`, `file_count`, `dir_count`, `manifest_sha256`).
- `ft_accept`: Binary decision (`accepted: bool`, `reason: str`).
- `ft_chunk`: Streams `file_index`, `rel_path`, monotonic `offset`, `chunk_b64` (`<= 128 KiB` raw), `eof`.
- `ft_ack`: Receiver flow-control watermark (`bytes_received`), keeping unacknowledged in-flight window bounded to `16 * file_chunk_bytes` (~2 MiB).
- `ft_complete`: Final delivery + SHA-256 verification status (`success: bool`, `reason: str`).
- `ft_cancel`: Immediate abort signal from either peer (`reason: str`), cleaning `.incomplete/<transfer_id>`.

---

## 4. Priority Scheduling & Bounded Memory Architecture

### 4.1 Priority Arbitration Without `SessionCipher` Nonce Desynchronization

`SessionCipher` (`src/uclip/crypto/e2ee.py`) enforces **strictly monotonic `msg_counter` per connection** and rejects out-of-order decryption counters. If file chunks were encrypted in application code *before* queuing, prioritizing an urgent plain-text copy ahead of queued file chunks would deliver higher `msg_counter` values out of order and break AEAD validation!

To guarantee **both** low-latency text preemption and strict monotonic nonces:
1. `ActivePeerSession` maintains three separate **plaintext** outbound queues:
   - Priority 1: `_outbound_queue` (`_OutboundDeque(maxlen=64)`) for text, HTML, RTF, PNG clipboard events.
   - Priority 2: `_file_ctrl_queue` (`deque(maxlen=512)`) for `ft_offer`, `ft_accept`, `ft_ack`, `ft_complete`, `ft_cancel`.
   - Priority 3: `_file_chunk_queue` (`asyncio.Queue(maxsize=8)`) providing async backpressure (~1 MiB queue ceiling).
2. `ActivePeerSession._write_loop()` strictly drains all Priority 1 clipboard events before Priority 2 file control before **one** Priority 3 file chunk (yielding `await asyncio.sleep(0)` after each chunk), **encrypting immediately before `write_frame()`**.

Result: Copying text mid-stream preempts an active multi-megabyte transfer within milliseconds without corrupting `msg_counter`.

### 4.2 `O(chunk)` Memory Bounds

- **Sender**: `walk_source_selection()` hashes each file sequentially in `file_chunk_bytes` (`131_072` B) slices using `run_in_executor()`. Streaming reads one `128 KiB` chunk at a time, awaits bounded `_file_chunk_queue.put()`, and releases buffers immediately.
- **Receiver**: `_handle_chunk()` opens a single `.part` handle per active file, streams decoded slices directly to disk while updating an incremental `hashlib.sha256()` object, closes the handle on `eof=True`, verifies the SHA-256 digest against the manifest, and promotes cleanly via `os.replace()`. Peak Python memory remains independent of file size (`O(chunk)` even for multi-hundred-MB files).

---

## 5. Temporary Staging & Collision-Safe Finalization

`StagingManager` (`src/uclip/files/staging.py`) maintains two strictly isolated subdirectories inside `<data_dir>/staging/`:
1. **`.incomplete/<transfer_id>/`**: Destination during active streaming. Every file writes to `.filename.<8hex>.part`, never directly to its final name. On startup (crash recovery), cancellation, SHA-256 mismatch, disconnect, or trust revocation, `.incomplete/<transfer_id>` is recursively removed.
2. **`ready/<transfer_id>/`**: Once every file and empty folder passes integrity verification, `finalize_transfer()` atomically moves root items into `ready/<transfer_id>/` using `resolve_non_colliding_destination()` (`name (1).ext` fallback) so existing files can never be silently overwritten. Old buckets are pruned LRU style only if total staged storage would exceed `max_staging_storage_bytes` (`1 GiB` default), while active transfers are protected. Users can wipe staged buckets manually via Settings -> **Clear Staged Files**.

---

## 6. Security Threat Model & Mitigations

| Threat | Mechanism / Guard Implemented |
| --- | --- |
| **Directory Traversal (`../`, nested escapes)** | `validate_relative_path()` rejects `.` / `..`, empty components, path depths `> 64`, lengths `> 240` chars, and re-verifies every resolved path via `Path.resolve().is_relative_to(base.resolve())`. |
| **Absolute / Drive / UNC Path Injection** | Rejects leading `/`, `\`, any backslash `\`, `X:` drive prefixes, and `\\server\share` strings before accessing filesystem. |
| **Win32 Reserved Device Names / Invalid Chars** | Blocks `CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, trailing dots/spaces, `< > : " | ? *`, and control chars (`0x00..0x1f`). |
| **Symlink & Junction Escape (`mklink /J`)** | `is_reparse_point_or_symlink()` inspects `os.lstat()` `S_ISLNK` AND Windows `st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT (0x400)` during both sender tree walk and every receiver directory walk component (`safe_resolve_within`). |
| **Manifest Tampering / Chunk Substitution** | Canonical `manifest_sha256` commitment verified on arrival; `origin_device_id` must match authenticated peer session; chunk offsets & sizes must strictly progress monotonically; per-file streaming SHA-256 verified before `.part` promotion. |
| **Untrusted Device / Revocation Mid-Transfer** | Transfers only target authenticated TLS 1.3 + ChaCha20-Poly1305 trusted sessions (`allow_send` / `allow_receive` enforced). Revoking trust immediately calls `file_manager.cancel_for_peer()` and drops active sockets. |
| **Silent File Overwrites / Destructive Move** | Unique `ready/<transfer_id>/` isolation + `resolve_non_colliding_destination()`; source `DROPEFFECT_MOVE` never deletes origin and always publishes `DROPEFFECT_COPY = 1`. |
| **Unexpected Auto-Execution** | Received files are only written into `ready/` and placed as filesystem references in `CF_HDROP`; Universal Clipboard never executes `ShellExecute` / `CreateProcess` on received payloads. (`Open Folder` opens the parent staging directory only.) |
| **Disk Exhaustion / Zip-style Bomb** | `max_file_transfer_bytes` (512 MiB default), `max_files_per_transfer` (`10_000`), `max_staging_storage_bytes` (`1 GiB`), and `check_available_disk_space()` (`required + 64 MiB` reserve) checked upfront AND enforced by byte count bounds per chunk/file. |
| **Offline `CF_HDROP` Replay & Echo Loops** | `establish_clipboard_baseline()` snapshots `selection_sha256` on startup/wake/reconnect so files copied offline never replay on connect. Writing staged paths into local `CF_HDROP` records provenance in `LoopGuard`. |
| **Sensitive Source Path Leakage** | Only root basenames and relative tree paths inside selected items are transmitted; absolute source parent paths (`C:\Users\<name>\...`) are never included in `TransferManifest` or logs. |

*Distinction between Transport Security and Content Safety:* Authenticated TLS 1.3 + AEAD guarantees that files originated verbatim from a paired device without interception or modification in transit, **not** that the copied file itself (e.g., an executable or macro-enabled document intentionally copied by the user) is benign. Universal Clipboard enforces strict staging and never auto-executes received files, but standard OS/antivirus hygiene still applies before opening untrusted executables.

---

## 7. Failure & Interruption Recovery Summary

- **Source file modified/deleted during transfer**: Sender verifies live read byte count matches manifest size (failing cleanly on shrink/grow) and compares live streaming SHA-256 against manifest hash; receiver aborts and cleans `.incomplete/<transfer_id>`.
- **Network loss / Peer disconnect / Power suspend**: `Transport` teardown or `_on_power_suspend()` invokes `file_manager.cancel_for_peer()` / `cancel_all()`, closes open file handles, wipes partial `.part` files, and transitions active transfers to `CANCELLED`/`FAILED` cleanly.
- **Permission errors / Disk full**: Fails cleanly upfront before writing data or during disk I/O with human-readable error strings surfaced in the UI transfer card.
- **Process crash**: Next launch runs `StagingManager.cleanup_incomplete_on_startup()` automatically to purge abandoned `.incomplete/` artifacts.

---

## 8. Future Roadmap (Preserved Beyond V0.4.0)

- **V1.3 Resumable File Transfer Engine**: Checkpoint chunk bitmaps/byte offsets so interrupted multi-gigabyte transfers can resume cleanly after transient Wi-Fi drops instead of restarting from offset 0.
- **Shell Virtual `IDataObject` / `IStream`**: Enable on-demand Explorer pasting while huge transfers are still streaming over LAN.
