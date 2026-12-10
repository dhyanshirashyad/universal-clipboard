# Architecture Decision Record (ADR)

Every major architectural decision for **Universal Clipboard v0.1** is documented below using the six required lenses: **(1) Selected**, **(2) How it works**, **(3) Why selected**, **(4) Alternatives considered**, **(5) Advantages & disadvantages**, and **(6) Impact on future development**.

---

## ADR-01: Programming Language and Framework

1. **What was selected**: Python `3.13` (`>=3.11`) with `asyncio`, `ctypes`, `tkinter`, `cryptography`, and `zeroconf`.
2. **How it works**: Core engine, TLS 1.3 framing, cryptography orchestration, Win32 OS bindings, CLI, and desktop UI all live in one typed Python package (`src/uclip`). Heavy crypto primitives execute in native Rust/OpenSSL C extensions inside PyCA `cryptography`.
3. **Why it was selected**: Explicitly requested by the user after verifying Python was absent and installing `Python 3.13.17`; maximizes educational readability and velocity for a single-developer long-term engineering project while keeping crypto in audited native code (`cryptography`).
4. **Alternatives considered**:
   - *Rust + Tauri/egui* (used by UniClipboard Engine `[P29]`): highest runtime safety/efficiency and mobile FFI sharing, but steep learning curve and slow Windows UI iteration for v0.1.
   - *C# / .NET 8 or .NET Framework 4.8*: strong native Windows integration, weaker Linux/macOS/mobile portability without MAUI/Avalonia setup.
   - *Dart / Flutter* (used by LocalSend `[P19]`): great cross-platform UI, requires separate platform channels for desktop clipboard listeners and heavier SDK toolchain.
   - *C++ / Qt* (used by KDE Connect `[P2]`): native performance, high build complexity and GPL obligations.
5. **Advantages and disadvantages**:
   - *Pros*: Very readable code, rich stdlib (`asyncio`, `ssl`, `ctypes`, `tkinter`), fast test iteration (`pytest`), explicit Win32 API visibility.
   - *Cons*: Not directly deployable to iOS/Android app stores (mobile clients will need Swift/Kotlin native apps speaking the same wire protocol); Python runtime footprint (~25–40 MB RAM) is larger than a compiled Rust binary.
6. **How it affects future development**: By isolating the **wire protocol**, **cryptographic envelope**, and **`SyncEngine` semantics** cleanly, future Rust/Swift/Kotlin clients (especially iOS/Android) can interoperate with this Python desktop implementation using shared JSON/AEAD test vectors.

---

## ADR-02: Native vs. Cross-Platform Development Strategy

1. **What was selected**: Shared platform-independent Python core (`sync`, `crypto`, `network`, `discovery`) paired with thin, explicit **Platform Adapters** (`clipboard/`, `storage/`).
2. **How it works**: Business rules (Lamport ordering, loop prevention, AEAD, policy) never import `ctypes` or `win32` APIs. They communicate exclusively through `ClipboardAdapter` and `SecretStore` abstract base classes.
3. **Why selected**: Directly implements Research Part II.6 ("Interfaces define observable boundaries... Native integration still owns Win32 windows, AppKit pasteboards, X11/Wayland protocol binding").
4. **Alternatives considered**:
   - *Monolithic Windows-only app*: faster initially, impossible to reuse on Linux/macOS without rewriting.
   - *Third-party wrapper like `pyperclip` everywhere*: hides critical OS semantics (`GetClipboardSequenceNumber`, privacy exclusion formats, event listeners vs polling, `BUSY_LOCKED` errors).
5. **Advantages and disadvantages**:
   - *Pros*: Clean separation of concerns; `VirtualClipboardAdapter` enables deterministic testing without touching OS state; Linux/macOS adapters plug in cleanly.
   - *Cons*: Each new OS still requires writing and testing its own native adapter (especially Wayland `ext-data-control-v1` and mobile OS extensions).
6. **How it affects future development**: Future macOS (`NSPasteboard`), Linux (`XFixes` / `ext-data-control-v1`), and even a Rust core migration (`UniClipboard Engine` style) map 1-to-1 onto these exact interface boundaries.

---

## ADR-03: Peer-to-Peer vs. Centralized Communication

1. **What was selected**: Direct authenticated **Peer-to-Peer (P2P)** connections between paired devices.
2. **How it works**: Every instance runs both a TLS 1.3 TCP server (`PeerTransportManager`) and outbound client connectors, using deterministic `device_id` tie-breaking if both peers dial simultaneously.
3. **Why selected**: Eliminates paid cloud servers, central points of failure, and relay metadata exposure on the local network; validates core sync without infrastructure costs (Section 4).
4. **Alternatives considered**:
   - *Centralized Spring Boot / WebSocket relay server* (ClipCascade `[P13]`): simplifies NAT traversal and multi-device fanout, requires hosting infrastructure and puts a server in the network path.
   - *Hybrid P2P + E2EE temporary staging relay* (UniClipboard `[P11]`): best long-term UX for sleeping phones/off-LAN laptops, premature complexity for v0.1.
5. **Advantages and disadvantages**:
   - *Pros*: Zero hosting cost, minimal ~1–2 ms LAN latency, simplest privacy trust boundary (no third-party server ever sees connection timing or ciphertext).
   - *Cons*: Both peers must be awake and mutually reachable on the network simultaneously; no offline message staging when a laptop or phone is asleep.
6. **How it affects future development**: Because payload confidentiality is already enforced via end-to-end `ChaCha20-Poly1305` (`EncryptedEnvelope`) rather than relying solely on TLS termination, a future untrusted forwarding/staging relay (v0.4) can be added as an alternate transport without weakening E2EE.

---

## ADR-04: Local Network vs. Internet-Based Synchronization

1. **What was selected**: **LAN-first TCP/IP synchronization** (supporting both LAN Wi-Fi and `127.0.0.1` local loopback testing).
2. **How it works**: Devices communicate over local IPv4 sockets inside the user's private network without traversing public internet servers.
3. **Why selected**: Research Part II.3 & Part IX identify awake LAN desktop-to-desktop sync as the highest-reliability baseline without NAT traversal (`ICE`/`STUN`/`TURN`) or cloud relay costs.
4. **Alternatives considered**:
   - *WebRTC DataChannels + STUN/TURN* (RFC 8445 / 8831 `[N6, N11]`): works across NATs, requires a signaling server, TURN relay hosting for symmetric NATs, and `aiortc`/ICE stack complexity.
   - *Hosted HTTPS/WebSocket relay*: works across cellular/VPN, requires cloud server & push integration.
5. **Advantages and disadvantages**:
   - *Pros*: Zero external dependencies, works completely offline from the internet, low latency.
   - *Cons*: Fails across separate subnets/cellular networks and can be blocked by public/guest Wi-Fi AP client isolation or strict host firewalls.
6. **How it affects future development**: Internet sync can be layered cleanly onto `PeerTransportManager` later via WireGuard/Tailscale overlay IPs (zero code change!) or an explicit signaling + E2EE relay transport in v0.4.

---

## ADR-05: Device Discovery

1. **What was selected**: **mDNS / DNS-SD (`_uclip._tcp.local.`)** via `python-zeroconf` (`AsyncZeroconf`), paired with **explicit `host:port` manual entry**.
2. **How it works**: Each device advertises its `device_id`, safe display `name`, and TLS `port` in DNS-SD TXT records (never clipboard text). If a paired peer's IP changes, mDNS triggers automatic reconnection. Where multicast is blocked (e.g., restricted Wi-Fi or sandboxes), manual `host:port` remains first-class.
3. **Why selected**: Industry standard (Apple Bonjour, KDE Connect `[P28]`, LocalSend) requiring zero central directory while handling dynamic DHCP IP changes.
4. **Alternatives considered**:
   - *Raw UDP broadcast announcements*: fails on IPv6 and behaves inconsistently across virtual adapters/subnets.
   - *Bluetooth Low Energy (BLE) GATT advertisements*: essential for waking nearby Apple devices (`[A3]`), lacks universal unprivileged background BLE advertising APIs across desktop Python/Windows/Linux/iOS.
5. **Advantages and disadvantages**:
   - *Pros*: Zero-config candidate discovery on home/lab LANs; automatic IP change recovery.
   - *Cons*: Blocked by client isolation on guest Wi-Fi and blocked inside restricted sandboxes; `zeroconf` adds an LGPL-2.1 dependency.
6. **How it affects future development**: Discovery is isolated in `discovery/mdns.py`; BLE proximity beacons or cloud rendezvous directories can emit the exact same `DiscoveredPeer` records later.

---

## ADR-06: Device Pairing and Authentication

1. **What was selected**: **Out-of-band 6-digit one-time PIN + Ephemeral X25519 + Ed25519 Signatures + TLS `cert_fp` Channel Binding** (with visual 6-digit SAS).
2. **How it works**: The responder opens a 120-second, 3-attempt-max pairing window. Both sides exchange TLS 1.3 server cert fingerprints, signed ephemeral X25519 keys, and nonces, then prove knowledge of the PIN via `HMAC-SHA256(HKDF(x25519_shared, transcript, PIN))`. Success persists a `PairedPeer` (`cert_fp`, `ed25519_pub`, `pair_root_secret`).
3. **Why selected**: Implements Stajano & Anderson's *Resurrecting Duckling* enrollment (`[S8]`) while preventing both passive sniffing and active TLS MITM attacks on pairing.
4. **Alternatives considered**:
   - *Trust-On-First-Use (TOFU) without PIN*: vulnerable to silent LAN spoofing/MITM by an unknown peer.
   - *Shared static password configured manually*: weaker forward secrecy and hard to rotate per device.
   - *QR code camera scan*: ideal UX once mobile/camera apps exist; not ergonomic on two headless/desktop terminals.
5. **Advantages and disadvantages**:
   - *Pros*: Strong cryptographic binding to TLS certs; 3-attempt lockout thwarts brute forcing a 6-digit PIN; produces an audit SAS code.
   - *Cons*: Requires the user to read/type a 6-digit code across devices once during enrollment.
6. **How it affects future development**: QR code pairing on mobile (`v0.3+`) simply encodes `(host, port, cert_fp, ephemeral_pin)` and executes the exact same `PairingManager` cryptographic exchange.

---

## ADR-07: Clipboard Monitoring

1. **What was selected**: **Event-driven Win32 `AddClipboardFormatListener` (`WM_CLIPBOARDUPDATE` on `HWND_MESSAGE`)** on Windows; **polling fallback** (`500 ms` generation/hash check) on macOS/Linux prototypes; **direct event callback** on `VirtualClipboardAdapter`.
2. **How it works**: On Windows, a dedicated message-pump thread creates an invisible `HWND_MESSAGE` window and registers it with `AddClipboardFormatListener`. Windows posts `WM_CLIPBOARDUPDATE` immediately whenever any app commits a clipboard change.
3. **Why selected**: Zero idle CPU wakeups on Windows (`[W1]`), respects `ExcludeClipboardContentFromMonitorProcessing` / `CanUploadToCloudClipboard`, and captures rapid consecutive copies without polling gaps.
4. **Alternatives considered**:
   - *Fixed-interval polling (`pyperclip` every 250 ms)*: wastes CPU/battery wakeups and misses rapid intermediate copies (Research Part II.2 & II.7).
   - *Global keyboard hook (`SetWindowsHookEx` watching `Ctrl+C`)*: triggers antivirus/EDR heuristics, misses right-click Copy or programmatic copies, and is unnecessary given `AddClipboardFormatListener`.
5. **Advantages and disadvantages**:
   - *Pros*: Instant reaction (<1 ms detection), zero polling CPU when idle, legitimate unprivileged user-session API.
   - *Cons*: Requires an interactive desktop session (Session 0 Windows Services cannot observe clipboard `[W5]`); `OpenClipboard` can briefly contend with other apps (handled via retry loop).
6. **How it affects future development**: Linux X11 (`XFixes`) and Wayland (`ext-data-control-v1`) can be upgraded from CLI polling to native event loops behind `ClipboardAdapter` with zero `SyncEngine` changes.

---

## ADR-08: Clipboard Content Serialization

1. **What was selected**: **UTF-8 Plain Text (`text/plain;charset=utf-8`) inside canonical JSON metadata + AEAD ciphertext**, preserving exact Unicode code points without automatic NFC/NFKC normalization (`[N8]`).
2. **How it works**: Windows `CF_UNICODETEXT` (UTF-16LE) is decoded cleanly to Python `str`, hashed (`sha256`), and serialized as UTF-8 JSON inside the encrypted `ClipboardEvent` payload. Line endings and combining characters are preserved verbatim.
3. **Why selected**: Plain text is the smallest, safest, universally supported cross-platform baseline (Section 5 & Research Part I); avoiding automatic Unicode normalization prevents silently altering code snippets or identifiers.
4. **Alternatives considered**:
   - *Immediate multi-format MIME bundle (HTML + RTF + PNG + CF_HDROP)*: drastically increases attack surface (active HTML/XSS/SVG, file path confusion) and OS-specific rendering bugs for v0.1.
   - *Binary Protobuf / CBOR*: smaller framing overhead for binary chunks; JSON is transparent and beginner-friendly for v0.1 text (`<= 1 MiB`), while still bounded by `max_frame_bytes`.
5. **Advantages and disadvantages**:
   - *Pros*: Inspectable wire schema, preserves emoji/CJK/combining marks faithfully, safe bounds (`1 MiB`).
   - *Cons*: Embedded NUL bytes (`\x00`) are stripped on Win32 `CF_UNICODETEXT` writes due to Windows' NUL-terminated string contract; images/rich text wait for v0.3.
6. **How it affects future development**: `EncryptedEnvelope` already carries `content_type`; adding chunked `image/png` or `text/html` (sanitized) simply adds new payload schemas without breaking version 1 framing.

---

## ADR-09: Event-Driven Synchronization & Loop/Duplicate Prevention

1. **What was selected**: **Event-driven capture -> `LoopGuard` (own-write generation + SHA-256 + sequence-delta window) -> idempotent `(origin_device_id, event_id)` deduplication -> `SyncReceipt` confirmation**.
2. **How it works**: Before writing remote text to the OS clipboard, `LoopGuard.begin_own_write(hash)` registers the write; after `CloseClipboard()`, `finish_own_write(seq_after, hash)` records the resulting OS sequence number. Incoming `WM_CLIPBOARDUPDATE` callbacks matching that write (or matching a +1..+4 Win11 post-close sequence bump within 1s with identical hash) are suppressed immediately.
3. **Why selected**: Research Part II.4 warns that naive sleep-based "ignore next 500ms" timers suppress genuine rapid user copies; our empirical Win11 testing also proved reading `seq_after` *before* `CloseClipboard()` lags behind `WM_CLIPBOARDUPDATE` (`1195` vs `1198`).
4. **Alternatives considered**:
   - *Sleep-based suppression (`ignore_until = now + 0.5s`)*: drops real copies made immediately after a remote update.
   - *Hash-only suppression ("ignore if equal to last remote text forever")*: blocks the user from deliberately re-copying the same snippet later!
5. **Advantages and disadvantages**:
   - *Pros*: Immediate subsequent copies of different text sync without delay; retries after dropped ACKs return `ALREADY_PROCESSED` without overwriting the clipboard.
   - *Cons*: If a third-party clipboard history tool copies an identical item within the 1-second sequence-bump window, it may be treated as an echo; debounce interval (`1.5s`) is configurable.
6. **How it affects future development**: Directly supports a future multi-item clipboard history feed and persistent local outbox queue.

---

## ADR-10: Encryption and Key Management

1. **What was selected**: **Defense-in-depth dual layer**: **TLS 1.3** transport + **ChaCha20-Poly1305** E2EE payload AEAD (`X25519` ephemeral + `pair_root_secret` via `HKDF-SHA256`), with keys stored via **Windows DPAPI** (`CryptProtectData`).
2. **How it works**: TLS 1.3 encrypts all wire metadata and frames; inner `SessionCipher` derives directional send/receive AEAD keys per connection with deterministic `4B random || 8B monotonic counter` nonces and canonical AAD metadata binding. Private keys live encrypted under DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`) and only enter `ssl.SSLContext` via a wiped ephemeral file during startup.
3. **Why selected**: Uses audited standard primitives (`[S1, S2, S3, S10]`) instead of custom crypto; ensures future relays cannot inspect payloads.
4. **Alternatives considered**:
   - *TLS-only without inner AEAD*: works for direct P2P, breaks E2EE if a relay/staging node is introduced later.
   - *Static shared AES key stored in plaintext JSON config*: vulnerable to local plaintext exfiltration and lacks forward secrecy.
   - *OpenMLS (`[S5]`)*: strong group epoch rotation for 3+ devices, excessive complexity for v0.1 1-to-1 sessions.
5. **Advantages and disadvantages**:
   - *Pros*: Forward secrecy per session via ephemeral X25519; replay protection via monotonic counters + TTL; no plaintext secrets on disk on Windows.
   - *Cons*: Linux/macOS secret stores fall back to `0o600` files in v0.1 until Keychain/Secret Service adapters are added; temporary PEM file is briefly created during `load_cert_chain` due to Python `ssl` API limitations.
6. **How it affects future development**: Group key epochs (MLS or pairwise fanout rotation on peer revocation) can replace `pair_root_secret` cleanly inside `SessionCipher`.

---

## ADR-11: Conflict Resolution

1. **What was selected**: **Lamport Logical Clocks (`[N7]`) + Fresh-Local-Copy Protection Guard (`3.0s`) + Held-in-Inbox UI**.
2. **How it works**: Every copy increments `L = L + 1`; every verified receive advances `L = max(L, L_remote) + 1`, with `(L, origin_device_id, event_id)` as deterministic tie-breaker. However, if the local user copied something within `local_copy_guard_seconds` and a concurrent remote event (`remote_L <= local_L`) arrives, the local clipboard is preserved and the remote event is placed into the **Received Inbox** (`HELD_IN_INBOX`) for one-click manual apply.
3. **Why selected**: Research Part II.4 & Part V show that blind Last-Write-Wins (LWW) based on wall clocks breaks under clock skew and can silently overwrite a 2FA code right before the user pastes.
4. **Alternatives considered**:
   - *Wall-clock LWW*: fails when device clocks drift or jump (`[N7]`).
   - *Blind unconditional overwrite*: clobbers active local user copies during simultaneous edits.
5. **Advantages and disadvantages**:
   - *Pros*: Never relies on synchronized wall clocks for causality; protects user intent during concurrent copies while never losing the remote item.
   - *Cons*: During a genuine simultaneous copy race, the two devices temporarily hold different active OS clipboards until one user copies again or clicks "Apply" in Inbox (trading strict immediate convergence for local safety).
6. **How it affects future development**: Naturally evolves into a rich multi-device Clipboard History / Inbox view across desktop and mobile.

---

## ADR-12: Background Execution

1. **What was selected**: **Interactive per-user foreground/tray-style process** (Tkinter desktop window or headless `uclip daemon`) — explicitly **NOT** a Windows Session 0 system service.
2. **How it works**: Runs inside the active desktop user session (`uclip-win32-clipboard` + `uclip-asyncio` threads), where `HWND_MESSAGE` receives `WM_CLIPBOARDUPDATE` continuously without taking window focus.
3. **Why selected**: Microsoft Learn (`[W5]`) and Research Part II.2 state Session 0 Windows services are isolated from the interactive user window station and cannot read/monitor the user's clipboard.
4. **Alternatives considered**:
   - *Windows Service in Session 0*: fails due to Session 0 isolation.
   - *Task Scheduler / `SMAppService` auto-start daemon*: great for production packaging (v0.5), adds OS installer complexity unnecessary for v0.1 evaluation.
5. **Advantages and disadvantages**:
   - *Pros*: Reliable Win32 clipboard access with minimal CPU; clean explicit Start/Pause/Quit control for learning.
   - *Cons*: Must be launched in the user's desktop session; mobile OSes (iOS/Android) prohibit persistent unprivileged background clipboard reading (documented in Platform Compatibility Matrix).
6. **How it affects future development**: Desktop packaging can wrap `uclip daemon` as a system tray / menu-bar login item (`pystray` / `SMAppService` / `systemd --user`).

---

## ADR-13: Secondary Platform Selection & Platform Adapters

1. **What was selected**: **Windows 11** as primary verified platform; **Linux (X11 / Wayland)** selected as the most practical secondary desktop target for near-term testing (with skeleton adapters provided for **both Linux and macOS**, both clearly marked **untested on physical target OS**).
2. **How it works**: `WindowsClipboardAdapter` is fully native (`ctypes` Win32). `LinuxClipboardAdapter` supports `wl-copy`/`wl-paste` (Wayland `ext-data-control-v1`) and `xclip`/`xsel` (X11). `MacOSClipboardAdapter` supports `AppKit.NSPasteboard` or `pbpaste`/`pbcopy`.
3. **Why selected**: Only desktop platforms support automatic bidirectional sync under ordinary privileges (Research Part IX). Between Linux and macOS, Linux can be verified next on non-Apple hardware using a VM, WSLg, or dual-boot environment, whereas macOS testing requires physical Apple hardware—yet Python's adapter layer supports both with the same core code.
4. **Alternatives considered**:
   - *Android/iOS first as secondary*: mobile OS policies block unfocused background clipboard reads on Android 10+ (`[D1, D2]`) and cross-app background reads/suspension on iOS 16+ (`[I1, I2, I3]`), requiring Kotlin/Swift mobile apps with Share Sheet / Keyboard / Inbox flows rather than desktop parity.
5. **Advantages and disadvantages**:
   - *Pros*: Honest engineering scope; avoids claiming untested platform support; desktop-to-desktop prototype remains lightweight and verifiable.
   - *Cons*: Linux and macOS adapters use subprocess/polling fallbacks and remain unverified until executed on real Linux/macOS environments.
6. **How it affects future development**: Next phases can verify `LinuxClipboardAdapter` inside an Ubuntu/KDE VM (testing X11 vs KWin Wayland vs GNOME Mutter explicitly) and build native Swift/Kotlin mobile companions speaking the same v1 wire protocol.

---

## ADR-14 (v0.1.1): Frontend Framework & Architecture Separation

1. **What was selected**: Retained stdlib **Tkinter + `ttk` (`clam` theme)** with a dedicated theme/typography token module (`src/uclip/app/theme.py`) and clean multi-window composition (`gui.py`, `pairing_dialog.py`, `settings_dialog.py`, `developer_window.py`), completely decoupled from `ApplicationController` (`controller.py`).
2. **How it works**: The frontend reads immutable `AppStatusSnapshot` objects at 350 ms intervals and invokes narrow thread-safe controller methods (`start_pairing`, `pair_with_sync`, `set_sync_flags`, `set_peer_permissions`, `revoke_peer_sync`, `apply_inbox_item`, `dismiss_inbox_item`, `send_synthetic_text`). Heavy diagnostics live in `DeveloperModeWindow` (`>_ Dev`), keeping the primary window clean. Light and Dark themes swap semantic palette dictionaries without restarting the backend.
3. **Why selected**: Preserves **zero additional external UI dependencies**, zero installer bloat, ~46–50 MiB total Python RAM footprint, and deterministic Windows DPI/Win32 behavior while dramatically improving consumer usability.
4. **Alternatives considered**:
   - *CustomTkinter (`customtkinter`)*: Rounded modern styling out of the box, adds external dependency maintenance, custom widget quirks across DPI scaling, and unnecessary churn for a single-developer learning prototype.
   - *PySide6 / PyQt6*: Native-feeling Qt widgets, pulls in ~150+ MB LGPL/commercial bindings and duplicates event-loop bridging complexity.
   - *Local WebView / React / Electron / Tauri*: Modern HTML/CSS styling, adds Node/Chromium/Rust toolchains outside the prototype's Python core and expands local attack surface via localhost HTTP/IPC servers.
5. **Advantages and disadvantages**:
   - *Pros*: Zero new PyPI packages, crisp ClearType rendering via Win32 DPI awareness (`SetProcessDpiAwareness`), instant startup, Light + Dark theme support, strict MVC boundary (`controller.py` never imports `tkinter`).
   - *Cons*: Sharp rectangular button/card borders under stock `ttk`/`tk` compared to SwiftUI/WinUI 3; complex custom animations or native acrylic backdrops are out of scope.
6. **How it affects future development**: Because all business state flows strictly through `ApplicationController` (`AppStatusSnapshot` + typed methods), a future WinUI 3, SwiftUI, Jetpack Compose, or Tauri UI can drop in without altering `sync/`, `crypto/`, `network/`, or `storage/`.

---

## ADR-15 (v0.2.0): Windows Standalone Packaging Strategy

1. **What was selected**: **PyInstaller `--onefile --windowed`** executable (`UniversalClipboard.exe`) built reproducibly via [packaging/universal_clipboard.spec](file:///C:/Users/dshir/.gemini/antigravity/scratch/universal-clipboard/packaging/universal_clipboard.spec) and [packaging/build_windows.ps1](file:///C:/Users/dshir/.gemini/antigravity/scratch/universal-clipboard/packaging/build_windows.ps1), storing per-user runtime state in `%LOCALAPPDATA%\UniversalClipboard\default`.
2. **How it works**: Bootloader unpacks bundled Python 3.13 + `cryptography` + `zeroconf` + `ifaddr` + `uclip` + `uclip.ico` into a transient runtime dir, calls `packaging/win_entry.py` (enabling Win32 DPI awareness), and launches `uclip gui` directly when invoked with zero CLI arguments. Private keys (`device_ed25519_pkcs8.dpapi`) and paired peer secrets (`trusted_peers.dpapi`) are generated exclusively on first run on each machine and are never bundled into `dist/`.
3. **Why selected**: Simplifies physical multi-PC testing — copying a single `UniversalClipboard.exe` file works immediately on any compatible Windows 10/11 machine without Python, Git, Antigravity, or Inno Setup admin prompts.
4. **Alternatives considered**:
   - *PyInstaller `--onedir` portable folder*: slightly faster cold boot (~0.3s vs ~1.5s), requires zipping/moving a multi-hundred-file folder instead of a single file.
   - *Inno Setup / MSIX installer*: best for signed v1.0 consumer rollout (shortcuts, Add/Remove Programs, firewall rule registration during UAC install), premature before physical two-PC testing and Authenticode signing.
5. **Advantages and disadvantages**:
   - *Pros*: Single-file transfer (`16.74 MB`), zero prerequisites, zero registry footprint, per-user AppData isolation, automated credential-hygiene verification in build script.
   - *Cons*: Unsigned `--onefile` executables can trigger Microsoft Defender SmartScreen prompts on first launch; cold startup decompresses payload in `%TEMP%`.
6. **How it affects future development**: The same `.spec` pipeline can emit `--onedir` inside a signed Inno Setup / MSIX installer in v1.0 once an Authenticode code-signing workflow is added.

---

## ADR-16 (v0.2.0): Session Lamport Alignment & Multi-NIC LAN Selection

1. **What was selected**:
   - Symmetric Lamport floor exchange inside the encrypted **`sync_ready`** handshake plus **per-origin causal ordering** (`_last_remote_order_by_origin`) replacing global local-copy pollution of `_last_applied_order`.
   - `ifaddr`-based **LAN interface ranking & subnet matching** (`src/uclip/discovery/network_info.py`) paired with deterministic port **`47831`** (ephemeral fallback on collision) and read-only `netsh` Windows Firewall profile diagnostics.
2. **How it works**: Unshared local pre-pairing copies still set `_last_local_copy_monotonic` so simultaneous copies within `3.0s` trigger `fresh_local_copy_protected`, but no longer poison `_last_applied_order` against a newly paired or restarted peer (`stale_relative_to_newer_clipboard`). During every `sync_ready` proof, peers align `L = max(L, L_peer)`, and restarting peers cleanly reset their per-origin stale cursor. For networking, mDNS advertisements and peer resolution strip APIPA `169.254.*` addresses and rank physical Wi-Fi/Ethernet subnets above WSL/Hyper-V/VPN tunnels.
3. **Why selected**: Eliminates two primary blockers observed on physical multi-adapter Windows 11 machines: (a) legitimate post-pairing/post-restart copies being marked `stale_relative_to_newer_clipboard`, and (b) Windows VirtualBox/WSL/`169.254.*` interfaces eclipsing real `192.168.*` Wi-Fi IPs.
4. **Alternatives considered**:
   - *Removing `out_of_order_stale` entirely*: weakens protection against out-of-order delayed deliveries from a single peer within an active session.
   - *Binding a single Wi-Fi IP instead of `0.0.0.0`*: breaks when a user switches Wi-Fi SSIDs or uses loopback testing alongside LAN.
5. **Advantages and disadvantages**:
   - *Pros*: First copy after pairing and post-restart copies always sync reliably while keeping 3-second concurrent local protection intact; automatic recovery across DHCP IP changes and Windows sleep/wake.
   - *Cons*: If two PCs exchange a copy simultaneously *before* pairing while sharing no causal history and outside 3s, last-arriving wins; public Wi-Fi profiles still require user approval in Windows Settings/Firewall.
6. **How it affects future development**: Provides clean telemetry (`NetworkDiagnostics`) for a future v0.3 tray indicator and NAT-traversal diagnostics.

---

## ADR-17 (v0.6.0): Multi-Device Direct Mesh, Shared Fanout & Deterministic Convergence

1. **What was selected**: **Direct Authenticated Peer-to-Peer Mesh** with `O(1)` shared wire/filesystem fanout (`_PreparedWireEvent`, shared batch `walk_source_selection`), **Schema v2 Persistent Blocklist** (`BlockedPeer`, live `suspended` & permission sync), **`DEGRADED` Per-Peer Health State**, **SYN-Retry Session Protection**, and **Deterministic Cross-Origin `(lamport_clock, origin_device_id)` Total Ordering**.
2. **How it works**: Each authorized link remains an independent pairwise mutual TLS 1.3 + ChaCha20-Poly1305 session with zero transitive forwarding. Outbound fanout serializes/compresses/chunks each clipboard event once before per-session AEAD encryption (`wire_cache_saves`), and multi-peer file transfers walk & SHA-256 hash source selections once per batch (`shared_walk_saves`). Simultaneous-dial stagger (`35 ms`) plus an active-session age/activity guard in `_register_session` prevent late Windows TCP SYN retransmits from tearing down active transfers. Passive mesh observers converge identically on `(lamport_clock, origin_device_id)` during cluster bursts while preserving local `3.0 s` fresh-local-copy protection.
3. **Why selected**: Coordinator/leader topologies create single points of failure and key-escrow complexity on dynamic LANs where any laptop may sleep or leave at any time, whereas direct P2P mesh scales linearly up to 10+ local PCs with sub-10 ms p50 propagation and strong cryptographic isolation.
4. **Alternatives considered**:
   - *Dynamic Elected Coordinator / Star Hub*: Introduces election churn, double-hop latency, and decrypted/forwarded group-relay exposure whenever the coordinator sleeps.
   - *Naive Per-Peer Duplicated Fanout*: Repeats zlib compression and full source SHA-256 disk reads `N-1` times unnecessarily.
5. **Advantages and disadvantages**:
   - *Pros*: Zero central infrastructure, strict zero-transitive-trust isolation, `O(1)` shared fanout CPU/disk cost, and zero impact on healthy nodes when one link degrades.
   - *Cons*: Full mesh connection count grows as $O(N^2)$ (`45` links at 10 devices), bounded intentionally via `max_paired_peers=32`; future multi-network/NAT relay support (V1.x) will optionally complement direct LAN links.
6. **How it affects future development**: Decouples per-peer routing, blocking, health telemetry, and batch fanout cleanly so V0.7 Clipboard History can attribute every item to its verified origin device ID without protocol rewrites.

---

## ADR-18 (v0.7.0): Encrypted SQLite WAL + CAS Vault, Blinded HMAC Search & Non-Hijacking Global Hotkey

1. **What was selected**:
   - **Encrypted SQLite 3 WAL (`SCHEMA_VERSION = 1`) + Refcounted Content-Addressed Storage (CAS)** backed by a DPAPI-sealed 256-bit `history_master_key_v1` using **ChaCha20-Poly1305** per-row & per-blob AEAD and pure-stdlib PNG thumbnails (`uclip.history.thumbnails`).
   - **Two-pass keyed `HMAC-SHA256` blinded search tokens (`item_tokens` `WITHOUT ROWID`)** prioritizing whole words (`w:`, `g2:`) before trigram substring anchors (`g3:`).
   - **Opt-in configurable Win32 `RegisterHotKey` (`Ctrl+Alt+V` default)** explicitly rejecting reserved `Win+` chords and keeping synthetic `Ctrl+V` pasting off unless explicitly opted in.
2. **How it works**: A dedicated background thread (`uclip-history-worker`) records clipboard bundles captured locally (including offline) or via opt-in incremental `hist_item`/`hist_meta`/`hist_delete` sync. Every metadata blob, full payload, and PNG thumbnail is authenticated and encrypted before disk write so `history.db` contains zero plaintext strings; queries compute blinded token HMACs, pre-filter via SQLite B-tree indexes, and decrypt only matching candidates.
3. **Why it was selected**: Storing clipboard plaintext in SQLite FTS5 would leak sensitive history across unencrypted database files/WAL frames, while in-memory decryption of 50,000 items on startup would stall cold launch. Blinded `WITHOUT ROWID` HMAC indexing achieves `~3.69 ms` search at 10,000 items and `~31.07 ms` at 50,000 items while keeping `history.db` zero-plaintext and cold reopen under `~650 ms`. Refusing `Win+` hotkeys respects Windows' native `Win+V` UI cleanly.
4. **Alternatives considered**:
   - *Plaintext SQLite FTS5*: fast prefix/BM25 ranking, leaves clipboard contents readable in `history.db` on disk.
   - *SQLCipher full-DB encryption*: requires native third-party SQLCipher DLLs inside PyInstaller, adding build fragility and key-rotation complexity compared to stdlib `sqlite3` + PyCA `cryptography`.
   - *Low-level `WH_KEYBOARD_LL` hook overriding `Win+V`*: fragile under Windows UAC/UIPI privilege boundaries and triggers AV heuristics.
5. **Advantages and disadvantages**:
   - *Pros*: Zero extra native dependencies, sub-35 ms search at 50k rows, refcounted binary deduplication, automatic DB corruption quarantine, and zero impact on live clipboard sync latency (`15.16 ms` avg under 10k active records).
   - *Cons*: Deleting SQLite/CAS records unlinks files normally rather than guaranteeing flash-block erasure across SSD wear-leveling; deterministic token HMACs allow exact same-term frequency correlation if an attacker steals `history.db` offline without DPAPI keys (mitigated by DB access scoping and pruning).
6. **How it affects future development**: `HistoryStore` schema migrations (`schema_meta`) and `HistoryCryptoVault` provide a clean local foundation for V0.8+ Windows Hello gating, selective workspace retention rules, and cross-platform adapters.

---

## ADR-19 (v0.8.0): Negotiated Binary AEAD Framing, Small-File Batching & Event-Driven Caching

1. **What was selected**:
   - **Feature-Negotiated Zero-Base64 Binary AEAD Frames (`bin_aead_v1`)** in `uclip.network.framing` (`0x02` magic byte) + `SessionCipher.encrypt_binary` / `decrypt_binary` sharing exact monotonic replay counters and binary header AAD with `encrypt_json` / `decrypt_json`.
   - **Small-File Batching (`ft_batch_v1`)** + **256 KiB File Chunks / 4 MiB Ack Window** + single-hop `_read_single_chunk_file` / throttled ~16 Hz UI progress notifications in `FileTransferManager`.
   - **Write-Invalidated Caches & Schema v2 Covering Indexes**: `StagingManager.ready_usage_bytes()`, `HistoryStore` `SCHEMA_VERSION = 2` (`idx_items_stats_cover`, 16 MiB SQLite cache, 64 MiB mmap, write-invalidated `stats()`), shallow `dataclasses.replace` in `TrustedPeerStore`, lazy CLI imports, `8 ms` Win32 settle coalesce, `SettingsView` diffing, and pausing `_refresh_timer` when hidden to tray.
2. **How it works**: Inside the post-TLS encrypted `sync_ready` handshake, peers advertise `["bin_aead_v1", "ft_batch_v1"]`. Binary-capable sessions send large PNG/RTF events and streamed `ft_chunk`/`ft_batch` payloads as length-prefixed binary frames with a 47-byte structured AAD header (`_BIN_HDR`) instead of inner+outer base64 inside UTF-8 JSON (`13.52 MB/s` -> `667.92 MB/s`). Consecutive small files (`<= 32 KiB`, up to 64 files / 256 KiB per batch) bundle into one `ft_batch` frame with per-file SHA-256 verification and single executor I/O hops. Legacy V0.7 peers receive automatic JSON-base64 fallback (`chunk_b64`).
3. **Why selected**: Baseline profiling (`scripts/benchmark_v080.py`) proved double-base64 JSON encoding dominated CPU during large file transfers (`10.50 MB/s`) and chunked PNG sync (`1710.31 ms`), while `HistoryStore.stats()` (`420.4 ms` at 100k rows) and uncached `os.walk` staging scans (`4.53 ms`) polluted UI `snapshot()` polling. Targeting the measured wire and caching root causes yielded an `80.1×` PNG speedup (`21.36 ms`), `8.48×` 64 MiB throughput increase (`89.03 MB/s`, `+0.91 MB` WS delta), `20.2×` faster 100k cold stats, and `0.0%` idle tray CPU without weakening TLS 1.3, ChaCha20-Poly1305 AEAD, or SHA-256 verification.
4. **Alternatives considered**:
   - *Protobuf / MessagePack replacing all JSON frames*: Adds third-party serialization dependencies and alters control/handshake schemas unnecessarily; keeping JSON for low-frequency control frames and binary AEAD exclusively for high-volume bulk frames preserves readability and zero extra dependencies.
   - *Disabling per-file SHA-256 or increasing memory buffers unboundedly*: Violates end-to-end cryptographic integrity and bounded-memory guarantees (`<1 MB` RAM delta).
5. **Advantages and disadvantages**:
   - *Pros*: Dramatic CPU, latency, and throughput improvements with backward compatibility to V0.7.0 peers, shared replay-counter security, and no new third-party libraries.
   - *Cons*: Two frame paths (`0x02` binary and JSON fallback) must both be covered by negative security tests (`tests/test_performance_v080.py`).
6. **How it affects future development**: Establishes clean wire negotiation (`features` in `sync_ready`) and reusable benchmark baselines (`scripts/benchmark_v080.py`) for future V0.9–V1.x releases (macOS/Linux/mobile clients and V1.3 resumable bitmap transfers).
