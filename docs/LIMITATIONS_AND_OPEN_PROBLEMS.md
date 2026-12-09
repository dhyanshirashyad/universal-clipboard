# Known Limitations and Unresolved Technical Problems (Version 0.1)

Consistent with engineering honesty principles and **Part VIII–IX** of the foundational research, this file explicitly lists all known limitations, platform gaps, and unresolved problems in v0.1.

---

## 1. Platform & Environment Scope Limitations
1. **Windows-Only Live Verification**: Only `WindowsClipboardAdapter`, `WindowsDpapiSecretStore`, and `VirtualClipboardAdapter` have been executed and verified on a real OS (`Windows 11 x86_64`). `LinuxClipboardAdapter` and `MacOSClipboardAdapter` are untested skeleton implementations; Android, iOS, and iPadOS native clients do not exist yet.
2. **Physical Multi-Device LAN Testing Pending**: All multi-node tests in this environment ran between independent application instances / OS processes on one Windows machine (`127.0.0.1`). Multi-machine Wi-Fi LAN discovery (`mDNS`), Windows Defender Firewall prompts across physical machines, and AP client isolation remain to be tested on two separate physical devices.
3. **Sandbox Clipboard Write Restriction Observed**: Running inside restricted Windows app sandboxes causes `SetClipboardData` to fail with `winerror=5` (`ERROR_ACCESS_DENIED`) even when `OpenClipboard` succeeds; live Windows clipboard testing requires running in a standard desktop user token.

## 2. Data Format & Clipboard Semantics Limitations
4. **Plain Text Only (`CF_UNICODETEXT`)**: Images (`PNG`/`DIB`), rich text (`HTML`/`RTF`), URL objects, and file lists (`CF_HDROP`) are intentionally excluded in v0.1. Non-text clipboard items return `UNSUPPORTED_FORMAT` and are skipped.
5. **Embedded NUL Handling**: Because Win32 `CF_UNICODETEXT` strings are NUL-terminated (`\x00\x00`), `WindowsClipboardAdapter.write_text` strips embedded `\x00` characters before encoding UTF-16LE.
6. **Windows 11 Sequence Shift on `CloseClipboard()`**: During live testing we observed `GetClipboardSequenceNumber()` advancing between `SetClipboardData` and post-`CloseClipboard()` (`1195 -> 1198`). Reading `seq_after` *after* `CloseClipboard()` resolved the primary mismatch, and `LoopGuard` includes a 1.0 s `+0..+4` sequence tolerance for matching SHA-256 writes. However, heavy interference from concurrent third-party clipboard history tools or Windows Cloud Clipboard (`UniClipboard #2248`) remains unverified across all builds.

## 3. Networking & Discovery Limitations
7. **LAN-Only P2P Connectivity**: No STUN/TURN/ICE NAT traversal and no offline cloud staging relay exist in v0.1. Both devices must be online on a reachable local network (or VPN overlay like WireGuard/Tailscale). If a peer is asleep when you copy, the copy is not queued persistently across restarts.
8. **mDNS Sandbox / Multicast Blocking**: `AsyncZeroconf` initialization succeeded in tests, but Windows sandbox isolation prevented multicast packets (`224.0.0.251:5353`) from crossing loopback inside the sandbox. Manual `host:port` remains necessary whenever multicast is filtered.

## 4. Security & Persistence Limitations
9. **In-Memory Deduplication & Outbox**: `LoopGuard`'s processed-event LRU cache lives in RAM (`dedup_cache_size = 1000`). A full process restart clears prior dedup memory (mitigated on the network side because disconnected sessions require fresh handshakes and TTL limits replay).
10. **POSIX Secret Storage Fallback**: On Linux/macOS, `PosixFileSecretStore` writes `0o600` files unencrypted at rest until `libsecret` / Apple Keychain adapters are implemented.
11. **Ephemeral Temp Key File on Context Init**: Python's `ssl.SSLContext.load_cert_chain` requires a filesystem path, briefly materializing and zero-wiping a temporary PEM file at startup.
12. **No Per-Application Exclusion Yet**: While OS clipboard exclusion markers (`ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard=0`, `CanIncludeInClipboardHistory=0`) and regex filters are supported, foreground window/process exclusion (e.g., ignoring copies from specific password-manager executables that omit Win32 exclusion formats) is not yet built.
13. **No Git Repository Initialized**: `git` was not installed in this Windows environment; `.gitignore` and clean packaging are provided so `git init` can be run as soon as Git is installed.
