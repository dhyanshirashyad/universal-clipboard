# Known Limitations and Unresolved Technical Problems (Version 0.2.2)

Consistent with engineering honesty principles and **Part VIII–IX** of the foundational research, this file explicitly lists all known limitations, platform gaps, and unresolved problems in V0.2.2.

---

## 1. Platform & Environment Scope Limitations
1. **Windows-Only Live Verification**: Only `WindowsClipboardAdapter`, `WindowsDpapiSecretStore`, `WindowsPowerMonitor`, `SingleInstanceGuard`, and `VirtualClipboardAdapter` have been executed on a real OS (`Windows 11 x86_64`). `LinuxClipboardAdapter` and `MacOSClipboardAdapter` are untested skeleton implementations; Android, iOS, and iPadOS native clients do not exist yet.
2. **Physical Two-Laptop V0.2.2 Re-Validation Pending**: Prior V0.2.0 physical two-laptop synchronization succeeded per user test; V0.2.2 power-state (real lid-close Modern Standby sleep/wake), physical single-instance window focus, Wi-Fi roaming, and LAN RTT/2 benchmarks await user execution on both laptops using the 19-point checklist in [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md).
3. **Foreground Window Focus Behavior on Duplicate Launches**: When a duplicate launch runs, `SetForegroundWindow` may flash the taskbar icon instead of stealing focus depending on Windows Explorer's foreground lock rules if the existing process has been idle in background.
4. **System Tray & Autostart Not Yet Built**: Closing the main window terminates Universal Clipboard cleanly (scheduled for dedicated V0.3 system-tray & optional sign-in autostart release).

## 2. Data Format & Clipboard Semantics Limitations
5. **Plain Text Only (`CF_UNICODETEXT`)**: Images (`PNG`/`DIB`), rich text (`HTML`/`RTF`), URL objects, and file lists (`CF_HDROP`) remain intentionally excluded until V0.4. Non-text clipboard items return `UNSUPPORTED_FORMAT` and are skipped.
6. **Embedded NUL Handling & Clipboard History Coexistence**: Win32 `CF_UNICODETEXT` strips embedded `\x00` bytes. Heavy concurrent interaction with Windows `Win+V` Cloud Clipboard or third-party clipboard managers remains an area for ongoing compatibility testing (`V0.3+`).

## 3. Networking, Discovery & Power Limitations
7. **LAN-Only P2P Connectivity & Privacy-First Offline Discard**: No STUN/TURN/ICE NAT traversal and no offline staging relay exist yet (`V0.5` roadmap). Copies made while a peer is offline or asleep are discarded intentionally rather than queued silently on disk.
8. **Unsigned Binary SmartScreen & `--onefile` Packaging Trade-offs**: Because `UniversalClipboard.exe` lacks a commercial Authenticode certificate (`V0.5` roadmap), Windows Defender SmartScreen prompts *More info -> Run anyway* on new machines. PyInstaller `--onefile` self-extraction causes a ~3.94 s cold startup and uses two processes (bootloader + Python GUI, `35.58 MiB` Private / `68.73 MiB` RSS idle). Directory mode or a slim tray daemon (scheduled V0.3/V0.4) can push startup <0.5 s and idle memory under ~25–30 MiB.

## 4. Security & Persistence Limitations
9. **In-Memory Deduplication Cache**: `LoopGuard`'s processed-event LRU (`1000` entries) lives in RAM only and resets across full process restarts (mitigated cryptographically by per-session keys and TTL replay bounds).
10. **POSIX Secret Storage Fallback & Ephemeral TLS Key Tempfile**: `PosixFileSecretStore` (`Linux`/`macOS` untested fallback) uses `0o600` files without OS keyring encryption until Keychain/libsecret work completes; Python's `ssl.SSLContext.load_cert_chain` briefly writes and wipes a temporary PEM file during startup.
11. **No Per-Application Exclusion List Yet**: OS exclusion formats and heuristic token filters remain best-effort only and do not guarantee catching every password; per-process allow/deny filtering (`GetForegroundWindow`) is planned for V0.3.
