# Suggested Exercises and Experiments

Use these hands-on experiments to build deep intuition across OS internals, networking, cryptography, and distributed systems using **synthetic test data only**.

---

## Experiment 1: Observe Win32 Clipboard Sequences & Privacy Markers (OS Internals)
1. Run two local instances using the GUI (`python -m uclip gui --name WinHost --backend windows --no-mdns` and `python -m uclip gui --name SimPeer --backend virtual --no-mdns`).
2. Pair them on `127.0.0.1` using the 6-digit PIN.
3. Copy plain text `"experiment-1-café"` in Notepad and watch the **Pipeline Trace** log on `WinHost`: observe `OS Seq` increment and watch `<redacted chars=... bytes=... sha256=...>`.
4. **Challenge**: Modify a copy of `tests/test_multiprocess_ipc.py` to test `CanUploadToCloudClipboard = 0` (DWORD `0`) vs `CanUploadToCloudClipboard = 1` (DWORD `1`), verifying `SENSITIVE_EXCLUDED` triggers only on `0`.

## Experiment 2: Break and Fix Loop Prevention (Distributed Systems)
1. Open `src/uclip/sync/loop_guard.py` and read `is_own_write_echo`.
2. In a scratch branch/test, temporarily make `is_own_write_echo` return `False` and run `pytest tests/test_sync_engine.py`. Observe how `test_loop_prevention_and_rapid_distinct_local_copy` immediately catches the feedback loop!
3. Restore it, and try changing `duplicate_debounce_seconds` in `AppConfig` to `0.0` vs `5.0` to observe the trade-off between catching double-events and allowing intentional rapid re-copies of the same string.

## Experiment 3: Lamport Clocks & Simultaneous Conflicts (Distributed Systems)
1. Enable **Manual Inbox** (uncheck `Auto-Apply Incoming`) on one GUI instance, or leave `Auto-Apply` enabled and trigger two copies within 1 second on both `SimNode-A` and `SimNode-B` in `uclip daemon`.
2. Watch `L=...` advance in the header (`L = max(L, remote_L) + 1`).
3. Observe how `fresh_local_copy_protected` keeps the local value safe in the OS clipboard while placing the peer's item into **Received Clipboard Inbox** with `held_in_inbox`. Click **Apply Selected to OS Clipboard** and confirm `tx` count does **not** increase!

## Experiment 4: Inspect AEAD Tampering & Replay Defenses (Cybersecurity)
1. Open `tests/test_crypto_and_storage.py` -> `test_session_cipher_aead_tamper_and_replay`.
2. Notice how changing `lamport_clock` from `2` to `999` (even though `lamport_clock` is *unencrypted* in the outer JSON envelope!) causes `ChaCha20Poly1305` decryption to fail with `CipherError`.
3. **Question to answer**: Why does AEAD reject changes to unencrypted metadata (`AAD`), and why would a relay server still be unable to tamper with `origin_device_id` or `ttl_seconds` in a future v0.4 relay mode?

## Experiment 5: Measure Wire Traffic with Redacted Payloads (Networking)
1. Run `python -m uclip daemon --name NodeA --backend virtual --host 127.0.0.1 --port 48001 --pair-pin 123456` and a second daemon pairing to `127.0.0.1:48001`.
2. Optionally inspect loopback traffic in Wireshark (`tcp.port == 48001`, synthetic test data only!) — matching Part VII Exercise 3 of the foundational research!
3. Verify that TLS 1.3 Application Data frames show **zero** plaintext strings, even though your synthetic copy text appears cleanly inside `NodeB`.

## Experiment 6: Implement a Custom Policy Rule (Software Engineering)
1. Open `src/uclip/sync/policy.py`.
2. Add a configurable `blocked_prefixes` or regex rule (e.g., blocking strings starting with `INTERNAL-ONLY:`) and write a matching unit test in `tests/test_sync_engine.py`.
3. Verify `pytest` passes and verify the blocked copy stays local with `suppressed_policy` incremented.
