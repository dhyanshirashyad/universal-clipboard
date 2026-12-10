# Universal Clipboard V0.8.0 — Performance Engineering Report

**Release**: `v0.8.0` (`Windows x86_64`)  
**Scope**: Local loopback, Win32 native clipboard, SQLite/CAS history scaling, multi-device P2P mesh, and packaged standalone executable benchmarks (`VirtualClipboardAdapter` + TLS 1.3 + ChaCha20-Poly1305 AEAD). Physical two-laptop Wi-Fi NIC throughput/latency measurements remain pending user validation using [PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md](PHYSICAL_DEVICE_PAIRING_AND_TROUBLESHOOTING.md).

---

## 1. Benchmark Environment & Methodology

- **Host OS & Runtime**: Windows 11 (`win32`), Python `3.13.17`, OpenSSL (bundled inside `cryptography`), `PySide6` (`Qt`), loopback IPv4 (`127.0.0.1`), local NVMe SSD.
- **Reproducible Harness**: [scripts/benchmark_v080.py](../scripts/benchmark_v080.py) executes identically against V0.7.0 (baseline) and V0.8.0 (after optimization) with TLS 1.3 + ChaCha20-Poly1305 AEAD + full SHA-256 verification enabled on all runs.
- **Security Invariant**: Zero cryptographic checks, replay counters, AAD bindings, SHA-256 verifications, sensitive-content heuristics, or path-traversal guards were weakened or disabled to obtain performance gains.

---

## 2. Profiled Root-Cause Bottlenecks (V0.7.0 Baseline)

Profiling `scripts/benchmark_v080.py` on V0.7.0 exposed five concrete bottlenecks:

1. **Double-Base64 + JSON Chunk Serialization (`13.77 MB/s`)**: `ft_chunk` and chunked rich/PNG `clipboard_event_chunk` frames base64-encoded binary chunks inside JSON payloads, then AEAD-encrypted and base64-encoded ciphertext again inside an outer JSON envelope, causing `64 MiB` file transfers to cap at `10.50 MB/s` (`6.11 s` CPU) and `271 KB` lossless PNG sync to average `1,710.31 ms`.
2. **Unbatched Small-File Per-File Roundtrips**: Each small file inside a multi-file selection incurred 3–4 `run_in_executor` thread hops, individual `ft_chunk` + `ft_ack` frames, and individual disk flushes (`2.834 s` / `0.26 MB/s` for `200` small files).
3. **`snapshot()` Polling & Stats Query Tax**: `HistoryStore.stats()` scanned up to `100,000` heap rows on every call (`420.4 ms`), `StagingManager.ready_usage_bytes()` ran an uncached `os.walk` across `staging/ready` (`4.53 ms` at 200 files), `TrustedPeerStore` used slow dataclass `asdict` reflection on every lookup (`415.6 us` per `snapshot()`), and `UniversalClipboardWindow._refresh_timer` + `SettingsView.update_settings()` kept polling every `650 ms` even when hidden to the tray.
4. **Simultaneous-Dial Mesh Churn & Initial Capture Window**: `PeerTransportManager._reconnect_supervisor()` yielded only `35 ms` for `local_device_id > peer_id`, below concurrent TLS handshake latency across 20-node clusters (`190` full-mesh links), while Win32 capture coalesced unconditionally for `25 ms` and queried `get_source_app_name()` even when history recording was disabled/paused.
5. **Packaged PyInstaller `--onefile` Extraction Ceiling**: Extracting the ~51 MB Qt + cryptography bundle to `%TEMP%\_MEI*` dominates warm executable boot (`~3.95 s` warm, `~9.75 s` cold Defender first-scan).

---

## 3. Before vs. After Benchmark Comparison (`v0.7.0` -> `v0.8.0`)

| Benchmark Metric | Baseline (`V0.7.0`) | After (`V0.8.0`) | Improvement |
| :--- | :---: | :---: | :--- |
| **Bulk Chunk AEAD + Framing Throughput** | `13.77 MB/s` (double-b64 JSON, 128 KiB) | **`667.92 MB/s`** (`bin_aead_v1`, 256 KiB) | **48.5× faster** |
| **Lossless PNG Sync Avg Latency (`271 KB` RGBA)** | `1,710.31 ms` | **`21.36 ms`** | **80.1× faster** |
| **Small Text Loopback Sync (`p50` / `p95` / `avg`)** | `2.44 / 3.47 / 2.59 ms` | **`2.13 / 2.66 / 2.40 ms`** | `-23% p95` jitter |
| **Rich HTML+Text Sync Avg (`~4 KB`)** | `4.97 ms` | **`4.07 ms`** | **1.22× faster** |
| **Mid-Stream Text Preemption (during `64 MiB` file)** | `125.91 ms` | **`19.27 ms`** | **6.53× faster** |
| **Large `64 MiB` E2E Encrypted File Transfer** | `6.089 s` (`10.50 MB/s`) | **`0.718 s` (`89.03 MB/s`)** | **8.48× faster** |
| **Large `64 MiB` Transfer CPU / RAM Delta (WS / Priv)** | `6.11 s` CPU / `+2.29 / +2.96 MB` | **`0.80 s` CPU / `+0.91 / +0.75 MB`** | **7.6× less CPU**, `<1 MB` RAM |
| **`200` Small Files Folder (`760.5 KB`) E2E** | `2.834 s` (`0.26 MB/s`) | **`1.172 s` (`0.62 MB/s`)** | **2.42× faster** (`ft_batch_v1`) |
| **`snapshot()` Avg (Live Controller)** | `415.6 us` | **`67.1 us`** | **6.19× faster** |
| **`snapshot()` with `200` Staged Files** | `4.53 ms` | **`0.09 ms`** | **50.3× faster** |
| **History `stats()` at `10,000` Items (Cold)** | `28.09 ms` | **`2.02 ms`** (`<0.01 ms` cached) | **13.9× faster cold** |
| **History `stats()` at `100,000` Items (Cold)** | `420.40 ms` | **`20.80 ms`** (`<0.01 ms` cached) | **20.2× faster cold** |
| **20-Node Full P2P Mesh (`190` TLS Links) Connect / `p50`** | `3,140.7 ms` / `12.57 ms` | **`3,068.4 ms` / `9.15 ms`** | **1.37× lower mesh `p50`** |
| **Controller Idle CPU / RAM (WS / Private)** | `0.0%` / `78.43 / 60.28 MB` | **`0.0%` / `72.18 / 50.45 MB`** | **`-9.8 MB` private RAM** |

### Packaged V0.8.0 Standalone Executable (`dist/UniversalClipboard.exe --onefile`)
- **Executable Size**: `51.13 MB` (`UniversalClipboard-v0.8.0-win64-portable.zip`: `50.85 MB`)
- **First Cold Launch (Defender + `_MEI` Unpack)**: `9,748.5 ms`
- **Warm Launch (`--background`, Boot to HWND + Tray Ready)**: `3,952.5 ms`
- **Packaged Tray Footprint (`2` Processes: Bootloader + Worker)**: `114.48 MB` WorkingSet, `55.25 MB` Private Commit, **`0.0%` Idle CPU** (with `_refresh_timer` paused when hidden).

---

## 4. Architecture & Wire Details Implemented in V0.8.0

- **Binary AEAD Wire Negotiation (`bin_aead_v1`)**: Post-TLS encrypted `sync_ready` advertises `features: ["bin_aead_v1", "ft_batch_v1"]`. Binary frames use `BINARY_FRAME_MAGIC = 0x02` (`framing.py`), a fixed 47-byte structured binary header (`_BIN_HDR` in `e2ee.py`) authenticated inside ChaCha20-Poly1305 AAD, and share exact monotonic `msg_counter` / nonce suffixes cleanly with `encrypt_json` / `decrypt_json`. Connections with V0.7.0 peers negotiate an empty feature set and transparently fall back to legacy `chunk_b64` JSON frames (`verified` against packaged V0.7.0 executable).
- **Small-File Batching (`ft_batch_v1`) & Chunk Sizing**: Consecutive files `<= 32 KiB` (up to `64` items / `256 KiB` total) pack into one `ft_batch` frame with single-executor-hop `_read_small_files_batch` and atomic `_write_small_files_batch` (`.part` -> SHA-256 verify -> `os.replace` + `safe_resolve_within`). Default `file_chunk_bytes` increased to `262,144 B` (`4 MiB` window / 12-chunk ACKs) and UI notifications throttle to `>= 60 ms` intervals (~16 Hz max) during streaming.
- **Database & UI Caching**: `HistoryStore` (`SCHEMA_VERSION = 2`) adds `idx_items_stats_cover`, `PRAGMA cache_size=-16384`, `PRAGMA mmap_size=67108864`, and a write-invalidated `HistoryStats` cache. `StagingManager.ready_usage_bytes()` uses recursive `os.scandir` and caches totals across mutations. `TrustedPeerStore` uses `dataclasses.replace`, `cli.py` defers controller/Qt imports until after `SingleInstanceGuard`, and `UniversalClipboardWindow` stops `_refresh_timer` when hidden to tray (`--background` or `X` button).

---

## 5. Regression Performance Thresholds (CI & Local SLA)

Verified continuously via `tests/test_performance_v080.py`:
- **10,000-entry history cold `stats()`**: `< 250 ms` (warm `< 5 ms`); **blinded search**: `< 150 ms`.
- **100-copy continuous burst soak (`VirtualClipboardAdapter` + TLS 1.3 + snapshots)**: zero leaked asyncio tasks (`end_tasks <= baseline + 1`) and `< 8 MiB` positive `tracemalloc` allocation growth.
- **16-node mesh broadcast convergence**: `< 6.0 s` across all `15` peers with `wire_cache_saves >= 14`.
- **Large `64 MiB` loopback file stream**: `< 3 MiB` process RSS/WorkingSet delta.

---

## 6. Reproducible 72-Hour Continuous Stability Soak Procedure

While automated CI runs short multi-minute soak bursts (`test_performance_v080.py`), use the following procedure to validate multi-day thermal, handle-count, and memory stability on a physical Windows host:

1. Build clean release (`powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1`).
2. Launch instance A attached to a scratch profile (`UniversalClipboard.exe gui --background --name SoakA --data-dir %TEMP%\uclip_soak_a --allow-multiple-instances`) and pair with instance B (physical laptop on same Wi-Fi or local test profile).
3. Run a periodic generator script (`--backend virtual` or controlled Notepad copies every 30s = 8,640 events over 72h + periodic 10 MB file copies + OS sleep/wake cycles).
4. Sample process telemetry every 15 minutes (`Get-Process UniversalClipboard | Select WS, PM, Handles, CPU`), confirming flat stabilized WorkingSet (`< 180 MB`), zero monotonic Handle growth, zero `.tmp` / `.incomplete` orphans, and 100% copy convergence.

---

## 7. Remaining Hardware Limits & V0.9+ Recommendations

1. **Packaged Startup (~3.95 s `--onefile`)**: PyInstaller `--onefile` must decompress ~51 MB to `%TEMP%` on launch. Distributing an **extracted `--onedir` installer (Inno Setup / MSIX)** in V0.9 will eliminate unpack latency (typically `< 1.0 s` launch).
2. **Packaged Background Footprint (~55 MB Private / ~114 MB WS)**: PySide6 loads Qt Gui/Widgets DLLs even when started in tray mode (`--background`). Separating a tiny tray-only host process or lazy-spawning the PySide6 UI process on double-click (V0.9+) can bring background private RAM under `< 25 MB`.
3. **20-Node Cold Mesh Connect (`3.07 s` for 190 links in-proc)**: Staggering `20` nodes in one process still contends slightly on CPU TLS handshakes; spread jitter on reconnection waves or MSIX/IOCP tuning can tighten large fleet startup further.
4. **History `100k` Cold DB Reopen (`1.39 s`)**: Dominated by startup `PRAGMA quick_check(1)` + full `blobs/` tree scan inside `cleanup_orphan_temp_files()`; running orphan blob sweeps asynchronously off the startup critical path can drop `100k` reopen under `< 150 ms` in V0.9.
