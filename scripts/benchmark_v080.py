"""Comprehensive, reusable V0.8 Performance Engineering benchmark suite.

Measures Before/After across:
1. Small-text, rich-text, and PNG image loopback sync latency (p50/p95/avg).
2. Wire framing + ChaCha20-Poly1305 AEAD throughput microbenchmarks.
3. File/folder streaming (small-file batch vs 64 MiB large file, mid-stream preemption, RSS delta).
4. Encrypted Clipboard History at 1,000, 10,000, and 100,000 entries.
5. Multi-device P2P mesh scalability at 2, 3, 5, 10, and 20 nodes.
6. Idle CPU%, idle RSS/Private MB, snapshot() cost, and packaged EXE cold/warm startup time.
"""

from __future__ import annotations

import asyncio
import cProfile
import ctypes
from ctypes import wintypes
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import pstats
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from uclip.app.controller import ApplicationController
from uclip.clipboard import ClipboardFormatKind, ClipboardRepresentation, VirtualClipboardAdapter
from uclip.clipboard.image_codec import _encode_png_from_scanlines
from uclip.clipboard.rich_text import build_cf_html
from uclip.config import AppConfig
from uclip.crypto import SessionCipher
from uclip.history import (
    HistoryAvailability,
    HistoryContentType,
    HistoryEntry,
    HistorySearchQuery,
    HistoryStore,
    HistorySyncState,
)
from uclip.storage import PairedPeer, create_secret_store


def _proc_metrics() -> tuple[float, float, float]:
    """Return `(working_set_mb, private_mb, cpu_seconds_total)` on Windows."""
    if sys.platform != "win32":
        return 0.0, 0.0, time.process_time()

    class _PMC_EX(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC_EX), wintypes.DWORD]
    k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
    h = k32.GetCurrentProcess()
    pmc = _PMC_EX()
    pmc.cb = ctypes.sizeof(_PMC_EX)
    ws_mb = 0.0
    priv_mb = 0.0
    if k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
        ws_mb = pmc.WorkingSetSize / (1024.0 * 1024.0)
        priv_mb = pmc.PrivateUsage / (1024.0 * 1024.0)

    c_t, e_t, k_t, u_t = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
    k32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    k32.GetProcessTimes.restype = wintypes.BOOL
    cpu_s = time.process_time()
    if k32.GetProcessTimes(h, ctypes.byref(c_t), ctypes.byref(e_t), ctypes.byref(k_t), ctypes.byref(u_t)):
        k_val = (k_t.dwHighDateTime << 32) | k_t.dwLowDateTime
        u_val = (u_t.dwHighDateTime << 32) | u_t.dwLowDateTime
        cpu_s = (k_val + u_val) / 10_000_000.0
    return ws_mb, priv_mb, cpu_s


def _free_ports(n: int) -> list[int]:
    socks = []
    ports = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def _sample_png(w: int = 800, h: int = 450) -> bytes:
    rgba = bytearray(w * h * 4)
    for y in range(h):
        row = y * w * 4
        for x in range(w):
            i = row + x * 4
            rgba[i] = (x ^ y) & 0xFF
            rgba[i + 1] = (x * 3 + y) & 0xFF
            rgba[i + 2] = 190
            rgba[i + 3] = 255
    return _encode_png_from_scanlines(w, h, 6, w * 4, bytes(rgba))


def _pair_two(a: ApplicationController, pa: int, b: ApplicationController, pb: int) -> None:
    sec = b"V08_BENCH_PAIR_SECRET_" + b"K" * 10
    a.trust_store.upsert(
        PairedPeer.create(
            device_id=b.identity.device_id,
            device_name=b.config.device_name,
            ed25519_public_bytes=b.identity.ed25519_public_bytes,
            cert_fingerprint_sha256=b.identity.cert_fingerprint_sha256,
            pair_root_secret=sec,
            last_host="127.0.0.1",
            last_port=pb,
            is_simulated=True,
        )
    )
    b.trust_store.upsert(
        PairedPeer.create(
            device_id=a.identity.device_id,
            device_name=a.config.device_name,
            ed25519_public_bytes=a.identity.ed25519_public_bytes,
            cert_fingerprint_sha256=a.identity.cert_fingerprint_sha256,
            pair_root_secret=sec,
            last_host="127.0.0.1",
            last_port=pa,
            is_simulated=True,
        )
    )


def bench_crypto_framing_micro() -> dict[str, float]:
    pair_secret = b"P" * 32
    eph = b"E" * 32
    dev_a = "0" * 64
    dev_b = "f" * 64
    tx = SessionCipher(
        local_device_id=dev_a,
        peer_device_id=dev_b,
        session_id="sess1234",
        pair_root_secret=pair_secret,
        ephemeral_shared=eph,
        session_salt=b"salt1234",
    )
    rx = SessionCipher(
        local_device_id=dev_b,
        peer_device_id=dev_a,
        session_id="sess1234",
        pair_root_secret=pair_secret,
        ephemeral_shared=eph,
        session_salt=b"salt1234",
    )

    chunk_128k = os.urandom(128 * 1024)
    import base64

    # 1. Double-base64 JSON cost vs raw ChaCha20
    t0 = time.perf_counter()
    for idx in range(64):
        b64 = base64.b64encode(chunk_128k).decode("ascii")
        env = tx.encrypt_json(
            msg_type="ft_chunk",
            event_id=f"tid_{idx}",
            origin_device_id=dev_a,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=1,
            ttl_seconds=120,
            payload={"chunk_b64": b64, "offset": idx * 131072},
        )
        wire = json.dumps({"type": "ft_chunk", "envelope": env.to_dict()}, separators=(",", ":")).encode("utf-8")
        dec_env = json.loads(wire.decode("utf-8"))["envelope"]
        from uclip.crypto.e2ee import EncryptedEnvelope

        out_p = rx.decrypt_json(EncryptedEnvelope.from_dict(dec_env))
        _ = base64.b64decode(out_p["chunk_b64"].encode("ascii"))
    dt_double = time.perf_counter() - t0

    # 2. Small text (256B) AEAD encrypt/decrypt ops/sec
    t1 = time.perf_counter()
    for idx in range(500):
        env = tx.encrypt_json(
            msg_type="clipboard_event",
            event_id=f"ev_{idx}",
            origin_device_id=dev_a,
            lamport_clock=idx,
            origin_seq=idx,
            created_at_ms=1,
            ttl_seconds=120,
            payload={"text": "x" * 256},
        )
        rx.decrypt_json(env)
    dt_small = time.perf_counter() - t1

    # 3. Zero-base64 binary AEAD throughput (256 KiB chunk + binary metadata header)
    import struct
    chunk_256k = os.urandom(256 * 1024)
    hdr_packer = struct.Struct(">I")
    t2 = time.perf_counter()
    for idx in range(64):
        meta = json.dumps({"offset": idx * 262144, "eof": False}, separators=(",", ":")).encode("utf-8")
        plain = hdr_packer.pack(len(meta)) + meta + chunk_256k
        raw_frame = tx.encrypt_binary(
            type_code=1,
            event_id=f"tid_{idx}",
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=1,
            ttl_seconds=120,
            raw_plaintext=plain,
        )
        dec_plain, _meta = rx.decrypt_binary(raw_frame, expected_type_code=1)
        (ml,) = hdr_packer.unpack_from(dec_plain, 0)
        _ = dec_plain[4 + ml :]
    dt_bin = time.perf_counter() - t2

    return {
        "double_b64_json_128k_aead_mb_s": round((64 * 0.125) / dt_double, 2),
        "binary_256k_aead_mb_s": round((64 * 0.25) / dt_bin, 2),
        "small_text_aead_roundtrips_per_s": round(500.0 / dt_small, 1),
    }


def bench_clipboard_sync(tmp_root: Path) -> dict[str, object]:
    work = tmp_root / "sync_lat"
    pa, pb = _free_ports(2)
    ca = VirtualClipboardAdapter("A")
    cb = VirtualClipboardAdapter("B")
    ctrl_a = ApplicationController(
        AppConfig(device_name="SyncA", data_dir=work / "a", listen_host="127.0.0.1", listen_port=pa, clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=ca,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    ctrl_b = ApplicationController(
        AppConfig(device_name="SyncB", data_dir=work / "b", listen_host="127.0.0.1", listen_port=pb, clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=cb,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    _pair_two(ctrl_a, pa, ctrl_b, pb)

    text_lats: list[float] = []
    rich_lats: list[float] = []
    img_lats: list[float] = []
    snap_us: list[float] = []

    png_data = _sample_png(800, 450)
    html_data = build_cf_html("<p><b>Rich</b> " + ("BenchToken " * 200) + "</p>")

    async def run() -> None:
        await ctrl_a.start_async()
        await ctrl_b.start_async()
        try:
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                if any(s.device_id == ctrl_b.identity.device_id for s in ctrl_a.transport.active_sessions()):
                    break
                await asyncio.sleep(0.02)

            # Warmup
            ca.set_local_text("warmup_v08")
            while cb.read_text().text != "warmup_v08":
                await asyncio.sleep(0.005)
            await asyncio.sleep(0.05)

            # 25 small text events
            for i in range(25):
                txt = f"small_sync_v08_{i}_{time.monotonic_ns()}"
                t0 = time.perf_counter()
                ca.set_local_text(txt)
                dl2 = time.monotonic() + 3.0
                while time.monotonic() < dl2:
                    if cb.read_text().text == txt:
                        break
                    await asyncio.sleep(0.001)
                text_lats.append((time.perf_counter() - t0) * 1000.0)
                await asyncio.sleep(0.015)

            # 5 rich HTML+Text events (~4 KB)
            for i in range(5):
                plain = f"RichSync_{i}_{time.monotonic_ns()}".encode()
                t0 = time.perf_counter()
                ca.set_local_bundle(
                    (
                        ClipboardRepresentation(ClipboardFormatKind.HTML.value, html_data),
                        ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, plain),
                    )
                )
                dl2 = time.monotonic() + 3.0
                while time.monotonic() < dl2:
                    if cb.read_bundle().plain_text == plain.decode():
                        break
                    await asyncio.sleep(0.002)
                rich_lats.append((time.perf_counter() - t0) * 1000.0)
                await asyncio.sleep(0.02)

            # 3 distinct lossless PNG (800x450) events
            for i in range(3):
                mutated_png = _sample_png(800, 449 + i)
                t0 = time.perf_counter()
                ca.set_local_bundle(
                    (ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, mutated_png, width=800, height=449 + i, has_alpha=True),)
                )
                dl2 = time.monotonic() + 5.0
                while time.monotonic() < dl2:
                    b = cb.read_bundle()
                    if b.ok and any(r.format_id == ClipboardFormatKind.IMAGE_PNG.value and r.height == 449 + i for r in b.representations):
                        break
                    await asyncio.sleep(0.002)
                img_lats.append((time.perf_counter() - t0) * 1000.0)
                await asyncio.sleep(0.03)

            # snapshot() cost while alive
            for _ in range(20):
                t0 = time.perf_counter()
                ctrl_a.snapshot()
                snap_us.append((time.perf_counter() - t0) * 1_000_000.0)
        finally:
            await ctrl_a.stop_async()
            await ctrl_b.stop_async()

    asyncio.run(run())
    shutil.rmtree(work, ignore_errors=True)
    text_sorted = sorted(text_lats)
    return {
        "text_p50_ms": round(statistics.median(text_sorted), 2),
        "text_samples_ms": [round(sample, 4) for sample in text_lats],
        "rich_samples_ms": [round(sample, 4) for sample in rich_lats],
        "png_samples_ms": [round(sample, 4) for sample in img_lats],
        "text_p95_ms": round(text_sorted[int(len(text_sorted) * 0.95)], 2),
        "text_avg_ms": round(statistics.mean(text_sorted), 2),
        "rich_avg_ms": round(statistics.mean(rich_lats), 2),
        "png_bytes": len(png_data),
        "png_avg_ms": round(statistics.mean(img_lats), 2),
        "snapshot_avg_us": round(statistics.mean(snap_us), 1),
    }


def bench_file_transfers(tmp_root: Path) -> dict[str, object]:
    work = tmp_root / "ft_bench"
    src_dir = work / "src_data"
    small_dir = src_dir / "small_200"
    small_dir.mkdir(parents=True, exist_ok=True)
    for i in range(200):
        (small_dir / f"f_{i:03d}.txt").write_bytes((f"Line {i} " * 450).encode("ascii"))

    large_file = src_dir / "large_64m.bin"
    # Half compressible / half random pattern to reflect realistic mixed binary payload
    block = (b"UCLIP_PERF_BLOCK_" * 2048) + os.urandom(32768)
    with large_file.open("wb") as fh:
        for _ in range((64 * 1024 * 1024) // len(block)):
            fh.write(block)
    large_size = large_file.stat().st_size

    pa, pb = _free_ports(2)
    ca = VirtualClipboardAdapter("FtA")
    cb = VirtualClipboardAdapter("FtB")
    ctrl_a = ApplicationController(
        AppConfig(device_name="FtA", data_dir=work / "a", listen_host="127.0.0.1", listen_port=pa, clipboard_backend="virtual", enable_mdns=False, file_disk_reserve_bytes=1024 * 1024),
        clipboard_adapter=ca,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    ctrl_b = ApplicationController(
        AppConfig(device_name="FtB", data_dir=work / "b", listen_host="127.0.0.1", listen_port=pb, clipboard_backend="virtual", enable_mdns=False, file_disk_reserve_bytes=1024 * 1024),
        clipboard_adapter=cb,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    _pair_two(ctrl_a, pa, ctrl_b, pb)

    res_out: dict[str, object] = {}

    async def run() -> None:
        await ctrl_a.start_async()
        await ctrl_b.start_async()
        try:
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                if any(s.device_id == ctrl_b.identity.device_id for s in ctrl_a.transport.active_sessions()):
                    break
                await asyncio.sleep(0.02)

            # 1. 200 small files folder
            t0 = time.perf_counter()
            tids = ctrl_a.file_manager.submit_file_selection((str(small_dir),), manual=True)
            dl2 = time.monotonic() + 30.0
            while time.monotonic() < dl2:
                trs = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id in tids and t.state.value == "completed"]
                if trs:
                    break
                await asyncio.sleep(0.01)
            small_s = time.perf_counter() - t0
            small_bytes = sum(p.stat().st_size for p in small_dir.rglob("*") if p.is_file())

            # 2. 64 MiB single file + concurrent mid-stream text copy
            ws0, priv0, cpu0 = _proc_metrics()
            t1 = time.perf_counter()
            tids2 = ctrl_a.file_manager.submit_file_selection((str(large_file),), manual=True)
            await asyncio.sleep(0.25)
            t_txt0 = time.perf_counter()
            preempt_msg = f"MidStreamText_{time.monotonic_ns()}"
            ca.set_local_text(preempt_msg)
            dl_txt = time.monotonic() + 5.0
            while time.monotonic() < dl_txt:
                if cb.read_text().text == preempt_msg:
                    break
                await asyncio.sleep(0.002)
            preempt_ms = (time.perf_counter() - t_txt0) * 1000.0

            dl3 = time.monotonic() + 60.0
            while time.monotonic() < dl3:
                trs2 = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id in tids2 and t.state.value == "completed"]
                if trs2:
                    break
                await asyncio.sleep(0.01)
            large_s = time.perf_counter() - t1
            ws1, priv1, cpu1 = _proc_metrics()

            # Also check snapshot() cost after staging populated
            t_s0 = time.perf_counter()
            for _ in range(10):
                ctrl_b.snapshot()
            snap_with_staged_ms = ((time.perf_counter() - t_s0) / 10.0) * 1000.0

            res_out.update(
                {
                    "small_200_files_bytes": small_bytes,
                    "small_200_files_s": round(small_s, 3),
                    "small_200_files_mb_s": round((small_bytes / (1024 * 1024)) / small_s, 2),
                    "large_64m_s": round(large_s, 3),
                    "large_64m_mb_s": round((large_size / (1024 * 1024)) / large_s, 2),
                    "large_64m_cpu_s": round(cpu1 - cpu0, 2),
                    "large_64m_ws_delta_mb": round(ws1 - ws0, 2),
                    "large_64m_priv_delta_mb": round(priv1 - priv0, 2),
                    "midstream_text_preempt_ms": round(preempt_ms, 2),
                    "snapshot_with_200_staged_files_ms": round(snap_with_staged_ms, 2),
                }
            )
        finally:
            await ctrl_a.stop_async()
            await ctrl_b.stop_async()

    asyncio.run(run())
    shutil.rmtree(work, ignore_errors=True)
    return res_out


def bench_history_up_to_100k(tmp_root: Path) -> list[dict[str, object]]:
    from scripts.benchmark_history import _dir_size_bytes, _make_entries

    results = []
    for n in (1000, 10000, 100000):
        work = tmp_root / f"hist_{n}"
        work.mkdir(parents=True, exist_ok=True)
        sec = create_secret_store(work / "secrets")
        store = HistoryStore(history_dir=work / "history", secret_store=sec, encrypt_at_rest=True)
        entries = _make_entries(n, "b" * 64)
        t0 = time.perf_counter()
        store.add_items_bulk(entries)
        bulk_ms = (time.perf_counter() - t0) * 1000.0
        store.close()

        t1 = time.perf_counter()
        store2 = HistoryStore(history_dir=work / "history", secret_store=sec, encrypt_at_rest=True)
        reopen_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        _ = store2.search(HistorySearchQuery(limit=200))
        recent_ms = (time.perf_counter() - t2) * 1000.0

        t3 = time.perf_counter()
        hits = store2.search(HistorySearchQuery(text="token_alpha_40", limit=100))
        search_ms = (time.perf_counter() - t3) * 1000.0
        assert len(hits) >= 1

        t4 = time.perf_counter()
        _ = store2.stats()
        stats_ms = (time.perf_counter() - t4) * 1000.0

        disk_mb = _dir_size_bytes(work / "history") / (1024.0 * 1024.0)
        ws_mb, _, _ = _proc_metrics()
        store2.close()
        shutil.rmtree(work, ignore_errors=True)
        results.append(
            {
                "entries": n,
                "bulk_ms": round(bulk_ms, 1),
                "reopen_ms": round(reopen_ms, 1),
                "recent_200_ms": round(recent_ms, 2),
                "search_ms": round(search_ms, 2),
                "stats_ms": round(stats_ms, 2),
                "disk_mb": round(disk_mb, 2),
                "rss_mb": round(ws_mb, 2),
            }
        )
    return results


def bench_multidevice_up_to_20(tmp_root: Path) -> list[dict[str, object]]:
    rows = []
    for count in (2, 5, 10, 20):
        work = tmp_root / f"mesh_{count}"
        ports = _free_ports(count)
        from uclip.crypto import DeviceIdentity
        from uclip.storage import TrustedPeerStore

        ws0, _, _ = _proc_metrics()
        idents = []
        stores = []
        for i in range(count):
            d = work / f"n_{i}"
            d.mkdir(parents=True, exist_ok=True)
            sec = create_secret_store(d / "secrets")
            idents.append(DeviceIdentity.load_or_create(d, sec))
            stores.append(TrustedPeerStore(sec))
        for i in range(count):
            for j in range(i + 1, count):
                sec_b = hashlib.sha256(f"V08_{count}_{i}_{j}".encode()).digest()
                stores[i].upsert(PairedPeer.create(device_id=idents[j].device_id, device_name=f"N{j}", ed25519_public_bytes=idents[j].ed25519_public_bytes, cert_fingerprint_sha256=idents[j].cert_fingerprint_sha256, pair_root_secret=sec_b, last_host="127.0.0.1", last_port=ports[j], is_simulated=True))
                stores[j].upsert(PairedPeer.create(device_id=idents[i].device_id, device_name=f"N{i}", ed25519_public_bytes=idents[i].ed25519_public_bytes, cert_fingerprint_sha256=idents[i].cert_fingerprint_sha256, pair_root_secret=sec_b, last_host="127.0.0.1", last_port=ports[i], is_simulated=True))

        async def run_cluster() -> dict[str, object]:
            ctrls: list[ApplicationController] = []
            vcs: list[VirtualClipboardAdapter] = []
            t0 = time.perf_counter()
            for i in range(count):
                vc = VirtualClipboardAdapter(f"N{i}")
                c = ApplicationController(
                    AppConfig(device_name=f"N{i}", data_dir=work / f"n_{i}", listen_host="127.0.0.1", listen_port=ports[i], clipboard_backend="virtual", enable_mdns=False, history_enabled=False),
                    clipboard_adapter=vc,
                    log_level=logging.WARNING,
                    load_persisted_settings=False,
                )
                await c.start_async()
                ctrls.append(c)
                vcs.append(vc)
            dl = time.monotonic() + 20.0
            while time.monotonic() < dl:
                if all(len(c.transport.active_sessions()) == count - 1 for c in ctrls):
                    break
                await asyncio.sleep(0.03)
            conn_ms = (time.perf_counter() - t0) * 1000.0
            assert all(len(c.transport.active_sessions()) == count - 1 for c in ctrls), "Cluster failed full connect"

            # Sync fanout test (5 trials from rotating origin)
            fan_lats: list[float] = []
            for k in range(5):
                origin = k % count
                tok = f"Mesh20_{count}_{k}_{time.monotonic_ns()}"
                ts0 = time.perf_counter()
                vcs[origin].set_local_text(tok)
                dl2 = time.monotonic() + 8.0
                while time.monotonic() < dl2:
                    if all(vcs[m].read_text().text == tok for m in range(count) if m != origin):
                        break
                    await asyncio.sleep(0.002)
                assert all(vcs[m].read_text().text == tok for m in range(count) if m != origin)
                fan_lats.append((time.perf_counter() - ts0) * 1000.0)
                await asyncio.sleep(0.04)

            ws1, _, _ = _proc_metrics()
            saves = ctrls[0].transport.wire_cache_saves
            await asyncio.gather(*(c.stop_async() for c in ctrls), return_exceptions=True)
            return {
                "nodes": count,
                "links": (count * (count - 1)) // 2,
                "connect_ms": round(conn_ms, 1),
                "fanout_p50_ms": round(statistics.median(fan_lats), 2),
                "fanout_samples_ms": [round(sample, 4) for sample in fan_lats],
                "fanout_max_ms": round(max(fan_lats), 2),
                "wire_cache_saves": saves,
                "rss_delta_mb": round(ws1 - ws0, 2),
            }

        rows.append(asyncio.run(run_cluster()))
        shutil.rmtree(work, ignore_errors=True)
    return rows


def bench_idle_and_startup(tmp_root: Path) -> dict[str, object]:
    work = tmp_root / "idle"
    c = ApplicationController(
        AppConfig(device_name="IdlePC", data_dir=work, listen_host="127.0.0.1", listen_port=_free_ports(1)[0], clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=VirtualClipboardAdapter("IdlePC"),
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )

    async def idle_run() -> dict[str, float]:
        await c.start_async()
        await asyncio.sleep(0.3)
        ws0, priv0, cpu0 = _proc_metrics()
        t0 = time.perf_counter()
        await asyncio.sleep(15.0)
        t1 = time.perf_counter()
        ws1, priv1, cpu1 = _proc_metrics()
        await c.stop_async()
        wall = max(0.001, t1 - t0)
        return {
            "controller_idle_sample_seconds": round(wall, 2),
            "controller_idle_cpu_pct": round(((cpu1 - cpu0) / wall) * 100.0, 3),
            "controller_idle_ws_mb": round(ws1, 2),
            "controller_idle_priv_mb": round(priv1, 2),
        }

    idle_stats = asyncio.run(idle_run())

    # Packaged EXE warm/cold startup timing to .instance_window.json ready (if present)
    exe = Path(__file__).resolve().parent.parent / "dist" / "UniversalClipboard.exe"
    exe_boot_ms = None
    if exe.exists():
        prof = tmp_root / "exe_boot"
        win_json = prof / ".instance_window.json"
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [str(exe), "gui", "--background", "--data-dir", str(prof), "--no-mdns", "--port", str(_free_ports(1)[0])],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            dl = time.monotonic() + 15.0
            while time.monotonic() < dl:
                if win_json.exists():
                    try:
                        d = json.loads(win_json.read_text(encoding="utf-8"))
                        if d.get("hwnd") and d.get("tray_hwnd"):
                            exe_boot_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                            break
                    except Exception:
                        pass
                time.sleep(0.025)
        finally:
            proc.kill()
            proc.wait(timeout=3)
    idle_stats["packaged_exe_boot_to_tray_ms"] = exe_boot_ms  # type: ignore[assignment]
    shutil.rmtree(work, ignore_errors=True)
    return idle_stats


def main() -> None:
    tmp_root = Path(tempfile.mkdtemp(prefix="uclip_v08_bench_"))
    try:
        report = {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "crypto_framing_micro": bench_crypto_framing_micro(),
            "clipboard_sync": bench_clipboard_sync(tmp_root),
            "file_transfers": bench_file_transfers(tmp_root),
            "history_scale": bench_history_up_to_100k(tmp_root),
            "multidevice_scale": bench_multidevice_up_to_20(tmp_root),
            "idle_and_startup": bench_idle_and_startup(tmp_root),
        }
        print(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
