"""Reproducible V0.7 Clipboard History scalability & latency benchmark (100 to 50,000 entries)."""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time
import uuid

from uclip.app.controller import ApplicationController
from uclip.clipboard import ClipboardFormatKind, VirtualClipboardAdapter
from uclip.clipboard.image_codec import _encode_png_from_scanlines
from uclip.config import AppConfig
from uclip.history import (
    HistoryAvailability,
    HistoryContentType,
    HistoryEntry,
    HistorySearchQuery,
    HistoryStore,
    HistorySyncState,
)
from uclip.storage import PairedPeer, create_secret_store


def _rss_mib() -> float:
    if sys.platform == "win32":
        class _PMC(ctypes.Structure):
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
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        if k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return pmc.WorkingSetSize / (1024.0 * 1024.0)
    return 0.0


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            total += p.stat().st_size
    return total


def _make_entries(n: int, device_id: str) -> list[HistoryEntry]:
    now_ms = int(time.time() * 1000)
    out: list[HistoryEntry] = []
    apps = ("Code.exe", "msedge.exe", "notepad.exe", "WindowsTerminal.exe", "explorer.exe")
    domains = ("docs.python.org", "github.com", "portal.internal", "")
    for i in range(n):
        kind_mod = i % 5
        if kind_mod == 0:
            ct = HistoryContentType.PLAIN_TEXT
            preview = f"Note line {i}: synchronized clipboard engineering benchmark token_alpha_{i % 250}"
            dom = ""
        elif kind_mod == 1:
            ct = HistoryContentType.LINK
            dom = domains[i % 3]
            preview = f"https://{dom}/project/spec/{i}"
        elif kind_mod == 2:
            ct = HistoryContentType.HTML
            dom = ""
            preview = f"Rich HTML summary paragraph {i} with table formatting token_beta_{i % 100}"
        elif kind_mod == 3:
            ct = HistoryContentType.IMAGE
            dom = ""
            preview = f"Screenshot {i} (1920x1080)"
        else:
            ct = HistoryContentType.FILES
            dom = ""
            preview = f"build_artifact_{i}.zip"
        out.append(
            HistoryEntry(
                item_id=f"bench_{n}_{i:06d}",
                content_sha256=f"{i:064x}",
                content_type=ct,
                availability=HistoryAvailability.AVAILABLE,
                sync_state=HistorySyncState.LOCAL_ONLY,
                created_at_ms=now_ms - i * 1000,
                updated_at_ms=now_ms - i * 1000,
                byte_length=len(preview) + 128,
                origin_device_id=device_id,
                origin_device_name="BenchPC",
                source_app=apps[i % len(apps)],
                preview_text=preview,
                domain=dom,
                format_ids=(ClipboardFormatKind.PLAIN_TEXT.value,),
                file_names=(f"build_artifact_{i}.zip",) if ct == HistoryContentType.FILES else (),
                tags=(f"tag{i % 12}", "bench") if i % 4 == 0 else (),
                is_pinned=(i < 5),
            )
        )
    return out


def benchmark_scale(n: int, tmp_root: Path) -> dict[str, object]:
    work = tmp_root / f"scale_{n}"
    work.mkdir(parents=True, exist_ok=True)
    sec = create_secret_store(work / "secrets")
    store = HistoryStore(history_dir=work / "history", secret_store=sec, encrypt_at_rest=True)
    entries = _make_entries(n, "bench_device_" + "a" * 52)

    t0 = time.perf_counter()
    store.add_items_bulk(entries)
    bulk_ms = (time.perf_counter() - t0) * 1000.0

    # Measure single incremental insert on top of N rows
    single_entry = HistoryEntry(
        item_id=f"single_{uuid.uuid4().hex}",
        content_sha256="f" * 64,
        content_type=HistoryContentType.PLAIN_TEXT,
        availability=HistoryAvailability.AVAILABLE,
        sync_state=HistorySyncState.LOCAL_ONLY,
        created_at_ms=int(time.time() * 1000),
        updated_at_ms=int(time.time() * 1000),
        byte_length=64,
        origin_device_id="bench_device_" + "a" * 52,
        origin_device_name="BenchPC",
        source_app="notepad.exe",
        preview_text="Incremental single insert benchmark target needle999",
        format_ids=(ClipboardFormatKind.PLAIN_TEXT.value,),
    )
    t1 = time.perf_counter()
    store.add_item(
        single_entry,
        blobs_by_format={ClipboardFormatKind.PLAIN_TEXT.value: b"Incremental single insert benchmark target needle999"},
    )
    single_insert_ms = (time.perf_counter() - t1) * 1000.0

    store.close()

    # Measure cold reopen + recent page query
    t2 = time.perf_counter()
    store2 = HistoryStore(history_dir=work / "history", secret_store=sec, encrypt_at_rest=True)
    open_ms = (time.perf_counter() - t2) * 1000.0

    t3 = time.perf_counter()
    recent = store2.search(HistorySearchQuery(limit=200))
    recent_search_ms = (time.perf_counter() - t3) * 1000.0
    assert len(recent) > 0

    t4 = time.perf_counter()
    hits = store2.search(HistorySearchQuery(text="token_alpha_40", limit=100))
    token_search_ms = (time.perf_counter() - t4) * 1000.0
    assert len(hits) >= 1 or n < 50

    db_bytes = (work / "history" / "history.db").stat().st_size
    wal_p = work / "history" / "history.db-wal"
    wal_bytes = wal_p.stat().st_size if wal_p.exists() else 0
    total_disk_mb = _dir_size_bytes(work / "history") / (1024.0 * 1024.0)

    # Measure retention pruning of oldest half
    keep_target = max(10, n // 2)
    t5 = time.perf_counter()
    pruned = store2.enforce_retention(
        max_entries=keep_target,
        max_storage_bytes=512 * 1024 * 1024,
        retention_days=30,
        retention_days_images=14,
        retention_days_files=14,
        expire_pinned=False,
    )
    retention_ms = (time.perf_counter() - t5) * 1000.0

    rss_mb = _rss_mib()
    store2.close()
    shutil.rmtree(work, ignore_errors=True)

    return {
        "entries": n,
        "bulk_insert_ms": round(bulk_ms, 2),
        "single_insert_ms": round(single_insert_ms, 2),
        "store_reopen_ms": round(open_ms, 2),
        "recent_200_query_ms": round(recent_search_ms, 2),
        "blinded_search_ms": round(token_search_ms, 2),
        "retention_prune_ms": round(retention_ms, 2),
        "pruned_count": pruned,
        "db_plus_wal_mb": round((db_bytes + wal_bytes) / (1024.0 * 1024.0), 2),
        "total_disk_mb": round(total_disk_mb, 2),
        "process_rss_mb": round(rss_mb, 2),
    }


def benchmark_live_sync_under_10k_history(tmp_root: Path) -> dict[str, float]:
    import socket

    work = tmp_root / "live_10k"
    ports: list[int] = []
    socks: list[socket.socket] = []
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()

    ca = VirtualClipboardAdapter("BenchA")
    cb = VirtualClipboardAdapter("BenchB")
    ctrl_a = ApplicationController(
        AppConfig(
            device_name="BenchA",
            data_dir=work / "a",
            clipboard_backend="virtual",
            enable_mdns=False,
            listen_host="127.0.0.1",
            listen_port=ports[0],
            history_max_entries=20000,
        ),
        clipboard_adapter=ca,
        load_persisted_settings=False,
    )
    ctrl_b = ApplicationController(
        AppConfig(
            device_name="BenchB",
            data_dir=work / "b",
            clipboard_backend="virtual",
            enable_mdns=False,
            listen_host="127.0.0.1",
            listen_port=ports[1],
            history_max_entries=20000,
        ),
        clipboard_adapter=cb,
        load_persisted_settings=False,
    )
    ctrl_a.history_store.add_items_bulk(_make_entries(10_000, ctrl_a.identity.device_id))

    ctrl_a.trust_store.upsert(
        PairedPeer.create(
            device_id=ctrl_b.identity.device_id,
            device_name="BenchB",
            ed25519_public_bytes=ctrl_b.identity.ed25519_public_bytes,
            cert_fingerprint_sha256=ctrl_b.identity.cert_fingerprint_sha256,
            pair_root_secret=b"S" * 32,
            last_host="127.0.0.1",
            last_port=ports[1],
            is_simulated=True,
        )
    )
    ctrl_b.trust_store.upsert(
        PairedPeer.create(
            device_id=ctrl_a.identity.device_id,
            device_name="BenchA",
            ed25519_public_bytes=ctrl_a.identity.ed25519_public_bytes,
            cert_fingerprint_sha256=ctrl_a.identity.cert_fingerprint_sha256,
            pair_root_secret=b"S" * 32,
            last_host="127.0.0.1",
            last_port=ports[0],
            is_simulated=True,
        )
    )

    latencies_ms: list[float] = []

    async def run() -> None:
        await ctrl_a.start_async()
        await ctrl_b.start_async()
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if any(s.device_id == ctrl_b.identity.device_id for s in ctrl_a.transport.active_sessions()):
                    break
                await asyncio.sleep(0.03)
            for idx in range(5):
                payload = f"LiveSyncWith10kHistory_{idx}_{time.monotonic_ns()}"
                t0 = time.perf_counter()
                ca.set_local_text(payload)
                dl = time.monotonic() + 3.0
                while time.monotonic() < dl:
                    if cb.read_text().text == payload:
                        break
                    await asyncio.sleep(0.005)
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                await asyncio.sleep(0.04)
            ctrl_a.history_manager.flush()
        finally:
            await ctrl_a.stop_async()
            await ctrl_b.stop_async()

    asyncio.run(run())
    shutil.rmtree(work, ignore_errors=True)
    return {
        "avg_live_sync_ms": round(sum(latencies_ms) / max(1, len(latencies_ms)), 2),
        "max_live_sync_ms": round(max(latencies_ms) if latencies_ms else 0.0, 2),
    }


def main() -> None:
    tmp_root = Path(tempfile.mkdtemp(prefix="uclip_hist_bench_"))
    try:
        rows = [benchmark_scale(n, tmp_root) for n in (100, 1000, 10000, 50000)]
        live = benchmark_live_sync_under_10k_history(tmp_root)
        report = {"scale_benchmarks": rows, "live_sync_under_10k_history": live}
        print(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
