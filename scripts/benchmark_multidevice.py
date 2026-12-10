"""Reproducible V0.6.0 Multi-Device Loopback Scaling Benchmark (2, 3, 5, 10 nodes).

Measures:
- Mesh session establishment time
- Broadcast synchronization propagation latency (p50, p95) & delivery success rate
- Reconnection recovery time after dropping a peer session
- Shared-walk multi-peer file fanout throughput (4 MiB payload across all N-1 peers)
- Process Working Set / RSS memory delta & CPU utilization percentage (simulated loopback)
"""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import hashlib
import json
import logging
from pathlib import Path
import shutil
import socket
import statistics
import tempfile
import time

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto import DeviceIdentity
from uclip.storage import PairedPeer, TrustedPeerStore, create_secret_store


def _current_rss_mb() -> float:
    class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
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

    pmc = _PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
    k32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    hproc = k32.GetCurrentProcess()
    if psapi.GetProcessMemoryInfo(hproc, ctypes.byref(pmc), pmc.cb):
        return pmc.WorkingSetSize / (1024.0 * 1024.0)
    return 0.0


async def _bench_n_nodes(n: int, root_tmp: Path) -> dict[str, object]:
    work = root_tmp / f"bench_{n}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)

    identities: list[DeviceIdentity] = []
    stores: list[TrustedPeerStore] = []
    socks: list[socket.socket] = []
    ports: list[int] = []
    for i in range(n):
        ddir = work / f"n{i}"
        sec = create_secret_store(ddir / "secrets")
        ident = DeviceIdentity.load_or_create(ddir, sec)
        identities.append(ident)
        stores.append(TrustedPeerStore(sec))
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()

    for i in range(n):
        for j in range(i + 1, n):
            sec_bytes = hashlib.sha256(f"BENCH_{n}_{i}_{j}".encode()).digest()
            stores[i].upsert(
                PairedPeer.create(
                    device_id=identities[j].device_id,
                    device_name=f"Node{j}",
                    ed25519_public_bytes=identities[j].ed25519_public_bytes,
                    cert_fingerprint_sha256=identities[j].cert_fingerprint_sha256,
                    pair_root_secret=sec_bytes,
                    last_host="127.0.0.1",
                    last_port=ports[j],
                    is_simulated=True,
                    platform_family="virtual",
                )
            )
            stores[j].upsert(
                PairedPeer.create(
                    device_id=identities[i].device_id,
                    device_name=f"Node{i}",
                    ed25519_public_bytes=identities[i].ed25519_public_bytes,
                    cert_fingerprint_sha256=identities[i].cert_fingerprint_sha256,
                    pair_root_secret=sec_bytes,
                    last_host="127.0.0.1",
                    last_port=ports[i],
                    is_simulated=True,
                    platform_family="virtual",
                )
            )

    rss_before = _current_rss_mb()
    cpu_start = time.process_time()
    wall_start = time.perf_counter()

    ctrls: list[ApplicationController] = []
    vclips: list[VirtualClipboardAdapter] = []
    for i in range(n):
        cfg = AppConfig(
            device_name=f"Node{i}",
            data_dir=work / f"n{i}",
            listen_host="127.0.0.1",
            listen_port=ports[i],
            clipboard_backend="virtual",
            enable_mdns=False,
            auto_accept_files=True,
            max_file_transfer_bytes=32 * 1024 * 1024,
            max_auto_accept_file_bytes=32 * 1024 * 1024,
            file_disk_reserve_bytes=1024 * 1024,
        )
        vc = VirtualClipboardAdapter(f"Node{i}")
        ctrl = ApplicationController(cfg, clipboard_adapter=vc, log_level=logging.WARNING)
        await ctrl.start_async()
        ctrls.append(ctrl)
        vclips.append(vc)

    try:
        dl = time.monotonic() + 15.0
        while time.monotonic() < dl:
            if all(len(c.snapshot().active_sessions) == n - 1 for c in ctrls):
                break
            await asyncio.sleep(0.02)
        mesh_connect_ms = (time.perf_counter() - wall_start) * 1000.0

        # 1. Measure 10 broadcast rounds propagation latency across all N-1 recipients
        latencies_ms: list[float] = []
        ok_deliveries = 0
        total_expected = 10 * (n - 1)
        for r in range(10):
            payload = f"bench-{n}-round-{r}"
            t0 = time.perf_counter()
            vclips[0].set_local_text(payload)
            dl_r = time.monotonic() + 5.0
            delivered: set[int] = set()
            while time.monotonic() < dl_r and len(delivered) < (n - 1):
                for j in range(1, n):
                    if j not in delivered:
                        txt = vclips[j].read_text()
                        if txt.ok and txt.text == payload:
                            delivered.add(j)
                            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                if len(delivered) < (n - 1):
                    await asyncio.sleep(0.002)
            ok_deliveries += len(delivered)

        lat_sorted = sorted(latencies_ms)
        p50_ms = statistics.median(lat_sorted) if lat_sorted else 0.0
        p95_idx = min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95)) if lat_sorted else 0
        p95_ms = lat_sorted[p95_idx] if lat_sorted else 0.0

        # 2. Reconnection recovery benchmark (kill Node1 outbound socket to Node0)
        id_1 = ctrls[1].identity.device_id
        sess = ctrls[0].transport._sessions.get(id_1)
        t_rec0 = time.perf_counter()
        if sess is not None:
            await sess.close("benchmark_drop")
        rec_dl = time.monotonic() + 10.0
        while time.monotonic() < rec_dl:
            if any(s.device_id == id_1 for s in ctrls[0].snapshot().active_sessions):
                break
            await asyncio.sleep(0.02)
        reconnect_ms = (time.perf_counter() - t_rec0) * 1000.0

        # 3. 2 MiB file broadcast across all N-1 peers (shared walk once)
        src_file = work / "payload_2mib.bin"
        src_file.write_bytes(b"B" * (2 * 1024 * 1024))
        t_ft0 = time.perf_counter()
        vclips[0].set_local_files((str(src_file),))
        ft_dl = time.monotonic() + 15.0
        ft_done = 0
        while time.monotonic() < ft_dl:
            ft_done = sum(1 for j in range(1, n) if ctrls[j].snapshot().files_received_count >= 1)
            if ft_done == n - 1:
                break
            await asyncio.sleep(0.02)
        ft_sec = max(0.001, time.perf_counter() - t_ft0)
        agg_mbps = ((2.0 * ft_done) / ft_sec)

        rss_after = _current_rss_mb()
        cpu_used = time.process_time() - cpu_start
        wall_used = max(0.001, time.perf_counter() - wall_start)

        return {
            "nodes": n,
            "links_active": sum(len(c.snapshot().active_sessions) for c in ctrls) // 2,
            "mesh_connect_ms": round(mesh_connect_ms, 1),
            "sync_success_rate": round((ok_deliveries / total_expected) * 100.0, 2),
            "sync_p50_ms": round(p50_ms, 2),
            "sync_p95_ms": round(p95_ms, 2),
            "wire_cache_saves_node0": ctrls[0].snapshot().wire_cache_saves,
            "shared_walk_saves_node0": ctrls[0].file_manager.shared_walk_saves,
            "reconnect_ms": round(reconnect_ms, 1),
            "file_fanout_2mib_sec": round(ft_sec, 3),
            "file_fanout_agg_mibs": round(agg_mbps, 2),
            "rss_delta_mib": round(max(0.0, rss_after - rss_before), 2),
            "rss_total_mib": round(rss_after, 2),
            "cpu_pct_single_core": round((cpu_used / wall_used) * 100.0, 1),
        }
    finally:
        await asyncio.gather(*(c.stop_async() for c in ctrls), return_exceptions=True)
        shutil.rmtree(work, ignore_errors=True)


async def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="uclip_bench_v06_"))
    try:
        rows = []
        for n in (2, 3, 5, 10):
            rows.append(await _bench_n_nodes(n, tmp))
        print(json.dumps(rows, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
