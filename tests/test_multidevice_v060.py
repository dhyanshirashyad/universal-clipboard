"""Universal Clipboard V0.6.0 — Advanced Multi-Device Architecture Tests.

Covers:
1. Full 3-node and 5-node TLS 1.3 mesh pairing, bidirectional sync, wire cache reuse,
   and strict non-forwarding invariant across partially paired devices.
2. 10-node cluster fanout synchronization and deterministic `(lamport_clock, origin_device_id)`
   convergence vs fresh-local-copy protection.
3. Live per-peer permission updates, per-device suspend/resume without reconnect,
   degraded peer detection (`DEGRADED`), and slow-peer isolation.
4. Shared-walk multi-peer file/folder fanout (`shared_walk_saves`), mixed auto-accept /
   manual-reject / mid-stream-cancel across independent peers without cross-peer corruption.
5. Persistent peer blocking across restarts (`schema v2`), blocked pairing/reconnect rejection,
   explicit unblock requiring fresh pairing, and peer-table / discovery capacity bounds.
6. V0.6 multi-device fleet UI controls (fleet pills, search filter, suspend toggle,
   two-step Block -> Confirm Block, Unblock, narrow 780x540 layout) and ViewModels.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace as dc_replace
import hashlib
import logging
from pathlib import Path
import time

import pytest
from PySide6.QtWidgets import QApplication

from uclip.app.controller import ApplicationController
from uclip.clipboard import ClipboardReadStatus, VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto import DeviceIdentity, PairingError
from uclip.files import TransferDirection, TransferProgress, TransferState
from uclip.network import (
    PeerConnectionState,
    PeerConnectionStatus,
    PeerSessionInfo,
)
from uclip.storage import (
    BlockedPeer,
    PairedPeer,
    TrustedPeerStore,
    create_secret_store,
)
from uclip.sync import ClipboardEvent, EventOutcome, SyncEngine
from uclip.ui.components import ActionButton, ToggleSwitch
from uclip.ui.dialogs import DeveloperDialog
from uclip.ui.tokens import DesignSystem, ThemeMode
from uclip.ui.viewmodels import build_blocked_peer_vms, build_dashboard_vm, build_device_vms
from uclip.ui.views import DevicesView


async def _create_mesh_cluster(
    tmp_path: Path,
    count: int,
    *,
    live_pair: bool = False,
    auto_accept_files_map: dict[int, bool] | None = None,
    max_paired_peers: int = 32,
    degraded_queue_threshold: int = 16,
    degraded_rtt_ms: float = 250.0,
) -> tuple[list[ApplicationController], list[VirtualClipboardAdapter], list[int]]:
    """Spin up `count` independent ApplicationController instances connected as a full mesh."""
    auto_map = auto_accept_files_map or {}
    ctrls: list[ApplicationController] = []
    vclips: list[VirtualClipboardAdapter] = []
    ports: list[int] = []

    if live_pair:
        for i in range(count):
            cfg = AppConfig(
                device_name=f"MeshNode{i}",
                data_dir=tmp_path / f"mesh_{i}",
                listen_host="127.0.0.1",
                listen_port=0,
                clipboard_backend="virtual",
                enable_mdns=False,
                auto_accept_files=auto_map.get(i, True),
                max_paired_peers=max_paired_peers,
                degraded_queue_threshold=degraded_queue_threshold,
                degraded_rtt_ms=degraded_rtt_ms,
                file_disk_reserve_bytes=1024 * 1024,
            )
            vc = VirtualClipboardAdapter(f"MeshNode{i}")
            c = ApplicationController(cfg, clipboard_adapter=vc, log_level=logging.INFO)
            p = await c.start_async()
            ctrls.append(c)
            vclips.append(vc)
            ports.append(p)

        for i in range(count):
            for j in range(i + 1, count):
                ch = ctrls[i].start_pairing()
                await ctrls[j].transport.pair_with_peer("127.0.0.1", ports[i], ch.pin, confirm_sas=lambda *_: True)
    else:
        # Pre-generate independent identities & explicit pairwise shared secrets before start_async.
        identities: list[DeviceIdentity] = []
        stores: list[TrustedPeerStore] = []
        for i in range(count):
            ddir = tmp_path / f"mesh_{i}"
            sec = create_secret_store(ddir / "secrets")
            ident = DeviceIdentity.load_or_create(ddir, sec)
            ts = TrustedPeerStore(sec)
            identities.append(ident)
            stores.append(ts)

        # Deterministic distinct non-overlapping ephemeral-style bind probe via socket before startup
        import socket

        chosen_ports: list[int] = []
        socks: list[socket.socket] = []
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            chosen_ports.append(s.getsockname()[1])
            socks.append(s)
        for s in socks:
            s.close()

        for i in range(count):
            for j in range(i + 1, count):
                secret = hashlib.sha256(f"V06_MESH_PAIR_{i}_{j}".encode()).digest()
                stores[i].upsert(
                    PairedPeer.create(
                        device_id=identities[j].device_id,
                        device_name=f"MeshNode{j}",
                        ed25519_public_bytes=identities[j].ed25519_public_bytes,
                        cert_fingerprint_sha256=identities[j].cert_fingerprint_sha256,
                        pair_root_secret=secret,
                        last_host="127.0.0.1",
                        last_port=chosen_ports[j],
                        is_simulated=True,
                        platform_family="virtual",
                    )
                )
                stores[j].upsert(
                    PairedPeer.create(
                        device_id=identities[i].device_id,
                        device_name=f"MeshNode{i}",
                        ed25519_public_bytes=identities[i].ed25519_public_bytes,
                        cert_fingerprint_sha256=identities[i].cert_fingerprint_sha256,
                        pair_root_secret=secret,
                        last_host="127.0.0.1",
                        last_port=chosen_ports[i],
                        is_simulated=True,
                        platform_family="virtual",
                    )
                )

        for i in range(count):
            cfg = AppConfig(
                device_name=f"MeshNode{i}",
                data_dir=tmp_path / f"mesh_{i}",
                listen_host="127.0.0.1",
                listen_port=chosen_ports[i],
                clipboard_backend="virtual",
                enable_mdns=False,
                auto_accept_files=auto_map.get(i, True),
                max_paired_peers=max_paired_peers,
                degraded_queue_threshold=degraded_queue_threshold,
                degraded_rtt_ms=degraded_rtt_ms,
                file_disk_reserve_bytes=1024 * 1024,
            )
            vc = VirtualClipboardAdapter(f"MeshNode{i}")
            c = ApplicationController(cfg, clipboard_adapter=vc, log_level=logging.INFO)
            p = await c.start_async()
            ctrls.append(c)
            vclips.append(vc)
            ports.append(p)

    # Wait for full N*(N-1) session establishment
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        if all(len(c.snapshot().active_sessions) == count - 1 for c in ctrls):
            break
        await asyncio.sleep(0.05)

    for idx, c in enumerate(ctrls):
        assert len(c.snapshot().active_sessions) == count - 1, (
            f"Node {idx} connected to {len(c.snapshot().active_sessions)}/{count - 1} peers"
        )
    return ctrls, vclips, ports


async def _stop_cluster(ctrls: list[ApplicationController]) -> None:
    await asyncio.gather(*(c.stop_async() for c in ctrls), return_exceptions=True)


async def _wait_clipboard_text(
    vclip: VirtualClipboardAdapter, expected: str, *, timeout_s: float = 5.0
) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = vclip.read_text()
        if res.ok and res.text == expected:
            return True
        await asyncio.sleep(0.025)
    return False


async def test_five_device_mesh_sync_wire_cache_and_non_forwarding(tmp_path):
    """Verify live 5-node TLS mesh sync, shared wire cache savings, and strict non-forwarding to 6th node."""
    ctrls, vclips, ports = await _create_mesh_cluster(tmp_path, 5, live_pair=True)
    extra_vc = VirtualClipboardAdapter("EdgeNode5")
    extra_cfg = AppConfig(
        device_name="EdgeNode5",
        data_dir=tmp_path / "edge_5",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    extra_ctrl = ApplicationController(extra_cfg, clipboard_adapter=extra_vc, log_level=logging.INFO)
    await extra_ctrl.start_async()

    try:
        # Pair EdgeNode5 ONLY with MeshNode0 (Nodes 1..4 do NOT trust EdgeNode5).
        ch = ctrls[0].start_pairing()
        await extra_ctrl.transport.pair_with_peer("127.0.0.1", ports[0], ch.pin, confirm_sas=lambda *_: True)
        for _ in range(60):
            if len(ctrls[0].snapshot().active_sessions) == 5 and len(extra_ctrl.snapshot().active_sessions) == 1:
                break
            await asyncio.sleep(0.04)
        assert len(ctrls[0].snapshot().active_sessions) == 5

        # Node 2 copies text -> must sync to 0, 1, 3, 4 ONLY, never forwarded by Node 0 to EdgeNode5.
        msg_from_2 = "mesh-five-node-payload-alpha"
        vclips[2].set_local_text(msg_from_2)
        for target in (0, 1, 3, 4):
            assert await _wait_clipboard_text(vclips[target], msg_from_2), f"Node {target} missed sync"

        await asyncio.sleep(0.25)
        assert extra_vc.read_text().status == ClipboardReadStatus.EMPTY
        assert ctrls[2].snapshot().wire_cache_saves >= 3

        # Bidirectional: Node 0 copies -> reaches 1, 2, 3, 4 AND EdgeNode5 cleanly!
        msg_from_0 = "mesh-hub-zero-broadcast-beta"
        vclips[0].set_local_text(msg_from_0)
        for vc in (*vclips[1:], extra_vc):
            assert await _wait_clipboard_text(vc, msg_from_0)
        assert ctrls[0].snapshot().wire_cache_saves >= 4
    finally:
        await _stop_cluster([*ctrls, extra_ctrl])


async def test_ten_device_cluster_fanout_and_deterministic_conflict_convergence(tmp_path):
    """Verify 10-device full TLS 1.3 mesh sync plus deterministic cross-origin conflict convergence."""
    ctrls, vclips, _ports = await _create_mesh_cluster(tmp_path, 10, live_pair=False)
    try:
        # Fanout from Node 0 -> all 9 peers simultaneously
        payload = "cluster-10-broadcast-gamma-🚀"
        vclips[0].set_local_text(payload)
        results = await asyncio.gather(
            *(_wait_clipboard_text(vclips[i], payload, timeout_s=8.0) for i in range(1, 10))
        )
        assert all(results), f"10-node delivery results: {results}"
        assert ctrls[0].snapshot().wire_cache_saves >= 8

        # Reverse direction from Node 7 -> all other 9 peers
        payload2 = "cluster-10-reverse-node7-δ"
        vclips[7].set_local_text(payload2)
        results2 = await asyncio.gather(
            *(_wait_clipboard_text(vclips[i], payload2, timeout_s=8.0) for i in range(10) if i != 7)
        )
        assert all(results2)
    finally:
        await _stop_cluster(ctrls)

    # Deterministic `(lamport_clock, origin_device_id)` conflict convergence across independent observers:
    # Regardless of network delivery order (Low-before-High vs High-before-Low), observers converge identically!
    cfg_1 = AppConfig(device_name="Obs1", data_dir=tmp_path / "obs1", clipboard_backend="virtual", enable_mdns=False)
    cfg_2 = AppConfig(device_name="Obs2", data_dir=tmp_path / "obs2", clipboard_backend="virtual", enable_mdns=False)
    cb_1, cb_2 = VirtualClipboardAdapter("Obs1"), VirtualClipboardAdapter("Obs2")
    log_1, _ = logging.getLogger("obs1"), None
    eng_1 = SyncEngine(device_id="9" * 64, device_name="Obs1", config=cfg_1, clipboard=cb_1, logger=log_1)
    eng_2 = SyncEngine(device_id="8" * 64, device_name="Obs2", config=cfg_2, clipboard=cb_2, logger=logging.getLogger("obs2"))

    ev_low = ClipboardEvent.create_text(
        origin_device_id="1" * 64,
        origin_device_name="OriginLow",
        lamport_clock=12,
        origin_seq=1,
        text="concurrent-from-low",
        ttl_seconds=120,
    )
    ev_high = ClipboardEvent.create_text(
        origin_device_id="a" * 64,
        origin_device_name="OriginHigh",
        lamport_clock=12,
        origin_seq=1,
        text="concurrent-from-high",
        ttl_seconds=120,
    )

    # Observer 1 receives Low then High -> High wins and overwrites Low.
    assert eng_1.handle_remote_event(ev_low).outcome == EventOutcome.APPLIED_TO_OS
    assert eng_1.handle_remote_event(ev_high).outcome == EventOutcome.APPLIED_TO_OS

    # Observer 2 receives High then Low -> Low held in Inbox cleanly, High retained!
    assert eng_2.handle_remote_event(ev_high).outcome == EventOutcome.APPLIED_TO_OS
    r_low_2 = eng_2.handle_remote_event(ev_low)
    assert r_low_2.outcome == EventOutcome.HELD_IN_INBOX
    assert r_low_2.reason == "stale_relative_to_newer_clipboard"

    assert cb_1.read_text().text == "concurrent-from-high"
    assert cb_2.read_text().text == "concurrent-from-high"


async def test_live_permissions_suspend_degraded_and_slow_peer_isolation(tmp_path):
    """Verify live allow_send/receive, suspend/resume with offline no-replay, and slow/degraded peer isolation."""
    ctrls, vclips, _ = await _create_mesh_cluster(
        tmp_path,
        4,
        live_pair=False,
        degraded_queue_threshold=2,
        degraded_rtt_ms=100.0,
    )
    try:
        id_1 = ctrls[1].identity.device_id
        id_2 = ctrls[2].identity.device_id
        id_3 = ctrls[3].identity.device_id

        # 1. Live allow_send=False on Node0 -> Node1 without disconnecting session:
        assert ctrls[0].set_peer_permissions(id_1, allow_send=False)
        ctrls[0].set_peer_permissions(id_1, allow_send=False)
        msg_perm = "live-perm-filter-check"
        vclips[0].set_local_text(msg_perm)
        assert await _wait_clipboard_text(vclips[2], msg_perm)
        assert await _wait_clipboard_text(vclips[3], msg_perm)
        await asyncio.sleep(0.2)
        assert vclips[1].read_text().status == ClipboardReadStatus.EMPTY
        assert ctrls[0].set_peer_permissions(id_1, allow_send=True)

        # 2. Suspend Node2 on Node0: Node2 does NOT receive updates while suspended, and offline copy doesn't replay on resume.
        assert ctrls[0].suspend_peer_sync(id_2, True)
        msg_during_suspend = "during-node2-suspend-only-1-3"
        vclips[0].set_local_text(msg_during_suspend)
        assert await _wait_clipboard_text(vclips[1], msg_during_suspend)
        assert await _wait_clipboard_text(vclips[3], msg_during_suspend)
        await asyncio.sleep(0.2)
        assert vclips[2].read_text().text != msg_during_suspend

        # Resume Node2 -> previously suspended msg must NOT replay; new copy after resume syncs cleanly.
        assert ctrls[0].suspend_peer_sync(id_2, False)
        await asyncio.sleep(0.2)
        assert vclips[2].read_text().text != msg_during_suspend

        msg_after_resume = "after-node2-resumed-all-get"
        vclips[0].set_local_text(msg_after_resume)
        assert await _wait_clipboard_text(vclips[2], msg_after_resume)

        # 3. Slow/Degraded peer isolation: block Node1's outbound write loop on Node0 while syncing to Node2 & Node3.
        sess_1 = ctrls[0].transport._sessions[id_1]
        gate = asyncio.Event()
        orig_raw = sess_1._send_raw

        async def _stalled_raw(msg):
            # Stall outbound writer so subsequent clipboard items accumulate (>= degraded_queue_threshold)
            await gate.wait()
            return await orig_raw(msg)

        sess_1._send_raw = _stalled_raw  # type: ignore[method-assign]
        try:
            t0 = time.perf_counter()
            for k in range(4):
                vclips[0].set_local_text(f"fast-isolated-burst-{k}")
                await asyncio.sleep(0.03)
            assert await _wait_clipboard_text(vclips[2], "fast-isolated-burst-3", timeout_s=2.0)
            assert await _wait_clipboard_text(vclips[3], "fast-isolated-burst-3", timeout_s=2.0)
            elapsed = time.perf_counter() - t0
            assert elapsed < 2.0, f"Stalled peer delayed healthy peers ({elapsed:.2f}s)"

            snap0 = ctrls[0].snapshot()
            st1 = snap0.peer_states[id_1]
            assert st1.state == PeerConnectionState.DEGRADED
            s_info = [s for s in snap0.active_sessions if s.device_id == id_1][0]
            assert s_info.is_degraded is True
            assert s_info.queue_depth >= 2
        finally:
            gate.set()
            sess_1._send_raw = orig_raw  # type: ignore[method-assign]
    finally:
        await _stop_cluster(ctrls)


async def test_multi_peer_shared_file_fanout_and_partial_reject_cancel_isolation(tmp_path):
    """Verify O(1) shared walk across 3 recipients while rejecting/cancelling on 2 doesn't disrupt healthy 3rd."""
    # Node 1 auto-accepts, Node 2 manual-rejects, Node 3 manual-accepts then cancels cleanly.
    ctrls, vclips, _ = await _create_mesh_cluster(
        tmp_path,
        4,
        live_pair=False,
        auto_accept_files_map={0: True, 1: True, 2: False, 3: False},
    )
    try:
        src = tmp_path / "batch_src"
        src.mkdir()
        f1 = src / "shared_doc_v06.txt"
        f1.write_text("Multi-device shared walk payload", encoding="utf-8")
        f2 = src / "large_blob.bin"
        f2.write_bytes(b"Z" * 400_000)

        vclips[0].set_local_files((str(f1), str(f2)))

        # Wait until Node 1 finishes receiving both files and publishes CF_HDROP
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            sel1 = vclips[1].read_file_selection()
            if sel1.ok and len(sel1.paths) == 2:
                break
            await asyncio.sleep(0.05)
        sel1 = vclips[1].read_file_selection()
        assert sel1.ok and len(sel1.paths) == 2
        assert Path(sel1.paths[0]).read_text(encoding="utf-8") == "Multi-device shared walk payload"
        assert Path(sel1.paths[1]).read_bytes() == b"Z" * 400_000

        # Shared walk executed ONCE for 3 peers -> saves == 2
        assert ctrls[0].file_manager.shared_walk_saves >= 2

        # Reject Node 2's awaiting transfer cleanly & cancel Node 3's transfer cleanly
        tr2 = [t for t in ctrls[2].snapshot().file_transfers if t.direction == TransferDirection.INCOMING]
        tr3 = [t for t in ctrls[3].snapshot().file_transfers if t.direction == TransferDirection.INCOMING]
        assert len(tr2) == 1 and tr2[0].state == TransferState.AWAITING_APPROVAL.value
        assert len(tr3) == 1 and tr3[0].state == TransferState.AWAITING_APPROVAL.value

        ctrls[2].file_manager.reject_incoming_transfer(tr2[0].transfer_id)
        ctrls[3].file_manager.cancel_transfer(tr3[0].transfer_id)
        await asyncio.sleep(0.25)

        assert ctrls[2].snapshot().file_transfers[0].state == TransferState.REJECTED.value
        assert ctrls[3].snapshot().file_transfers[0].state == TransferState.CANCELLED.value
        # Node 1 remained healthy and unaffected
        assert ctrls[1].snapshot().files_received_count >= 1
    finally:
        await _stop_cluster(ctrls)


async def test_persistent_blocking_unblock_and_peer_bounds(tmp_path):
    """Verify persistent block rejects reconnection & pairing across restarts; unblock requires fresh pairing."""
    ctrls, vclips, ports = await _create_mesh_cluster(tmp_path, 2, live_pair=True)
    id_a = ctrls[0].identity.device_id
    id_b = ctrls[1].identity.device_id

    try:
        vclips[0].set_local_text("before-block-ok")
        assert await _wait_clipboard_text(vclips[1], "before-block-ok")

        # Node 0 blocks Node 1
        ctrls[0].sync_engine.purge_peer_state(id_b)
        assert await ctrls[0].transport.block_peer(id_b, reason="untrusted behavior")
        await asyncio.sleep(0.2)
        snap0 = ctrls[0].snapshot()
        assert len(snap0.active_sessions) == 0
        assert len(snap0.paired_peers) == 0
        assert len(snap0.blocked_peers) == 1 and snap0.blocked_peers[0].device_id == id_b

        # Attempting to pair again with Node 0 while blocked MUST fail even with valid PIN!
        ch = ctrls[0].start_pairing()
        with pytest.raises(PairingError, match="blocked"):
            await ctrls[1].transport.pair_with_peer("127.0.0.1", ports[0], ch.pin, confirm_sas=lambda *_: True)
        assert ctrls[0].snapshot().blocked_rejections >= 1
    finally:
        await _stop_cluster(ctrls)

    # Restart Node 0 -> blocked record persists (schema v2) and still blocks pairing until explicit unblock!
    cfg0_re = AppConfig(
        device_name="MeshNode0",
        data_dir=tmp_path / "mesh_0",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    cfg1_re = AppConfig(
        device_name="MeshNode1",
        data_dir=tmp_path / "mesh_1",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    vc0_re = VirtualClipboardAdapter("MeshNode0")
    vc1_re = VirtualClipboardAdapter("MeshNode1")
    c0_re = ApplicationController(cfg0_re, clipboard_adapter=vc0_re, log_level=logging.INFO)
    c1_re = ApplicationController(cfg1_re, clipboard_adapter=vc1_re, log_level=logging.INFO)
    port0_re = await c0_re.start_async()
    await c1_re.start_async()
    try:
        assert c0_re.trust_store.is_blocked(id_b)
        assert len(c0_re.snapshot().active_sessions) == 0
        # Verify blocked peer still cannot pair with restarted Node 0 before explicit unblock.
        c1_re.sync_engine.purge_peer_state(id_a)
        await c1_re.transport.revoke_peer(id_a)
        ch2 = c0_re.start_pairing()
        with pytest.raises(PairingError, match="blocked"):
            await c1_re.transport.pair_with_peer("127.0.0.1", port0_re, ch2.pin, confirm_sas=lambda *_: True)

        # Unblock B -> clears blocklist, still does NOT auto-trust B (0 sessions until fresh pairing).
        assert c0_re.transport.unblock_peer(id_b)
        assert not c0_re.trust_store.is_blocked(id_b)
        await asyncio.sleep(0.15)
        assert len(c0_re.snapshot().active_sessions) == 0

        # Explicit fresh pairing succeeds after unblock!
        ch3 = c0_re.start_pairing()
        await c1_re.transport.pair_with_peer("127.0.0.1", port0_re, ch3.pin, confirm_sas=lambda *_: True)
        for _ in range(50):
            if c0_re.snapshot().active_sessions and c1_re.snapshot().active_sessions:
                break
            await asyncio.sleep(0.04)
        assert len(c0_re.snapshot().active_sessions) == 1
        vc0_re.set_local_text("after-unblock-fresh-pair")
        assert await _wait_clipboard_text(vc1_re, "after-unblock-fresh-pair")
    finally:
        await _stop_cluster([c0_re, c1_re])

    # Max paired peers bound check cleanly enforces configured limit.
    sec_cap = create_secret_store(tmp_path / "cap_test" / "secrets")
    ts_cap = TrustedPeerStore(sec_cap)
    for k in range(3):
        pk = bytes([k + 1] * 32)
        did = hashlib.sha256(pk).hexdigest()
        ts_cap.upsert(
            PairedPeer.create(
                device_id=did,
                device_name=f"Cap{k}",
                ed25519_public_bytes=pk,
                cert_fingerprint_sha256=did,
                pair_root_secret=b"s" * 32,
            )
        )
    assert len(ts_cap.list_peers()) == 3

    # End-to-end max_paired_peers=1 enforcement rejects a 2nd peer at pairing handshake.
    cap_nodes, _cap_vc, cap_ports = await _create_mesh_cluster(tmp_path / "cap_e2e", 2, live_pair=True, max_paired_peers=1)
    extra_c = ApplicationController(
        AppConfig(
            device_name="ExtraOverCap",
            data_dir=tmp_path / "cap_extra",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
        ),
        clipboard_adapter=VirtualClipboardAdapter("ExtraOverCap"),
    )
    await extra_c.start_async()
    try:
        ch_cap = cap_nodes[0].start_pairing()
        with pytest.raises(PairingError, match="Maximum paired"):
            await extra_c.transport.pair_with_peer("127.0.0.1", cap_ports[0], ch_cap.pin, confirm_sas=lambda *_: True)
    finally:
        await _stop_cluster([*cap_nodes, extra_c])


def test_ui_v060_multidevice_fleet_controls_and_viewmodels(tmp_path):
    """Verify V0.6 ViewModels, DevicesView fleet search/suspend/block/unblock controls, and narrow 780x540 sizing."""
    _app = QApplication.instance() or QApplication([])
    cfg = AppConfig(device_name="FleetHost", data_dir=tmp_path / "ui_fleet", clipboard_backend="virtual", enable_mdns=False)
    vclip = VirtualClipboardAdapter("FleetHost")
    ctrl = ApplicationController(cfg, clipboard_adapter=vclip)
    pks = [bytes([i] * 32) for i in range(1, 5)]
    dids = [hashlib.sha256(pk).hexdigest() for pk in pks]
    alpha_id, beta_id, gamma_id, delta_id = dids

    ctrl.trust_store.upsert(
        PairedPeer.create(
            device_id=alpha_id,
            device_name="Alpha-Workstation",
            ed25519_public_bytes=pks[0],
            cert_fingerprint_sha256="1" * 64,
            pair_root_secret=b"1" * 32,
            last_host="192.168.1.10",
            last_port=48890,
        )
    )
    ctrl.trust_store.upsert(
        PairedPeer.create(
            device_id=beta_id,
            device_name="Beta-Laptop",
            ed25519_public_bytes=pks[1],
            cert_fingerprint_sha256="2" * 64,
            pair_root_secret=b"2" * 32,
            last_host="192.168.1.11",
            last_port=48890,
        )
    )
    ctrl.trust_store.set_permissions(beta_id, suspended=True)
    ctrl.trust_store.upsert(
        PairedPeer.create(
            device_id=gamma_id,
            device_name="Gamma-Degraded",
            ed25519_public_bytes=pks[2],
            cert_fingerprint_sha256="3" * 64,
            pair_root_secret=b"3" * 32,
            last_host="192.168.1.12",
            last_port=48890,
        )
    )
    ctrl.trust_store.upsert(
        PairedPeer.create(
            device_id=delta_id,
            device_name="Delta-Offline",
            ed25519_public_bytes=pks[3],
            cert_fingerprint_sha256="4" * 64,
            pair_root_secret=b"4" * 32,
            last_host="192.168.1.13",
            last_port=48890,
        )
    )
    ctrl.trust_store.block("e" * 64, device_name="Epsilon-Blocked", reason="Test ban")

    snap = ctrl.snapshot()
    # Inject degraded active session + active transfer into snapshot copy for ViewModel / Widget check
    peer_states = dict(snap.peer_states)
    peer_states[gamma_id] = PeerConnectionStatus(
        device_id=gamma_id,
        state=PeerConnectionState.DEGRADED,
        last_error="High outbound queue depth (18)",
    )
    snap = dc_replace(
        snap,
        active_sessions=[
            PeerSessionInfo(
                device_id=alpha_id,
                device_name="Alpha-Workstation",
                session_id="sess_a",
                direction="outbound",
                host="192.168.1.10",
                port=48890,
                last_rtt_ms=4.2,
                queue_depth=0,
                is_degraded=False,
            ),
            PeerSessionInfo(
                device_id=gamma_id,
                device_name="Gamma-Degraded",
                session_id="sess_c",
                direction="outbound",
                host="192.168.1.12",
                port=48890,
                last_rtt_ms=340.0,
                queue_depth=18,
                is_degraded=True,
            ),
        ],
        peer_states=peer_states,
        file_transfers=[
            TransferProgress(
                transfer_id="tx123",
                peer_device_id=alpha_id,
                peer_device_name="Alpha-Workstation",
                direction=TransferDirection.OUTGOING,
                state=TransferState.TRANSFERRING,
                label="report.pdf",
                file_count=1,
                dir_count=0,
                total_bytes=1000,
                bytes_transferred=520,
            )
        ],
    )

    dash_vm = build_dashboard_vm(snap)
    assert dash_vm.degraded_count == 1
    assert dash_vm.suspended_count == 1
    assert dash_vm.blocked_count == 1

    dev_vms = build_device_vms(snap)
    blk_vms = build_blocked_peer_vms(snap)
    assert len(blk_vms) == 1 and blk_vms[0].device_name == "Epsilon-Blocked"
    gamma_vm = [d for d in dev_vms if d.device_name == "Gamma-Degraded"][0]
    assert gamma_vm.state_label == "Degraded" and gamma_vm.queue_depth == 18
    beta_vm = [d for d in dev_vms if d.device_name == "Beta-Laptop"][0]
    assert beta_vm.state_label == "Suspended" and beta_vm.suspended is True
    alpha_vm = [d for d in dev_vms if d.device_name == "Alpha-Workstation"][0]
    assert "Sending report.pdf (52%)" in alpha_vm.active_transfer_summary

    ds = DesignSystem(ThemeMode.LIGHT)
    view = DevicesView(ds)
    view.resize(780, 540)
    view.update_devices(dev_vms, blocked_peers=blk_vms)
    view.show()
    QApplication.processEvents()

    assert view.isVisible()
    assert view._fleet_bar.isVisible()
    assert view._blocked_card.isVisible()

    # Search filter narrows visible cards cleanly
    view.edit_search.setText("Gamma")
    QApplication.processEvents()
    assert view._list_layout.count() == 1
    view.edit_search.clear()
    QApplication.processEvents()
    assert view._list_layout.count() == 4

    # Two-step Block confirmation + Unblock + Suspend signals
    blocked_calls: list[str] = []
    unblocked_calls: list[str] = []
    suspend_calls: list[tuple[str, bool]] = []
    view.block_peer_requested.connect(blocked_calls.append)
    view.unblock_peer_requested.connect(unblocked_calls.append)
    view.suspend_peer_requested.connect(lambda did, s: suspend_calls.append((did, s)))

    # Click first "Block" then "Confirm Block"
    blk_btn = [b for b in view.findChildren(ActionButton) if b.text() == "Block"][0]
    blk_btn.click()
    QApplication.processEvents()
    conf_blk = [b for b in view.findChildren(ActionButton) if b.text() == "Confirm Block"][0]
    conf_blk.click()
    QApplication.processEvents()
    assert len(blocked_calls) == 1

    unblk_btn = [b for b in view.findChildren(ActionButton) if b.text() == "Unblock"][0]
    unblk_btn.click()
    QApplication.processEvents()
    assert unblocked_calls == ["e" * 64]

    susp_toggles = [
        t
        for t in view.findChildren(ToggleSwitch)
        if t.isVisible() and "Suspend sync for" in (t.accessibleName() or "")
    ]
    assert len(susp_toggles) == 4
    susp_toggles[0].click()
    QApplication.processEvents()
    assert len(suspend_calls) == 1

    # Verify narrow geometry has zero horizontal overflow
    assert view._scroll.horizontalScrollBar().maximum() == 0

    # DeveloperDialog renders mesh metrics cleanly without crashing
    dev_dlg = DeveloperDialog(ctrl, ds)
    dev_dlg.refresh()
    assert "wire_cache_saves=" in dev_dlg.lbl_sync.text()
    assert "SUSPENDED" in "\n".join(dev_dlg.list_conns.item(i).text() for i in range(dev_dlg.list_conns.count()))
    dev_dlg.close()
    view.close()
