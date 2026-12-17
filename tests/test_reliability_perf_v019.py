"""V0.19 Reliability, Performance, Latency, and Multi-Node Convergence tests."""

from __future__ import annotations

import asyncio
import logging
import statistics
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.network.relay import RelayServer


async def test_direct_and_relayed_sync_latency_and_clean_shutdown(tmp_path):
    """Measure 20-item direct and relayed sync latency and verify zero unretrieved task exceptions."""
    loop = asyncio.get_running_loop()
    loop_exceptions: list[dict] = []
    prev_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _l, ctx: loop_exceptions.append(ctx))

    relay = RelayServer("127.0.0.1", 0)
    rport = await relay.start()
    cb_a, cb_b = VirtualClipboardAdapter("NodeA"), VirtualClipboardAdapter("NodeB")
    a = ApplicationController(
        AppConfig(
            device_name="NodeA",
            data_dir=tmp_path / "a",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
            remote_enabled=True,
            remote_allow_relay=True,
            remote_relay_host="127.0.0.1",
            remote_relay_port=rport,
        ),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    b = ApplicationController(
        AppConfig(
            device_name="NodeB",
            data_dir=tmp_path / "b",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
            remote_enabled=True,
            remote_allow_relay=True,
            remote_relay_host="127.0.0.1",
            remote_relay_port=rport,
        ),
        clipboard_adapter=cb_b,
        log_level=logging.ERROR,
    )
    await a.start_async()
    await b.start_async()
    try:
        ch = b.start_pairing()
        await a.transport.pair_with_peer(
            "127.0.0.1", b.transport.bound_port, pin=ch.pin, expected_fingerprint=b.identity.cert_fingerprint_sha256
        )
        await a.transport.connect_sync_peer("127.0.0.1", b.transport.bound_port)
        await asyncio.sleep(0.05)

        direct_lats: list[float] = []
        for i in range(20):
            t0 = time.perf_counter()
            msg = f"v019-direct-{i}-" + ("x" * 128)
            seq = cb_a.set_local_text(msg)
            a.sync_engine.handle_local_change(seq)
            while cb_b.read_text().text != msg:
                await asyncio.sleep(0.001)
            direct_lats.append((time.perf_counter() - t0) * 1000.0)

        assert statistics.median(direct_lats) < 50.0

        # Switch to relayed link and measure 10-item relayed latency
        await a.transport.disconnect_peer(b.identity.device_id)
        await b.transport.disconnect_peer(a.identity.device_id)
        a.transport._paused_peers.discard(b.identity.device_id)
        b.transport._paused_peers.discard(a.identity.device_id)
        await asyncio.sleep(0.15)
        await a.transport.connect_sync_peer_via_relay(b.identity.device_id)

        relay_lats: list[float] = []
        for i in range(10):
            t0 = time.perf_counter()
            msg = f"v019-relay-{i}-" + ("y" * 128)
            seq = cb_a.set_local_text(msg)
            a.sync_engine.handle_local_change(seq)
            while cb_b.read_text().text != msg:
                await asyncio.sleep(0.001)
            relay_lats.append((time.perf_counter() - t0) * 1000.0)

        assert statistics.median(relay_lats) < 100.0
    finally:
        await a.stop_async()
        await b.stop_async()
        await relay.stop()
        await asyncio.sleep(0.05)
        loop.set_exception_handler(prev_handler)

    assert len(loop_exceptions) == 0, f"Unexpected loop exceptions: {loop_exceptions}"


async def test_five_node_mesh_rapid_burst_convergence(tmp_path):
    """Verify 5-node full mesh converges deterministically under rapid multi-node bursts."""
    cbs = [VirtualClipboardAdapter(f"N{i}") for i in range(5)]
    nodes = [
        ApplicationController(
            AppConfig(
                device_name=f"N{i}",
                data_dir=tmp_path / f"n{i}",
                listen_host="127.0.0.1",
                listen_port=0,
                clipboard_backend="virtual",
                enable_mdns=False,
                local_copy_guard_seconds=0,
                duplicate_debounce_seconds=0,
                history_enabled=False,
                privacy_log_enabled=False,
            ),
            clipboard_adapter=cbs[i],
            log_level=logging.ERROR,
        )
        for i in range(5)
    ]
    for n in nodes:
        await n.start_async()
    try:
        for i in range(5):
            for j in range(i + 1, 5):
                ch = nodes[j].start_pairing()
                await nodes[i].transport.pair_with_peer(
                    "127.0.0.1",
                    nodes[j].transport.bound_port,
                    pin=ch.pin,
                    expected_fingerprint=nodes[j].identity.cert_fingerprint_sha256,
                )
                await nodes[i].transport.connect_sync_peer("127.0.0.1", nodes[j].transport.bound_port)
        await asyncio.sleep(0.15)

        # Simultaneous burst from 3 nodes followed by a final authoritative copy
        for round_idx in range(3):
            for idx in (0, 2, 4):
                seq = cbs[idx].set_local_text(f"burst-r{round_idx}-node{idx}")
                nodes[idx].sync_engine.handle_local_change(seq)
            await asyncio.sleep(0.1)

        final_seq = cbs[3].set_local_text("converged-final-state-v019")
        nodes[3].sync_engine.handle_local_change(final_seq)
        for _ in range(40):
            if all(cb.read_text().text == "converged-final-state-v019" for cb in cbs):
                break
            await asyncio.sleep(0.05)
        assert all(cb.read_text().text == "converged-final-state-v019" for cb in cbs)
    finally:
        for n in nodes:
            await n.stop_async()
