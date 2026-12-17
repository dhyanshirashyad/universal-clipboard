"""Integration tests for TLS 1.3 transport, auth rejection, malformed frames, reconnect, and latency."""

from __future__ import annotations

import asyncio
import logging
import ssl
import struct
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.network import PeerTransportManager


async def _wait_until(predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return False


async def _make_node(tmp_path, name: str, port: int = 0, **cfg_kwargs):
    cfg = AppConfig(
        device_name=name,
        data_dir=tmp_path / name,
        listen_host="127.0.0.1",
        listen_port=port,
        clipboard_backend="virtual",
        enable_mdns=False,
        reconnect_initial_delay_seconds=0.1,
        reconnect_max_delay_seconds=0.5,
        **cfg_kwargs,
    )
    ctrl = ApplicationController(
        cfg,
        clipboard_adapter=VirtualClipboardAdapter(name),
        log_level=logging.WARNING,
    )
    bound_port = await ctrl.start_async()
    return ctrl, bound_port


@pytest.mark.asyncio
async def test_e2e_bidirectional_unicode_rapid_and_simultaneous(tmp_path):
    a, port_a = await _make_node(tmp_path, "NodeA")
    b, _port_b = await _make_node(tmp_path, "NodeB")
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        assert await _wait_until(lambda: a.transport.is_connected(b.identity.device_id))

        # 1. Unicode + multiline + emoji + combining marks (preserving exact NFC/NFD!)
        nfd_sample = "cafe\u0301 ✓ 🎯\r\n日本語テスト\nLine 3"
        a.clipboard.set_local_text(nfd_sample)
        assert await _wait_until(lambda: b.clipboard.read_text().text == nfd_sample)

        # 2. Rapid successive updates on B (debouncing identical only; distinct texts all sync)
        for i in range(1, 11):
            b.clipboard.set_local_text(f"rapid-item-{i}")
            await asyncio.sleep(0.02)
        assert await _wait_until(lambda: a.clipboard.read_text().text == "rapid-item-10")

        # 3. Simultaneous updates (both copy concurrently at the same Lamport frontier)
        a.clipboard.set_local_text("simultaneous-A")
        b.clipboard.set_local_text("simultaneous-B")
        await asyncio.sleep(0.3)
        # Neither side crashes or loops; at least fresh local copies were protected or converged cleanly.
        assert a.sync_engine.stats.suppressed_echoes >= 1
        assert b.sync_engine.stats.suppressed_echoes >= 1
        assert a.clipboard.read_text().text in ("simultaneous-A", "simultaneous-B")
        assert b.clipboard.read_text().text in ("simultaneous-A", "simultaneous-B")
    finally:
        await a.stop_async()
        await b.stop_async()


@pytest.mark.asyncio
async def test_unauthorized_peer_revocation_and_malformed_frames(tmp_path):
    a, port_a = await _make_node(tmp_path, "NodeA")
    b, _ = await _make_node(tmp_path, "NodeB")
    c, _ = await _make_node(tmp_path, "RogueC")
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        assert await _wait_until(lambda: a.transport.is_connected(b.identity.device_id))

        # Rogue Node C (unpaired) attempts to connect directly on sync channel -> rejected!
        with pytest.raises(Exception):
            await c.transport.connect_sync_peer("127.0.0.1", port_a, expected_device_id=a.identity.device_id)

        # Send malformed wire frames over raw TLS socket: oversized length, invalid JSON, zero length.
        client_ctx = c.identity.create_tls_context(is_server=False)
        for payload in (
            struct.pack(">I", 0),
            struct.pack(">I", 99_999_999),
            struct.pack(">I", 12) + b"{not-json!!!",
            struct.pack(">I", 15) + b'{"no_type":123}',
        ):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", port_a, ssl=client_ctx, server_hostname="localhost"
            )
            writer.write(payload)
            await writer.drain()
            await asyncio.sleep(0.05)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        # Valid paired session A<->B must remain healthy after malformed attacks!
        a.clipboard.set_local_text("still-healthy-after-malformed")
        assert await _wait_until(lambda: b.clipboard.read_text().text == "still-healthy-after-malformed")

        # Revoke B on A: active session closes immediately and B cannot sync new items to A.
        assert await a.transport.revoke_peer(b.identity.device_id)
        assert await _wait_until(lambda: not a.transport.is_connected(b.identity.device_id))
        b.clipboard.set_local_text("after-revocation-blocked")
        await asyncio.sleep(0.2)
        assert a.clipboard.read_text().text != "after-revocation-blocked"
    finally:
        await a.stop_async()
        await b.stop_async()
        await c.stop_async()


@pytest.mark.asyncio
async def test_disconnect_and_automatic_reconnection(tmp_path):
    a, port_a = await _make_node(tmp_path, "NodeA")
    b, port_b = await _make_node(tmp_path, "NodeB")
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        assert await _wait_until(lambda: a.transport.is_connected(b.identity.device_id))

        # Stop Node B completely to simulate network loss / sleep.
        await b.stop_async()
        assert await _wait_until(lambda: not a.transport.is_connected(b.identity.device_id))

        # Restart Node B with same persisted data_dir on its original port.
        b2, _ = await _make_node(tmp_path, "NodeB", port=port_b)
        try:
            assert await _wait_until(lambda: a.transport.is_connected(b2.identity.device_id), timeout=5.0)
            a.clipboard.set_local_text("reconnected-sync-ok")
            assert await _wait_until(lambda: b2.clipboard.read_text().text == "reconnected-sync-ok")
        finally:
            await b2.stop_async()
    finally:
        await a.stop_async()


@pytest.mark.asyncio
async def test_latency_measurement_synthetic_20_items(tmp_path):
    a, port_a = await _make_node(tmp_path, "NodeA")
    b, _ = await _make_node(tmp_path, "NodeB")
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        assert await _wait_until(lambda: a.transport.is_connected(b.identity.device_id))

        latencies_ms: list[float] = []
        for i in range(20):
            target = f"latency-probe-{i:02d}-café"
            t0 = time.perf_counter()
            a.clipboard.set_local_text(target)
            ok = await _wait_until(lambda t=target: b.clipboard.read_text().text == t, timeout=2.0)
            assert ok, f"Item {i} did not sync"
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            await asyncio.sleep(0.01)

        latencies_ms.sort()
        p50 = latencies_ms[len(latencies_ms) // 2]
        p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
        assert p50 < 250.0
        assert p95 < 500.0
        print(f"\n[METRIC] Loopback TLS1.3+E2EE 20-item latency: p50={p50:.2f}ms p95={p95:.2f}ms")
    finally:
        await a.stop_async()
        await b.stop_async()


def test_controller_background_thread_and_adapter_capabilities(tmp_path):
    from uclip.clipboard import LinuxClipboardAdapter, MacOSClipboardAdapter

    assert LinuxClipboardAdapter().capabilities().verified_in_current_env is False
    assert MacOSClipboardAdapter().capabilities().verified_in_current_env is False

    cfg = AppConfig(
        device_name="BgThreadNode",
        data_dir=tmp_path / "bg",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("BG"), log_level=logging.WARNING)
    port = ctrl.start_in_background_thread()
    try:
        assert port > 0
        snap = ctrl.snapshot()
        assert snap.device_name == "BgThreadNode"
        assert snap.capabilities.verified_in_current_env is True
        ctrl.send_synthetic_text("synthetic-bg-check")
        time.sleep(0.05)
        assert ctrl.sync_engine.stats.local_events_emitted == 1
    finally:
        ctrl.stop_background_thread()
