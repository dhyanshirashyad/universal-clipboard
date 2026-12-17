"""Comprehensive V0.2.2 reliability, resilience, lifecycle, and sync tests."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
from pathlib import Path
import random
import subprocess
import sys
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.app.power_monitor import (
    _PBT_APMRESUMEAUTOMATIC,
    _PBT_APMSUSPEND,
    _WTS_SESSION_LOCK,
    _WTS_SESSION_UNLOCK,
)
from uclip.app.single_instance import SingleInstanceGuard
from uclip.clipboard import VirtualClipboardAdapter
from uclip.clipboard.windows_win32 import WindowsClipboardAdapter
from uclip.config import AppConfig
from uclip.network.state_machine import (
    PeerConnectionState,
    PeerConnectionStateTracker,
    compute_backoff_delay,
)
from uclip.storage import SettingsStore
from uclip.storage.settings_store import SettingsRecoveryError
from uclip.sync import EventOutcome


def _wait_tk(gui: UniversalClipboardGUI, predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        gui.app.processEvents()
        gui.refresh()
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_single_instance_mutex_race_crash_and_profile_isolation(tmp_path):
    """Verify per-profile Windows mutex lock, race safety, crash reclamation, and dev bypass."""
    prof_a = tmp_path / "profile_a"
    prof_b = tmp_path / "profile_b"

    # Concurrent launch race on the same profile: strictly 1 instance acquires the lock.
    guards = [SingleInstanceGuard(prof_a) for _ in range(6)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda g: g.try_acquire(), guards))
    winners = [g for g, ok in zip(guards, results) if ok]
    assert len(winners) == 1

    # Distinct profile acquires concurrently without interference.
    guard_b = SingleInstanceGuard(prof_b)
    assert guard_b.try_acquire() is True

    # Explicit dev/testing bypass works without blocking.
    bypass = SingleInstanceGuard(prof_a, enabled=False)
    assert bypass.try_acquire() is True
    bypass.release()

    # Release simulates process shutdown / OS handle reclamation after crash.
    winners[0].record_window_hwnd(0)
    winners[0].release()
    guard_b.release()

    # Subsequent relaunch on profile_a re-acquires cleanly.
    relaunched = SingleInstanceGuard(prof_a)
    assert relaunched.try_acquire() is True
    relaunched.release()


def test_single_instance_subprocess_duplicate_exits_cleanly(tmp_path):
    """Spawn two real daemon subprocesses on the same data_dir and confirm duplicate exits 0."""
    prof = tmp_path / "daemon_single"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    cmd = [
        sys.executable,
        "-u",
        "-m",
        "uclip",
        "daemon",
        "--name",
        "SingleTest",
        "--data-dir",
        str(prof),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--backend",
        "virtual",
        "--no-mdns",
    ]
    p1 = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )
    try:
        # Wait until first daemon prints ready line so mutex is definitely held.
        ready_deadline = time.monotonic() + 8.0
        ready = False
        assert p1.stdout is not None
        while time.monotonic() < ready_deadline:
            line = p1.stdout.readline()
            if "daemon ready" in line:
                ready = True
                break
        assert ready, "Primary daemon did not start within timeout"

        # Second process with identical profile must detect mutex and exit 0 immediately.
        p2 = subprocess.run(cmd, capture_output=True, text=True, timeout=8.0, env=env)
        assert p2.returncode == 0
        assert "already running" in p2.stdout.lower()
    finally:
        if p1.stdin is not None:
            try:
                p1.stdin.write("quit\n")
                p1.stdin.flush()
            except Exception:
                pass
        try:
            p1.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            p1.kill()
            p1.wait(timeout=3.0)


def test_connection_state_machine_and_jittered_backoff():
    """Verify all 12 lifecycle states, guarded terminal transitions, and Battery Saver scaling."""
    tracker = PeerConnectionStateTracker()
    peer_id = "peer-123"
    tracker.ensure_peer(peer_id, PeerConnectionState.DISCOVERING)
    assert tracker.get(peer_id).state == PeerConnectionState.DISCOVERING

    for st in (
        PeerConnectionState.CONNECTING,
        PeerConnectionState.AUTHENTICATING,
        PeerConnectionState.CONNECTED,
        PeerConnectionState.RECONNECTING,
        PeerConnectionState.PEER_UNAVAILABLE,
        PeerConnectionState.AUTH_FAILED,
        PeerConnectionState.SYNC_PAUSED,
        PeerConnectionState.DISCONNECTED,
    ):
        res = tracker.transition(peer_id, st)
        assert res.state == st

    # Temporarily disconnected cannot be silently overridden without force=True.
    tracker.transition(peer_id, PeerConnectionState.TEMPORARILY_DISCONNECTED)
    kept = tracker.transition(peer_id, PeerConnectionState.RECONNECTING)
    assert kept.state == PeerConnectionState.TEMPORARILY_DISCONNECTED
    forced = tracker.transition(peer_id, PeerConnectionState.RECONNECTING, force=True)
    assert forced.state == PeerConnectionState.RECONNECTING

    # TRUST_REVOKED cannot transition back unless forced.
    tracker.transition(peer_id, PeerConnectionState.TRUST_REVOKED)
    still_revoked = tracker.transition(peer_id, PeerConnectionState.CONNECTED)
    assert still_revoked.state == PeerConnectionState.TRUST_REVOKED

    tracker.mark_shutting_down()
    assert tracker.get(peer_id).state == PeerConnectionState.TRUST_REVOKED
    tracker.ensure_peer("peer-other", PeerConnectionState.DISCONNECTED)
    assert tracker.get("peer-other").state == PeerConnectionState.SHUTTING_DOWN

    rng = random.Random(42)
    normal = [compute_backoff_delay(3, initial_delay=1.0, max_delay=20.0, rng=rng) for _ in range(10)]
    assert all(6.0 <= d <= 10.0 for d in normal)
    assert len(set(normal)) > 1  # Jitter spreads retry timings

    saver = compute_backoff_delay(5, initial_delay=1.0, max_delay=20.0, battery_saver=True, rng=random.Random(7))
    assert 20.0 < saver <= 50.0


@pytest.mark.asyncio
async def test_power_sleep_wake_lock_unlock_and_sync_recovery(tmp_path):
    """Simulate Windows lock/unlock and sleep/wake lifecycle over real TLS 1.3 controllers."""
    cfg_a = AppConfig(device_name="LaptopA", data_dir=tmp_path / "a", listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False, local_copy_guard_seconds=0.1)
    cfg_b = AppConfig(device_name="LaptopB", data_dir=tmp_path / "b", listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False, local_copy_guard_seconds=0.1)
    a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("A"))
    b = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B"))
    port_a = await a.start_async()
    await b.start_async()
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        await asyncio.sleep(0.15)
        assert len(a.snapshot().active_sessions) == 1

        # 1. Screen Lock on A suppresses outgoing copy AND holds incoming updates in Inbox.
        a.power_monitor.handle_session_event_code(_WTS_SESSION_LOCK)
        await asyncio.sleep(0.05)
        assert a.snapshot().screen_locked is True

        a.send_synthetic_text("locked-secret-synthetic-copy")
        await asyncio.sleep(0.1)
        assert a.sync_engine.stats.local_events_emitted == 0
        assert a.sync_engine.stats.suppressed_policy >= 1

        b.send_synthetic_text("from-B-while-A-locked")
        await asyncio.sleep(0.2)
        assert len(a.sync_engine.list_inbox()) == 1
        assert a.sync_engine.list_inbox()[0].outcome == EventOutcome.HELD_IN_INBOX
        assert a.sync_engine.list_inbox()[0].reason == "screen_locked_held"

        # 2. Unlock A restores local sending cleanly.
        a.power_monitor.handle_session_event_code(_WTS_SESSION_UNLOCK)
        await asyncio.sleep(0.15)
        assert a.snapshot().screen_locked is False
        a.send_synthetic_text("unlocked-synthetic-copy")
        await asyncio.sleep(0.25)
        assert b.clipboard.read_text().text == "unlocked-synthetic-copy"

        # 3. Simulated Sleep closes live socket & suppresses retries; Wake recovers automatically.
        b.power_monitor.handle_power_event_code(_PBT_APMSUSPEND)
        await asyncio.sleep(0.2)
        assert b.snapshot().system_suspended is True
        assert len(b.snapshot().active_sessions) == 0

        b.power_monitor.handle_power_event_code(_PBT_APMRESUMEAUTOMATIC)
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            if len(b.snapshot().active_sessions) == 1:
                break
            await asyncio.sleep(0.05)
        assert b.snapshot().system_suspended is False
        assert len(b.snapshot().active_sessions) == 1

        b.send_synthetic_text("post-wake-synthetic-text")
        await asyncio.sleep(0.25)
        assert a.clipboard.read_text().text == "post-wake-synthetic-text"
    finally:
        await a.stop_async()
        await b.stop_async()


@pytest.mark.asyncio
async def test_reconnection_respects_temp_disconnect_and_recovers_after_peer_restart(tmp_path):
    """Verify automatic reconnection after restart/port shift while never overriding user disconnect."""
    cfg_a = AppConfig(
        device_name="InitiatorA",
        data_dir=tmp_path / "a",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        reconnect_initial_delay_seconds=0.1,
        reconnect_max_delay_seconds=0.4,
    )
    cfg_b = AppConfig(
        device_name="ResponderB",
        data_dir=tmp_path / "b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("A"))
    b1 = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B1"))
    port_a = await a.start_async()
    await b1.start_async()
    try:
        ch = a.start_pairing()
        await b1.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        await asyncio.sleep(0.15)
        b_id = b1.identity.device_id
        assert len(a.snapshot().active_sessions) == 1

        # Simulate B stopping unexpectedly / crashing and relaunching on a brand-new ephemeral port.
        await b1.stop_async()
        await asyncio.sleep(0.25)
        assert len(a.snapshot().active_sessions) == 0

        b2 = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B2"))
        port_b2 = await b2.start_async()
        try:
            # Notify endpoint change (as mDNS would on Wi-Fi/DHCP change) without re-pairing.
            a.connect_peer_sync("127.0.0.1", port_b2, b_id)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                if len(a.snapshot().active_sessions) == 1 and len(b2.snapshot().active_sessions) == 1:
                    break
                await asyncio.sleep(0.05)
            assert len(a.snapshot().active_sessions) == 1

            # Verify temporary disconnect prevents auto-reconnect even when triggered!
            await a.transport.disconnect_peer(b_id)
            a.transport.trigger_reconnect_all()
            await asyncio.sleep(0.3)
            assert len(a.snapshot().active_sessions) == 0
            assert a.snapshot().peer_states[b_id].state == PeerConnectionState.TEMPORARILY_DISCONNECTED
        finally:
            await b2.stop_async()
    finally:
        await a.stop_async()


@pytest.mark.asyncio
async def test_three_node_chain_non_forwarding_and_offline_discard(tmp_path):
    """Prove A <-> B <-> C produces zero propagation loops and never leaks offline copies on reconnect."""
    cfgs = [
        AppConfig(device_name=f"Node{name}", data_dir=tmp_path / name, listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False)
        for name in ("A", "B", "C")
    ]
    a = ApplicationController(cfgs[0], clipboard_adapter=VirtualClipboardAdapter("A"))
    b = ApplicationController(cfgs[1], clipboard_adapter=VirtualClipboardAdapter("B"))
    c = ApplicationController(cfgs[2], clipboard_adapter=VirtualClipboardAdapter("C"))
    await a.start_async()
    port_b = await b.start_async()
    await c.start_async()
    try:
        # Pair A -> B and C -> B so B bridges both.
        ch1 = b.start_pairing()
        await a.transport.pair_with_peer("127.0.0.1", port_b, ch1.pin, confirm_sas=lambda *_: True)
        ch2 = b.start_pairing()
        await c.transport.pair_with_peer("127.0.0.1", port_b, ch2.pin, confirm_sas=lambda *_: True)
        await asyncio.sleep(0.15)
        assert len(b.snapshot().active_sessions) == 2

        # Disconnect C temporarily and verify A copying while C is offline does NOT leak to C when C reconnects.
        await c.transport.disconnect_peer(b.identity.device_id)
        await asyncio.sleep(0.1)

        a.send_synthetic_text("synthetic-chain-check")
        await asyncio.sleep(0.25)
        assert b.clipboard.read_text().text == "synthetic-chain-check"
        assert c.clipboard.read_text().text != "synthetic-chain-check"
        assert b.sync_engine.stats.local_events_emitted == 0  # Non-forwarding invariant!
        assert a.sync_engine.stats.local_events_emitted == 1

        # Reconnect C -> offline item copied earlier must remain discarded (privacy-first policy).
        c.reconnect_peer_sync(b.identity.device_id)
        await asyncio.sleep(0.35)
        assert len(c.snapshot().active_sessions) == 1
        assert c.clipboard.read_text().text != "synthetic-chain-check"
    finally:
        await a.stop_async()
        await b.stop_async()
        await c.stop_async()


def test_settings_store_crash_tmp_cleanup_and_corruption_fallback(tmp_path):
    """Verify .tmp crash leftovers are removed and corrupted settings JSON falls back safely."""
    store = SettingsStore(tmp_path)
    store.save({"sync_enabled": True, "pause_on_screen_lock": False})
    tmp_leftover = tmp_path / "settings.json.tmp"
    tmp_leftover.write_text('{"partial": ', encoding="utf-8")

    loaded = store.load()
    assert loaded["pause_on_screen_lock"] is False
    assert not tmp_leftover.exists()

    (tmp_path / "settings.json").write_text("{corrupt-json", encoding="utf-8")
    with pytest.raises(SettingsRecoveryError):
        store.load()


def test_win32_clipboard_adapter_listener_liveness_recovery():
    """Verify WindowsClipboardAdapter reports alive HWND listener and recovers if torn down cleanly."""
    if sys.platform != "win32":
        pytest.skip("Windows-only Win32 listener test")
    adapter = WindowsClipboardAdapter()
    events: list[int] = []
    adapter.start(events.append)
    try:
        assert adapter.is_listener_alive() is True
        assert adapter.ensure_listener_alive() is True
        assert adapter.is_listener_alive() is True
    finally:
        adapter.stop()
    assert adapter.is_listener_alive() is False


def test_gui_v022_lock_status_settings_and_peer_state_badges(tmp_path):
    """Verify simplified GUI shows screen-lock status, state machine badges, and updated Settings toggle."""
    cfg_a = AppConfig(device_name="GuiWin", data_dir=tmp_path / "ga", listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("GuiWin"))
    ctrl.start_in_background_thread()
    gui = UniversalClipboardGUI(ctrl, initial_theme="light", enable_tray=False)
    try:
        gui.refresh()
        dash = gui.window.dashboard_view
        assert "Setup Ready" in dash.sync_pill._lbl_text.text()  # noqa: SLF001

        # Screen lock reflection in GUI banner
        ctrl.power_monitor.handle_session_event_code(_WTS_SESSION_LOCK)
        assert _wait_tk(gui, lambda: "Locked" in dash.sync_pill._lbl_text.text())  # noqa: SLF001

        # Unlock restores active UI indicator
        ctrl.power_monitor.handle_session_event_code(_WTS_SESSION_UNLOCK)
        assert _wait_tk(gui, lambda: "Setup Ready" in dash.sync_pill._lbl_text.text())  # noqa: SLF001

        # Settings view exposes pause_on_screen_lock toggle and persists cleanly
        gui.open_settings()
        sv = gui.window.settings_view
        assert sv.sw_lock.isChecked() is True
        sv.sw_lock.setChecked(False)
        gui.app.processEvents()
        assert ctrl.config.pause_on_screen_lock is False
    finally:
        gui.exit_application()
