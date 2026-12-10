"""V0.2 regression tests: Lamport staleness fix, LAN IP ranking, settings persistence, and UI diagnostics."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import tkinter as tk

import pytest

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.config import DEFAULT_LISTEN_PORT, AppConfig
from uclip.discovery.network_info import (
    LocalNetworkInterface,
    choose_best_peer_ipv4,
    inspect_local_network,
    is_virtual_or_vpn_adapter,
)
from uclip.logging_setup import configure_logging
from uclip.storage import SettingsStore
from uclip.sync import ClipboardEvent, EventOutcome, SyncEngine
from uclip.clipboard import VirtualClipboardAdapter


def test_pre_pairing_local_copies_do_not_make_first_remote_sync_stale(tmp_path):
    """Regression test: local copies on A before pairing must NOT cause B's first copy to look stale."""
    cfg_a = AppConfig(device_name="A", data_dir=tmp_path / "A", clipboard_backend="virtual", enable_mdns=False)
    logger_a, _ = configure_logging(f"test.staleA.{time.time_ns()}", logging.DEBUG)
    cb_a = VirtualClipboardAdapter("A")
    # Ensure A's device_id sorts AFTER B's device_id (historically triggered tiebreak staleness even at L=1).
    eng_a = SyncEngine(device_id="f" * 64, device_name="A", config=cfg_a, clipboard=cb_a, logger=logger_a)
    cb_a.start(eng_a.handle_local_change)

    for i in range(6):
        cb_a.set_local_text(f"pre-pairing-local-{i}")
    assert eng_a.lamport_clock == 6

    # Backdate local copy timestamp outside the 3s conflict window (simulates pairing seconds later).
    with eng_a._lock:
        eng_a._last_local_copy_monotonic -= 10.0

    # Peer B starts fresh with L=1 and smaller device_id ("0"*64).
    remote_from_b = ClipboardEvent.create_text(
        origin_device_id="0" * 64,
        origin_device_name="B",
        lamport_clock=1,
        origin_seq=1,
        text="first-copy-from-fresh-pc-b",
        ttl_seconds=120,
    )
    receipt = eng_a.handle_remote_event(remote_from_b)
    assert receipt.outcome == EventOutcome.APPLIED_TO_OS
    assert receipt.applied_to_os is True
    assert cb_a.read_text().text == "first-copy-from-fresh-pc-b"

    # Out-of-order delayed older event from B within SAME active session still gets held safely as stale.
    # Reset last applied to L=5 from B first, then deliver L=2 from B in same session.
    newer_from_b = ClipboardEvent.create_text(
        origin_device_id="0" * 64,
        origin_device_name="B",
        lamport_clock=5,
        origin_seq=5,
        text="newer-from-b",
        ttl_seconds=120,
    )
    assert eng_a.handle_remote_event(newer_from_b).outcome == EventOutcome.APPLIED_TO_OS
    delayed_from_b = ClipboardEvent.create_text(
        origin_device_id="0" * 64,
        origin_device_name="B",
        lamport_clock=2,
        origin_seq=2,
        text="delayed-older-b",
        ttl_seconds=120,
    )
    r_stale = eng_a.handle_remote_event(delayed_from_b)
    assert r_stale.outcome == EventOutcome.HELD_IN_INBOX
    assert r_stale.reason == "stale_relative_to_newer_clipboard"

    # When B restarts cleanly (sync_ready carries B's reset clock 0 < 5), subsequent L=1 copy from B succeeds!
    eng_a.on_peer_session_ready("0" * 64, 0)
    post_restart = ClipboardEvent.create_text(
        origin_device_id="0" * 64,
        origin_device_name="B",
        lamport_clock=1,
        origin_seq=1,
        text="post-restart-from-b",
        ttl_seconds=120,
    )
    r_restart = eng_a.handle_remote_event(post_restart)
    assert r_restart.outcome == EventOutcome.APPLIED_TO_OS
    assert cb_a.read_text().text == "post-restart-from-b"


@pytest.mark.asyncio
async def test_e2e_pairing_after_local_copies_and_peer_restart(tmp_path):
    """Verify full TLS 1.3 pairing aligns Lamport clocks and survives peer restart cleanly."""
    dir_a = tmp_path / "PC_A"
    dir_b = tmp_path / "PC_B"

    cfg_a = AppConfig(
        device_name="PC_A",
        data_dir=dir_a,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0.2,
    )
    cfg_b = AppConfig(
        device_name="PC_B",
        data_dir=dir_b,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0.2,
    )

    a = ApplicationController(cfg_a)
    b = ApplicationController(cfg_b)
    port_a = await a.start_async()
    await b.start_async()

    try:
        # User copied multiple times on A before ever opening pairing!
        for i in range(4):
            a.send_synthetic_text(f"before-pair-{i}")
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.25)  # beyond local_copy_guard_seconds (0.2s)
        assert a.sync_engine.lamport_clock == 4

        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin)

        # Wait briefly for encrypted sync_ready to propagate clock floor A -> B.
        for _ in range(30):
            if b.sync_engine.lamport_clock >= 4 and a.transport.is_connected(b.identity.device_id):
                break
            await asyncio.sleep(0.05)

        assert b.sync_engine.lamport_clock >= 4

        # First copy ever on B MUST apply immediately on A (not held as stale!).
        b.send_synthetic_text("first-copy-after-pairing")
        for _ in range(40):
            if a.clipboard.read_text().text == "first-copy-after-pairing":
                break
            await asyncio.sleep(0.05)
        assert a.clipboard.read_text().text == "first-copy-after-pairing"
        assert a.sync_engine.stats.remote_held_in_inbox == 0
    finally:
        await b.stop_async()
        await a.stop_async()

    # Restart PC_B fresh against its persisted DPAPI identity/peers (RAM Lamport resets to 0).
    cfg_b2 = AppConfig(
        device_name="PC_B",
        data_dir=dir_b,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    cfg_a2 = AppConfig(
        device_name="PC_A",
        data_dir=dir_a,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    a2 = ApplicationController(cfg_a2)
    b2 = ApplicationController(cfg_b2)
    port_a2 = await a2.start_async()
    await b2.start_async()
    try:
        await b2.transport.connect_sync_peer("127.0.0.1", port_a2, expected_device_id=a2.identity.device_id)
        b2.send_synthetic_text("after-full-app-restart")
        for _ in range(40):
            if a2.clipboard.read_text().text == "after-full-app-restart":
                break
            await asyncio.sleep(0.05)
        assert a2.clipboard.read_text().text == "after-full-app-restart"
        assert a2.sync_engine.stats.remote_held_in_inbox == 0
    finally:
        await b2.stop_async()
        await a2.stop_async()


def test_lan_ipv4_ranking_and_firewall_diagnostics():
    """Verify APIPA/virtual/VPN filters pick the physical LAN subnet IPv4 cleanly."""
    assert is_virtual_or_vpn_adapter("vEthernet (WSL (Hyper-V firewall))")
    assert is_virtual_or_vpn_adapter("Tailscale Tunnel")
    assert not is_virtual_or_vpn_adapter("Realtek 8922AE WiFi 7 PCI-E NIC")

    local_ifaces = [
        LocalNetworkInterface("Realtek Wi-Fi", "192.168.4.177", 22, False, True, True),
        LocalNetworkInterface("vEthernet (WSL)", "172.24.80.1", 20, True, False, True),
        LocalNetworkInterface("Tailscale", "100.88.1.4", 10, True, False, False),
    ]
    chosen = choose_best_peer_ipv4(
        ["169.254.99.10", "172.24.80.15", "100.88.1.9", "192.168.4.205"],
        local_interfaces=local_ifaces,
    )
    assert chosen == "192.168.4.205"

    diag = inspect_local_network(listen_port=DEFAULT_LISTEN_PORT, mdns_active=True)
    assert diag.listen_port == DEFAULT_LISTEN_PORT
    for ip_str in diag.lan_ipv4s:
        assert not ip_str.startswith("169.254.")
        assert not ip_str.startswith("127.")


def test_settings_persistence_contains_no_secrets_and_network_help_dialog(tmp_path):
    """Verify settings.json persists toggles/theme safely without storing keys or secrets."""
    data_dir = tmp_path / "NodePersist"
    cfg1 = AppConfig(
        device_name="NodePersist",
        data_dir=data_dir,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    ctrl1 = ApplicationController(cfg1)
    ctrl1.set_sync_flags(sync_enabled=False, auto_apply_remote=False, sensitive_pattern_filter=True)
    ctrl1.set_theme_preference("dark")

    raw_json = (data_dir / "settings.json").read_text(encoding="utf-8")
    parsed = json.loads(raw_json)
    assert parsed["sync_enabled"] is False
    assert parsed["auto_apply_remote"] is False
    assert parsed["theme"] == "dark"
    assert "private_key" not in raw_json.lower()
    assert "pair_root_secret" not in raw_json.lower()

    # Recreating controller restores persisted flags & theme automatically.
    cfg2 = AppConfig(
        device_name="NodePersist",
        data_dir=data_dir,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    ctrl2 = ApplicationController(cfg2)
    assert ctrl2.config.sync_enabled is False
    assert ctrl2.config.auto_apply_remote is False
    assert ctrl2.saved_theme == "dark"

    # Smoke check NetworkHelpDialog inside UniversalClipboardGUI.
    gui = UniversalClipboardGUI(ctrl2, initial_theme=ctrl2.saved_theme)
    try:
        ctrl2.start_in_background_thread()
        gui.refresh()
        dlg = gui.open_network_help()
        gui.root.update()
        assert dlg.win.winfo_exists()
        dlg.win.destroy()
        gui.root.update()
    finally:
        ctrl2.stop_background_thread()
        try:
            gui.root.destroy()
        except tk.TclError:
            pass
