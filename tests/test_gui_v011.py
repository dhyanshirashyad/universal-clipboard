"""Tests for Universal Clipboard v0.1.1 simplified GUI, dialogs, developer mode, and two-instance sync."""

from __future__ import annotations

import logging
import time

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig


def _wait_tk(gui: UniversalClipboardGUI, predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        gui.root.update()
        gui.refresh()
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_simplified_gui_two_instances_pairing_inbox_settings_and_dev(tmp_path):
    cfg_a = AppConfig(
        device_name="DesktopA",
        data_dir=tmp_path / "a",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        auto_apply_remote=False,  # Exercise Clipboard Inbox manual approval flow on A
    )
    cfg_b = AppConfig(
        device_name="LaptopB",
        data_dir=tmp_path / "b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    ctrl_a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("A"), log_level=logging.INFO)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B"), log_level=logging.INFO)
    port_a = ctrl_a.start_in_background_thread()
    ctrl_b.start_in_background_thread()

    gui_a = UniversalClipboardGUI(ctrl_a, initial_theme="light")
    try:
        gui_a.refresh()
        gui_a.root.update_idletasks()

        # Verify offline security indicator never overclaims encryption active before peer connects.
        assert "Encryption Ready" in gui_a.lbl_security.cget("text")
        assert "Sync Active" in gui_a.lbl_sync_status.cget("text")

        # Pause/Resume button toggles sync accurately.
        gui_a._toggle_pause_resume()
        assert ctrl_a.config.sync_enabled is False
        assert "Paused" in gui_a.lbl_sync_status.cget("text")
        gui_a._toggle_pause_resume()
        assert ctrl_a.config.sync_enabled is True

        # Guided pairing dialog + two-instance encrypted connection.
        ch = ctrl_a.start_pairing()
        peer, sas = ctrl_b.pair_with_sync("127.0.0.1", port_a, ch.pin)
        assert len(sas) == 6
        assert peer.is_simulated is True

        assert _wait_tk(gui_a, lambda: len(ctrl_a.snapshot().active_sessions) == 1)
        assert "End-to-End Encrypted" in gui_a.lbl_security.cget("text")
        assert "1 of 1 paired device(s) connected" in gui_a.lbl_sync_subtitle.cget("text")

        # B sends synthetic text -> A holds it in Clipboard Inbox (auto_apply_remote=False).
        ctrl_b.send_synthetic_text("synthetic-inbox-item-café ✓")
        assert _wait_tk(gui_a, lambda: len(ctrl_a.sync_engine.list_inbox()) == 1)
        inbox_item = ctrl_a.sync_engine.list_inbox()[0]
        assert "1 pending" in gui_a.lbl_inbox_caption.cget("text")

        # Manual Apply on A updates A's clipboard without re-broadcasting.
        gui_a._apply_inbox(inbox_item.event.event_id)
        assert ctrl_a.clipboard.read_text().text == "synthetic-inbox-item-café ✓"
        assert ctrl_a.sync_engine.stats.local_events_emitted == 0

        # A sends synthetic text -> B auto-applies it.
        ctrl_a.send_synthetic_text("synthetic-reply-from-A 🎯")
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if ctrl_b.clipboard.read_text().text == "synthetic-reply-from-A 🎯":
                break
            time.sleep(0.02)
        assert ctrl_b.clipboard.read_text().text == "synthetic-reply-from-A 🎯"

        # Settings dialog opens, updates privacy flag & toggles Dark Theme cleanly.
        settings_dlg = gui_a.open_settings()
        settings_dlg.var_priv.set(False)
        settings_dlg._save_flags()
        assert ctrl_a.config.respect_os_privacy_formats is False
        assert ctrl_a.config.sensitive_pattern_filter is False
        settings_dlg.var_priv.set(True)
        settings_dlg._save_flags()
        assert ctrl_a.config.respect_os_privacy_formats is True
        settings_dlg._close()

        gui_a.toggle_theme()
        assert gui_a.palette.name == "dark"
        gui_a.root.update_idletasks()

        # Developer Mode window opens and displays telemetry, connections, simulator, and logs.
        dev_win = gui_a.open_developer_mode()
        dev_win.refresh()
        dev_win.win.update_idletasks()
        assert ctrl_a.identity.device_id in dev_win.lbl_identity_mono.cget("text")
        assert "Lamport Clock" in dev_win.lbl_sync_mono.cget("text")
        assert dev_win.list_conns.size() == 1
        assert "SIMULATED" in dev_win.list_conns.get(0)

        # GuidedPairingDialog step navigation smoke check (choose -> discover -> responder PIN).
        pair_dlg = gui_a.open_add_device()
        pair_dlg._show_step_discover()
        pair_dlg.win.update_idletasks()
        pair_dlg._show_step_responder_pin()
        pair_dlg.win.update_idletasks()
        ctrl_a.cancel_pairing()
        pair_dlg._close()

        # Revoking peer from trust store disconnects & updates main UI.
        b_id = ctrl_b.identity.device_id
        assert ctrl_a.revoke_peer_sync(b_id)
        assert _wait_tk(gui_a, lambda: len(ctrl_a.snapshot().paired_peers) == 0)
        assert "Encryption Ready" in gui_a.lbl_security.cget("text")
    finally:
        import gc
        gui_a._on_close()
        ctrl_b.stop_background_thread()
        gc.collect()
