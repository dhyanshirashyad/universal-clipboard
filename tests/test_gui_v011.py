"""Tests for Universal Clipboard redesigned desktop GUI, modals, developer console, and two-instance sync."""

from __future__ import annotations

import logging
import time

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.ui.components import ActionButton


def _wait_qt(gui: UniversalClipboardGUI, predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        gui.app.processEvents()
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

    gui_a = UniversalClipboardGUI(ctrl_a, initial_theme="light", enable_tray=False)
    try:
        gui_a.refresh()
        dash = gui_a.window.dashboard_view

        # Verify offline status & security pills never overclaim active session before pairing.
        assert "TLS 1.3" in dash.security_pill._lbl_text.text()  # noqa: SLF001
        assert "Setup Ready" in dash.sync_pill._lbl_text.text()  # noqa: SLF001

        # Pause/Resume button toggles sync accurately.
        dash.btn_toggle_sync.click()
        gui_a.app.processEvents()
        assert ctrl_a.config.sync_enabled is False
        assert "Paused" in dash.sync_pill._lbl_text.text()  # noqa: SLF001
        dash.btn_toggle_sync.click()
        gui_a.app.processEvents()
        assert ctrl_a.config.sync_enabled is True

        # Guided pairing + two-instance encrypted connection.
        ch = ctrl_a.start_pairing()
        peer, sas = ctrl_b.pair_with_sync("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        assert len(sas) == 6
        assert peer.is_simulated is True

        assert _wait_qt(gui_a, lambda: len(ctrl_a.snapshot().active_sessions) == 1)
        assert "TLS 1.3" in dash.security_pill._lbl_text.text()  # noqa: SLF001
        assert "Syncing with 1 device" in dash.lbl_headline.text()

        # B sends synthetic text -> A holds it in Clipboard Inbox (auto_apply_remote=False).
        ctrl_b.send_synthetic_text("synthetic-inbox-item-café ✓")
        assert _wait_qt(gui_a, lambda: len(ctrl_a.sync_engine.list_inbox()) == 1)
        inbox_item = ctrl_a.sync_engine.list_inbox()[0]
        assert _wait_qt(gui_a, lambda: "1 approval" in dash.lbl_stat_queue_val.text())

        # Navigate to Activity view and Apply item via real UI button.
        gui_a.navigate_to("activity")
        apply_btns = [
            b for b in gui_a.window.activity_view.findChildren(ActionButton)
            if b.text() == "Apply to Clipboard"
        ]
        assert len(apply_btns) == 1
        apply_btns[0].click()
        gui_a.app.processEvents()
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

        # Settings view updates privacy flags & switches to Dark Theme cleanly.
        gui_a.open_settings()
        sv = gui_a.window.settings_view
        sv.sw_os_priv.setChecked(False)
        sv.sw_pattern.setChecked(False)
        gui_a.app.processEvents()
        assert ctrl_a.config.respect_os_privacy_formats is False
        assert ctrl_a.config.sensitive_pattern_filter is False
        sv.sw_os_priv.setChecked(True)
        sv.sw_pattern.setChecked(True)
        gui_a.app.processEvents()
        assert ctrl_a.config.respect_os_privacy_formats is True

        gui_a.toggle_theme()
        assert gui_a.window.ds.colors.name == "dark"
        gui_a.app.processEvents()

        # Developer Console opens and displays telemetry, connections, simulator, and logs.
        dev_win = gui_a.open_developer_mode()
        dev_win.refresh()
        gui_a.app.processEvents()
        assert ctrl_a.identity.device_id in dev_win.lbl_identity.text()
        assert "Lamport Clock" in dev_win.lbl_sync.text()
        assert dev_win.list_conns.count() == 1
        assert "SIMULATED" in dev_win.list_conns.item(0).text()
        dev_win.close()

        # GuidedPairingDialog step navigation smoke check (choose -> discover -> responder PIN).
        pair_dlg = gui_a.open_add_device()
        pair_dlg._show_step_discover()  # noqa: SLF001
        gui_a.app.processEvents()
        pair_dlg._show_step_responder_pin()  # noqa: SLF001
        gui_a.app.processEvents()
        ctrl_a.cancel_pairing()
        pair_dlg.close()

        # Revoking peer from trust store disconnects & updates main UI.
        b_id = ctrl_b.identity.device_id
        assert ctrl_a.revoke_peer_sync(b_id)
        assert _wait_qt(gui_a, lambda: len(ctrl_a.snapshot().paired_peers) == 0)
        assert "Pair Your First Device" in dash.lbl_headline.text()
    finally:
        import gc

        gui_a.exit_application()
        ctrl_b.stop_background_thread()
        gc.collect()
