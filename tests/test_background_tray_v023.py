"""Comprehensive V0.2.3 tests for background operation, system tray, startup, and notifications."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import logging
from pathlib import Path
import sys
import time
import uuid

import pytest

from uclip.app.cli import build_parser
from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.app.power_monitor import _WTS_SESSION_LOCK
from uclip.app.single_instance import SingleInstanceGuard
from uclip.app.startup import WindowsStartupManager, build_startup_command
from uclip.app.tray_icon import (
    WindowsSystemTray,
    build_tray_status_model,
    render_tray_icon_png,
)
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig


def _wait_tk(gui: UniversalClipboardGUI, predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        gui.app.processEvents()
        gui.refresh()
        if predicate():
            return True
        time.sleep(0.02)
    return False


def test_windows_startup_manager_and_preference_persistence(tmp_path):
    """Verify opt-in HKCU startup registry persistence using an isolated test subkey."""
    if sys.platform != "win32":
        pytest.skip("Windows-only registry test")
    import winreg

    test_subkey = rf"Software\UniversalClipboard\TestRun_{uuid.uuid4().hex[:12]}"
    mgr = WindowsStartupManager(subkey=test_subkey, value_name="UniversalClipboardTest")

    frozen_cmd = build_startup_command(
        is_frozen=True,
        executable=Path(r"C:\Apps\UniversalClipboard\UniversalClipboard.exe"),
    )
    assert frozen_cmd == r'"C:\Apps\UniversalClipboard\UniversalClipboard.exe" gui --background'

    # Default startup is OFF without explicit consent
    assert mgr.is_enabled() is False

    try:
        cfg = AppConfig(
            device_name="BootTest",
            data_dir=tmp_path / "boot",
            listen_host="127.0.0.1",
            clipboard_backend="virtual",
            enable_mdns=False,
        )
        ctrl1 = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("Boot1"), startup_manager=mgr)
        assert ctrl1.config.start_on_boot is False
        assert mgr.is_enabled() is False

        # Enable via Settings/Controller -> updates registry & settings.json
        ctrl1.set_sync_flags(start_on_boot=True, hide_to_tray_on_close=True, notifications_enabled=False)
        assert mgr.is_enabled() is True
        reg_cmd = mgr.get_registered_command()
        assert reg_cmd is not None and "-m uclip gui --background" in reg_cmd

        # Persist across controller restart
        ctrl2 = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("Boot2"), startup_manager=mgr)
        assert ctrl2.config.start_on_boot is True
        assert ctrl2.config.hide_to_tray_on_close is True
        assert ctrl2.config.notifications_enabled is False

        # Disable cleanly removes registry value
        ctrl2.set_sync_flags(start_on_boot=False)
        assert mgr.is_enabled() is False
    finally:
        # Remove isolated HKCU test subkey completely
        mgr.disable()
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, test_subkey)
        except OSError:
            pass


def test_tray_icon_rendering_and_status_model(tmp_path):
    """Verify multi-state HICON creation and deterministic TrayStatusModel state mapping."""
    icons = {state: render_tray_icon_png(32, state) for state in ("connected", "ready", "paused", "error")}
    assert all(data.startswith(b"\x89PNG\r\n\x1a\n") for data in icons.values())
    assert len(set(icons.values())) == 4  # All 4 visual states render distinct badges

    if sys.platform == "win32":
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.CreateIconFromResourceEx.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        u32.CreateIconFromResourceEx.restype = wintypes.HICON
        u32.DestroyIcon.argtypes = [wintypes.HICON]
        for state, png in icons.items():
            buf = ctypes.create_string_buffer(png)
            hicon = u32.CreateIconFromResourceEx(buf, len(png), True, 0x00030000, 32, 32, 0)
            assert hicon, f"Failed creating HICON for {state}"
            assert u32.DestroyIcon(hicon)

    cfg = AppConfig(device_name="TrayModelHost", data_dir=tmp_path / "tm", listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("TM"))
    model_ready = build_tray_status_model(ctrl.snapshot())
    assert model_ready.visual_state == "ready"
    assert model_ready.toggle_label == "Pause Synchronization"
    assert model_ready.devices_header == "Connected Devices (0/0)"

    ctrl.set_sync_flags(sync_enabled=False)
    model_paused = build_tray_status_model(ctrl.snapshot())
    assert model_paused.visual_state == "paused"
    assert model_paused.toggle_label == "Resume Synchronization"

    ctrl.set_sync_flags(sync_enabled=True)
    ctrl.power_monitor.handle_session_event_code(_WTS_SESSION_LOCK)
    model_locked = build_tray_status_model(ctrl.snapshot())
    assert model_locked.visual_state == "paused"
    assert "Locked" in model_locked.status_label


def test_background_sync_hide_to_tray_single_instance_restore_and_clean_exit(tmp_path):
    """Verify hiding to tray preserves TLS session + sync, duplicate launch unhides cleanly, and exit tears down."""
    if sys.platform != "win32":
        pytest.skip("Windows-only tray test")

    subkey = rf"Software\UniversalClipboard\TestTray_{uuid.uuid4().hex[:12]}"
    mgr = WindowsStartupManager(subkey=subkey)
    prof_a = tmp_path / "tray_a"
    cfg_a = AppConfig(
        device_name="TrayNodeA",
        data_dir=prof_a,
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        reconnect_initial_delay_seconds=0.1,
        reconnect_max_delay_seconds=0.3,
    )
    cfg_b = AppConfig(
        device_name="TrayNodeB",
        data_dir=tmp_path / "tray_b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    guard_a = SingleInstanceGuard(prof_a)
    assert guard_a.try_acquire() is True

    ctrl_a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("A"), startup_manager=mgr, log_level=logging.INFO)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B"), startup_manager=mgr, log_level=logging.INFO)
    port_a = ctrl_a.start_in_background_thread()
    ctrl_b.start_in_background_thread()

    notifications: list[tuple[str, str, str]] = []
    gui_a = UniversalClipboardGUI(
        ctrl_a,
        initial_theme="light",
        single_instance_guard=guard_a,
        enable_tray=True,
    )
    try:
        # Capture notifications cleanly while still exercising real Win32 tray
        gui_a.window._init_tray()  # noqa: SLF001
        assert gui_a._tray is not None and gui_a._tray.hwnd != 0

        def record_and_forward(title: str, msg: str, level: str) -> None:
            notifications.append((title, msg, level))
            gui_a.window._on_controller_notification(title, msg, level)  # noqa: SLF001

        ctrl_a.set_notification_callback(record_and_forward)
        gui_a.window._register_native_hwnd()  # noqa: SLF001

        # Pair B -> A and verify pairing notification WITHOUT leaking clipboard text
        ch = ctrl_a.start_pairing()
        ctrl_b.pair_with_sync("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        assert _wait_tk(gui_a, lambda: len(ctrl_a.snapshot().active_sessions) == 1)
        initial_sid = ctrl_a.snapshot().active_sessions[0].session_id
        assert any(t == "Device Paired" and "TrayNodeB" in m for t, m, _ in notifications)

        # Simulate clicking Window [X] -> hides cleanly to system tray without closing controller
        gui_a._on_window_close_requested()
        gui_a.app.processEvents()
        assert gui_a.window.isVisible() is False
        assert len(ctrl_a.snapshot().active_sessions) == 1
        assert ctrl_a.snapshot().active_sessions[0].session_id == initial_sid

        # Sync continues bidirectionally while main window is hidden in tray!
        secret_canary = "CANARY_NO_TOAST_SECRET_123"
        ctrl_b.send_synthetic_text(secret_canary)
        assert _wait_tk(gui_a, lambda: ctrl_a.clipboard.read_text().text == secret_canary)
        ctrl_a.send_synthetic_text("reply-from-tray-background-✓")
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            if ctrl_b.clipboard.read_text().text == "reply-from-tray-background-✓":
                break
            time.sleep(0.02)
        assert ctrl_b.clipboard.read_text().text == "reply-from-tray-background-✓"
        assert ctrl_a.snapshot().active_sessions[0].session_id == initial_sid  # Never restarted!

        # Verify NO notification contains routine clipboard content
        assert all(secret_canary not in m and secret_canary not in t for t, m, _ in notifications)

        # Simulate second instance launch -> signals tray HWND -> main window unhides cleanly!
        guard_dup = SingleInstanceGuard(prof_a)
        assert guard_dup.try_acquire() is False
        assert guard_dup.activate_existing_window() is True
        assert _wait_tk(gui_a, lambda: gui_a.window.isVisible() is True)
        assert ctrl_a.snapshot().active_sessions[0].session_id == initial_sid

        # Verify CLI parser exposes `--background` cleanly
        parsed = build_parser().parse_args(["gui", "--background"])
        assert parsed.background is True

        # Settings view exposes all three V0.2.3 toggles cleanly
        gui_a.open_settings()
        sv = gui_a.window.settings_view
        assert sv.sw_tray.isChecked() is True
        assert sv.sw_boot.isChecked() is False
        assert sv.sw_notif.isChecked() is True
        sv.sw_tray.setChecked(False)
        gui_a.app.processEvents()
        assert ctrl_a.config.hide_to_tray_on_close is False
    finally:
        import gc
        gui_a.exit_application()
        guard_a.release()
        ctrl_b.stop_background_thread()
        mgr.disable()
        gc.collect()
