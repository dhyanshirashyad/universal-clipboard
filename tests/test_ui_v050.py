"""Comprehensive V0.5 Design System, ViewModels, Accessibility, Geometry, and PySide6 UI Tests."""

from __future__ import annotations

import logging
import subprocess
import sys
import time

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QPushButton

from uclip.app.cli import build_parser
from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.clipboard import (
    ClipboardFormatKind,
    ClipboardRepresentation,
    VirtualClipboardAdapter,
)
from uclip.config import AppConfig
from uclip.crypto import PairingChallenge
from uclip.files import TransferProgress
from uclip.network import PeerConnectionState, PeerConnectionStatus, PeerSessionInfo
from uclip.storage import PairedPeer, SettingsStore
from uclip.sync import ClipboardEvent, EventOutcome, InboxItem
from uclip.ui.components import ActionButton, EmptyStatePanel, ErrorBanner, SidebarNavButton, ToggleSwitch
from uclip.ui.icons import available_icon_names, render_svg_pixmap
from uclip.ui.tokens import DARK_COLORS, LIGHT_COLORS, DesignSystem, ThemeMode
from uclip.ui.viewmodels import (
    PRIVACY_HEURISTIC_NOTE,
    build_activity_vms,
    build_dashboard_vm,
    build_device_vms,
    build_settings_vm,
    build_transfer_vms,
    format_bytes,
    format_eta,
    format_speed,
)


def _hex_to_rgb(h: str) -> tuple[float, float, float]:
    h = h.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))  # type: ignore[return-value]


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(_hex_to_rgb(fg_hex))
    l2 = _relative_luminance(_hex_to_rgb(bg_hex))
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def test_design_system_wcag_contrast_and_vector_icons():
    """Verify WCAG AA contrast ratios across light/dark surfaces and multi-DPR SVG icon rendering."""
    for pal in (LIGHT_COLORS, DARK_COLORS):
        assert _contrast_ratio(pal.text_primary, pal.canvas_bg) >= 7.0
        assert _contrast_ratio(pal.text_primary, pal.card_bg) >= 7.0
        assert _contrast_ratio(pal.text_secondary, pal.card_bg) >= 4.5
        assert _contrast_ratio(pal.text_muted, pal.card_bg) >= 4.5
        assert _contrast_ratio(pal.accent_fg, pal.accent) >= 4.5
        assert _contrast_ratio(pal.success, pal.success_bg) >= 4.5
        assert _contrast_ratio(pal.danger, pal.danger_bg) >= 4.5

    ds_light = DesignSystem(ThemeMode.LIGHT)
    ds_dark = DesignSystem(ThemeMode.DARK)
    assert ds_light.effective_dark is False
    assert ds_dark.effective_dark is True
    assert LIGHT_COLORS.canvas_bg in ds_light.compile_stylesheet()
    assert DARK_COLORS.canvas_bg in ds_dark.compile_stylesheet()

    # Ensure every single SVG icon renders crisply at 1x and 2x DPI without null pixmaps
    from uclip.app.gui import _ensure_qt_application

    _ensure_qt_application()
    for name in available_icon_names():
        p1 = render_svg_pixmap(name, color=LIGHT_COLORS.text_primary, size=18, dpr=1.0)
        p2 = render_svg_pixmap(name, color=DARK_COLORS.text_primary, size=18, dpr=2.0)
        assert not p1.isNull() and p1.width() == 18
        assert not p2.isNull() and p2.width() == 36


def test_system_theme_cli_and_settings_store_persistence(tmp_path):
    """Verify light/dark/system theme preference persists and parses cleanly."""
    parsed = build_parser().parse_args(["gui", "--theme", "system"])
    assert parsed.theme == "system"

    store = SettingsStore(tmp_path)
    store.save({"theme": "system", "sync_enabled": True})
    assert store.load()["theme"] == "system"

    cfg = AppConfig(device_name="ThemePC", data_dir=tmp_path, clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("ThemePC"))
    assert ctrl.saved_theme == "system"
    ctrl.set_theme_preference("dark")
    assert ctrl.saved_theme == "dark"
    ctrl.set_theme_preference("system")
    assert ctrl.saved_theme == "system"


def test_viewmodels_formatting_and_state_projection(tmp_path):
    """Verify pure ViewModels format human-readable state accurately across edge states."""
    assert format_bytes(512) == "512 B"
    assert format_bytes(1536) == "1.5 KB"
    assert format_bytes(3 * 1024 * 1024) == "3.0 MB"
    assert format_speed(2 * 1024 * 1024) == "2.0 MB/s"
    assert format_eta(75.0) == "1m 15s left"

    cfg = AppConfig(device_name="VmNode", data_dir=tmp_path, clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("VmNode"))
    snap = ctrl.snapshot()
    dash = build_dashboard_vm(snap)
    assert dash.sync_state_label == "Setup Ready"
    assert "TLS 1.3" in dash.security_pill_label
    assert dash.alert_tone is None

    # Inject peer, inbox items, and file transfer directly into snapshot copy via dataclass replace-like pattern
    peer = PairedPeer(
        device_id="peer1234567890abcdef",
        device_name="WorkLaptop",
        ed25519_public_b64="pub",
        cert_fingerprint_sha256="abcdef0123456789" * 4,
        pair_root_secret_b64="sec",
        paired_at_iso="2026-12-10T00:00:00Z",
        is_simulated=False,
        platform_family="windows",
        last_host="192.168.1.25",
        last_port=50771,
    )
    snap.paired_peers.append(peer)
    snap.peer_states[peer.device_id] = PeerConnectionStatus(
        device_id=peer.device_id,
        state=PeerConnectionState.AUTH_FAILED,
        last_error="TLS fingerprint mismatch",
    )
    dash_err = build_dashboard_vm(snap)
    assert dash_err.sync_state_tone == "danger"
    assert dash_err.alert_tone == "danger"
    devs = build_device_vms(snap)
    assert len(devs) == 1
    assert devs[0].state_label == "Security Rejected"
    assert devs[0].last_error == "TLS fingerprint mismatch"

    # Settings VM includes honest privacy heuristic notice
    svm = build_settings_vm(snap, "system")
    assert svm.saved_theme == "system"
    assert svm.privacy_limitation_note == PRIVACY_HEURISTIC_NOTE

    # Transfer VM ratios and action flags
    tr = TransferProgress(
        transfer_id="tx1",
        peer_device_id=peer.device_id,
        peer_device_name="WorkLaptop",
        direction="incoming",
        state="awaiting_approval",
        label="project-docs (3 files)",
        file_count=3,
        dir_count=1,
        total_bytes=4096,
        bytes_transferred=1024,
    )
    snap.file_transfers.append(tr)
    tvms = build_transfer_vms(snap)
    assert len(tvms) == 1
    assert tvms[0].progress_percent == 25
    assert tvms[0].can_accept is True
    assert tvms[0].can_reject is True
    assert tvms[0].can_cancel is True

    # Activity VM filters safely & preserves chips
    ev = ClipboardEvent.create_bundle(
        origin_device_id=peer.device_id,
        origin_device_name="WorkLaptop",
        lamport_clock=4,
        origin_seq=2,
        representations=(
            ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"<script>alert(1)</script>"),
            ClipboardRepresentation(ClipboardFormatKind.HTML.value, b"<b>Hello</b>"),
        ),
        ttl_seconds=120,
    )
    snap.inbox.append(InboxItem(event=ev, outcome="held_in_inbox", reason="manual_inbox_mode", received_monotonic=time.monotonic()))
    avms_all = build_activity_vms(snap, filter_mode="all")
    avms_pend = build_activity_vms(snap, filter_mode="pending")
    avms_app = build_activity_vms(snap, filter_mode="applied")
    assert len(avms_all) == 1 and len(avms_pend) == 1 and len(avms_app) == 0
    assert avms_all[0].format_chips == ("Text", "HTML")


def test_mainwindow_navigation_resize_accessibility_and_dialogs(tmp_path):
    """Exercise all 5 views, responsive minimum resize, keyboard focus, empty states, and modals."""
    cfg = AppConfig(device_name="UiSpecPC", data_dir=tmp_path, clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("UiSpecPC"), log_level=logging.INFO)
    ctrl.start_in_background_thread()
    gui = UniversalClipboardGUI(ctrl, initial_theme="light", enable_tray=False)
    win = gui.window
    try:
        # 1. Verify sidebar & minimum responsive resize cleanly without clipping
        win.resize(780, 540)
        gui.app.processEvents()
        assert win.sidebar.width() == 218
        assert win.stack.width() >= 540

        for view_key in ("overview", "devices", "activity", "transfers", "settings"):
            gui.navigate_to(view_key)
            current = win.stack.currentWidget()
            assert current is win._views_by_key[view_key]  # noqa: SLF001
            assert current.width() > 400 and current.height() > 300

        # 2. Verify empty states exist on clean installation
        assert len(win.devices_view.findChildren(EmptyStatePanel)) == 1
        assert len(win.activity_view.findChildren(EmptyStatePanel)) == 1
        assert len(win.transfers_view.findChildren(EmptyStatePanel)) == 1

        # 3. Verify accessibility & keyboard focus on primary interactive controls
        for nav_btn in win.nav_buttons.values():
            assert nav_btn.accessibleName()
            assert nav_btn.focusPolicy() == Qt.FocusPolicy.StrongFocus
        for sw in win.settings_view._switches:  # noqa: SLF001
            assert sw.accessibleName()
            assert sw.focusPolicy() == Qt.FocusPolicy.StrongFocus
        for btn in win.findChildren(ActionButton):
            assert btn.focusPolicy() == Qt.FocusPolicy.StrongFocus

        # 4. Theme switching updates both views and open dialogs (light -> dark -> system)
        gui.set_theme("dark")
        assert win.ds.effective_dark is True
        dev = gui.open_developer_mode()
        net = gui.open_network_help()
        gui.app.processEvents()
        assert dev.isVisible() and net.isVisible()
        gui.set_theme("light")
        assert win.ds.effective_dark is False
        assert dev.palette().window().color().lightness() > 200 or LIGHT_COLORS.canvas_bg in dev.styleSheet()
        dev.close()
        net.close()

        # 5. GuidedPairingDialog manual fallback validation displays recoverable ErrorBanner
        pdlg = gui.open_add_device()
        pdlg._show_step_discover()  # noqa: SLF001
        pdlg._toggle_manual_box()  # noqa: SLF001
        pdlg.edit_host.setText("")
        pdlg.edit_port.setText("99999")
        pdlg._go_pin_step()  # noqa: SLF001
        gui.app.processEvents()
        assert pdlg.discover_err.isVisible()
        pdlg.close()
    finally:
        gui.exit_application()
        ctrl.stop_background_thread()


def test_high_dpi_scale_factor_subprocess():
    """Verify launching UniversalClipboardWindow under QT_SCALE_FACTOR=1.5 succeeds with scaled geometry."""
    script = (
        "from uclip.app.gui import _ensure_qt_application; "
        "from uclip.config import AppConfig; "
        "from uclip.clipboard import VirtualClipboardAdapter; "
        "from uclip.app.controller import ApplicationController; "
        "from uclip.app.gui import UniversalClipboardGUI; "
        "import tempfile; from pathlib import Path; "
        "td = tempfile.TemporaryDirectory(); "
        "cfg = AppConfig(device_name='HiDpiTest', data_dir=Path(td.name), clipboard_backend='virtual', enable_mdns=False); "
        "ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter('HiDpiTest')); "
        "ctrl.start_in_background_thread(); "
        "gui = UniversalClipboardGUI(ctrl, initial_theme='dark', enable_tray=False); "
        "gui.app.processEvents(); "
        "dpr = gui.window.devicePixelRatioF(); "
        "assert dpr >= 1.4, f'Expected >=1.4 dpr got {dpr}'; "
        "gui.exit_application(); ctrl.stop_background_thread(); td.cleanup()"
    )
    import os

    env = dict(os.environ)
    env["QT_SCALE_FACTOR"] = "1.5"
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
