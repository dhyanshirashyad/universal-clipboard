"""Main desktop window shell with sidebar navigation, modal management, tray integration, and live state sync."""

from __future__ import annotations

from pathlib import Path
import queue
import sys
from typing import Callable

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from uclip import __version__
from uclip.app.controller import ApplicationController
from uclip.app.single_instance import SingleInstanceGuard
from uclip.app.tray_icon import WindowsSystemTray, build_tray_status_model
from uclip.ui.components import ActionButton, SidebarNavButton, StatusPill, ToastManager
from uclip.ui.dialogs import DeveloperDialog, GuidedPairingDialog, NetworkHelpDialog
from uclip.ui.icons import render_svg_icon, render_svg_pixmap
from uclip.ui.tokens import DesignSystem, ThemeMode, apply_dwm_window_theme
from uclip.ui.viewmodels import (
    build_activity_vms,
    build_blocked_peer_vms,
    build_dashboard_vm,
    build_device_vms,
    build_settings_vm,
    build_transfer_vms,
)
from uclip.ui.views import ActivityView, DashboardView, DevicesView, SettingsView, TransfersView
from uclip.ui.views._common import tone_palette


class UniversalClipboardWindow(QMainWindow):
    """Primary desktop interface housing sidebar navigation, 5 domain views, tray & lifecycle hooks."""

    _controller_ping = Signal()
    _tray_action_ping = Signal()

    def __init__(
        self,
        controller: ApplicationController,
        *,
        initial_theme: str = "system",
        single_instance_guard: SingleInstanceGuard | None = None,
        start_hidden: bool = False,
        enable_tray: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.controller = controller
        self._single_instance_guard = single_instance_guard
        self._start_hidden = start_hidden
        self._enable_tray = enable_tray
        self._explicit_exit = False
        self._is_closing = False
        self._hidden_notice_shown = False

        mode = ThemeMode(initial_theme) if initial_theme in ("light", "dark", "system") else ThemeMode.SYSTEM
        self.ds = DesignSystem(mode=mode)

        self._ui_actions: queue.SimpleQueue[Callable[[], None]] = queue.SimpleQueue()
        self._tray: WindowsSystemTray | None = None
        self._dev_dialog: DeveloperDialog | None = None
        self._active_pairing_dialog: GuidedPairingDialog | None = None
        self._active_net_dialog: NetworkHelpDialog | None = None
        self._last_tray_sig: object = None
        self._nav_fade: QPropertyAnimation | None = None

        self.setWindowTitle(f"Universal Clipboard v{__version__}")
        self.setWindowIcon(render_svg_icon("brand_mark", size=32))
        self.setMinimumSize(780, 540)
        self.resize(1060, 700)

        self._build_shell()
        self._setup_shortcuts()
        self._init_tray()
        self._register_native_hwnd()

        self._controller_ping.connect(self.refresh, Qt.ConnectionType.QueuedConnection)
        self._tray_action_ping.connect(self._drain_ui_actions, Qt.ConnectionType.QueuedConnection)

        self.controller.add_ui_listener(lambda: self._controller_ping.emit())
        self.controller.set_system_shutdown_callback(lambda: self._dispatch_ui(self.exit_application))

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(650)
        self._refresh_timer.timeout.connect(self.refresh)
        self._refresh_timer.start()

        self.apply_design_system()
        self.refresh()

        if self._start_hidden:
            self.hide()

    # ── UI Shell & Navigation ──
    def _build_shell(self) -> None:
        root_host = QWidget()
        root_layout = QHBoxLayout(root_host)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Left Navigation Rail
        self.sidebar = QWidget()
        self.sidebar.setObjectName("SidebarRail")
        self.sidebar.setFixedWidth(218)
        rail_lay = QVBoxLayout(self.sidebar)
        rail_lay.setContentsMargins(12, 16, 12, 14)
        rail_lay.setSpacing(6)

        # Brand Lockup
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        self._lbl_brand_logo = QLabel()
        self._lbl_brand_logo.setFixedSize(34, 34)
        self._lbl_brand_logo.setPixmap(render_svg_pixmap("brand_mark", size=34))
        brand_row.addWidget(self._lbl_brand_logo)

        brand_txt = QVBoxLayout()
        brand_txt.setSpacing(0)
        lbl_app = QLabel("Universal Clipboard")
        lbl_app.setStyleSheet("font-size: 13px; font-weight: 700;")
        lbl_ver = QLabel(f"v{__version__} • Windows Preview")
        lbl_ver.setProperty("role", "muted")
        brand_txt.addWidget(lbl_app)
        brand_txt.addWidget(lbl_ver)
        brand_row.addLayout(brand_txt, 1)
        rail_lay.addLayout(brand_row)
        rail_lay.addSpacing(10)

        # Nav items
        self.nav_buttons: dict[str, SidebarNavButton] = {}
        nav_specs = [
            ("overview", "Overview", "overview", "Ctrl+1"),
            ("devices", "Devices", "devices", "Ctrl+2"),
            ("activity", "Activity & Inbox", "activity", "Ctrl+3"),
            ("transfers", "File Transfers", "transfers", "Ctrl+4"),
            ("settings", "Settings", "settings", "Ctrl+5"),
        ]
        for key, label, ico, hint in nav_specs:
            btn = SidebarNavButton(label, ico, shortcut_hint=hint)
            btn.clicked.connect(lambda _chk=False, k=key: self.navigate_to(k))
            self.nav_buttons[key] = btn
            rail_lay.addWidget(btn)

        rail_lay.addStretch(1)

        # Rail Footer: live state summary + developer + close hint
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"background-color: {self.ds.colors.border}; max-height: 1px; border: none;")
        self._rail_sep = sep
        rail_lay.addWidget(sep)
        rail_lay.addSpacing(4)

        self.rail_status_pill = StatusPill("Ready", icon_name="info")
        rail_lay.addWidget(self.rail_status_pill, 0, Qt.AlignmentFlag.AlignLeft)

        self.btn_rail_dev = ActionButton("Developer Console", variant="ghost", icon_name="dev")
        self.btn_rail_dev.clicked.connect(self.open_developer_mode)
        rail_lay.addWidget(self.btn_rail_dev)

        self.lbl_close_hint = QLabel("Closing window hides to tray")
        self.lbl_close_hint.setProperty("role", "muted")
        self.lbl_close_hint.setWordWrap(True)
        rail_lay.addWidget(self.lbl_close_hint)

        root_layout.addWidget(self.sidebar)

        # Content Stack
        self.stack = QStackedWidget()
        self.stack.setObjectName("ContentCanvas")

        self.dashboard_view = DashboardView(self.ds)
        self.devices_view = DevicesView(self.ds)
        self.activity_view = ActivityView(self.ds)
        self.transfers_view = TransfersView(self.ds)
        self.settings_view = SettingsView(self.ds)

        self._views_by_key: dict[str, QWidget] = {
            "overview": self.dashboard_view,
            "devices": self.devices_view,
            "activity": self.activity_view,
            "transfers": self.transfers_view,
            "settings": self.settings_view,
        }
        for w in self._views_by_key.values():
            self.stack.addWidget(w)

        root_layout.addWidget(self.stack, 1)
        self.setCentralWidget(root_host)

        # Floating non-blocking toast overlay
        self.toast = ToastManager(root_host, self.ds)

        self._wire_view_signals()
        self.navigate_to("overview", animate=False)
        self.stack.setFocus(Qt.FocusReason.OtherFocusReason)

    def _wire_view_signals(self) -> None:
        # Overview
        self.dashboard_view.toggle_sync_requested.connect(self._toggle_pause_resume)
        self.dashboard_view.pair_device_requested.connect(self.open_add_device)
        self.dashboard_view.send_files_requested.connect(self._pick_and_send_files)
        self.dashboard_view.navigate_requested.connect(self.navigate_to)
        self.dashboard_view.apply_inbox_requested.connect(self._apply_inbox_item)
        self.dashboard_view.dismiss_inbox_requested.connect(self._dismiss_inbox_item)

        # Devices
        self.devices_view.pair_device_requested.connect(self.open_add_device)
        self.devices_view.network_help_requested.connect(self.open_network_help)
        self.devices_view.refresh_network_requested.connect(self._refresh_network)
        self.devices_view.disconnect_peer_requested.connect(lambda did: self._toggle_disconnect_peer(did, False))
        self.devices_view.reconnect_peer_requested.connect(lambda did: self._toggle_disconnect_peer(did, True))
        self.devices_view.revoke_peer_requested.connect(self._revoke_peer)
        self.devices_view.suspend_peer_requested.connect(self._suspend_peer)
        self.devices_view.block_peer_requested.connect(self._block_peer)
        self.devices_view.unblock_peer_requested.connect(self._unblock_peer)
        self.devices_view.permissions_changed.connect(self._set_peer_permissions)

        # Activity
        self.activity_view.apply_item_requested.connect(self._apply_inbox_item)
        self.activity_view.dismiss_item_requested.connect(self._dismiss_inbox_item)
        self.activity_view.filter_changed.connect(lambda _mode: self.refresh())

        # Transfers
        self.transfers_view.send_files_requested.connect(self._pick_and_send_files)
        self.transfers_view.send_folder_requested.connect(self._pick_and_send_folder)
        self.transfers_view.accept_transfer_requested.connect(self._accept_transfer)
        self.transfers_view.reject_transfer_requested.connect(self._reject_transfer)
        self.transfers_view.cancel_transfer_requested.connect(self._cancel_transfer)
        self.transfers_view.copy_to_clipboard_requested.connect(self._copy_staged_files)
        self.transfers_view.open_folder_requested.connect(self._open_folder)
        self.transfers_view.clear_finished_requested.connect(self._clear_finished_transfers)
        self.transfers_view.clear_staging_requested.connect(self._clear_staging)

        # Settings
        self.settings_view.theme_changed.connect(self.set_theme)
        self.settings_view.flags_changed.connect(self._apply_settings_flags)
        self.settings_view.open_developer_requested.connect(self.open_developer_mode)
        self.settings_view.open_network_help_requested.connect(self.open_network_help)
        self.settings_view.clear_staging_requested.connect(self._clear_staging)
        self.settings_view.copy_fingerprint_requested.connect(self._copy_fingerprint)

    def _setup_shortcuts(self) -> None:
        bindings = [
            ("Ctrl+1", lambda: self.navigate_to("overview")),
            ("Ctrl+2", lambda: self.navigate_to("devices")),
            ("Ctrl+3", lambda: self.navigate_to("activity")),
            ("Ctrl+4", lambda: self.navigate_to("transfers")),
            ("Ctrl+5", lambda: self.navigate_to("settings")),
            ("Ctrl+,", lambda: self.navigate_to("settings")),
            ("Ctrl+P", self._toggle_pause_resume),
            ("Ctrl+D", self.open_developer_mode),
        ]
        self._shortcuts: list[QShortcut] = []
        for seq, cb in bindings:
            sc = QShortcut(QKeySequence(seq), self)
            sc.activated.connect(cb)
            self._shortcuts.append(sc)

    def navigate_to(self, key: str, *, animate: bool = True) -> None:
        if key not in self._views_by_key:
            return
        for k, btn in self.nav_buttons.items():
            btn.setChecked(k == key)
        target = self._views_by_key[key]
        if self.stack.currentWidget() is target:
            return
        self.stack.setCurrentWidget(target)
        if animate and not self.ds.reduced_motion:
            eff = QGraphicsOpacityEffect(target)
            target.setGraphicsEffect(eff)
            anim = QPropertyAnimation(eff, b"opacity", self)
            anim.setDuration(self.ds.motion.fast_ms)
            anim.setStartValue(0.65)
            anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.Type.OutCubic)
            anim.finished.connect(lambda: target.setGraphicsEffect(None))
            self._nav_fade = anim
            anim.start()

    # ── Theme & Styling ──
    def apply_design_system(self) -> None:
        c = self.ds.colors
        qss = self.ds.compile_stylesheet()
        app = QApplication.instance()
        if isinstance(app, QApplication):
            app.setStyleSheet(qss)
        self.setStyleSheet(qss)
        self._rail_sep.setStyleSheet(f"background-color: {c.border}; max-height: 1px; border: none;")

        for btn in self.nav_buttons.values():
            btn.set_theme(c)
        self.btn_rail_dev.refresh_icon(c)
        self.dashboard_view.refresh_theme()
        self.devices_view.refresh_theme()
        self.activity_view.refresh_theme()
        self.transfers_view.refresh_theme()
        self.settings_view.refresh_theme()

        try:
            apply_dwm_window_theme(int(self.winId()), dark=self.ds.effective_dark)
        except Exception:
            pass

        if self._dev_dialog is not None and self._dev_dialog.isVisible():
            self._dev_dialog.refresh_theme()
        if self._active_pairing_dialog is not None and self._active_pairing_dialog.isVisible():
            self._active_pairing_dialog.refresh_theme()
        if self._active_net_dialog is not None and self._active_net_dialog.isVisible():
            self._active_net_dialog.refresh_theme()

    def set_theme(self, theme_name: str) -> None:
        if theme_name not in ("light", "dark", "system"):
            return
        self.ds.mode = ThemeMode(theme_name)
        self.controller.set_theme_preference(theme_name)
        self.apply_design_system()
        self.refresh()

    def toggle_theme(self) -> None:
        next_mode = "dark" if not self.ds.effective_dark else "light"
        self.set_theme(next_mode)

    # ── Tray & Single-Instance Parity ──
    def _init_tray(self) -> None:
        if not self._enable_tray or self._tray is not None:
            return
        snap = self.controller.snapshot()
        tray = WindowsSystemTray(
            build_tray_status_model(snap),
            data_dir=self.controller.config.data_dir,
            on_open=lambda: self._dispatch_ui(self.show_from_tray),
            on_toggle_pause=lambda: self._dispatch_ui(self._toggle_pause_resume),
            on_open_settings=lambda: self._dispatch_ui(self.open_settings),
            on_exit=lambda: self._dispatch_ui(self.exit_application),
        )
        tray_hwnd = tray.start()
        if tray_hwnd == 0:
            tray.stop()
            self._tray = None
            return
        self._tray = tray
        self.controller.set_notification_callback(self._on_controller_notification)

    def _register_native_hwnd(self) -> None:
        if self._single_instance_guard is None or sys.platform != "win32":
            return
        try:
            top_hwnd = int(self.winId())
            tray_hwnd = self._tray.hwnd if self._tray is not None else 0
            if top_hwnd:
                self._single_instance_guard.record_window_hwnd(top_hwnd, tray_hwnd=tray_hwnd)
        except Exception:
            pass

    def _dispatch_ui(self, fn: Callable[[], None]) -> None:
        if self._is_closing:
            return
        self._ui_actions.put(fn)
        self._tray_action_ping.emit()

    def _drain_ui_actions(self) -> None:
        while not self._ui_actions.empty():
            try:
                fn = self._ui_actions.get_nowait()
            except queue.Empty:
                break
            fn()

    def _on_controller_notification(self, title: str, message: str, level: str) -> None:
        if self._tray is not None and self.controller.config.notifications_enabled:
            self._tray.show_notification(title, message, level=level)

    def closeEvent(self, event) -> None:
        if (
            not self._explicit_exit
            and self.controller.config.hide_to_tray_on_close
            and self._tray is not None
            and self._tray.hwnd != 0
        ):
            event.ignore()
            self.hide_to_tray()
            return
        event.accept()
        if not self._is_closing:
            self._finalize_shutdown()

    def hide_to_tray(self) -> None:
        self.hide()
        if self._tray is not None and not self._hidden_notice_shown and self.controller.config.notifications_enabled:
            self._hidden_notice_shown = True
            self._tray.show_notification(
                "Running in Background",
                "Universal Clipboard continues syncing in the system tray. Right-click the tray icon to Exit.",
                level="info",
            )

    def show_from_tray(self) -> None:
        if self._is_closing:
            return
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.refresh()

    def exit_application(self) -> None:
        if self._is_closing:
            return
        self._explicit_exit = True
        self._finalize_shutdown()
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def _finalize_shutdown(self) -> None:
        if self._is_closing:
            return
        self._is_closing = True
        self._refresh_timer.stop()
        try:
            self.controller.set_notification_callback(None)
        except Exception:
            pass
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        if self._dev_dialog is not None:
            self._dev_dialog.close()
            self._dev_dialog = None
        try:
            self.controller.stop_background_thread()
        except Exception:
            pass
        if self._single_instance_guard is not None:
            try:
                self._single_instance_guard.release()
            except Exception:
                pass

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()

    # ── Controller Actions & Modals ──
    def _toggle_pause_resume(self) -> None:
        snap = self.controller.snapshot()
        self.controller.set_sync_flags(sync_enabled=not snap.sync_enabled)
        self.refresh()
        self.toast.show_toast(
            "Synchronization resumed" if not snap.sync_enabled else "Synchronization paused",
            level="info",
        )

    def open_add_device(self) -> GuidedPairingDialog:
        dlg = GuidedPairingDialog(self.controller, self.ds, on_done=self.refresh, parent=self)
        self._active_pairing_dialog = dlg
        dlg.finished.connect(lambda _res: setattr(self, "_active_pairing_dialog", None))
        dlg.show()
        return dlg

    def open_network_help(self) -> NetworkHelpDialog:
        dlg = NetworkHelpDialog(self.controller, self.ds, on_refreshed=self.refresh, parent=self)
        self._active_net_dialog = dlg
        dlg.finished.connect(lambda _res: setattr(self, "_active_net_dialog", None))
        dlg.show()
        return dlg

    def open_settings(self) -> None:
        self.show_from_tray()
        self.navigate_to("settings")

    def open_developer_mode(self) -> DeveloperDialog:
        if self._dev_dialog is not None and self._dev_dialog.isVisible():
            self._dev_dialog.raise_()
            self._dev_dialog.activateWindow()
            return self._dev_dialog
        dlg = DeveloperDialog(self.controller, self.ds, parent=self)
        dlg.closed_signal.connect(lambda: setattr(self, "_dev_dialog", None))
        self._dev_dialog = dlg
        dlg.show()
        return dlg

    def _apply_inbox_item(self, event_id: str) -> None:
        ok = self.controller.apply_inbox_item(event_id)
        self.refresh()
        self.toast.show_toast(
            "Applied remote item to clipboard" if ok else "Item is no longer available",
            level="success" if ok else "info",
        )

    def _dismiss_inbox_item(self, event_id: str) -> None:
        self.controller.dismiss_inbox_item(event_id)
        self.refresh()

    def _toggle_disconnect_peer(self, device_id: str, reconnect: bool) -> None:
        if reconnect:
            self.controller.reconnect_peer_sync(device_id)
            self.toast.show_toast("Reconnecting to device…", level="info")
        else:
            self.controller.disconnect_peer_sync(device_id)
            self.toast.show_toast("Device disconnected temporarily", level="info")
        self.refresh()

    def _revoke_peer(self, device_id: str) -> None:
        ok = self.controller.revoke_peer_sync(device_id)
        self.refresh()
        self.toast.show_toast(
            "Device trust permanently revoked" if ok else "Could not revoke peer",
            level="info" if ok else "error",
        )

    def _set_peer_permissions(self, device_id: str, allow_send: bool, allow_receive: bool) -> None:
        self.controller.set_peer_permissions(device_id, allow_send=allow_send, allow_receive=allow_receive)
        self.refresh()

    def _suspend_peer(self, device_id: str, suspended: bool) -> None:
        ok = self.controller.suspend_peer_sync(device_id, suspended)
        self.refresh()
        if ok:
            self.toast.show_toast(
                "Device synchronization suspended" if suspended else "Device synchronization resumed",
                level="info",
            )

    def _block_peer(self, device_id: str) -> None:
        ok = self.controller.block_peer_sync(device_id)
        self.refresh()
        self.toast.show_toast(
            "Device blocked permanently" if ok else "Could not block peer",
            level="info" if ok else "error",
        )

    def _unblock_peer(self, device_id: str) -> None:
        ok = self.controller.unblock_peer_sync(device_id)
        self.refresh()
        self.toast.show_toast(
            "Device unblocked — pair again to re-enable sync" if ok else "Could not unblock peer",
            level="info" if ok else "error",
        )

    def _refresh_network(self) -> None:
        self.controller.refresh_network_and_reconnect()
        self.refresh()
        self.toast.show_toast("Refreshed network interfaces & discovery", level="info")

    def _pick_and_send_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "Select Files to Send to Connected Devices")
        if paths:
            self.controller.send_local_files_sync(tuple(paths))
            self.refresh()
            self.navigate_to("transfers")
            self.toast.show_toast(f"Queued {len(paths)} file(s) for transfer", level="success")

    def _pick_and_send_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Send")
        if folder:
            self.controller.send_local_files_sync((folder,))
            self.refresh()
            self.navigate_to("transfers")
            self.toast.show_toast("Queued folder transfer", level="success")

    def _accept_transfer(self, transfer_id: str) -> None:
        self.controller.accept_file_transfer_sync(transfer_id)
        self.refresh()

    def _reject_transfer(self, transfer_id: str) -> None:
        self.controller.reject_file_transfer_sync(transfer_id)
        self.refresh()

    def _cancel_transfer(self, transfer_id: str) -> None:
        self.controller.cancel_file_transfer_sync(transfer_id)
        self.refresh()

    def _clear_finished_transfers(self) -> None:
        n = self.controller.clear_finished_file_transfers()
        self.refresh()
        if n:
            self.toast.show_toast(f"Cleared {n} finished transfer(s)", level="info")

    def _clear_staging(self) -> None:
        n = self.controller.clear_file_staging()
        self.refresh()
        self.toast.show_toast(f"Cleared {n} staged download folder(s)", level="info")

    def _copy_staged_files(self, paths: tuple[str, ...]) -> None:
        ok, msg = self.controller.copy_staged_files_to_clipboard(paths)
        self.toast.show_toast("Copied files to clipboard" if ok else msg, level="success" if ok else "error")

    def _open_folder(self, folder_path: str) -> None:
        if not folder_path:
            return
        try:
            target = str(Path(folder_path))
            if sys.platform == "win32":
                import os

                os.startfile(target)  # noqa: S606
        except Exception:
            pass

    def _apply_settings_flags(self, flags: dict) -> None:
        self.controller.set_sync_flags(**flags)
        self.refresh()

    def _copy_fingerprint(self, fp: str) -> None:
        if not fp:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(fp)
            self.toast.show_toast("Copied TLS SHA-256 fingerprint", level="success")

    # ── Live State Projection ──
    def refresh(self) -> None:
        self._drain_ui_actions()
        if self._is_closing:
            return

        snap = self.controller.snapshot()
        dash_vm = build_dashboard_vm(snap)
        dev_vms = build_device_vms(snap)
        blocked_vms = build_blocked_peer_vms(snap)
        all_act_vms = build_activity_vms(snap, filter_mode="all")
        filtered_act_vms = build_activity_vms(snap, filter_mode=self.activity_view.filter_mode)
        transfer_vms = build_transfer_vms(snap)
        settings_vm = build_settings_vm(snap, self.ds.mode.value)

        self.dashboard_view.update_state(dash_vm, dev_vms, all_act_vms, transfer_vms)
        self.devices_view.update_devices(dev_vms, blocked_peers=blocked_vms)
        self.activity_view.update_items(filtered_act_vms)
        self.transfers_view.update_transfers(
            transfer_vms,
            staging_usage_text=dash_vm.staging_usage_text,
            file_sync_enabled=dash_vm.file_sync_enabled,
        )
        self.settings_view.update_settings(settings_vm)

        # Sidebar badges & rail status pill
        c = self.ds.colors
        self.nav_buttons["devices"].set_badge(dash_vm.connected_count)
        self.nav_buttons["activity"].set_badge(dash_vm.pending_inbox_count)
        self.nav_buttons["transfers"].set_badge(dash_vm.active_transfer_count)

        fg, bg, bord, ico = tone_palette(c, dash_vm.sync_state_tone)
        self.rail_status_pill.update_pill(dash_vm.sync_state_label, fg=fg, bg=bg, border=bord, icon_name=ico)

        tray_active = snap.hide_to_tray_on_close and self._enable_tray and self._tray is not None and self._tray.hwnd != 0
        self.lbl_close_hint.setText(
            "Closing (X) keeps sync active in system tray" if tray_active else "Closing (X) exits Universal Clipboard"
        )

        if self._tray is not None:
            tmodel = build_tray_status_model(snap)
            if tmodel != self._last_tray_sig:
                self._last_tray_sig = tmodel
                self._tray.update(tmodel)

        if self._dev_dialog is not None and self._dev_dialog.isVisible():
            self._dev_dialog.refresh()
