"""Categorized Settings view exposing all V0.1-V0.5 controls without clutter."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QComboBox, QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from uclip.ui.components import ActionButton, SectionHeader, SurfaceCard, ToggleSwitch
from uclip.ui.icons import render_svg_pixmap
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import PRIVACY_HEURISTIC_NOTE, SettingsVM
from uclip.ui.views._common import make_scroll_page


class SettingsView(QWidget):
    """Comprehensive, understandable preferences grouped by domain."""

    theme_changed = Signal(str)
    flags_changed = Signal(dict)
    open_developer_requested = Signal()
    open_network_help_requested = Signal()
    clear_staging_requested = Signal()
    copy_fingerprint_requested = Signal(str)

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._updating_ui = False
        self._switches: list[ToggleSwitch] = []
        self._current_fingerprint = ""
        self._current_theme = "system"

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self._scroll, _page, self._root = make_scroll_page(self)
        outer.addWidget(self._scroll)

        self.header = SectionHeader(
            "Settings",
            "Configure appearance, synchronization rules, file limits, privacy, and Windows behavior.",
        )
        self.btn_dev = ActionButton("Developer Console", variant="secondary", icon_name="dev")
        self.btn_dev.clicked.connect(self.open_developer_requested.emit)
        self.header.actions_layout.addWidget(self.btn_dev)
        self._root.addWidget(self.header)

        # 1. Appearance
        app_card = SurfaceCard()
        app_card.body_layout.addWidget(self._cat_title("Appearance"))
        theme_row = QHBoxLayout()
        theme_row.setSpacing(12)
        t_txt = QVBoxLayout()
        t_txt.setSpacing(2)
        t_title = QLabel("Color Theme")
        t_title.setStyleSheet("font-weight: 600;")
        t_sub = QLabel("Match your Windows light/dark preference automatically or override it here.")
        t_sub.setProperty("role", "muted")
        t_sub.setWordWrap(True)
        t_txt.addWidget(t_title)
        t_txt.addWidget(t_sub)
        theme_row.addLayout(t_txt, 1)

        self._theme_buttons: dict[str, ActionButton] = {}
        seg = QHBoxLayout()
        seg.setSpacing(6)
        for mode_key, mode_label in (("light", "Light"), ("dark", "Dark"), ("system", "System")):
            btn = ActionButton(mode_label, variant="secondary")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _chk=False, m=mode_key: self._on_theme_pick(m))
            self._theme_buttons[mode_key] = btn
            seg.addWidget(btn)
        theme_row.addLayout(seg)
        app_card.body_layout.addLayout(theme_row)
        self._root.addWidget(app_card)

        # 2. Clipboard Synchronization
        sync_card = SurfaceCard()
        sync_card.body_layout.addWidget(self._cat_title("Clipboard Synchronization"))
        self.sw_sync = self._add_toggle_row(
            sync_card,
            "Enable synchronization",
            "Master switch controlling automatic clipboard sending and receiving.",
            "sync_enabled",
        )
        self.sw_send = self._add_toggle_row(
            sync_card,
            "Send local clipboard copies",
            "Share text, rich formatting, and images copied on this PC with trusted peers.",
            "send_enabled",
        )
        self.sw_recv = self._add_toggle_row(
            sync_card,
            "Receive remote updates",
            "Accept incoming clipboard updates from connected devices.",
            "receive_enabled",
        )
        self.sw_auto_apply = self._add_toggle_row(
            sync_card,
            "Automatically apply incoming clipboard",
            "When off, remote items wait safely in Activity & Inbox for your manual approval.",
            "auto_apply_remote",
        )
        self._root.addWidget(sync_card)

        # 3. File & Folder Transfers
        file_card = SurfaceCard()
        file_card.body_layout.addWidget(self._cat_title("File & Folder Transfers"))
        self.sw_file_sync = self._add_toggle_row(
            file_card,
            "Synchronize copied files and folders",
            "Detect Windows File Explorer selections and stream them safely over LAN.",
            "file_sync_enabled",
        )
        self.sw_file_auto = self._add_toggle_row(
            file_card,
            "Auto-accept incoming files within size limit",
            "Automatically receive transfers below the configured cap into your staging folder.",
            "auto_accept_files",
        )
        limit_row = QHBoxLayout()
        limit_row.setSpacing(12)
        ltxt = QVBoxLayout()
        ltxt.setSpacing(2)
        lt = QLabel("Maximum single transfer size")
        lt.setStyleSheet("font-weight: 600;")
        self.lbl_staging_info = QLabel("Local staging cache: 0 B")
        self.lbl_staging_info.setProperty("role", "muted")
        ltxt.addWidget(lt)
        ltxt.addWidget(self.lbl_staging_info)
        limit_row.addLayout(ltxt, 1)

        self.cmb_max_mib = QComboBox()
        self.cmb_max_mib.setAccessibleName("Maximum single transfer size in megabytes")
        for mib in (64, 128, 256, 512, 1024, 2048):
            self.cmb_max_mib.addItem(f"{mib} MB", mib)
        self.cmb_max_mib.currentIndexChanged.connect(self._on_limit_changed)
        limit_row.addWidget(self.cmb_max_mib)

        self.btn_clear_staging = ActionButton("Clear Staging", variant="secondary", icon_name="trash")
        self.btn_clear_staging.clicked.connect(self.clear_staging_requested.emit)
        limit_row.addWidget(self.btn_clear_staging)
        file_card.body_layout.addLayout(limit_row)
        self._root.addWidget(file_card)

        # 4. Privacy & Security
        priv_card = SurfaceCard()
        priv_card.body_layout.addWidget(self._cat_title("Privacy & Security"))
        self.sw_os_priv = self._add_toggle_row(
            priv_card,
            "Respect Windows password-manager privacy flags",
            "Skip clipboard items marked sensitive by Windows (`ExcludeClipboardContentFromMonitorProcessing`).",
            "respect_os_privacy_formats",
        )
        self.sw_pattern = self._add_toggle_row(
            priv_card,
            "Heuristic sensitive-content protection",
            "Block recognizable API keys, private keys, tokens, and authorization headers from syncing.",
            "sensitive_pattern_filter",
        )
        self.sw_redact = self._add_toggle_row(
            priv_card,
            "Redact clipboard contents in diagnostic logs",
            "Keep copied text and previews out of application log buffers.",
            "redact_clipboard_in_logs",
        )
        self.sw_lock = self._add_toggle_row(
            priv_card,
            "Pause automatically when Windows screen locks",
            "Prevent clipboard capture or remote overwrites while your desktop session is locked.",
            "pause_on_screen_lock",
        )

        # Honest limitation callout inside Privacy card
        lim_box = QFrame()
        lim_box.setObjectName("SubCard")
        llay = QHBoxLayout(lim_box)
        llay.setContentsMargins(12, 10, 12, 10)
        llay.setSpacing(8)
        self._lbl_priv_icon = QLabel()
        self._lbl_priv_icon.setFixedSize(16, 16)
        llay.addWidget(self._lbl_priv_icon, 0, Qt.AlignmentFlag.AlignTop)
        lbl_lim = QLabel(PRIVACY_HEURISTIC_NOTE)
        lbl_lim.setProperty("role", "muted")
        lbl_lim.setWordWrap(True)
        llay.addWidget(lbl_lim, 1)
        priv_card.body_layout.addWidget(lim_box)
        self._root.addWidget(priv_card)

        # 5. Startup, Tray & Notifications
        sys_card = SurfaceCard()
        sys_card.body_layout.addWidget(self._cat_title("System Tray, Startup & Notifications"))
        self.sw_tray = self._add_toggle_row(
            sys_card,
            "Minimize to system tray when closing window",
            "Keep synchronization active in the Windows notification area when clicking X.",
            "hide_to_tray_on_close",
        )
        self.sw_boot = self._add_toggle_row(
            sys_card,
            "Launch automatically when signing into Windows",
            "Starts directly in the background tray without opening the main window (HKCU Run).",
            "start_on_boot",
        )
        self.sw_notif = self._add_toggle_row(
            sys_card,
            "Show status & security notifications",
            "Notify on device pairing, disconnections, or security warnings without leaking clipboard text.",
            "notifications_enabled",
        )
        self._root.addWidget(sys_card)

        # 6. This Device Identity & Diagnostics
        id_card = SurfaceCard()
        id_card.body_layout.addWidget(self._cat_title("This Device & Security Identity"))
        self.lbl_identity = QLabel("")
        self.lbl_identity.setProperty("role", "mono")
        self.lbl_identity.setWordWrap(True)
        id_card.body_layout.addWidget(self.lbl_identity)

        id_actions = QHBoxLayout()
        id_actions.setSpacing(8)
        self.btn_copy_fp = ActionButton("Copy TLS Fingerprint", variant="secondary", icon_name="copy")
        self.btn_copy_fp.clicked.connect(lambda: self.copy_fingerprint_requested.emit(self._current_fingerprint))
        self.btn_net_help = ActionButton("Network Diagnostics", variant="secondary", icon_name="wifi")
        self.btn_net_help.clicked.connect(self.open_network_help_requested.emit)
        self.btn_dev_bottom = ActionButton("Open Developer Console", variant="ghost", icon_name="dev")
        self.btn_dev_bottom.clicked.connect(self.open_developer_requested.emit)
        id_actions.addWidget(self.btn_copy_fp)
        id_actions.addWidget(self.btn_net_help)
        id_actions.addWidget(self.btn_dev_bottom)
        id_actions.addStretch(1)
        id_card.body_layout.addLayout(id_actions)
        self._root.addWidget(id_card)
        self._root.addStretch(1)

        self.refresh_theme()

    @staticmethod
    def _cat_title(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setStyleSheet("font-size: 13px; font-weight: 700; margin-bottom: 2px;")
        return lbl

    def _add_toggle_row(self, card: SurfaceCard, title: str, subtitle: str, flag_key: str) -> ToggleSwitch:
        row = QHBoxLayout()
        row.setSpacing(12)
        col = QVBoxLayout()
        col.setSpacing(2)
        lt = QLabel(title)
        lt.setStyleSheet("font-weight: 600;")
        ls = QLabel(subtitle)
        ls.setProperty("role", "muted")
        ls.setWordWrap(True)
        col.addWidget(lt)
        col.addWidget(ls)
        row.addLayout(col, 1)

        sw = ToggleSwitch(False, colors=self._ds.colors, reduced_motion=self._ds.reduced_motion)
        sw.setAccessibleName(title)
        sw.toggled.connect(lambda chk, k=flag_key: self._on_flag_toggled(k, chk))
        self._switches.append(sw)
        row.addWidget(sw, 0, Qt.AlignmentFlag.AlignVCenter)
        card.body_layout.addLayout(row)
        return sw

    def _on_theme_pick(self, mode: str) -> None:
        self._current_theme = mode
        self._sync_theme_buttons()
        self.theme_changed.emit(mode)

    def _on_flag_toggled(self, key: str, value: bool) -> None:
        if self._updating_ui:
            return
        self.flags_changed.emit({key: bool(value)})

    def _on_limit_changed(self, idx: int) -> None:
        if self._updating_ui:
            return
        mib = self.cmb_max_mib.itemData(idx)
        if mib:
            self.flags_changed.emit({"max_file_transfer_bytes": int(mib) * 1024 * 1024})

    def _sync_theme_buttons(self) -> None:
        for key, btn in self._theme_buttons.items():
            active = key == self._current_theme
            btn.setChecked(active)
            btn.setProperty("variant", "primary" if active else "secondary")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def refresh_theme(self) -> None:
        c = self._ds.colors
        for sw in self._switches:
            sw.set_theme(c, reduced_motion=self._ds.reduced_motion)
        for btn in (self.btn_dev, self.btn_clear_staging, self.btn_copy_fp, self.btn_net_help, self.btn_dev_bottom):
            btn.refresh_icon(c)
        self._lbl_priv_icon.setPixmap(render_svg_pixmap("shield_check", color=c.accent, size=16))
        self._sync_theme_buttons()

    def update_settings(self, vm: SettingsVM) -> None:
        self._updating_ui = True
        try:
            self._current_theme = vm.saved_theme
            self._sync_theme_buttons()

            self.sw_sync.setChecked(vm.sync_enabled)
            self.sw_send.setChecked(vm.send_enabled)
            self.sw_recv.setChecked(vm.receive_enabled)
            self.sw_auto_apply.setChecked(vm.auto_apply_remote)
            self.sw_file_sync.setChecked(vm.file_sync_enabled)
            self.sw_file_auto.setChecked(vm.auto_accept_files)
            self.sw_os_priv.setChecked(vm.respect_os_privacy_formats)
            self.sw_pattern.setChecked(vm.sensitive_pattern_filter)
            self.sw_redact.setChecked(vm.redact_clipboard_in_logs)
            self.sw_lock.setChecked(vm.pause_on_screen_lock)
            self.sw_tray.setChecked(vm.hide_to_tray_on_close)
            self.sw_boot.setChecked(vm.start_on_boot)
            self.sw_notif.setChecked(vm.notifications_enabled)

            best_idx = 0
            best_diff = 10**9
            for i in range(self.cmb_max_mib.count()):
                val = int(self.cmb_max_mib.itemData(i))
                diff = abs(val - vm.max_file_transfer_mib)
                if diff < best_diff:
                    best_diff = diff
                    best_idx = i
            if self.cmb_max_mib.currentIndex() != best_idx:
                self.cmb_max_mib.setCurrentIndex(best_idx)

            self.lbl_staging_info.setText(f"Current staged downloads usage: {vm.staging_usage_text}")
            self._current_fingerprint = vm.cert_fingerprint_sha256
            self.lbl_identity.setText(
                f"Device: {vm.local_device_name} (ID {vm.local_short_id}) • Clipboard Backend: {vm.clipboard_backend_name}\n"
                f"Key Store: {vm.secret_protection_level}\n"
                f"TLS Cert SHA-256: {vm.cert_fingerprint_sha256}"
            )
        finally:
            self._updating_ui = False
