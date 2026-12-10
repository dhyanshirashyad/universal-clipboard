"""Categorized Settings view exposing all V0.1-V0.5 controls without clutter."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QVBoxLayout, QWidget

from uclip.ui.components import ActionButton, SectionHeader, SurfaceCard, ToggleSwitch
from uclip.ui.icons import render_svg_pixmap
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import PRIVACY_HEURISTIC_NOTE, SettingsVM
from uclip.ui.views._common import make_scroll_page


class SettingsView(QWidget):
    """Comprehensive, understandable preferences grouped by domain."""

    theme_changed = Signal(str)
    flags_changed = Signal(dict)
    history_flags_changed = Signal(dict)
    open_developer_requested = Signal()
    open_network_help_requested = Signal()
    clear_staging_requested = Signal()
    clear_history_category_requested = Signal(str)
    clear_all_history_requested = Signal(bool)
    copy_fingerprint_requested = Signal(str)

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._updating_ui = False
        self._switches: list[ToggleSwitch] = []
        self._current_fingerprint = ""
        self._current_theme = "system"
        self._last_render_key: object = None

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

        # 6. Clipboard History, Privacy & Retention
        hist_card = SurfaceCard()
        hist_card.body_layout.addWidget(self._cat_title("Clipboard History, Privacy & Retention"))
        self.lbl_history_usage = QLabel("Local history storage: 0 B (0 items)")
        self.lbl_history_usage.setProperty("role", "muted")
        hist_card.body_layout.addWidget(self.lbl_history_usage)

        self.sw_hist_enabled = self._add_history_toggle_row(
            hist_card,
            "Enable persistent clipboard history",
            "Store copied text, formatting, links, images, and file metadata in an encrypted local vault.",
            "history_enabled",
        )
        self.sw_hist_paused = self._add_history_toggle_row(
            hist_card,
            "Pause history capture",
            "Temporarily stop recording newly copied items into local history without clearing existing items.",
            "history_paused",
        )
        self.sw_hist_encrypt = self._add_history_toggle_row(
            hist_card,
            "Encrypt history database & blobs (ChaCha20-Poly1305 + DPAPI)",
            "Encrypt clipboard text, thumbnails, and metadata at rest with blinded token search.",
            "history_encrypt_at_rest",
        )
        self.sw_hist_sync = self._add_history_toggle_row(
            hist_card,
            "Opt-in incremental history sync with trusted peers",
            "Sync newly copied history items, pins, tags, and deletes after enabling (never overwrites live clipboard).",
            "history_sync_enabled",
        )
        self.sw_hist_expire_pinned = self._add_history_toggle_row(
            hist_card,
            "Allow retention cleanup to expire pinned items",
            "Off by default so pinned items and snippets remain preserved past age limits.",
            "history_expire_pinned",
        )
        self.sw_hist_hotkey = self._add_history_toggle_row(
            hist_card,
            "Enable Quick Clipboard History hotkey",
            "Open the floating history picker from anywhere (does not override native Windows Win+V).",
            "history_hotkey_enabled",
        )
        self.sw_hist_direct_paste = self._add_history_toggle_row(
            hist_card,
            "Direct paste (Ctrl+V) on Quick History selection",
            "When off (default), selecting an entry copies it cleanly without injecting synthetic keystrokes.",
            "history_direct_paste",
        )

        hk_row = QHBoxLayout()
        hk_row.setSpacing(8)
        hk_lbl = QLabel("Quick history hotkey & Dedupe:")
        hk_lbl.setStyleSheet("font-weight: 600;")
        self.inp_hotkey = QLineEdit()
        self.inp_hotkey.setPlaceholderText("Ctrl+Alt+V")
        self.inp_hotkey.setMaximumWidth(150)
        self.inp_hotkey.setAccessibleName("Quick clipboard history hotkey chord")
        self.btn_save_hotkey = ActionButton("Apply Hotkey", variant="secondary")
        self.btn_save_hotkey.setAccessibleName("Apply quick history hotkey")
        self.btn_save_hotkey.clicked.connect(self._on_save_hotkey)

        self.cmb_dedupe = QComboBox()
        self.cmb_dedupe.setAccessibleName("History deduplication mode")
        for key, label in (
            ("promote", "Dedupe: Promote Recent"),
            ("skip", "Dedupe: Skip Duplicate"),
            ("allow", "Allow Duplicates"),
        ):
            self.cmb_dedupe.addItem(label, key)
        self.cmb_dedupe.currentIndexChanged.connect(self._on_dedupe_changed)
        hk_row.addWidget(hk_lbl)
        hk_row.addWidget(self.inp_hotkey)
        hk_row.addWidget(self.btn_save_hotkey)
        hk_row.addStretch(1)
        hk_row.addWidget(self.cmb_dedupe)
        hist_card.body_layout.addLayout(hk_row)

        cap_row = QHBoxLayout()
        cap_row.setSpacing(8)
        cap_lbl = QLabel("History limits:")
        cap_lbl.setStyleSheet("font-weight: 600;")
        self.cmb_hist_max = QComboBox()
        self.cmb_hist_max.setAccessibleName("Maximum clipboard history entries")
        for cnt in (500, 1000, 5000, 10000, 25000, 50000):
            self.cmb_hist_max.addItem(f"Up to {cnt:,} items", cnt)
        self.cmb_hist_max.currentIndexChanged.connect(self._on_hist_cap_changed)

        self.cmb_hist_days = QComboBox()
        self.cmb_hist_days.setAccessibleName("History retention days")
        for days in (7, 14, 30, 90, 365):
            self.cmb_hist_days.addItem(f"Keep {days} days", days)
        self.cmb_hist_days.currentIndexChanged.connect(self._on_hist_days_changed)
        cap_row.addWidget(cap_lbl)
        cap_row.addStretch(1)
        cap_row.addWidget(self.cmb_hist_max)
        cap_row.addWidget(self.cmb_hist_days)
        hist_card.body_layout.addLayout(cap_row)

        excl_row = QHBoxLayout()
        excl_row.setSpacing(8)
        excl_lbl = QLabel("Excluded apps (.exe):")
        excl_lbl.setStyleSheet("font-weight: 600;")
        self.inp_excluded_apps = QLineEdit()
        self.inp_excluded_apps.setPlaceholderText("keepass.exe, 1password.exe, bitwarden.exe")
        self.inp_excluded_apps.setAccessibleName("Excluded application executables")
        self.btn_save_excluded = ActionButton("Save Exclusions", variant="secondary")
        self.btn_save_excluded.setAccessibleName("Save excluded applications")
        self.btn_save_excluded.clicked.connect(self._on_save_excluded_apps)
        excl_row.addWidget(excl_lbl)
        excl_row.addWidget(self.inp_excluded_apps, 1)
        excl_row.addWidget(self.btn_save_excluded)
        hist_card.body_layout.addLayout(excl_row)

        clr_row = QHBoxLayout()
        clr_row.setSpacing(8)
        self.cmb_clear_cat = QComboBox()
        self.cmb_clear_cat.setAccessibleName("History category to clear")
        for cat_key, cat_lbl in (
            ("plain_text", "Plain Text"),
            ("rich_text", "Rich Text"),
            ("html", "HTML"),
            ("link", "Links"),
            ("image", "Images"),
            ("file", "Files"),
        ):
            self.cmb_clear_cat.addItem(cat_lbl, cat_key)
        self.btn_clear_cat = ActionButton("Clear Category", variant="secondary", icon_name="trash")
        self.btn_clear_cat.setAccessibleName("Clear history category")
        self.btn_clear_cat.clicked.connect(
            lambda: self.clear_history_category_requested.emit(str(self.cmb_clear_cat.currentData() or "plain_text"))
        )
        self.btn_clear_unpinned = ActionButton("Clear Non-Pinned", variant="secondary", icon_name="trash")
        self.btn_clear_unpinned.setAccessibleName("Clear non-pinned clipboard history")
        self.btn_clear_unpinned.clicked.connect(lambda: self.clear_all_history_requested.emit(True))
        self.btn_clear_all_hist = ActionButton("Wipe All History", variant="danger", icon_name="trash")
        self.btn_clear_all_hist.setAccessibleName("Wipe all clipboard history")
        self.btn_clear_all_hist.clicked.connect(self._confirm_wipe_all_history)
        clr_row.addWidget(self.cmb_clear_cat)
        clr_row.addWidget(self.btn_clear_cat)
        clr_row.addStretch(1)
        clr_row.addWidget(self.btn_clear_unpinned)
        clr_row.addWidget(self.btn_clear_all_hist)
        hist_card.body_layout.addLayout(clr_row)

        self._root.addWidget(hist_card)

        # 7. This Device Identity & Diagnostics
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

    def _add_history_toggle_row(self, card: SurfaceCard, title: str, subtitle: str, flag_key: str) -> ToggleSwitch:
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
        sw.toggled.connect(lambda chk, k=flag_key: self._on_history_flag_toggled(k, chk))
        self._switches.append(sw)
        row.addWidget(sw, 0, Qt.AlignmentFlag.AlignVCenter)
        card.body_layout.addLayout(row)
        return sw

    def _on_history_flag_toggled(self, key: str, value: bool) -> None:
        if self._updating_ui:
            return
        self.history_flags_changed.emit({key: bool(value)})

    def _on_save_hotkey(self) -> None:
        if self._updating_ui:
            return
        chord = self.inp_hotkey.text().strip()
        if chord:
            self.history_flags_changed.emit({"history_hotkey": chord})

    def _on_dedupe_changed(self, idx: int) -> None:
        if self._updating_ui:
            return
        val = self.cmb_dedupe.itemData(idx)
        if val:
            self.history_flags_changed.emit({"history_dedupe_mode": str(val)})

    def _on_hist_cap_changed(self, idx: int) -> None:
        if self._updating_ui:
            return
        cnt = self.cmb_hist_max.itemData(idx)
        if cnt:
            self.history_flags_changed.emit({"history_max_entries": int(cnt)})

    def _on_hist_days_changed(self, idx: int) -> None:
        if self._updating_ui:
            return
        days = self.cmb_hist_days.itemData(idx)
        if days:
            self.history_flags_changed.emit({"history_retention_days": int(days)})

    def _on_save_excluded_apps(self) -> None:
        if self._updating_ui:
            return
        raw = self.inp_excluded_apps.text()
        apps = [a.strip().lower() for a in raw.split(",") if a.strip()]
        self.history_flags_changed.emit({"history_excluded_apps": apps})

    def _confirm_wipe_all_history(self) -> None:
        ans = QMessageBox.question(
            self,
            "Wipe All Clipboard History",
            "Delete all stored clipboard history entries including pinned items and snippets? This cannot be undone.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if ans == QMessageBox.Yes:
            self.clear_all_history_requested.emit(False)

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
        for btn in (
            self.btn_dev,
            self.btn_clear_staging,
            self.btn_clear_cat,
            self.btn_clear_unpinned,
            self.btn_clear_all_hist,
            self.btn_copy_fp,
            self.btn_net_help,
            self.btn_dev_bottom,
        ):
            btn.refresh_icon(c)
        self._lbl_priv_icon.setPixmap(render_svg_pixmap("shield_check", color=c.accent, size=16))
        self._sync_theme_buttons()

    def update_settings(self, vm: SettingsVM) -> None:
        render_key = (vm, self.inp_hotkey.hasFocus(), self.inp_excluded_apps.hasFocus())
        if render_key == self._last_render_key:
            return
        self._last_render_key = render_key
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

            self.sw_hist_enabled.setChecked(vm.history_enabled)
            self.sw_hist_paused.setChecked(vm.history_paused)
            self.sw_hist_encrypt.setChecked(vm.history_encrypt_at_rest)
            self.sw_hist_sync.setChecked(vm.history_sync_enabled)
            self.sw_hist_expire_pinned.setChecked(vm.history_expire_pinned)
            self.sw_hist_hotkey.setChecked(vm.history_hotkey_enabled)
            self.sw_hist_direct_paste.setChecked(vm.history_direct_paste)

            if not self.inp_hotkey.hasFocus():
                self.inp_hotkey.setText(vm.history_hotkey)
            if not self.inp_excluded_apps.hasFocus():
                self.inp_excluded_apps.setText(vm.history_excluded_apps_text)
            idx_dd = self.cmb_dedupe.findData(vm.history_dedupe_mode)
            if idx_dd >= 0:
                self.cmb_dedupe.setCurrentIndex(idx_dd)
            self._select_nearest_combo(self.cmb_hist_max, vm.history_max_entries)
            self._select_nearest_combo(self.cmb_hist_days, vm.history_retention_days)
            self.lbl_history_usage.setText(f"Local history vault usage: {vm.history_usage_text}")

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

    @staticmethod
    def _select_nearest_combo(combo: QComboBox, target: int) -> None:
        best_idx = 0
        best_diff = 10**9
        for i in range(combo.count()):
            val = int(combo.itemData(i))
            diff = abs(val - target)
            if diff < best_diff:
                best_diff = diff
                best_idx = i
        if combo.currentIndex() != best_idx:
            combo.setCurrentIndex(best_idx)
