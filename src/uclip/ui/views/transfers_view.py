"""Dedicated File & Folder Transfer Queue view (V0.4 backend parity)."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from uclip.ui.components import (
    ActionButton,
    AnimatedProgressBar,
    EmptyStatePanel,
    ErrorBanner,
    SectionHeader,
    StatusPill,
    SurfaceCard,
)
from uclip.ui.icons import render_svg_pixmap
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import TransferItemVM
from uclip.ui.views._common import clear_layout, make_badge_label, make_scroll_page, tone_palette


class TransfersView(QWidget):
    """Streaming chunked file/folder transfer monitor, approval inbox, and staging controls."""

    send_files_requested = Signal()
    send_folder_requested = Signal()
    accept_transfer_requested = Signal(str)
    reject_transfer_requested = Signal(str)
    cancel_transfer_requested = Signal(str)
    copy_to_clipboard_requested = Signal(tuple)
    open_folder_requested = Signal(str)
    clear_finished_requested = Signal()
    clear_staging_requested = Signal()

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._last_render_key: object = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self._scroll, _page, self._root = make_scroll_page(self)
        outer.addWidget(self._scroll)

        self.header = SectionHeader(
            "File & Folder Transfers",
            "Stream individual files or nested folders over Mutual TLS 1.3 with SHA-256 verification.",
        )
        self.btn_send_files = ActionButton("Send Files…", variant="primary", icon_name="file")
        self.btn_send_files.clicked.connect(self.send_files_requested.emit)
        self.btn_send_folder = ActionButton("Send Folder…", variant="secondary", icon_name="folder")
        self.btn_send_folder.clicked.connect(self.send_folder_requested.emit)
        self.btn_clear_done = ActionButton("Clear Finished", variant="ghost")
        self.btn_clear_done.clicked.connect(self.clear_finished_requested.emit)

        self.header.actions_layout.addWidget(self.btn_clear_done)
        self.header.actions_layout.addWidget(self.btn_send_folder)
        self.header.actions_layout.addWidget(self.btn_send_files)
        self._root.addWidget(self.header)

        # Staging bar
        self._staging_card = SurfaceCard(elevated=False, padding=(14, 10, 14, 10))
        srow = QHBoxLayout()
        srow.setSpacing(10)
        self._lbl_staging_icon = QLabel()
        self._lbl_staging_icon.setFixedSize(16, 16)
        srow.addWidget(self._lbl_staging_icon)
        self.lbl_staging = QLabel("Local staging cache: 0 B")
        self.lbl_staging.setProperty("role", "secondary")
        srow.addWidget(self.lbl_staging, 1)
        self.btn_clear_staging = ActionButton("Clear Staged Files", variant="secondary", icon_name="trash")
        self.btn_clear_staging.clicked.connect(self.clear_staging_requested.emit)
        srow.addWidget(self.btn_clear_staging)
        self._staging_card.body_layout.addLayout(srow)
        self._root.addWidget(self._staging_card)

        self._list_layout = QVBoxLayout()
        self._list_layout.setSpacing(12)
        self._root.addLayout(self._list_layout)
        self._root.addStretch(1)

        self.refresh_theme()

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.btn_send_files.refresh_icon(c)
        self.btn_send_folder.refresh_icon(c)
        self.btn_clear_staging.refresh_icon(c)
        self._lbl_staging_icon.setPixmap(render_svg_pixmap("folder", color=c.accent, size=16))
        self._last_render_key = None

    def update_transfers(
        self,
        transfers: list[TransferItemVM],
        *,
        staging_usage_text: str,
        file_sync_enabled: bool,
    ) -> None:
        c = self._ds.colors
        self.btn_send_files.setEnabled(file_sync_enabled)
        self.btn_send_folder.setEnabled(file_sync_enabled)
        self.lbl_staging.setText(
            f"Staged downloads cache: {staging_usage_text} • Received files are never executed automatically."
        )
        has_clearable = any(t.can_clear for t in transfers)
        self.btn_clear_done.setEnabled(has_clearable)

        render_key = (
            c.name,
            file_sync_enabled,
            [
                (
                    t.transfer_id,
                    t.state,
                    t.progress_percent,
                    t.progress_text,
                    t.speed_text,
                    t.eta_text,
                    t.error,
                    t.can_copy_to_clipboard,
                )
                for t in transfers
            ],
        )
        if render_key == self._last_render_key:
            return
        self._last_render_key = render_key

        clear_layout(self._list_layout)
        if not transfers:
            empty = EmptyStatePanel(
                "transfers",
                "No Active or Recent File Transfers",
                "Copy files in Windows File Explorer while connected, or click Send Files / Send Folder above.",
            )
            empty.refresh_theme(c)
            if file_sync_enabled:
                btn_go = ActionButton("Send Files…", variant="primary", icon_name="file")
                btn_go.refresh_icon(c)
                btn_go.clicked.connect(self.send_files_requested.emit)
                empty.actions_row.addWidget(btn_go)
            self._list_layout.addWidget(empty)
            return

        for tr in transfers:
            card = SurfaceCard(padding=(16, 14, 16, 14))

            top = QHBoxLayout()
            top.setSpacing(12)

            badge = QFrame()
            badge.setFixedSize(38, 38)
            badge.setStyleSheet(
                f"QFrame {{ background-color: {c.card_alt_bg}; border-radius: 9px; border: 1px solid {c.border}; }}"
            )
            bl = QVBoxLayout(badge)
            bl.setContentsMargins(0, 0, 0, 0)
            ilbl = QLabel()
            ilbl.setStyleSheet("border: none; background: transparent;")
            ilbl.setPixmap(render_svg_pixmap(tr.icon_name, color=c.accent, size=18))
            bl.addWidget(ilbl, 0, Qt.AlignmentFlag.AlignCenter)
            top.addWidget(badge)

            col = QVBoxLayout()
            col.setSpacing(2)
            title_row = QHBoxLayout()
            title_row.setSpacing(8)
            lbl_name = QLabel(tr.label)
            lbl_name.setStyleSheet("font-size: 14px; font-weight: 700;")
            lbl_name.setWordWrap(True)
            title_row.addWidget(lbl_name)
            dir_fg = c.brand_teal if tr.direction == "incoming" else c.accent_soft_fg
            dir_bg = c.brand_teal_soft if tr.direction == "incoming" else c.accent_soft_bg
            title_row.addWidget(make_badge_label(tr.direction_label, fg=dir_fg, bg=dir_bg))
            title_row.addStretch(1)
            col.addLayout(title_row)

            meta_parts = [f"Peer: {tr.peer_device_name}", tr.count_summary, tr.progress_text]
            if tr.speed_text:
                meta_parts.append(tr.speed_text)
            if tr.eta_text:
                meta_parts.append(tr.eta_text)
            lbl_meta = QLabel(" • ".join(meta_parts))
            lbl_meta.setProperty("role", "muted")
            lbl_meta.setWordWrap(True)
            col.addWidget(lbl_meta)
            top.addLayout(col, 1)

            fg, bg, bord, ico = tone_palette(c, tr.state_tone)
            pill = StatusPill(tr.state_label, icon_name=ico)
            pill.update_pill(tr.state_label, fg=fg, bg=bg, border=bord, icon_name=ico)
            top.addWidget(pill)
            card.body_layout.addLayout(top)

            # Progress bar
            pbar_row = QHBoxLayout()
            pbar_row.setSpacing(10)
            pbar = AnimatedProgressBar(colors=c)
            role = "success" if tr.state == "completed" else ("danger" if tr.state == "failed" else "accent")
            pbar.set_progress(tr.progress_ratio, role=role)
            lbl_pct = QLabel(f"{tr.progress_percent}%")
            lbl_pct.setProperty("role", "mono")
            lbl_pct.setMinimumWidth(38)
            lbl_pct.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            pbar_row.addWidget(pbar, 1)
            pbar_row.addWidget(lbl_pct)
            card.body_layout.addLayout(pbar_row)

            if tr.error:
                eb = ErrorBanner(danger=True)
                eb.set_message(tr.error, c)
                card.body_layout.addWidget(eb)

            # Action buttons
            actions = QHBoxLayout()
            actions.setSpacing(8)
            actions.addStretch(1)

            if tr.can_accept:
                btn_acc = ActionButton("Accept Transfer", variant="primary", icon_name="check")
                btn_acc.refresh_icon(c)
                btn_acc.clicked.connect(lambda _chk=False, tid=tr.transfer_id: self.accept_transfer_requested.emit(tid))
                actions.addWidget(btn_acc)
            if tr.can_reject:
                btn_rej = ActionButton("Decline", variant="danger", icon_name="x")
                btn_rej.refresh_icon(c)
                btn_rej.clicked.connect(lambda _chk=False, tid=tr.transfer_id: self.reject_transfer_requested.emit(tid))
                actions.addWidget(btn_rej)
            if tr.can_cancel:
                btn_can = ActionButton("Cancel", variant="secondary", icon_name="x")
                btn_can.refresh_icon(c)
                btn_can.clicked.connect(lambda _chk=False, tid=tr.transfer_id: self.cancel_transfer_requested.emit(tid))
                actions.addWidget(btn_can)
            if tr.can_copy_to_clipboard:
                btn_cp = ActionButton("Copy to Clipboard", variant="primary", icon_name="copy")
                btn_cp.refresh_icon(c)
                btn_cp.clicked.connect(lambda _chk=False, paths=tr.staged_paths: self.copy_to_clipboard_requested.emit(paths))
                actions.addWidget(btn_cp)
            if tr.can_open_folder:
                btn_open = ActionButton("Open Staging Folder", variant="secondary", icon_name="external_link")
                btn_open.refresh_icon(c)
                btn_open.clicked.connect(lambda _chk=False, sd=tr.stage_dir: self.open_folder_requested.emit(sd))
                actions.addWidget(btn_open)

            if actions.count() > 1:
                card.body_layout.addLayout(actions)

            self._list_layout.addWidget(card)
