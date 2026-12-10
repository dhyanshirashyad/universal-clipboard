"""Clipboard Activity & Manual Approval Inbox view."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from uclip.ui.components import ActionButton, EmptyStatePanel, SectionHeader, StatusPill, SurfaceCard
from uclip.ui.icons import render_svg_pixmap
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import ActivityItemVM, PendingSensitiveVM, PrivacyEventVM
from uclip.ui.views._common import clear_layout, make_badge_label, make_scroll_page, tone_palette


class ActivityView(QWidget):
    """Recent clipboard activity, incoming/sensitive approval queues, and Privacy Audit Log."""

    apply_item_requested = Signal(str)
    dismiss_item_requested = Signal(str)
    approve_sensitive_requested = Signal(str)
    dismiss_sensitive_requested = Signal(str)
    clear_privacy_log_requested = Signal()
    export_privacy_log_requested = Signal()
    filter_changed = Signal(str)

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._filter_mode = "all"
        self._last_render_key: object = None
        self._items_cache: list[ActivityItemVM] = []
        self._pending_sensitive_cache: list[PendingSensitiveVM] = []
        self._privacy_events_cache: list[PrivacyEventVM] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self._scroll, _page, self._root = make_scroll_page(self)
        outer.addWidget(self._scroll)

        self.header = SectionHeader(
            "Activity & Inbox",
            "Inspect incoming plain text, rich formatting, and images across trusted devices.",
        )
        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self._filter_buttons: dict[str, ActionButton] = {}
        for key, label in (("all", "All"), ("pending", "Pending Approval"), ("applied", "Applied"), ("privacy", "Privacy Log")):
            btn = ActionButton(label, variant="secondary")
            btn.setCheckable(True)
            btn.setChecked(key == "all")
            btn.clicked.connect(lambda _chk=False, k=key: self._set_filter(k))
            self._filter_buttons[key] = btn
            filter_row.addWidget(btn)
        self.header.actions_layout.addLayout(filter_row)
        self._root.addWidget(self.header)

        # Future-ready V0.7 architecture hint without exposing fake controls
        note_card = SurfaceCard(elevated=False, padding=(12, 10, 12, 10))
        nrow = QHBoxLayout()
        nrow.setSpacing(8)
        self._lbl_note_icon = QLabel()
        self._lbl_note_icon.setFixedSize(15, 15)
        nrow.addWidget(self._lbl_note_icon)
        lbl_note = QLabel(
            "Untrusted HTML and RTF payloads are parsed cleanly without script execution. "
            "Enable Manual Approval in Settings to hold incoming items here before pasting."
        )
        lbl_note.setProperty("role", "muted")
        lbl_note.setWordWrap(True)
        nrow.addWidget(lbl_note, 1)
        note_card.body_layout.addLayout(nrow)
        self._root.addWidget(note_card)

        self._priv_bar = QWidget()
        pbar = QHBoxLayout(self._priv_bar)
        pbar.setContentsMargins(0, 0, 0, 0)
        pbar.setSpacing(8)
        plbl = QLabel("Encrypted Security & Privacy Event Log (secrets and clipboard text are redacted)")
        plbl.setProperty("role", "muted")
        self.btn_export_plog = ActionButton("Export JSON", variant="secondary", icon_name="copy")
        self.btn_export_plog.clicked.connect(self.export_privacy_log_requested.emit)
        self.btn_clear_plog = ActionButton("Clear Log", variant="danger", icon_name="trash")
        self.btn_clear_plog.clicked.connect(self.clear_privacy_log_requested.emit)
        pbar.addWidget(plbl, 1)
        pbar.addWidget(self.btn_export_plog)
        pbar.addWidget(self.btn_clear_plog)
        self._priv_bar.hide()
        self._root.addWidget(self._priv_bar)

        self._list_layout = QVBoxLayout()
        self._list_layout.setSpacing(10)
        self._root.addLayout(self._list_layout)
        self._root.addStretch(1)

        self.refresh_theme()

    @property
    def filter_mode(self) -> str:
        return self._filter_mode

    def _set_filter(self, mode: str) -> None:
        self._filter_mode = mode
        for key, btn in self._filter_buttons.items():
            btn.setChecked(key == mode)
            btn.setProperty("variant", "primary" if key == mode else "secondary")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._last_render_key = None
        self.filter_changed.emit(mode)

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self._lbl_note_icon.setPixmap(render_svg_pixmap("info", color=c.accent, size=15))
        self.btn_export_plog.refresh_icon(c)
        self.btn_clear_plog.refresh_icon(c)
        for key, btn in self._filter_buttons.items():
            btn.setProperty("variant", "primary" if key == self._filter_mode else "secondary")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._last_render_key = None

    def update_items(
        self,
        items: list[ActivityItemVM],
        *,
        pending_sensitive: list[PendingSensitiveVM] | None = None,
        privacy_events: list[PrivacyEventVM] | None = None,
    ) -> None:
        c = self._ds.colors
        pend_sens = list(pending_sensitive or [])
        priv_events = list(privacy_events or [])
        self._priv_bar.setVisible(self._filter_mode == "privacy")
        render_key = (
            c.name,
            self._filter_mode,
            [(i.event_id, i.outcome, i.can_apply, i.age_text, i.preview_text) for i in items],
            [(p.approval_id, p.reason, p.summary_label, p.age_text) for p in pend_sens],
            [(e.event_id, e.outcome, e.action, e.timestamp_iso) for e in priv_events[:100]],
        )
        if render_key == self._last_render_key:
            return
        self._last_render_key = render_key

        clear_layout(self._list_layout)
        if self._filter_mode == "privacy":
            if not priv_events:
                empty_p = EmptyStatePanel(
                    "shield_check",
                    "No Privacy Events Recorded",
                    "Blocked secrets, app exclusions, Private Mode toggles, trust changes, and backup actions appear here.",
                )
                empty_p.refresh_theme(c)
                self._list_layout.addWidget(empty_p)
                return
            for ev in priv_events[:150]:
                card = SurfaceCard(padding=(14, 10, 14, 10))
                row = QHBoxLayout()
                row.setSpacing(10)
                col = QVBoxLayout()
                col.setSpacing(2)
                top = QHBoxLayout()
                top.setSpacing(6)
                top.addWidget(make_badge_label(ev.category.upper(), fg=c.accent_soft_fg, bg=c.accent_soft_bg))
                lbl_act = QLabel(f"{ev.action} — {ev.detail or ev.outcome}")
                lbl_act.setStyleSheet("font-weight: 600;")
                lbl_act.setWordWrap(True)
                top.addWidget(lbl_act, 1)
                col.addLayout(top)
                meta_txt = f"{ev.timestamp_iso} • Peer: {ev.peer_name or ev.peer_id or 'Local'}"
                lbl_meta = QLabel(meta_txt)
                lbl_meta.setProperty("role", "muted")
                col.addWidget(lbl_meta)
                row.addLayout(col, 1)
                fg, bg, bord, ico = tone_palette(c, ev.tone)
                pill = StatusPill(ev.outcome.replace("_", " ").title(), icon_name=ico)
                pill.update_pill(ev.outcome.replace("_", " ").title(), fg=fg, bg=bg, border=bord, icon_name=ico)
                row.addWidget(pill)
                card.body_layout.addLayout(row)
                self._list_layout.addWidget(card)
            return

        visible_sens = pend_sens if self._filter_mode in ("all", "pending") else []
        for pitem in visible_sens:
            scard = SurfaceCard(padding=(14, 12, 14, 12))
            srow = QHBoxLayout()
            srow.setSpacing(10)
            scol = QVBoxLayout()
            scol.setSpacing(3)
            stitle = QLabel(f"Outgoing Sensitive Match: {pitem.reason.replace('_', ' ').title()}")
            stitle.setStyleSheet("font-weight: 700;")
            ssub = QLabel(f"{pitem.summary_label} • Source: {pitem.source_app or 'Unknown'} • {pitem.age_text}")
            ssub.setProperty("role", "muted")
            ssub.setWordWrap(True)
            scol.addWidget(stitle)
            scol.addWidget(ssub)
            srow.addLayout(scol, 1)
            btn_send = ActionButton("Approve & Send", variant="primary", icon_name="check")
            btn_send.refresh_icon(c)
            btn_send.clicked.connect(lambda _chk=False, aid=pitem.approval_id: self.approve_sensitive_requested.emit(aid))
            btn_disc = ActionButton("Discard", variant="danger", icon_name="x")
            btn_disc.refresh_icon(c)
            btn_disc.clicked.connect(lambda _chk=False, aid=pitem.approval_id: self.dismiss_sensitive_requested.emit(aid))
            srow.addWidget(btn_send)
            srow.addWidget(btn_disc)
            scard.body_layout.addLayout(srow)
            self._list_layout.addWidget(scard)

        if not items and not visible_sens:
            title = "No Pending Approvals" if self._filter_mode == "pending" else "No Recent Clipboard Activity"
            hint = (
                "Incoming clipboard items requiring manual confirmation will appear here."
                if self._filter_mode == "pending"
                else "Copy text, formatted snippets, or images on a paired device to view synced items here."
            )
            empty = EmptyStatePanel("activity", title, hint)
            empty.refresh_theme(c)
            self._list_layout.addWidget(empty)
            return

        for item in items:
            card = SurfaceCard(padding=(15, 12, 15, 12))
            top = QHBoxLayout()
            top.setSpacing(12)

            badge = QFrame()
            badge.setFixedSize(36, 36)
            badge.setStyleSheet(
                f"QFrame {{ background-color: {c.card_alt_bg}; border-radius: 9px; border: 1px solid {c.border}; }}"
            )
            bl = QVBoxLayout(badge)
            bl.setContentsMargins(0, 0, 0, 0)
            ilbl = QLabel()
            ilbl.setStyleSheet("border: none; background: transparent;")
            ilbl.setPixmap(render_svg_pixmap(item.icon_name, color=c.accent, size=17))
            bl.addWidget(ilbl, 0, Qt.AlignmentFlag.AlignCenter)
            top.addWidget(badge)

            col = QVBoxLayout()
            col.setSpacing(4)
            head_line = QHBoxLayout()
            head_line.setSpacing(8)
            lbl_origin = QLabel(f"From {item.origin_device_name}")
            lbl_origin.setStyleSheet("font-weight: 700;")
            head_line.addWidget(lbl_origin)
            head_line.addWidget(make_badge_label(item.type_badge, fg=c.accent_soft_fg, bg=c.accent_soft_bg))
            for chip in item.format_chips:
                if chip.lower() != item.type_badge.lower():
                    head_line.addWidget(make_badge_label(chip, fg=c.text_secondary, bg=c.card_alt_bg, border=c.border))
            head_line.addStretch(1)
            lbl_age = QLabel(f"{item.byte_size_text} • {item.age_text}")
            lbl_age.setProperty("role", "muted")
            head_line.addWidget(lbl_age)
            col.addLayout(head_line)

            lbl_prev = QLabel(item.preview_text)
            lbl_prev.setWordWrap(True)
            lbl_prev.setTextFormat(Qt.TextFormat.PlainText)
            lbl_prev.setProperty("role", "secondary")
            col.addWidget(lbl_prev)
            top.addLayout(col, 1)

            right_col = QVBoxLayout()
            right_col.setSpacing(6)
            right_col.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            fg, bg, bord, ico = tone_palette(c, item.outcome_tone)
            pill = StatusPill(item.outcome_label, icon_name=ico)
            pill.update_pill(item.outcome_label, fg=fg, bg=bg, border=bord, icon_name=ico)
            right_col.addWidget(pill, 0, Qt.AlignmentFlag.AlignRight)

            if item.can_apply:
                btn_row = QHBoxLayout()
                btn_row.setSpacing(6)
                btn_app = ActionButton("Apply to Clipboard", variant="primary", icon_name="check")
                btn_app.refresh_icon(c)
                btn_app.clicked.connect(lambda _chk=False, eid=item.event_id: self.apply_item_requested.emit(eid))
                btn_dis = ActionButton("Dismiss", variant="ghost")
                btn_dis.clicked.connect(lambda _chk=False, eid=item.event_id: self.dismiss_item_requested.emit(eid))
                btn_row.addWidget(btn_app)
                btn_row.addWidget(btn_dis)
                right_col.addLayout(btn_row)

            top.addLayout(right_col)
            card.body_layout.addLayout(top)
            self._list_layout.addWidget(card)
