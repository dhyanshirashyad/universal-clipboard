"""Overview / Central Dashboard view for Universal Clipboard V0.5."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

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
from uclip.ui.viewmodels import ActivityItemVM, DashboardVM, DeviceItemVM, PendingSensitiveVM, TransferItemVM
from uclip.ui.views._common import clear_layout, make_badge_label, make_scroll_page, tone_palette


class DashboardView(QWidget):
    """Primary status dashboard with sync controls, quick actions, and live activity summary."""

    toggle_sync_requested = Signal()
    pair_device_requested = Signal()
    send_files_requested = Signal()
    toggle_private_mode_requested = Signal()
    arm_private_next_requested = Signal()
    toggle_lock_requested = Signal()
    approve_sensitive_requested = Signal(str)
    dismiss_sensitive_requested = Signal(str)
    navigate_requested = Signal(str)
    apply_inbox_requested = Signal(str)
    dismiss_inbox_requested = Signal(str)

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self._scroll, self._page, self._root = make_scroll_page(self)
        outer.addWidget(self._scroll)

        # Page header
        self.header = SectionHeader(
            "Overview",
            "Monitor clipboard continuity, connected devices, and security state.",
        )
        self.lbl_endpoint = QLabel("")
        self.lbl_endpoint.setProperty("role", "mono")
        self.header.actions_layout.addWidget(self.lbl_endpoint)
        self._root.addWidget(self.header)

        # Alert banner (screen lock, system sleep, auth warning)
        self.alert_banner = ErrorBanner(danger=False)
        self.alert_banner.hide()
        self._root.addWidget(self.alert_banner)

        # Hero status card (action strip cleanly stacked underneath copy to prevent right-edge clipping)
        self.hero_card = SurfaceCard(padding=(18, 16, 18, 16))
        hero_left = QVBoxLayout()
        hero_left.setSpacing(6)
        pills_row = QHBoxLayout()
        pills_row.setSpacing(8)
        self.sync_pill = StatusPill("Active", icon_name="check")
        self.security_pill = StatusPill("TLS 1.3 Encrypted", icon_name="shield_check")
        self.sim_badge = make_badge_label("Simulated Clipboard", fg="#5B21B6", bg="#EDE9FE")
        self.sim_badge.hide()
        pills_row.addWidget(self.sync_pill)
        pills_row.addWidget(self.security_pill)
        pills_row.addWidget(self.sim_badge)
        pills_row.addStretch(1)
        hero_left.addLayout(pills_row)

        self.lbl_headline = QLabel("Pair Your First Device")
        self.lbl_headline.setProperty("role", "title")
        self.lbl_headline.setWordWrap(True)
        hero_left.addWidget(self.lbl_headline)

        self.lbl_subtext = QLabel("")
        self.lbl_subtext.setProperty("role", "secondary")
        self.lbl_subtext.setWordWrap(True)
        hero_left.addWidget(self.lbl_subtext)

        self.lbl_sec_detail = QLabel("")
        self.lbl_sec_detail.setProperty("role", "muted")
        self.lbl_sec_detail.setWordWrap(True)
        hero_left.addWidget(self.lbl_sec_detail)

        hero_actions = QHBoxLayout()
        hero_actions.setSpacing(8)
        hero_actions.setContentsMargins(0, 6, 0, 0)
        self.btn_toggle_sync = ActionButton("Pause Sync", variant="primary", icon_name="pause")
        self.btn_toggle_sync.clicked.connect(self.toggle_sync_requested.emit)
        self.btn_pair = ActionButton("Pair Device", variant="secondary", icon_name="plus")
        self.btn_pair.clicked.connect(self.pair_device_requested.emit)
        self.btn_send_files = ActionButton("Send Files", variant="secondary", icon_name="folder")
        self.btn_send_files.clicked.connect(self.send_files_requested.emit)
        self.btn_private_mode = ActionButton("Private Copy Mode", variant="secondary", icon_name="lock")
        self.btn_private_mode.setAccessibleName("Toggle Private Copy Mode")
        self.btn_private_mode.clicked.connect(self.toggle_private_mode_requested.emit)
        self.btn_private_next = ActionButton("Next Copy Private", variant="ghost", icon_name="shield_check")
        self.btn_private_next.setAccessibleName("Make Next Copy Private")
        self.btn_private_next.clicked.connect(self.arm_private_next_requested.emit)
        self.btn_lock_privacy = ActionButton("Lock Privacy", variant="ghost", icon_name="lock")
        self.btn_lock_privacy.setAccessibleName("Lock or unlock Privacy Mode")
        self.btn_lock_privacy.clicked.connect(self.toggle_lock_requested.emit)
        self.btn_lock_privacy.hide()
        hero_actions.addWidget(self.btn_toggle_sync)
        hero_actions.addWidget(self.btn_pair)
        hero_actions.addWidget(self.btn_send_files)
        hero_actions.addWidget(self.btn_private_mode)
        hero_actions.addWidget(self.btn_private_next)
        hero_actions.addWidget(self.btn_lock_privacy)
        hero_actions.addStretch(1)

        hero_left.addLayout(hero_actions)
        self.hero_card.body_layout.addLayout(hero_left)
        self._root.addWidget(self.hero_card)

        # Compact 3-stat strip
        stats_row = QHBoxLayout()
        stats_row.setSpacing(12)
        self._stat_devices, self.lbl_stat_dev_val, self.lbl_stat_dev_sub = self._make_stat_tile(
            "Connected Devices", "0 / 0", "Paired peers"
        )
        self._stat_activity, self.lbl_stat_sync_val, self.lbl_stat_sync_sub = self._make_stat_tile(
            "Session Synced", "0 items", "Sent 0 • Received 0"
        )
        self._stat_queue, self.lbl_stat_queue_val, self.lbl_stat_queue_sub = self._make_stat_tile(
            "Pending & Staging", "0 pending", "Staging: 0 B"
        )
        for st_tile in (self._stat_devices, self._stat_activity, self._stat_queue):
            st_tile.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        stats_row.addWidget(self._stat_devices, 1)
        stats_row.addWidget(self._stat_activity, 1)
        stats_row.addWidget(self._stat_queue, 1)
        self._root.addLayout(stats_row)

        # Pending sensitive-content approval strip (hidden unless require_approval holds an item)
        self.sensitive_card = SurfaceCard(padding=(14, 12, 14, 12))
        self.sensitive_card.hide()
        s_head = QLabel("Sensitive Outgoing Items Awaiting Explicit Approval")
        s_head.setProperty("role", "heading")
        self.sensitive_card.body_layout.addWidget(s_head)
        self._sensitive_list_layout = QVBoxLayout()
        self._sensitive_list_layout.setSpacing(6)
        self.sensitive_card.body_layout.addLayout(self._sensitive_list_layout)
        self._root.addWidget(self.sensitive_card)

        # Responsive 2-column / 1-column summary grid: Paired Devices & Recent Activity/Transfers
        self._split_grid = QGridLayout()
        self._split_grid.setSpacing(14)

        self.devices_card = SurfaceCard(padding=(16, 14, 16, 14))
        self.devices_card.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        dev_head = QHBoxLayout()
        lbl_d_hdr = QLabel("Paired Devices")
        lbl_d_hdr.setProperty("role", "heading")
        dev_head.addWidget(lbl_d_hdr, 1)
        self.btn_manage_devices = ActionButton("Manage", variant="ghost")
        self.btn_manage_devices.clicked.connect(lambda: self.navigate_requested.emit("devices"))
        dev_head.addWidget(self.btn_manage_devices)
        self.devices_card.body_layout.addLayout(dev_head)
        self._devices_list_layout = QVBoxLayout()
        self._devices_list_layout.setSpacing(8)
        self.devices_card.body_layout.addLayout(self._devices_list_layout)
        self.devices_card.body_layout.addStretch(1)

        self.recent_card = SurfaceCard(padding=(16, 14, 16, 14))
        self.recent_card.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        rec_head = QHBoxLayout()
        lbl_r_hdr = QLabel("Recent Activity & Transfers")
        lbl_r_hdr.setProperty("role", "heading")
        rec_head.addWidget(lbl_r_hdr, 1)
        self.btn_open_activity = ActionButton("View All", variant="ghost")
        self.btn_open_activity.clicked.connect(lambda: self.navigate_requested.emit("activity"))
        rec_head.addWidget(self.btn_open_activity)
        self.recent_card.body_layout.addLayout(rec_head)
        self._recent_list_layout = QVBoxLayout()
        self._recent_list_layout.setSpacing(8)
        self.recent_card.body_layout.addLayout(self._recent_list_layout)
        self.recent_card.body_layout.addStretch(1)

        self._split_columns = 2
        self._split_grid.addWidget(self.devices_card, 0, 0)
        self._split_grid.addWidget(self.recent_card, 0, 1)
        self._split_grid.setColumnStretch(0, 1)
        self._split_grid.setColumnStretch(1, 1)
        self._root.addLayout(self._split_grid)

        self._last_render_key: object = None
        self.refresh_theme()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        target_cols = 1 if self.width() < 700 else 2
        if target_cols != self._split_columns:
            self._split_columns = target_cols
            self._split_grid.removeWidget(self.devices_card)
            self._split_grid.removeWidget(self.recent_card)
            if target_cols == 1:
                self._split_grid.addWidget(self.devices_card, 0, 0)
                self._split_grid.addWidget(self.recent_card, 1, 0)
                self._split_grid.setColumnStretch(0, 1)
                self._split_grid.setColumnStretch(1, 0)
            else:
                self._split_grid.addWidget(self.devices_card, 0, 0)
                self._split_grid.addWidget(self.recent_card, 0, 1)
                self._split_grid.setColumnStretch(0, 1)
                self._split_grid.setColumnStretch(1, 1)

    def _make_stat_tile(self, label: str, initial_val: str, initial_sub: str) -> tuple[SurfaceCard, QLabel, QLabel]:
        card = SurfaceCard(padding=(14, 12, 14, 12))
        lbl_k = QLabel(label)
        lbl_k.setProperty("role", "muted")
        lbl_v = QLabel(initial_val)
        lbl_v.setStyleSheet("font-size: 20px; font-weight: 700;")
        lbl_s = QLabel(initial_sub)
        lbl_s.setProperty("role", "muted")
        lbl_s.setWordWrap(True)
        card.body_layout.addWidget(lbl_k)
        card.body_layout.addWidget(lbl_v)
        card.body_layout.addWidget(lbl_s)
        return card, lbl_v, lbl_s

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.btn_toggle_sync.refresh_icon(c)
        self.btn_pair.refresh_icon(c)
        self.btn_send_files.refresh_icon(c)
        self.btn_private_mode.refresh_icon(c)
        self.btn_private_next.refresh_icon(c)
        self.btn_lock_privacy.refresh_icon(c)
        self.sim_badge.setStyleSheet(
            f"color: {c.sim_fg}; background-color: {c.sim_bg}; border-radius: 9px; "
            f"padding: 3px 9px; font-size: 11px; font-weight: 600;"
        )
        self._last_render_key = None

    def update_state(
        self,
        vm: DashboardVM,
        devices: list[DeviceItemVM],
        activities: list[ActivityItemVM],
        transfers: list[TransferItemVM],
        pending_sensitive: list[PendingSensitiveVM] | None = None,
    ) -> None:
        c = self._ds.colors
        self.lbl_endpoint.setText(f"{vm.local_device_name} • {vm.lan_address_text}")
        self.lbl_headline.setText(vm.sync_headline)
        self.lbl_subtext.setText(vm.sync_subtext)
        self.lbl_sec_detail.setText(vm.security_detail)

        fg, bg, border, def_icon = tone_palette(c, vm.sync_state_tone)
        self.sync_pill.update_pill(vm.sync_state_label, fg=fg, bg=bg, border=border, icon_name=def_icon)

        sfg, sbg, sborder, sicon = tone_palette(c, vm.security_pill_tone)
        self.security_pill.update_pill(vm.security_pill_label, fg=sfg, bg=sbg, border=sborder, icon_name=sicon)
        self.sim_badge.setVisible(vm.local_is_simulated)

        self.btn_toggle_sync.setText(vm.pause_resume_label)
        self.btn_toggle_sync._icon_name = vm.pause_resume_icon  # noqa: SLF001
        self.btn_toggle_sync.refresh_icon(c)
        self.btn_send_files.setEnabled(vm.file_sync_enabled and not (vm.privacy_locked or vm.private_mode_active))

        if vm.private_mode_active:
            rem = f" ({vm.private_mode_remaining_text})" if vm.private_mode_remaining_text else ""
            self.btn_private_mode.setText(f"Exit Private Mode{rem}")
            self.btn_private_mode.setProperty("variant", "primary")
        else:
            self.btn_private_mode.setText("Private Copy Mode")
            self.btn_private_mode.setProperty("variant", "secondary")
        self.btn_private_mode.style().unpolish(self.btn_private_mode)
        self.btn_private_mode.style().polish(self.btn_private_mode)

        self.btn_private_next.setVisible(not vm.private_mode_active)
        self.btn_private_next.setText(
            "Next Copy Private (Armed)" if vm.private_next_copy_armed else "Next Copy Private"
        )
        self.btn_lock_privacy.setVisible(vm.lock_enabled)
        self.btn_lock_privacy.setText("Unlock Privacy..." if vm.privacy_locked else "Lock Privacy")

        if vm.alert_tone:
            self.alert_banner.setObjectName("DangerBanner" if vm.alert_tone == "danger" else "AlertBanner")
            self.alert_banner._danger = vm.alert_tone == "danger"  # noqa: SLF001
            self.alert_banner.set_message(f"{vm.alert_title}: {vm.alert_message}", c)
            self.alert_banner.style().unpolish(self.alert_banner)
            self.alert_banner.style().polish(self.alert_banner)
            self.alert_banner.show()
        else:
            self.alert_banner.hide()

        self.lbl_stat_dev_val.setText(f"{vm.connected_count} / {vm.paired_count}")
        dev_sub_parts = ["Connected now" if vm.connected_count else "Paired on this PC"]
        if vm.degraded_count:
            dev_sub_parts.append(f"{vm.degraded_count} degraded")
        if vm.suspended_count:
            dev_sub_parts.append(f"{vm.suspended_count} suspended")
        if vm.blocked_count:
            dev_sub_parts.append(f"{vm.blocked_count} blocked")
        self.lbl_stat_dev_sub.setText(" • ".join(dev_sub_parts))

        total_synced = vm.items_sent_count + vm.items_received_count
        self.lbl_stat_sync_val.setText(f"{total_synced} items")
        self.lbl_stat_sync_sub.setText(f"Sent {vm.items_sent_count} • Received {vm.items_received_count}")

        self.lbl_stat_queue_val.setText(
            f"{vm.pending_inbox_count} approval" if vm.pending_inbox_count == 1 else f"{vm.pending_inbox_count} approvals"
        )
        self.lbl_stat_queue_sub.setText(
            f"{vm.active_transfer_count} active transfers • {vm.staging_usage_text} staged"
        )

        pend_sens = list(pending_sensitive or [])
        render_key = (
            c.name,
            [(d.device_id, d.device_name, d.state_value, d.endpoint_text, d.is_simulated) for d in devices[:4]],
            [(a.event_id, a.outcome, a.summary_label, a.can_apply, a.age_text) for a in activities[:4]],
            [(t.transfer_id, t.state, t.progress_percent, t.label) for t in transfers[:2]],
            [(p.approval_id, p.reason, p.summary_label, p.age_text) for p in pend_sens[:3]],
        )
        if render_key == self._last_render_key:
            return
        self._last_render_key = render_key

        clear_layout(self._sensitive_list_layout)
        self.sensitive_card.setVisible(bool(pend_sens))
        for pitem in pend_sens[:3]:
            srow = QFrame()
            srow.setObjectName("SubCard")
            sl = QHBoxLayout(srow)
            sl.setContentsMargins(12, 8, 12, 8)
            sl.setSpacing(10)
            slbl = QLabel(f"{pitem.reason.replace('_', ' ').title()} • {pitem.summary_label} ({pitem.age_text})")
            slbl.setProperty("role", "secondary")
            slbl.setWordWrap(True)
            sl.addWidget(slbl, 1)
            b_ok = ActionButton("Approve & Send", variant="primary", icon_name="check")
            b_ok.refresh_icon(c)
            b_ok.clicked.connect(lambda _chk=False, aid=pitem.approval_id: self.approve_sensitive_requested.emit(aid))
            b_no = ActionButton("Discard", variant="danger", icon_name="x")
            b_no.refresh_icon(c)
            b_no.clicked.connect(lambda _chk=False, aid=pitem.approval_id: self.dismiss_sensitive_requested.emit(aid))
            sl.addWidget(b_ok)
            sl.addWidget(b_no)
            self._sensitive_list_layout.addWidget(srow)

        clear_layout(self._devices_list_layout)
        if not devices:
            empty = EmptyStatePanel(
                "devices",
                "No Paired Devices",
                "Add a Windows laptop or desktop on your local network to start syncing.",
            )
            empty.refresh_theme(c)
            btn_go = ActionButton("Pair a Device", variant="primary", icon_name="plus")
            btn_go.refresh_icon(c)
            btn_go.clicked.connect(self.pair_device_requested.emit)
            empty.actions_row.addWidget(btn_go)
            self._devices_list_layout.addWidget(empty)
        else:
            for dev in devices[:4]:
                row_card = QFrame()
                row_card.setObjectName("SubCard")
                rlay = QHBoxLayout(row_card)
                rlay.setContentsMargins(12, 10, 12, 10)
                rlay.setSpacing(10)

                icon_lbl = QLabel()
                icon_lbl.setPixmap(render_svg_pixmap(dev.icon_name, color=c.accent if dev.is_connected else c.text_muted, size=18))
                rlay.addWidget(icon_lbl)

                col = QVBoxLayout()
                col.setSpacing(1)
                name_lbl = QLabel(dev.device_name)
                name_lbl.setStyleSheet("font-weight: 600;")
                name_lbl.setWordWrap(True)
                sub_lbl = QLabel(f"{dev.platform_label} • {dev.endpoint_text}")
                sub_lbl.setProperty("role", "muted")
                sub_lbl.setWordWrap(True)
                col.addWidget(name_lbl)
                col.addWidget(sub_lbl)
                rlay.addLayout(col, 1)

                dfg, dbg, dborder, dicon = tone_palette(c, dev.state_tone)
                pill = StatusPill(dev.state_label, icon_name=dicon)
                pill.update_pill(dev.state_label, fg=dfg, bg=dbg, border=dborder, icon_name=dicon)
                rlay.addWidget(pill)
                self._devices_list_layout.addWidget(row_card)

        clear_layout(self._recent_list_layout)
        if not activities and not transfers:
            empty_rec = EmptyStatePanel(
                "activity",
                "Waiting for Clipboard Activity",
                "Copy text, rich formatting, screenshots, or files on any paired device to see activity here.",
            )
            empty_rec.refresh_theme(c)
            self._recent_list_layout.addWidget(empty_rec)
        else:
            for tr in transfers[:2]:
                tr_row = QFrame()
                tr_row.setObjectName("SubCard")
                tlay = QVBoxLayout(tr_row)
                tlay.setContentsMargins(12, 10, 12, 10)
                tlay.setSpacing(6)
                top = QHBoxLayout()
                t_icon = QLabel()
                t_icon.setPixmap(render_svg_pixmap(tr.icon_name, color=c.accent, size=16))
                top.addWidget(t_icon)
                t_name = QLabel(f"{tr.direction_label}: {tr.label}")
                t_name.setStyleSheet("font-weight: 600;")
                t_name.setWordWrap(True)
                top.addWidget(t_name, 1)
                tfg, tbg, tbord, tico = tone_palette(c, tr.state_tone)
                tpill = StatusPill(tr.state_label, icon_name=tico)
                tpill.update_pill(tr.state_label, fg=tfg, bg=tbg, border=tbord, icon_name=tico)
                top.addWidget(tpill)
                tlay.addLayout(top)
                bar = AnimatedProgressBar(colors=c)
                bar.set_progress(tr.progress_ratio, role=tr.state_tone if tr.state_tone in ("success", "danger") else "accent")
                tlay.addWidget(bar)
                self._recent_list_layout.addWidget(tr_row)

            for act in activities[:3]:
                act_row = QFrame()
                act_row.setObjectName("SubCard")
                alay = QHBoxLayout(act_row)
                alay.setContentsMargins(12, 10, 12, 10)
                alay.setSpacing(10)

                a_icon = QLabel()
                a_icon.setPixmap(render_svg_pixmap(act.icon_name, color=c.text_secondary, size=16))
                alay.addWidget(a_icon)

                acol = QVBoxLayout()
                acol.setSpacing(2)
                title = QLabel(act.preview_text or act.summary_label)
                title.setStyleSheet("font-weight: 600;")
                title.setWordWrap(True)
                meta = QLabel(f"From {act.origin_device_name} • {act.type_badge} • {act.byte_size_text} • {act.age_text}")
                meta.setProperty("role", "muted")
                meta.setWordWrap(True)
                acol.addWidget(title)
                acol.addWidget(meta)
                alay.addLayout(acol, 1)

                if act.can_apply:
                    btn_apply = ActionButton("Apply", variant="primary", icon_name="check")
                    btn_apply.refresh_icon(c)
                    btn_apply.clicked.connect(lambda _chk=False, eid=act.event_id: self.apply_inbox_requested.emit(eid))
                    btn_dis = ActionButton("", variant="ghost", icon_name="x")
                    btn_dis.setToolTip("Dismiss")
                    btn_dis.setAccessibleName("Dismiss item")
                    btn_dis.setFixedWidth(32)
                    btn_dis.refresh_icon(c)
                    btn_dis.clicked.connect(lambda _chk=False, eid=act.event_id: self.dismiss_inbox_requested.emit(eid))
                    alay.addWidget(btn_apply)
                    alay.addWidget(btn_dis)
                else:
                    afg, abg, abord, aico = tone_palette(c, act.outcome_tone)
                    apill = StatusPill(act.outcome_label, icon_name=aico)
                    apill.update_pill(act.outcome_label, fg=afg, bg=abg, border=abord, icon_name=aico)
                    alay.addWidget(apill)
                self._recent_list_layout.addWidget(act_row)
