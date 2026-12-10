"""Devices management view with per-peer permissions and safe trust revocation."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from uclip.ui.components import (
    ActionButton,
    EmptyStatePanel,
    ErrorBanner,
    SectionHeader,
    StatusPill,
    SurfaceCard,
    ToggleSwitch,
)
from uclip.ui.icons import render_svg_pixmap
from uclip.ui.tokens import DesignSystem
from uclip.ui.viewmodels import BlockedPeerVM, DeviceItemVM
from uclip.ui.views._common import clear_layout, make_badge_label, make_scroll_page, tone_palette


class DevicesView(QWidget):
    """Trusted devices view with fleet search, per-peer permissions, suspend, block, and revocation."""

    pair_device_requested = Signal()
    network_help_requested = Signal()
    refresh_network_requested = Signal()
    disconnect_peer_requested = Signal(str)
    reconnect_peer_requested = Signal(str)
    revoke_peer_requested = Signal(str)
    suspend_peer_requested = Signal(str, bool)
    block_peer_requested = Signal(str)
    unblock_peer_requested = Signal(str)
    permissions_changed = Signal(str, bool, bool)

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._pending_revoke_id: str | None = None
        self._pending_block_id: str | None = None
        self._last_devices: list[DeviceItemVM] = []
        self._last_blocked: list[BlockedPeerVM] = []
        self._last_render_key: object = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self._scroll, _page, self._root = make_scroll_page(self)
        outer.addWidget(self._scroll)

        self.header = SectionHeader(
            "Devices",
            "Manage trusted computers, per-device send/receive permissions, and active connections.",
        )
        self.btn_refresh = ActionButton("Refresh Network", variant="ghost", icon_name="refresh")
        self.btn_refresh.clicked.connect(self.refresh_network_requested.emit)
        self.btn_net_help = ActionButton("Network Help", variant="secondary", icon_name="wifi")
        self.btn_net_help.clicked.connect(self.network_help_requested.emit)
        self.btn_pair = ActionButton("Pair New Device", variant="primary", icon_name="plus")
        self.btn_pair.clicked.connect(self.pair_device_requested.emit)
        self.header.actions_layout.addWidget(self.btn_refresh)
        self.header.actions_layout.addWidget(self.btn_net_help)
        self.header.actions_layout.addWidget(self.btn_pair)
        self._root.addWidget(self.header)

        # Security assurance callout card
        trust_card = SurfaceCard(elevated=False, padding=(14, 12, 14, 12))
        trow = QHBoxLayout()
        trow.setSpacing(10)
        self._lbl_shield = QLabel()
        self._lbl_shield.setFixedSize(18, 18)
        trow.addWidget(self._lbl_shield)
        self._lbl_trust_note = QLabel(
            "Explicit Cryptographic Trust: Devices discovered on Wi-Fi are never connected automatically. "
            "Every peer is pinned by its Ed25519 certificate fingerprint and mutual TLS 1.3 handshake."
        )
        self._lbl_trust_note.setProperty("role", "secondary")
        self._lbl_trust_note.setWordWrap(True)
        trow.addWidget(self._lbl_trust_note, 1)
        trust_card.body_layout.addLayout(trow)
        self._root.addWidget(trust_card)

        # Fleet overview & search bar (auto-surfaces cleanly when scaling beyond 3 peers)
        self._fleet_bar = QWidget()
        fbar = QHBoxLayout(self._fleet_bar)
        fbar.setContentsMargins(0, 0, 0, 0)
        fbar.setSpacing(8)
        self._fleet_pills_layout = QHBoxLayout()
        self._fleet_pills_layout.setSpacing(6)
        fbar.addLayout(self._fleet_pills_layout)
        fbar.addStretch(1)
        self.edit_search = QLineEdit()
        self.edit_search.setPlaceholderText("Filter devices by name, IP, or state…")
        self.edit_search.setClearButtonEnabled(True)
        self.edit_search.setMinimumWidth(210)
        self.edit_search.setMaximumWidth(280)
        self.edit_search.textChanged.connect(self._on_search_changed)
        fbar.addWidget(self.edit_search)
        self._fleet_bar.hide()
        self._root.addWidget(self._fleet_bar)

        self._list_layout = QVBoxLayout()
        self._list_layout.setSpacing(12)
        self._root.addLayout(self._list_layout)

        # Blocked devices section (shown only when one or more peers are persistently blocked)
        self._blocked_card = SurfaceCard(padding=(16, 14, 16, 14))
        b_head = QHBoxLayout()
        lbl_b_hdr = QLabel("Blocked Devices")
        lbl_b_hdr.setProperty("role", "heading")
        b_head.addWidget(lbl_b_hdr, 1)
        lbl_b_sub = QLabel("Blocked peers cannot pair or connect until explicitly unblocked.")
        lbl_b_sub.setProperty("role", "muted")
        b_head.addWidget(lbl_b_sub)
        self._blocked_card.body_layout.addLayout(b_head)
        self._blocked_list_layout = QVBoxLayout()
        self._blocked_list_layout.setSpacing(8)
        self._blocked_card.body_layout.addLayout(self._blocked_list_layout)
        self._blocked_card.hide()
        self._root.addWidget(self._blocked_card)

        self._root.addStretch(1)

        self.refresh_theme()

    def _on_search_changed(self, _text: str) -> None:
        self._last_render_key = None
        self.update_devices(self._last_devices, self._last_blocked)

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.btn_refresh.refresh_icon(c)
        self.btn_net_help.refresh_icon(c)
        self.btn_pair.refresh_icon(c)
        self._lbl_shield.setPixmap(render_svg_pixmap("shield_check", color=c.success, size=18))
        self._last_render_key = None

    def update_devices(
        self,
        devices: list[DeviceItemVM],
        blocked_peers: list[BlockedPeerVM] | None = None,
    ) -> None:
        c = self._ds.colors
        blocked = list(blocked_peers or [])
        self._last_devices = list(devices)
        self._last_blocked = blocked
        if self._pending_revoke_id and all(d.device_id != self._pending_revoke_id for d in devices):
            self._pending_revoke_id = None
        if self._pending_block_id and all(d.device_id != self._pending_block_id for d in devices):
            self._pending_block_id = None

        query = self.edit_search.text().strip().lower()
        render_key = (
            c.name,
            self._pending_revoke_id,
            self._pending_block_id,
            query,
            [
                (
                    d.device_id,
                    d.device_name,
                    d.state_value,
                    d.state_label,
                    d.endpoint_text,
                    d.rtt_text,
                    d.allow_send,
                    d.allow_receive,
                    d.suspended,
                    d.is_degraded,
                    d.queue_depth,
                    d.active_transfer_summary,
                    d.can_disconnect,
                    d.can_reconnect,
                    d.last_error,
                    d.is_simulated,
                )
                for d in devices
            ],
            [(b.device_id, b.device_name, b.reason, b.blocked_at_iso) for b in blocked],
        )
        if render_key == self._last_render_key:
            return
        self._last_render_key = render_key

        show_fleet_bar = len(devices) >= 4 or len(blocked) > 0 or bool(query)
        self._fleet_bar.setVisible(show_fleet_bar)
        if show_fleet_bar:
            clear_layout(self._fleet_pills_layout)
            connected_n = sum(1 for d in devices if d.is_connected and not d.suspended and not d.is_degraded)
            degraded_n = sum(1 for d in devices if d.is_degraded and not d.suspended)
            suspended_n = sum(1 for d in devices if d.suspended)
            specs: list[tuple[str, str, str]] = [
                (f"{len(devices)} Trusted", "neutral", "devices"),
                (f"{connected_n} Healthy", "success" if connected_n else "neutral", "check"),
            ]
            if degraded_n:
                specs.append((f"{degraded_n} Degraded", "warning", "shield_alert"))
            if suspended_n:
                specs.append((f"{suspended_n} Suspended", "warning", "pause"))
            if blocked:
                specs.append((f"{len(blocked)} Blocked", "danger", "lock"))
            for label, tone, icon in specs:
                fg, bg, bord, _ = tone_palette(c, tone)
                p = StatusPill(label, icon_name=icon)
                p.update_pill(label, fg=fg, bg=bg, border=bord, icon_name=icon)
                self._fleet_pills_layout.addWidget(p)

        filtered = (
            [
                d
                for d in devices
                if query in d.device_name.lower()
                or query in d.endpoint_text.lower()
                or query in d.state_label.lower()
                or query in d.short_id.lower()
            ]
            if query
            else devices
        )

        clear_layout(self._list_layout)
        if not devices:
            empty = EmptyStatePanel(
                "devices",
                "No Trusted Devices Yet",
                "Pair another Windows computer using the guided pairing wizard. "
                "You can also run a simulated virtual peer from Developer Console.",
            )
            empty.refresh_theme(c)
            btn_go = ActionButton("Pair First Device", variant="primary", icon_name="plus")
            btn_go.refresh_icon(c)
            btn_go.clicked.connect(self.pair_device_requested.emit)
            empty.actions_row.addWidget(btn_go)
            self._list_layout.addWidget(empty)
        elif not filtered:
            empty_flt = EmptyStatePanel(
                "devices",
                "No Matching Devices",
                f'No trusted devices match "{self.edit_search.text().strip()}".',
            )
            empty_flt.refresh_theme(c)
            btn_clr = ActionButton("Clear Filter", variant="secondary")
            btn_clr.clicked.connect(lambda: self.edit_search.clear())
            empty_flt.actions_row.addWidget(btn_clr)
            self._list_layout.addWidget(empty_flt)
        else:
            for dev in filtered:
                card = SurfaceCard(padding=(16, 14, 16, 14))

                # Row 1: Identity + status pill
                top = QHBoxLayout()
                top.setSpacing(12)

                badge_frame = QFrame()
                badge_frame.setFixedSize(40, 40)
                badge_frame.setStyleSheet(
                    f"QFrame {{ background-color: {c.accent_soft_bg if dev.is_connected else c.card_alt_bg}; "
                    f"border-radius: 10px; border: 1px solid {c.border}; }}"
                )
                blay = QVBoxLayout(badge_frame)
                blay.setContentsMargins(0, 0, 0, 0)
                icon_lbl = QLabel()
                icon_lbl.setStyleSheet("border: none; background: transparent;")
                icon_lbl.setPixmap(render_svg_pixmap(dev.icon_name, color=c.accent if dev.is_connected else c.text_muted, size=20))
                blay.addWidget(icon_lbl, 0, Qt.AlignmentFlag.AlignCenter)
                top.addWidget(badge_frame)

                info_col = QVBoxLayout()
                info_col.setSpacing(2)
                title_row = QHBoxLayout()
                title_row.setSpacing(8)
                name_lbl = QLabel(dev.device_name)
                name_lbl.setStyleSheet("font-size: 14px; font-weight: 700;")
                title_row.addWidget(name_lbl)
                if dev.is_simulated:
                    title_row.addWidget(make_badge_label("Simulated Peer", fg=c.sim_fg, bg=c.sim_bg))
                if dev.queue_depth > 0:
                    title_row.addWidget(make_badge_label(f"Queue {dev.queue_depth}", fg=c.warning, bg=c.warning_bg))
                title_row.addStretch(1)
                info_col.addLayout(title_row)

                meta_parts = [dev.platform_label, dev.endpoint_text]
                if dev.rtt_text:
                    meta_parts.append(dev.rtt_text)
                meta_parts.append(f"Cert {dev.cert_fingerprint_short}…")
                meta_lbl = QLabel(" • ".join(meta_parts))
                meta_lbl.setProperty("role", "muted")
                meta_lbl.setWordWrap(True)
                info_col.addWidget(meta_lbl)

                if dev.active_transfer_summary:
                    xfer_lbl = QLabel(dev.active_transfer_summary)
                    xfer_lbl.setStyleSheet(f"color: {c.accent}; font-size: 12px; font-weight: 600;")
                    xfer_lbl.setWordWrap(True)
                    info_col.addWidget(xfer_lbl)

                top.addLayout(info_col, 1)

                dfg, dbg, dbord, dico = tone_palette(c, dev.state_tone)
                pill = StatusPill(dev.state_label, icon_name=dico)
                pill.update_pill(dev.state_label, fg=dfg, bg=dbg, border=dbord, icon_name=dico)
                top.addWidget(pill)
                card.body_layout.addLayout(top)

                # Optional inline connection error
                if dev.last_error:
                    err_banner = ErrorBanner(danger=(dev.state_tone == "danger"))
                    err_banner.set_message(dev.last_error, c)
                    card.body_layout.addWidget(err_banner)

                # Row 2a: Per-device Send / Receive / Suspend toggles (avoids narrow-window wrapping overflow)
                toggles_row = QHBoxLayout()
                toggles_row.setSpacing(14)

                sw_send = ToggleSwitch(dev.allow_send, colors=c, reduced_motion=self._ds.reduced_motion)
                sw_send.setAccessibleName(f"Allow sending to {dev.device_name}")
                lbl_send = QLabel("Send clipboard")
                lbl_send.setProperty("role", "secondary")

                sw_recv = ToggleSwitch(dev.allow_receive, colors=c, reduced_motion=self._ds.reduced_motion)
                sw_recv.setAccessibleName(f"Allow receiving from {dev.device_name}")
                lbl_recv = QLabel("Receive clipboard")
                lbl_recv.setProperty("role", "secondary")

                sw_susp = ToggleSwitch(dev.suspended, colors=c, reduced_motion=self._ds.reduced_motion)
                sw_susp.setAccessibleName(f"Suspend sync for {dev.device_name}")
                lbl_susp = QLabel("Suspend sync")
                lbl_susp.setProperty("role", "secondary")

                def _emit_perms(checked: bool, *, is_send: bool, did: str = dev.device_id, other_recv: bool = dev.allow_receive, other_send: bool = dev.allow_send) -> None:
                    if is_send:
                        self.permissions_changed.emit(did, checked, other_recv)
                    else:
                        self.permissions_changed.emit(did, other_send, checked)

                sw_send.toggled.connect(lambda chk, did=dev.device_id, r=dev.allow_receive, s=dev.allow_send: _emit_perms(chk, is_send=True, did=did, other_recv=r, other_send=s))
                sw_recv.toggled.connect(lambda chk, did=dev.device_id, r=dev.allow_receive, s=dev.allow_send: _emit_perms(chk, is_send=False, did=did, other_recv=r, other_send=s))
                sw_susp.toggled.connect(lambda chk, did=dev.device_id: self.suspend_peer_requested.emit(did, chk))

                toggles_row.addWidget(sw_send)
                toggles_row.addWidget(lbl_send)
                toggles_row.addWidget(sw_recv)
                toggles_row.addWidget(lbl_recv)
                toggles_row.addWidget(sw_susp)
                toggles_row.addWidget(lbl_susp)
                toggles_row.addStretch(1)
                card.body_layout.addLayout(toggles_row)

                # Row 2b: Connection / Block / Revoke actions
                actions_row = QHBoxLayout()
                actions_row.setSpacing(10)
                actions_row.addStretch(1)

                if dev.can_disconnect:
                    btn_disc = ActionButton("Disconnect", variant="secondary", icon_name="unlink")
                    btn_disc.refresh_icon(c)
                    btn_disc.clicked.connect(lambda _chk=False, did=dev.device_id: self.disconnect_peer_requested.emit(did))
                    actions_row.addWidget(btn_disc)
                elif dev.can_reconnect:
                    btn_reconn = ActionButton("Reconnect", variant="secondary", icon_name="link")
                    btn_reconn.refresh_icon(c)
                    btn_reconn.clicked.connect(lambda _chk=False, did=dev.device_id: self.reconnect_peer_requested.emit(did))
                    actions_row.addWidget(btn_reconn)

                if self._pending_block_id != dev.device_id:
                    btn_block = ActionButton("Block", variant="secondary", icon_name="lock")
                    btn_block.refresh_icon(c)
                    btn_block.clicked.connect(lambda _chk=False, did=dev.device_id: self._ask_block(did))
                    actions_row.addWidget(btn_block)

                if self._pending_revoke_id != dev.device_id:
                    btn_revoke = ActionButton("Revoke Trust", variant="danger", icon_name="trash")
                    btn_revoke.refresh_icon(c)
                    btn_revoke.clicked.connect(lambda _chk=False, did=dev.device_id: self._ask_revoke(did, devices))
                    actions_row.addWidget(btn_revoke)
                card.body_layout.addLayout(actions_row)

                # Inline confirmation prompt when user clicks Block
                if self._pending_block_id == dev.device_id:
                    blk_box = QFrame()
                    blk_box.setObjectName("DangerBanner")
                    blay2 = QHBoxLayout(blk_box)
                    blay2.setContentsMargins(12, 10, 12, 10)
                    blay2.setSpacing(10)
                    blbl = QLabel(
                        f"Block {dev.device_name}? Its active TLS session closes immediately and pairing/reconnection attempts will be rejected until unblocked."
                    )
                    blbl.setStyleSheet(f"color: {c.danger}; font-size: 12px; font-weight: 600;")
                    blbl.setWordWrap(True)
                    blay2.addWidget(blbl, 1)
                    btn_byes = ActionButton("Confirm Block", variant="danger", icon_name="lock")
                    btn_byes.refresh_icon(c)
                    btn_byes.clicked.connect(lambda _chk=False, did=dev.device_id: self._confirm_block(did))
                    btn_bno = ActionButton("Cancel", variant="secondary")
                    btn_bno.clicked.connect(lambda _chk=False: self._cancel_block())
                    blay2.addWidget(btn_byes)
                    blay2.addWidget(btn_bno)
                    card.body_layout.addWidget(blk_box)

                # Inline confirmation prompt when user clicks Revoke Trust
                if self._pending_revoke_id == dev.device_id:
                    confirm_box = QFrame()
                    confirm_box.setObjectName("DangerBanner")
                    clay = QHBoxLayout(confirm_box)
                    clay.setContentsMargins(12, 10, 12, 10)
                    clay.setSpacing(10)
                    clbl = QLabel(
                        f"Permanently remove {dev.device_name}? Its active TLS session will terminate immediately and it will require fresh PIN + fingerprint pairing to reconnect."
                    )
                    clbl.setStyleSheet(f"color: {c.danger}; font-size: 12px; font-weight: 600;")
                    clbl.setWordWrap(True)
                    clay.addWidget(clbl, 1)
                    btn_yes = ActionButton("Confirm Revoke", variant="danger", icon_name="trash")
                    btn_yes.refresh_icon(c)
                    btn_yes.clicked.connect(lambda _chk=False, did=dev.device_id: self._confirm_revoke(did))
                    btn_no = ActionButton("Cancel", variant="secondary")
                    btn_no.clicked.connect(lambda _chk=False: self._cancel_revoke(devices))
                    clay.addWidget(btn_yes)
                    clay.addWidget(btn_no)
                    card.body_layout.addWidget(confirm_box)

                self._list_layout.addWidget(card)

        # Render blocked peers list
        clear_layout(self._blocked_list_layout)
        self._blocked_card.setVisible(bool(blocked))
        for b in blocked:
            row = QHBoxLayout()
            row.setSpacing(10)
            blbl = QLabel(f"{b.device_name} ({b.short_id}) • {b.reason}")
            blbl.setProperty("role", "secondary")
            blbl.setWordWrap(True)
            row.addWidget(blbl, 1)
            btn_unblock = ActionButton("Unblock", variant="secondary", icon_name="check")
            btn_unblock.refresh_icon(c)
            btn_unblock.clicked.connect(lambda _chk=False, did=b.device_id: self.unblock_peer_requested.emit(did))
            row.addWidget(btn_unblock)
            self._blocked_list_layout.addLayout(row)

    def _ask_revoke(self, device_id: str, devices: list[DeviceItemVM]) -> None:
        self._pending_block_id = None
        self._pending_revoke_id = device_id
        self._last_render_key = None
        self.update_devices(devices, self._last_blocked)

    def _cancel_revoke(self, devices: list[DeviceItemVM]) -> None:
        self._pending_revoke_id = None
        self._last_render_key = None
        self.update_devices(devices, self._last_blocked)

    def _confirm_revoke(self, device_id: str) -> None:
        self._pending_revoke_id = None
        self._last_render_key = None
        self.revoke_peer_requested.emit(device_id)

    def _ask_block(self, device_id: str) -> None:
        self._pending_revoke_id = None
        self._pending_block_id = device_id
        self._last_render_key = None
        self.update_devices(self._last_devices, self._last_blocked)

    def _cancel_block(self) -> None:
        self._pending_block_id = None
        self._last_render_key = None
        self.update_devices(self._last_devices, self._last_blocked)

    def _confirm_block(self, device_id: str) -> None:
        self._pending_block_id = None
        self._last_render_key = None
        self.block_peer_requested.emit(device_id)
