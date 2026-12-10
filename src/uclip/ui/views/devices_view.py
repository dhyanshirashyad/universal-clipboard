"""Devices management view with per-peer permissions and safe trust revocation."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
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
from uclip.ui.viewmodels import DeviceItemVM
from uclip.ui.views._common import clear_layout, make_badge_label, make_scroll_page, tone_palette


class DevicesView(QWidget):
    """Trusted devices view with connection state, permissions, and revocation controls."""

    pair_device_requested = Signal()
    network_help_requested = Signal()
    refresh_network_requested = Signal()
    disconnect_peer_requested = Signal(str)
    reconnect_peer_requested = Signal(str)
    revoke_peer_requested = Signal(str)
    permissions_changed = Signal(str, bool, bool)

    def __init__(self, ds: DesignSystem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._ds = ds
        self._pending_revoke_id: str | None = None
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

        self._list_layout = QVBoxLayout()
        self._list_layout.setSpacing(12)
        self._root.addLayout(self._list_layout)
        self._root.addStretch(1)

        self.refresh_theme()

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.btn_refresh.refresh_icon(c)
        self.btn_net_help.refresh_icon(c)
        self.btn_pair.refresh_icon(c)
        self._lbl_shield.setPixmap(render_svg_pixmap("shield_check", color=c.success, size=18))
        self._last_render_key = None

    def update_devices(self, devices: list[DeviceItemVM]) -> None:
        c = self._ds.colors
        if self._pending_revoke_id and all(d.device_id != self._pending_revoke_id for d in devices):
            self._pending_revoke_id = None

        render_key = (
            c.name,
            self._pending_revoke_id,
            [
                (
                    d.device_id,
                    d.device_name,
                    d.state_value,
                    d.endpoint_text,
                    d.rtt_text,
                    d.allow_send,
                    d.allow_receive,
                    d.can_disconnect,
                    d.can_reconnect,
                    d.last_error,
                    d.is_simulated,
                )
                for d in devices
            ],
        )
        if render_key == self._last_render_key:
            return
        self._last_render_key = render_key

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
            return

        for dev in devices:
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

            # Row 2: Send/Receive toggles + connection actions
            ctrl_row = QHBoxLayout()
            ctrl_row.setSpacing(16)

            sw_send = ToggleSwitch(dev.allow_send, colors=c, reduced_motion=self._ds.reduced_motion)
            sw_send.setAccessibleName(f"Allow sending to {dev.device_name}")
            lbl_send = QLabel("Send clipboard")
            lbl_send.setProperty("role", "secondary")

            sw_recv = ToggleSwitch(dev.allow_receive, colors=c, reduced_motion=self._ds.reduced_motion)
            sw_recv.setAccessibleName(f"Allow receiving from {dev.device_name}")
            lbl_recv = QLabel("Receive clipboard")
            lbl_recv.setProperty("role", "secondary")

            def _emit_perms(checked: bool, *, is_send: bool, did: str = dev.device_id, other_recv: bool = dev.allow_receive, other_send: bool = dev.allow_send) -> None:
                if is_send:
                    self.permissions_changed.emit(did, checked, other_recv)
                else:
                    self.permissions_changed.emit(did, other_send, checked)

            sw_send.toggled.connect(lambda chk, did=dev.device_id, r=dev.allow_receive, s=dev.allow_send: _emit_perms(chk, is_send=True, did=did, other_recv=r, other_send=s))
            sw_recv.toggled.connect(lambda chk, did=dev.device_id, r=dev.allow_receive, s=dev.allow_send: _emit_perms(chk, is_send=False, did=did, other_recv=r, other_send=s))

            ctrl_row.addWidget(sw_send)
            ctrl_row.addWidget(lbl_send)
            ctrl_row.addWidget(sw_recv)
            ctrl_row.addWidget(lbl_recv)
            ctrl_row.addStretch(1)

            if dev.can_disconnect:
                btn_disc = ActionButton("Disconnect", variant="secondary", icon_name="unlink")
                btn_disc.refresh_icon(c)
                btn_disc.clicked.connect(lambda _chk=False, did=dev.device_id: self.disconnect_peer_requested.emit(did))
                ctrl_row.addWidget(btn_disc)
            elif dev.can_reconnect:
                btn_reconn = ActionButton("Reconnect", variant="secondary", icon_name="link")
                btn_reconn.refresh_icon(c)
                btn_reconn.clicked.connect(lambda _chk=False, did=dev.device_id: self.reconnect_peer_requested.emit(did))
                ctrl_row.addWidget(btn_reconn)

            if self._pending_revoke_id != dev.device_id:
                btn_revoke = ActionButton("Revoke Trust", variant="danger", icon_name="trash")
                btn_revoke.refresh_icon(c)
                btn_revoke.clicked.connect(lambda _chk=False, did=dev.device_id: self._ask_revoke(did, devices))
                ctrl_row.addWidget(btn_revoke)
            card.body_layout.addLayout(ctrl_row)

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

    def _ask_revoke(self, device_id: str, devices: list[DeviceItemVM]) -> None:
        self._pending_revoke_id = device_id
        self._last_render_key = None
        self.update_devices(devices)

    def _cancel_revoke(self, devices: list[DeviceItemVM]) -> None:
        self._pending_revoke_id = None
        self._last_render_key = None
        self.update_devices(devices)

    def _confirm_revoke(self, device_id: str) -> None:
        self._pending_revoke_id = None
        self._last_render_key = None
        self.revoke_peer_requested.emit(device_id)
