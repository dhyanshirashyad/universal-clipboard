"""Guided step-by-step device pairing wizard (discover, PIN/SAS verification, confirmation)."""

from __future__ import annotations

import threading

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor, QImage, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from uclip.app.controller import ApplicationController
from uclip.crypto.qr_encoder import encode_qr_matrix
from uclip.discovery import DiscoveredPeer
from uclip.ui.components import (
    ActionButton,
    AnimatedProgressBar,
    ErrorBanner,
    StatusPill,
    SurfaceCard,
)
from uclip.ui.dialogs.network_help_dialog import NetworkHelpDialog
from uclip.ui.icons import render_svg_icon, render_svg_pixmap
from uclip.ui.tokens import DesignSystem, apply_dwm_window_theme


class GuidedPairingDialog(QDialog):
    """Guided onboarding & pairing wizard preserving PIN + SAS + TLS fingerprint verification."""

    _pairing_succeeded = Signal(object, str)
    _pairing_failed = Signal(str)
    _sas_prompt_requested = Signal(str, str, str, object, object)

    def __init__(
        self,
        controller: ApplicationController,
        ds: DesignSystem,
        *,
        on_done=None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.controller = controller
        self._ds = ds
        self.on_done = on_done

        self.setWindowTitle("Add Trusted Device — Universal Clipboard")
        self.setMinimumSize(520, 560)
        self.resize(580, 620)
        self.setWindowIcon(render_svg_icon("brand_mark", size=32))
        self.setModal(True)

        self._discovered_cache: list[DiscoveredPeer] = []
        self._selected_host = ""
        self._selected_port = 0
        self._selected_label = ""
        self._manual_expanded = False
        self._pairing_in_flight = False
        self._initial_peer_ids = {p.device_id for p in self.controller.trust_store.list_peers()}
        self._initial_paired_times = {
            p.device_id: p.paired_at_iso for p in self.controller.trust_store.list_peers()
        }

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(450)
        self._poll_timer.timeout.connect(self._on_poll_tick)
        self._sas_prompt_requested.connect(self._on_sas_prompt_requested)
        self._poll_mode: str = "none"

        self._pairing_succeeded.connect(self._on_pair_worker_success)
        self._pairing_failed.connect(self._on_pair_worker_fail)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(14)

        # Visual stepper header
        self._step_pills: list[tuple[QLabel, str]] = []
        stepper_row = QHBoxLayout()
        stepper_row.setSpacing(6)
        for idx, name in enumerate(("1. Mode", "2. Locate", "3. Verify PIN", "4. Connected"), start=1):
            pill = QLabel(name)
            pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
            stepper_row.addWidget(pill, 1)
            self._step_pills.append((pill, str(idx)))
        root.addLayout(stepper_row)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        self._page_choose = self._build_choose_page()
        self._page_responder = self._build_responder_page()
        self._page_discover = self._build_discover_page()
        self._page_pin = self._build_pin_page()
        self._page_confirmed = self._build_confirmed_page()

        for pg in (
            self._page_choose,
            self._page_responder,
            self._page_discover,
            self._page_pin,
            self._page_confirmed,
        ):
            self.stack.addWidget(pg)

        self.refresh_theme()
        self._show_step_choose()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        try:
            apply_dwm_window_theme(int(self.winId()), dark=self._ds.effective_dark)
        except Exception:
            pass

    def closeEvent(self, event) -> None:
        self._poll_timer.stop()
        if self._poll_mode == "responder":
            try:
                self.controller.cancel_pairing()
            except Exception:
                pass
        if self.on_done is not None:
            self.on_done()
        super().closeEvent(event)

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.setStyleSheet(self._ds.compile_stylesheet())
        self._update_stepper_style(self._current_step_num() if hasattr(self, "_active_step") else 1)
        for btn in self.findChildren(ActionButton):
            btn.refresh_icon(c)
        if hasattr(self, "_pin_bar"):
            self._pin_bar.set_theme(c)

    def _current_step_num(self) -> int:
        return getattr(self, "_active_step", 1)

    def _update_stepper_style(self, step_num: int) -> None:
        self._active_step = step_num
        c = self._ds.colors
        for idx, (pill, _) in enumerate(self._step_pills, start=1):
            if idx == step_num:
                pill.setStyleSheet(
                    f"background-color: {c.accent_soft_bg}; color: {c.accent_soft_fg}; "
                    f"border: 1px solid {c.accent}; border-radius: 7px; padding: 5px 6px; "
                    f"font-size: 11px; font-weight: 700;"
                )
            elif idx < step_num:
                pill.setStyleSheet(
                    f"background-color: {c.success_bg}; color: {c.success}; "
                    f"border: 1px solid {c.success_border}; border-radius: 7px; padding: 5px 6px; "
                    f"font-size: 11px; font-weight: 600;"
                )
            else:
                pill.setStyleSheet(
                    f"background-color: {c.card_alt_bg}; color: {c.text_muted}; "
                    f"border: 1px solid {c.border}; border-radius: 7px; padding: 5px 6px; "
                    f"font-size: 11px; font-weight: 500;"
                )

    # ── Page 1: Choose Role ──
    def _build_choose_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.setSpacing(12)

        t = QLabel("Pair a Trusted Device")
        t.setProperty("role", "title")
        s = QLabel("Connect two computers on your local Wi-Fi or Ethernet using a one-time 6-digit PIN and TLS 1.3 fingerprint check.")
        s.setProperty("role", "muted")
        s.setWordWrap(True)
        lay.addWidget(t)
        lay.addWidget(s)

        c1 = SurfaceCard(padding=(16, 14, 16, 14))
        lbl1 = QLabel("Connect to another device")
        lbl1.setProperty("role", "heading")
        sub1 = QLabel("Scan your local network (mDNS) or enter an IP address, then enter the 6-digit PIN displayed on that PC.")
        sub1.setProperty("role", "muted")
        sub1.setWordWrap(True)
        self.btn_choose_connect = ActionButton("Find Nearby Devices", variant="primary", icon_name="wifi")
        self.btn_choose_connect.clicked.connect(self._show_step_discover)
        c1.body_layout.addWidget(lbl1)
        c1.body_layout.addWidget(sub1)
        c1.body_layout.addWidget(self.btn_choose_connect, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(c1)

        c2 = SurfaceCard(padding=(16, 14, 16, 14))
        lbl2 = QLabel("Show a pairing PIN on this device")
        lbl2.setProperty("role", "heading")
        sub2 = QLabel("Generate a temporary 6-digit one-time security PIN so another device can pair with this one.")
        sub2.setProperty("role", "muted")
        sub2.setWordWrap(True)
        self.btn_choose_pin = ActionButton("Generate 6-Digit PIN", variant="secondary", icon_name="lock")
        self.btn_choose_pin.clicked.connect(self._show_step_responder_pin)
        c2.body_layout.addWidget(lbl2)
        c2.body_layout.addWidget(sub2)
        c2.body_layout.addWidget(self.btn_choose_pin, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(c2)

        lay.addStretch(1)
        foot = QHBoxLayout()
        foot.addStretch(1)
        btn_cancel = ActionButton("Cancel", variant="secondary")
        btn_cancel.clicked.connect(self.reject)
        foot.addWidget(btn_cancel)
        lay.addLayout(foot)
        return w

    # ── Page 2A: Responder PIN Display ──
    def _build_responder_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.setSpacing(12)

        t = QLabel("Enter This PIN on Your Other Device")
        t.setProperty("role", "title")
        s = QLabel("Keep this window open while you enter the code on the other PC or scan the Android QR code.")
        s.setProperty("role", "muted")
        s.setWordWrap(True)
        lay.addWidget(t)
        lay.addWidget(s)

        card = SurfaceCard(padding=(20, 20, 20, 20))
        self._lbl_pin_big = QLabel("000 000")
        self._lbl_pin_big.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_pin_big.setStyleSheet(
            f"font-family: '{self._ds.typography.mono_family}'; font-size: 34px; font-weight: 700; letter-spacing: 3px;"
        )
        card.body_layout.addWidget(self._lbl_pin_big)

        self._pin_bar = AnimatedProgressBar(colors=self._ds.colors)
        card.body_layout.addWidget(self._pin_bar)

        self._lbl_pin_timer = QLabel("Expires in 120s")
        self._lbl_pin_timer.setProperty("role", "muted")
        self._lbl_pin_timer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card.body_layout.addWidget(self._lbl_pin_timer)

        self._lbl_pin_addr = QLabel("")
        self._lbl_pin_addr.setProperty("role", "mono")
        self._lbl_pin_addr.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card.body_layout.addWidget(self._lbl_pin_addr)

        self._lbl_qr = QLabel()
        self._lbl_qr.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_qr.setAccessibleName("Pairing QR code")
        self._lbl_qr.setToolTip("Scan or share the encrypted pairing URI token on your second PC")
        card.body_layout.addWidget(self._lbl_qr)

        copy_row = QHBoxLayout()
        copy_row.addStretch(1)
        self.btn_copy_pin = ActionButton("Copy PIN", variant="secondary", icon_name="copy")
        self.btn_copy_pin.clicked.connect(lambda: self._copy_text(self._lbl_pin_big.text().replace(" ", "")))
        self.btn_copy_addr = ActionButton("Copy IP & Port", variant="ghost", icon_name="copy")
        self.btn_copy_addr.clicked.connect(lambda: self._copy_text(getattr(self, "_current_addr_text", "")))
        self.btn_copy_uri = ActionButton("Copy Pairing URI", variant="ghost", icon_name="copy")
        self.btn_copy_uri.clicked.connect(lambda: self._copy_text(getattr(self, "_current_pairing_uri", "")))
        self.btn_qr_format = ActionButton("Show Android QR", variant="secondary")
        self.btn_qr_format.clicked.connect(self._toggle_qr_format)
        card.body_layout.addWidget(self.btn_qr_format, 0, Qt.AlignmentFlag.AlignHCenter)
        copy_row.addWidget(self.btn_copy_pin)
        copy_row.addWidget(self.btn_copy_addr)
        copy_row.addWidget(self.btn_copy_uri)
        copy_row.addStretch(1)
        card.body_layout.addLayout(copy_row)
        lay.addWidget(card)
        lay.addStretch(1)

        foot = QHBoxLayout()
        btn_back = ActionButton("Back", variant="secondary")
        btn_back.clicked.connect(self._cancel_responder_back)
        btn_cancel = ActionButton("Cancel", variant="ghost")
        btn_cancel.clicked.connect(self.reject)
        foot.addWidget(btn_back)
        foot.addStretch(1)
        foot.addWidget(btn_cancel)
        lay.addLayout(foot)
        return w

    # ── Page 2B: Discover Nearby / Manual Fallback ──
    def _build_discover_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.setSpacing(10)

        t = QLabel("Select a Nearby Device")
        t.setProperty("role", "title")
        s = QLabel("Devices advertising on your local Wi-Fi appear automatically below. Expand manual entry if discovery is blocked.")
        s.setProperty("role", "muted")
        s.setWordWrap(True)
        lay.addWidget(t)
        lay.addWidget(s)

        card = SurfaceCard(padding=(12, 12, 12, 12))
        self.list_nearby = QListWidget()
        self.list_nearby.setMinimumHeight(130)
        self.list_nearby.setAccessibleName("Discovered nearby devices")
        self.list_nearby.itemDoubleClicked.connect(lambda _item: self._go_pin_step())
        card.body_layout.addWidget(self.list_nearby)
        self._lbl_discover_status = QLabel("Scanning local network (mDNS)…")
        self._lbl_discover_status.setProperty("role", "muted")
        card.body_layout.addWidget(self._lbl_discover_status)
        lay.addWidget(card)

        self.btn_toggle_manual = ActionButton("Manual IP Address & Port (Advanced)", variant="ghost", icon_name="chevron_right")
        self.btn_toggle_manual.clicked.connect(self._toggle_manual_box)
        lay.addWidget(self.btn_toggle_manual, 0, Qt.AlignmentFlag.AlignLeft)

        self.manual_card = SurfaceCard(elevated=False, padding=(12, 10, 12, 10))
        mrow = QHBoxLayout()
        mrow.setSpacing(8)
        mrow.addWidget(QLabel("IP / Host:"))
        self.edit_host = QLineEdit("127.0.0.1")
        self.edit_host.setAccessibleName("Manual peer IP or hostname")
        mrow.addWidget(self.edit_host, 1)
        mrow.addWidget(QLabel("Port:"))
        self.edit_port = QLineEdit()
        self.edit_port.setPlaceholderText("50771")
        self.edit_port.setFixedWidth(90)
        self.edit_port.setAccessibleName("Manual peer TCP port")
        mrow.addWidget(self.edit_port)
        self.manual_card.body_layout.addLayout(mrow)

        uri_row = QHBoxLayout()
        uri_row.setSpacing(8)
        uri_row.addWidget(QLabel("QR / Pairing URI:"))
        self.edit_pairing_uri = QLineEdit()
        self.edit_pairing_uri.setPlaceholderText("uclip-pair://v1?host=...&port=...&pin=...&fp=...")
        self.edit_pairing_uri.setAccessibleName("Pairing URI token")
        self.edit_pairing_uri.returnPressed.connect(self._submit_uri)
        uri_row.addWidget(self.edit_pairing_uri, 1)
        self.btn_pair_uri = ActionButton("Pair via URI", variant="secondary", icon_name="shield_check")
        self.btn_pair_uri.clicked.connect(self._submit_uri)
        uri_row.addWidget(self.btn_pair_uri)
        self.manual_card.body_layout.addLayout(uri_row)

        self.manual_card.hide()
        lay.addWidget(self.manual_card)

        self.discover_err = ErrorBanner(danger=True)
        self.discover_err.hide()
        lay.addWidget(self.discover_err)

        lay.addStretch(1)
        foot = QHBoxLayout()
        btn_back = ActionButton("Back", variant="secondary")
        btn_back.clicked.connect(self._show_step_choose)
        btn_help = ActionButton("Network Help", variant="ghost", icon_name="wifi")
        btn_help.clicked.connect(self._open_network_help)
        self.btn_next_pin = ActionButton("Next: Enter PIN", variant="primary")
        self.btn_next_pin.clicked.connect(self._go_pin_step)
        foot.addWidget(btn_back)
        foot.addWidget(btn_help)
        foot.addStretch(1)
        foot.addWidget(self.btn_next_pin)
        lay.addLayout(foot)
        return w

    # ── Page 3: Enter PIN & Mutual Verify ──
    def _build_pin_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.setSpacing(12)

        self._lbl_pin_title = QLabel("Pair Device")
        self._lbl_pin_title.setProperty("role", "title")
        s = QLabel("Enter the 6-digit PIN shown on the other PC. Both sides authenticate over TLS 1.3 and pin Ed25519 keys.")
        s.setProperty("role", "muted")
        s.setWordWrap(True)
        lay.addWidget(self._lbl_pin_title)
        lay.addWidget(s)

        card = SurfaceCard(padding=(18, 16, 18, 16))
        lbl = QLabel("6-Digit Pairing PIN")
        lbl.setProperty("role", "heading")
        card.body_layout.addWidget(lbl)

        self.edit_pin = QLineEdit()
        self.edit_pin.setPlaceholderText("000000")
        self.edit_pin.setMaxLength(12)
        self.edit_pin.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.edit_pin.setAccessibleName("6-digit pairing PIN")
        self.edit_pin.setStyleSheet(
            f"font-family: '{self._ds.typography.mono_family}'; font-size: 24px; font-weight: 700; padding: 8px;"
        )
        self.edit_pin.returnPressed.connect(self._submit_pin)
        card.body_layout.addWidget(self.edit_pin)

        self._lbl_pin_target = QLabel("")
        self._lbl_pin_target.setProperty("role", "muted")
        card.body_layout.addWidget(self._lbl_pin_target)
        lay.addWidget(card)

        self.pin_err = ErrorBanner(danger=True)
        self.pin_err.hide()
        lay.addWidget(self.pin_err)

        lay.addStretch(1)
        foot = QHBoxLayout()
        self.btn_pin_back = ActionButton("Back", variant="secondary")
        self.btn_pin_back.clicked.connect(self._show_step_discover)
        self.btn_verify_pair = ActionButton("Verify & Pair", variant="primary", icon_name="shield_check")
        self.btn_verify_pair.clicked.connect(self._submit_pin)
        foot.addWidget(self.btn_pin_back)
        foot.addStretch(1)
        foot.addWidget(self.btn_verify_pair)
        lay.addLayout(foot)
        return w

    # ── Page 4: Confirmed + SAS Verification ──
    def _build_confirmed_page(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.setSpacing(12)

        t = QLabel("Device Paired & Encrypted")
        t.setProperty("role", "title")
        s = QLabel("Mutual TLS 1.3 trust established. Verify the 6-digit security code below matches your other PC.")
        s.setProperty("role", "muted")
        s.setWordWrap(True)
        lay.addWidget(t)
        lay.addWidget(s)

        card = SurfaceCard(padding=(20, 20, 20, 20))
        self._lbl_ok_icon = QLabel()
        self._lbl_ok_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card.body_layout.addWidget(self._lbl_ok_icon)

        self._lbl_ok_peer = QLabel("")
        self._lbl_ok_peer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_ok_peer.setStyleSheet("font-size: 17px; font-weight: 700;")
        card.body_layout.addWidget(self._lbl_ok_peer)

        self._lbl_ok_kind = QLabel("")
        self._lbl_ok_kind.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_ok_kind.setProperty("role", "muted")
        card.body_layout.addWidget(self._lbl_ok_kind)

        sas_box = QFrame()
        sas_box.setObjectName("SubCard")
        slay = QVBoxLayout(sas_box)
        slay.setContentsMargins(14, 12, 14, 12)
        slay.setSpacing(4)
        self._lbl_sas_code = QLabel("")
        self._lbl_sas_code.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_sas_code.setStyleSheet("font-size: 16px; font-weight: 700;")
        self._lbl_fp_pin = QLabel("")
        self._lbl_fp_pin.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._lbl_fp_pin.setProperty("role", "mono")
        slay.addWidget(self._lbl_sas_code)
        slay.addWidget(self._lbl_fp_pin)
        card.body_layout.addWidget(sas_box)
        lay.addWidget(card)

        lay.addStretch(1)
        foot = QHBoxLayout()
        foot.addStretch(1)
        btn_done = ActionButton("Done", variant="primary", icon_name="check")
        btn_done.clicked.connect(self.accept)
        foot.addWidget(btn_done)
        lay.addLayout(foot)
        return w

    # ── Transitions & Logic ──
    def _show_step_choose(self) -> None:
        self._poll_timer.stop()
        self._poll_mode = "none"
        self._update_stepper_style(1)
        self.stack.setCurrentWidget(self._page_choose)

    def _show_step_responder_pin(self) -> None:
        self._initial_peer_ids = {p.device_id for p in self.controller.trust_store.list_peers()}
        self._initial_paired_times = {p.device_id: p.paired_at_iso for p in self.controller.trust_store.list_peers()}
        ch = self.controller.start_pairing()
        snap = self.controller.snapshot()
        lan_ip = snap.local_ipv4_addresses[0] if snap.local_ipv4_addresses else snap.listen_host
        self._current_addr_text = f"{lan_ip}:{snap.listen_port}"
        self._android_qr = False
        self._refresh_pairing_qr()
        pin_spaced = f"{ch.pin[:3]} {ch.pin[3:]}" if len(ch.pin) == 6 else ch.pin
        self._lbl_pin_big.setText(pin_spaced)
        self._lbl_pin_addr.setText(f"Manual Address: {self._current_addr_text}")
        self._pin_bar.set_progress(1.0, role="accent")
        self._update_stepper_style(3)
        self._poll_mode = "responder"
        self._poll_timer.start()
        self.stack.setCurrentWidget(self._page_responder)

    def _toggle_qr_format(self) -> None:
        self._android_qr = not self._android_qr
        self._refresh_pairing_qr()

    def _refresh_pairing_qr(self) -> None:
        self._current_pairing_uri = self.controller.get_active_pairing_uri(text_companion=self._android_qr) or ""
        self.btn_qr_format.setText("Show Windows QR" if self._android_qr else "Show Android QR")
        self._render_qr_pixmap(self._current_pairing_uri)

    def _cancel_responder_back(self) -> None:
        self._poll_timer.stop()
        self._poll_mode = "none"
        self.controller.cancel_pairing()
        self._show_step_choose()

    def _show_step_discover(self) -> None:
        self.discover_err.hide()
        self._update_stepper_style(2)
        self._poll_mode = "discover"
        self._refresh_discovered_list()
        self._poll_timer.start()
        self.stack.setCurrentWidget(self._page_discover)

    def _toggle_manual_box(self) -> None:
        self._manual_expanded = not self._manual_expanded
        self.manual_card.setVisible(self._manual_expanded)
        self.btn_toggle_manual._icon_name = "chevron_down" if self._manual_expanded else "chevron_right"  # noqa: SLF001
        self.btn_toggle_manual.refresh_icon(self._ds.colors)

    def _refresh_discovered_list(self) -> None:
        snap = self.controller.snapshot()
        self._discovered_cache = snap.discovered_peers
        prev_row = self.list_nearby.currentRow()
        self.list_nearby.clear()
        for cand in self._discovered_cache:
            kind = "Simulated" if cand.is_simulated else "Physical PC"
            item = QListWidgetItem(f"{cand.device_name}  [{kind}]  —  {cand.host}:{cand.port}")
            self.list_nearby.addItem(item)
        if 0 <= prev_row < len(self._discovered_cache):
            self.list_nearby.setCurrentRow(prev_row)
        if self._discovered_cache:
            self._lbl_discover_status.setText(f"Found {len(self._discovered_cache)} device(s) on local network. Select one and click Next.")
        else:
            self._lbl_discover_status.setText("No mDNS devices seen yet — open Manual IP & Port above if Wi-Fi isolates discovery.")

    def _go_pin_step(self) -> None:
        c = self._ds.colors
        self.discover_err.hide()
        row = self.list_nearby.currentRow()
        if 0 <= row < len(self._discovered_cache):
            cand = self._discovered_cache[row]
            self._selected_host = cand.host
            self._selected_port = cand.port
            tag = "Simulated" if cand.is_simulated else "Physical"
            self._selected_label = f"{cand.device_name} ({tag})"
            self._show_step_pin_entry()
            return
        if self._manual_expanded:
            host = self.edit_host.text().strip()
            port_s = self.edit_port.text().strip()
            if not host or not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
                self.discover_err.set_message("Enter a valid host/IP address and port (1–65535).", c)
                self.discover_err.show()
                return
            self._selected_host = host
            self._selected_port = int(port_s)
            self._selected_label = f"{host}:{port_s}"
            self._show_step_pin_entry()
            return
        self.discover_err.set_message("Select a nearby device from the list, or expand Manual IP & Port.", c)
        self.discover_err.show()

    def _show_step_pin_entry(self) -> None:
        self._poll_timer.stop()
        self._poll_mode = "none"
        self.pin_err.hide()
        self.edit_pin.clear()
        self._lbl_pin_title.setText(f"Pair with {self._selected_label}")
        self._lbl_pin_target.setText(f"Target endpoint: {self._selected_host}:{self._selected_port}")
        self.btn_verify_pair.setEnabled(True)
        self.btn_verify_pair.setText("Verify & Pair")
        self.btn_pin_back.setEnabled(True)
        self._update_stepper_style(3)
        self.stack.setCurrentWidget(self._page_pin)
        self.edit_pin.setFocus()

    def _submit_pin(self) -> None:
        if self._pairing_in_flight:
            return
        c = self._ds.colors
        pin = self.edit_pin.text().replace(" ", "").strip()
        if len(pin) < 4:
            self.pin_err.set_message("Enter the 6-digit PIN displayed on the other computer.", c)
            self.pin_err.show()
            return
        self.pin_err.hide()
        self._pairing_in_flight = True
        self.btn_verify_pair.setEnabled(False)
        self.btn_verify_pair.setText("Authenticating…")
        self.btn_pin_back.setEnabled(False)

        host = self._selected_host
        port = self._selected_port

        def confirm_sas(sas_code: str, peer_name: str, fp_hex: str) -> bool:
            ev = threading.Event()
            result_box: list[bool] = [False]
            self._sas_prompt_requested.emit(sas_code, peer_name, fp_hex, ev, result_box)
            ev.wait(timeout=60.0)
            return result_box[0]

        def worker() -> None:
            try:
                peer, sas = self.controller.pair_with_sync(
                    host, port, pin, timeout=65.0, confirm_sas=confirm_sas
                )
                self._pairing_succeeded.emit(peer, sas)
            except Exception as exc:
                msg = str(exc) or exc.__class__.__name__
                if isinstance(exc, (TimeoutError, ConnectionRefusedError, OSError)) or "timed out" in msg.lower():
                    friendly = (
                        f"Could not reach {host}:{port} ({msg}). Confirm Universal Clipboard is running on the other PC "
                        "and Windows Firewall allows Private network access."
                    )
                else:
                    friendly = f"Pairing verification failed: {msg}"
                self._pairing_failed.emit(friendly)

        threading.Thread(target=worker, daemon=True).start()

    def _on_sas_prompt_requested(
        self, sas_code: str, peer_name: str, fp_hex: str, ev: threading.Event, result_box: list[bool]
    ) -> None:
        from PySide6.QtWidgets import QMessageBox

        reply = QMessageBox.question(
            self,
            "Confirm Pairing Security Code (SAS)",
            (
                f"Confirm that '{peer_name}' displays this matching 6-digit code:\n\n"
                f"    {sas_code}\n\n"
                f"TLS Fingerprint: {fp_hex[:16]}…\n\n"
                "Only approve if both devices show the exact same code."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        result_box[0] = reply == QMessageBox.StandardButton.Yes
        ev.set()

    def _render_qr_pixmap(self, payload: str) -> None:
        if not payload:
            self._lbl_qr.clear()
            return
        try:
            matrix = encode_qr_matrix(payload)
        except Exception:
            self._lbl_qr.clear()
            return
        size = len(matrix)
        quiet = 4
        total = size + 2 * quiet
        scale = max(2, min(4, 128 // max(1, total)))
        img_px = total * scale
        img = QImage(img_px, img_px, QImage.Format.Format_RGB32)
        img.fill(QColor(255, 255, 255))
        black = QColor(15, 23, 42).rgb()
        for r_idx, row in enumerate(matrix):
            for c_idx, dark in enumerate(row):
                if dark:
                    px0 = (c_idx + quiet) * scale
                    py0 = (r_idx + quiet) * scale
                    for dy in range(scale):
                        for dx in range(scale):
                            img.setPixel(px0 + dx, py0 + dy, black)
        self._lbl_qr.setPixmap(QPixmap.fromImage(img))

    def _submit_uri(self) -> None:
        if self._pairing_in_flight:
            return
        c = self._ds.colors
        uri = self.edit_pairing_uri.text().strip()
        if not uri.startswith("uclip-pair://"):
            self.discover_err.set_message("Paste a complete uclip-pair://v1?... token from the other PC.", c)
            self.discover_err.show()
            return
        self.discover_err.hide()
        self._pairing_in_flight = True
        self.btn_pair_uri.setEnabled(False)
        self.btn_next_pin.setEnabled(False)

        def worker() -> None:
            try:
                peer, sas = self.controller.pair_with_uri_sync(uri)
                self._pairing_succeeded.emit(peer, sas)
            except Exception as exc:
                self._pairing_failed.emit(f"URI pairing failed: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _on_sas_prompt_requested(
        self, sas_code: str, peer_name: str, fp_hex: str, ev: threading.Event, result_box: list[bool]
    ) -> None:
        from PySide6.QtWidgets import QMessageBox

        reply = QMessageBox.question(
            self,
            "Confirm Pairing Security Code (SAS)",
            (
                f"Confirm that '{peer_name}' displays this matching 6-digit code:\n\n"
                f"    {sas_code}\n\n"
                f"TLS Fingerprint: {fp_hex[:16]}…\n\n"
                "Only approve if both devices show the exact same code."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        result_box[0] = reply == QMessageBox.StandardButton.Yes
        ev.set()

    def _on_pair_worker_success(self, peer, sas: str) -> None:
        self._pairing_in_flight = False
        if hasattr(self, "btn_pair_uri"):
            self.btn_pair_uri.setEnabled(True)
        if hasattr(self, "btn_next_pin"):
            self.btn_next_pin.setEnabled(True)
        self._show_step_confirmed(
            peer_name=peer.device_name,
            is_simulated=peer.is_simulated,
            sas_code=sas,
            cert_fp_short=peer.cert_fingerprint_sha256[:16],
        )

    def _on_pair_worker_fail(self, friendly: str) -> None:
        self._pairing_in_flight = False
        if hasattr(self, "btn_pair_uri"):
            self.btn_pair_uri.setEnabled(True)
        if hasattr(self, "btn_next_pin"):
            self.btn_next_pin.setEnabled(True)
        self.btn_verify_pair.setEnabled(True)
        self.btn_verify_pair.setText("Verify & Pair")
        self.btn_pin_back.setEnabled(True)
        if self.stack.currentWidget() == self._page_discover:
            self.discover_err.set_message(friendly, self._ds.colors)
            self.discover_err.show()
        else:
            self.pin_err.set_message(friendly, self._ds.colors)
            self.pin_err.show()

    def _show_step_confirmed(
        self,
        *,
        peer_name: str,
        is_simulated: bool,
        sas_code: str | None,
        cert_fp_short: str = "",
    ) -> None:
        self._poll_timer.stop()
        self._poll_mode = "none"
        c = self._ds.colors
        self._update_stepper_style(4)
        self._lbl_ok_icon.setPixmap(render_svg_pixmap("shield_check", color=c.success, size=44))
        self._lbl_ok_peer.setText(peer_name)
        self._lbl_ok_kind.setText("Simulated Device" if is_simulated else "Trusted Windows Device")
        if sas_code:
            self._lbl_sas_code.setText(f"Security Verification Code (SAS): {sas_code}")
            self._lbl_sas_code.setStyleSheet(f"color: {c.accent}; font-size: 16px; font-weight: 700;")
        else:
            self._lbl_sas_code.setText("Trusted Certificate Exchanged")
        self._lbl_fp_pin.setText(f"Pinned TLS Fingerprint: {cert_fp_short}…" if cert_fp_short else "")
        self.stack.setCurrentWidget(self._page_confirmed)

    def _on_poll_tick(self) -> None:
        if self._poll_mode == "discover":
            self._refresh_discovered_list()
        elif self._poll_mode == "responder":
            current_peers = self.controller.trust_store.list_peers()
            new_or_refreshed = [
                pr
                for pr in current_peers
                if pr.device_id not in self._initial_peer_ids
                or self._initial_paired_times.get(pr.device_id) != pr.paired_at_iso
            ]
            if new_or_refreshed:
                newest = new_or_refreshed[-1]
                sas_info = self.controller.pairing_manager.last_sas_info(newest.device_id)
                self._show_step_confirmed(
                    peer_name=newest.device_name,
                    is_simulated=newest.is_simulated,
                    sas_code=sas_info[0] if sas_info else None,
                    cert_fp_short=(sas_info[1] if sas_info else newest.cert_fingerprint_sha256[:16]),
                )
                return
            active = self.controller.pairing_manager.active_challenge()
            if active is None:
                self._lbl_pin_timer.setText("PIN expired or locked. Click Back to generate a fresh PIN.")
                self._pin_bar.set_progress(0.0, role="danger")
                self._poll_timer.stop()
                return
            rem = active.seconds_remaining()
            self._lbl_pin_timer.setText(f"Expires in {rem}s • Up to {active.remaining_attempts} attempt(s)")
            self._pin_bar.set_progress(min(1.0, rem / 120.0), role="accent")

    def _open_network_help(self) -> None:
        dlg = NetworkHelpDialog(self.controller, self._ds, parent=self)
        dlg.exec()

    def _copy_text(self, value: str) -> None:
        self.controller.copy_pairing_text(value)
