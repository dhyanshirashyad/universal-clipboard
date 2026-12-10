"""Themed Network & Windows Firewall Diagnostics dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from uclip.app.controller import ApplicationController
from uclip.ui.components import ActionButton, ErrorBanner, SectionHeader, SurfaceCard
from uclip.ui.icons import render_svg_icon
from uclip.ui.tokens import DesignSystem, apply_dwm_window_theme
from uclip.ui.views._common import clear_layout


class NetworkHelpDialog(QDialog):
    """Displays local Wi-Fi/LAN NIC addresses, Windows Firewall status, and troubleshooting steps."""

    def __init__(
        self,
        controller: ApplicationController,
        ds: DesignSystem,
        *,
        on_refreshed=None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.controller = controller
        self._ds = ds
        self.on_refreshed = on_refreshed

        self.setWindowTitle("Network & Firewall Help — Universal Clipboard")
        self.setMinimumSize(540, 520)
        self.resize(620, 660)
        self.setWindowIcon(render_svg_icon("wifi", size=32))

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        hdr = SectionHeader(
            "Network & Firewall Diagnostics",
            "Check LAN visibility, Windows Firewall profile, and fallback IP addresses.",
        )
        root.addWidget(hdr)

        self._body = QVBoxLayout()
        self._body.setSpacing(12)
        root.addLayout(self._body, 1)

        foot = QHBoxLayout()
        self.btn_refresh = ActionButton("Refresh & Retry Connections", variant="primary", icon_name="refresh")
        self.btn_refresh.clicked.connect(self._refresh_network)
        btn_close = ActionButton("Close", variant="secondary")
        btn_close.clicked.connect(self.accept)
        foot.addWidget(self.btn_refresh)
        foot.addStretch(1)
        foot.addWidget(btn_close)
        root.addLayout(foot)

        self.refresh_theme()
        self._render()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        try:
            apply_dwm_window_theme(int(self.winId()), dark=self._ds.effective_dark)
        except Exception:
            pass

    def refresh_theme(self) -> None:
        self.setStyleSheet(self._ds.compile_stylesheet())
        self.btn_refresh.refresh_icon(self._ds.colors)

    def _render(self) -> None:
        clear_layout(self._body)
        c = self._ds.colors
        diag = self.controller.get_network_diagnostics()
        snap = self.controller.snapshot()

        ip_text = diag.primary_ipv4 or "Unavailable (connect to Wi-Fi or Ethernet)"
        all_ips = ", ".join(diag.lan_ipv4s) if diag.lan_ipv4s else "None"
        fw_text = (
            f"{diag.firewall_profile or 'Unknown'} profile (Firewall {'ON' if diag.firewall_enabled else 'OFF'})"
            if diag.firewall_enabled is not None
            else "Unknown"
        )
        mdns_text = "Active (_uclip._tcp.local.)" if diag.mdns_active else "Inactive"

        card1 = SurfaceCard(padding=(16, 14, 16, 14))
        h1 = QLabel("This Computer")
        h1.setProperty("role", "heading")
        card1.body_layout.addWidget(h1)

        rows = [
            ("Device Name", snap.device_name),
            ("Best LAN Address", f"{ip_text}:{diag.listen_port}"),
            ("All LAN IPs", all_ips),
            ("Windows Firewall", fw_text),
            ("Nearby Discovery", mdns_text),
        ]
        for k, v in rows:
            r = QHBoxLayout()
            lk = QLabel(k)
            lk.setProperty("role", "muted")
            lk.setFixedWidth(135)
            lv = QLabel(v)
            lv.setProperty("role", "mono")
            lv.setWordWrap(True)
            r.addWidget(lk)
            r.addWidget(lv, 1)
            card1.body_layout.addLayout(r)

        if diag.primary_ipv4:
            btn_cp = ActionButton("Copy IP & Port for Manual Pairing", variant="secondary", icon_name="copy")
            btn_cp.refresh_icon(c)
            btn_cp.clicked.connect(lambda: self._copy_address(f"{diag.primary_ipv4}:{diag.listen_port}"))
            card1.body_layout.addWidget(btn_cp, 0, Qt.AlignmentFlag.AlignLeft)
        self._body.addWidget(card1)

        if diag.warnings:
            for w in diag.warnings:
                eb = ErrorBanner(danger=False)
                eb.set_message(w, c)
                self._body.addWidget(eb)

        card2 = SurfaceCard(padding=(16, 14, 16, 14))
        h2 = QLabel("Troubleshooting Checklist")
        h2.setProperty("role", "heading")
        card2.body_layout.addWidget(h2)
        for tip in (
            "1. Confirm both Windows PCs are connected to the same private Wi-Fi or Ethernet subnet.",
            "2. Verify Windows network profile is set to Private in Windows Settings -> Network & internet.",
            "3. When Windows Firewall prompts for Universal Clipboard, allow access on Private networks.",
            "4. Temporarily disconnect full-tunnel VPNs or enter Best LAN Address manually inside Add Device.",
        ):
            lt = QLabel(tip)
            lt.setProperty("role", "secondary")
            lt.setWordWrap(True)
            card2.body_layout.addWidget(lt)
        self._body.addWidget(card2)
        self._body.addStretch(1)

    @staticmethod
    def _copy_address(addr: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(addr)

    def _refresh_network(self) -> None:
        self.controller.refresh_network_and_reconnect()
        self._render()
        if self.on_refreshed is not None:
            self.on_refreshed()
