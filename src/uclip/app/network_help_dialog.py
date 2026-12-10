"""Plain-language Network & Firewall Diagnostics window."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from uclip.app.controller import ApplicationController
from uclip.app.theme import (
    FONT_BODY,
    FONT_BODY_BOLD,
    FONT_HEADING,
    FONT_MONO,
    FONT_SMALL,
    FONT_TITLE,
    ThemePalette,
    apply_window_icon,
    make_flat_button,
)


class NetworkHelpDialog:
    """Shows local Wi-Fi IPs, Windows Firewall profile, and practical connection checks."""

    def __init__(
        self,
        parent: tk.Misc,
        controller: ApplicationController,
        palette: ThemePalette,
        *,
        on_refreshed=None,
    ) -> None:
        self.controller = controller
        self.palette = palette
        self.on_refreshed = on_refreshed

        self.win = tk.Toplevel(parent)
        self.win.title("Network & Firewall Help — Universal Clipboard")
        self.win.geometry("580x680")
        self.win.minsize(500, 520)
        self.win.configure(bg=palette.bg)
        apply_window_icon(self.win)
        self.win.transient(parent)

        self.container = tk.Frame(self.win, bg=palette.bg, padx=16, pady=14)
        self.container.pack(fill=tk.BOTH, expand=True)

        self._render()

    def _render(self) -> None:
        for child in self.container.winfo_children():
            child.destroy()

        p = self.palette
        diag = self.controller.get_network_diagnostics()
        snap = self.controller.snapshot()

        tk.Label(self.container, text="Network & Firewall Help", font=FONT_TITLE, fg=p.text, bg=p.bg).pack(
            anchor=tk.W
        )
        tk.Label(
            self.container,
            text="Use this diagnostic view when pairing or reconnecting between two Windows PCs on the same Wi-Fi.",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.bg,
            wraplength=520,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(2, 10))

        footer = tk.Frame(self.container, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))
        make_flat_button(
            footer,
            text="Refresh & Retry Connections",
            command=self._refresh_network,
            palette=p,
            primary=True,
        ).pack(side=tk.LEFT)
        make_flat_button(footer, text="Close", command=self.win.destroy, palette=p).pack(side=tk.RIGHT)

        scroll_host = tk.Frame(self.container, bg=p.bg)
        scroll_host.pack(fill=tk.BOTH, expand=True)
        canvas = tk.Canvas(scroll_host, bg=p.bg, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(scroll_host, orient=tk.VERTICAL, command=canvas.yview)
        body = tk.Frame(canvas, bg=p.bg)
        wrap_id = canvas.create_window((0, 0), window=body, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        body.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(wrap_id, width=e.width))

        # Card 1: Connection Address Summary
        card = tk.Frame(
            body,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        card.pack(fill=tk.X, pady=(0, 10))
        tk.Label(card, text="This Computer", font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(anchor=tk.W, pady=(0, 6))

        ip_text = diag.primary_ipv4 or "Unavailable (connect to Wi-Fi or Ethernet)"
        all_ips = ", ".join(diag.lan_ipv4s) if diag.lan_ipv4s else "None"
        fw_text = (
            f"{diag.firewall_profile or 'Unknown'} profile (Firewall {'ON' if diag.firewall_enabled else 'OFF'})"
            if diag.firewall_enabled is not None
            else "Unknown"
        )
        mdns_text = "Active (_uclip._tcp.local.)" if diag.mdns_active else "Inactive"

        rows = [
            ("Device Name:", snap.device_name),
            ("Best LAN Address:", f"{ip_text}:{diag.listen_port}"),
            ("All LAN IPs:", all_ips),
            ("Windows Firewall:", fw_text),
            ("Nearby Discovery:", mdns_text),
        ]
        for label, val in rows:
            r = tk.Frame(card, bg=p.card_bg)
            r.pack(fill=tk.X, pady=2)
            tk.Label(r, text=label, width=18, anchor=tk.W, font=FONT_SMALL, fg=p.muted, bg=p.card_bg).pack(side=tk.LEFT)
            tk.Label(r, text=val, anchor=tk.W, font=FONT_MONO, fg=p.text, bg=p.card_bg).pack(
                side=tk.LEFT, fill=tk.X, expand=True
            )

        if diag.primary_ipv4:
            make_flat_button(
                card,
                text="Copy IP & Port for Manual Pairing",
                command=lambda: self._copy_address(f"{diag.primary_ipv4}:{diag.listen_port}"),
                palette=p,
                font=FONT_SMALL,
                padx=10,
                pady=4,
            ).pack(anchor=tk.W, pady=(8, 0))

        # Card 2: Warnings (if any)
        if diag.warnings:
            wcard = tk.Frame(
                body,
                bg=p.warning_bg,
                highlightbackground=p.warning,
                highlightthickness=1,
                padx=12,
                pady=10,
            )
            wcard.pack(fill=tk.X, pady=(0, 10))
            tk.Label(wcard, text="Attention Needed", font=FONT_BODY_BOLD, fg=p.warning, bg=p.warning_bg).pack(
                anchor=tk.W, pady=(0, 4)
            )
            for warn in diag.warnings:
                tk.Label(
                    wcard,
                    text=f"• {warn}",
                    font=FONT_SMALL,
                    fg=p.warning,
                    bg=p.warning_bg,
                    wraplength=500,
                    justify=tk.LEFT,
                ).pack(anchor=tk.W, pady=2)

        # Card 3: Quick Checklist
        ccard = tk.Frame(
            body,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        ccard.pack(fill=tk.X)
        tk.Label(ccard, text="If Devices Do Not Find Each Other", font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(
            anchor=tk.W, pady=(0, 6)
        )
        tips = [
            "1. Confirm both PCs are on the same home or office Wi-Fi (guest Wi-Fi often blocks device-to-device traffic).",
            "2. Check that your Wi-Fi network is set to Private network in Windows Settings -> Network & internet -> Wi-Fi.",
            "3. When Windows Firewall prompts for Universal Clipboard, allow access on Private networks.",
            "4. Temporarily disconnect full-tunnel VPNs if local LAN discovery is blocked, or enter the Best LAN Address manually in Add Device.",
        ]
        for tip in tips:
            tk.Label(
                ccard,
                text=tip,
                font=FONT_SMALL,
                fg=p.text,
                bg=p.card_bg,
                wraplength=500,
                justify=tk.LEFT,
            ).pack(anchor=tk.W, pady=3)

    def _copy_address(self, addr: str) -> None:
        self.win.clipboard_clear()
        self.win.clipboard_append(addr)

    def _refresh_network(self) -> None:
        self.controller.refresh_network_and_reconnect()
        self._render()
        if self.on_refreshed is not None:
            self.on_refreshed()
