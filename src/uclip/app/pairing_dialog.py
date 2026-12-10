"""Guided step-by-step device pairing dialog (`+ Add Device`)."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import ttk

from uclip.app.controller import ApplicationController
from uclip.app.network_help_dialog import NetworkHelpDialog
from uclip.app.theme import (
    FONT_BODY,
    FONT_BODY_BOLD,
    FONT_HEADING,
    FONT_MONO,
    FONT_PIN,
    FONT_SMALL,
    FONT_TITLE,
    ThemePalette,
    apply_window_icon,
    make_flat_button,
)
from uclip.discovery import DiscoveredPeer


class GuidedPairingDialog:
    """Guided wizard for discovering, verifying (PIN + SAS), and pairing a device."""

    def __init__(
        self,
        parent: tk.Misc,
        controller: ApplicationController,
        palette: ThemePalette,
        on_done=None,
    ) -> None:
        self.controller = controller
        self.palette = palette
        self.on_done = on_done

        self.win = tk.Toplevel(parent)
        self.win.title("Add Device — Universal Clipboard")
        self.win.geometry("540x610")
        self.win.minsize(480, 560)
        self.win.configure(bg=palette.bg)
        apply_window_icon(self.win)
        self.win.transient(parent)
        self.win.grab_set()

        self._discovered_cache: list[DiscoveredPeer] = []
        self._selected_host: str = ""
        self._selected_port: int = 0
        self._selected_label: str = ""
        self._manual_expanded = False
        self._initial_peer_ids = {p.device_id for p in self.controller.trust_store.list_peers()}
        self._poll_job: str | None = None
        self._pairing_in_flight = False

        self.container = tk.Frame(self.win, bg=palette.bg, padx=18, pady=16)
        self.container.pack(fill=tk.BOTH, expand=True)

        self.win.protocol("WM_DELETE_WINDOW", self._close)
        self._show_step_choose()

    def _clear(self) -> None:
        if self._poll_job is not None:
            try:
                self.win.after_cancel(self._poll_job)
            except tk.TclError:
                pass
            self._poll_job = None
        for child in self.container.winfo_children():
            child.destroy()

    def _close(self) -> None:
        if self._poll_job is not None:
            try:
                self.win.after_cancel(self._poll_job)
            except tk.TclError:
                pass
            self._poll_job = None
        if self.on_done is not None:
            self.on_done()
        self.win.destroy()

    def _header(self, step_label: str, title: str, subtitle: str) -> None:
        p = self.palette
        tk.Label(
            self.container,
            text=step_label.upper(),
            font=FONT_SMALL,
            fg=p.accent,
            bg=p.bg,
        ).pack(anchor=tk.W)
        tk.Label(
            self.container,
            text=title,
            font=FONT_TITLE,
            fg=p.text,
            bg=p.bg,
        ).pack(anchor=tk.W, pady=(2, 2))
        tk.Label(
            self.container,
            text=subtitle,
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.bg,
            wraplength=430,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, 14))

    def _show_step_choose(self) -> None:
        self._clear()
        p = self.palette
        self._header(
            "Step 1 of 3 · Choose Setup Role",
            "Add a Trusted Device",
            "Pair two computers on your local network using a one-time 6-digit PIN.",
        )

        # Option A: Connect to a nearby discovered device
        c1 = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=14,
        )
        c1.pack(fill=tk.X, pady=(0, 12))
        tk.Label(
            c1,
            text="Connect to another device",
            font=FONT_HEADING,
            fg=p.text,
            bg=p.card_bg,
        ).pack(anchor=tk.W)
        tk.Label(
            c1,
            text="Find a nearby computer on your Wi-Fi or enter its address, then type the 6-digit PIN shown on its screen.",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
            wraplength=400,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(4, 10))
        make_flat_button(
            c1,
            text="Find Nearby Devices ->",
            command=self._show_step_discover,
            palette=p,
            primary=True,
        ).pack(anchor=tk.W)

        # Option B: Show PIN on this device
        c2 = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=14,
        )
        c2.pack(fill=tk.X)
        tk.Label(
            c2,
            text="Show a pairing PIN on this device",
            font=FONT_HEADING,
            fg=p.text,
            bg=p.card_bg,
        ).pack(anchor=tk.W)
        tk.Label(
            c2,
            text="Generate a temporary 6-digit security PIN here so your other computer can connect to this one.",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
            wraplength=400,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(4, 10))
        make_flat_button(
            c2,
            text="Generate 6-Digit PIN",
            command=self._show_step_responder_pin,
            palette=p,
        ).pack(anchor=tk.W)

        footer = tk.Frame(self.container, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(12, 0))
        make_flat_button(footer, text="Cancel", command=self._close, palette=p).pack(side=tk.RIGHT)

    def _show_step_responder_pin(self) -> None:
        self._clear()
        p = self.palette
        self._initial_peer_ids = {peer.device_id for peer in self.controller.trust_store.list_peers()}
        self._initial_paired_times = {
            peer.device_id: peer.paired_at_iso for peer in self.controller.trust_store.list_peers()
        }
        ch = self.controller.start_pairing()
        snap = self.controller.snapshot()

        self._header(
            "Waiting for Other Device",
            "Enter This PIN on Your Other Device",
            "Open Add Device on your other computer, select this device, and enter the code below.",
        )

        card = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=18,
            pady=20,
        )
        card.pack(fill=tk.X)

        formatted_pin = f"{ch.pin[:3]} {ch.pin[3:]}" if len(ch.pin) == 6 else ch.pin
        tk.Label(card, text=formatted_pin, font=FONT_PIN, fg=p.accent, bg=p.card_bg).pack()
        lbl_timer = tk.Label(
            card,
            text=f"Expires in {ch.seconds_remaining()}s · Up to 3 attempts",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
        )
        lbl_timer.pack(pady=(6, 10))

        sim_note = "Simulated Device" if snap.local_is_simulated else "Physical PC"
        tk.Label(
            card,
            text=f"Device Name: {snap.device_name} ({sim_note})",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
        ).pack()

        best_ip = snap.local_ipv4_addresses[0] if snap.local_ipv4_addresses else "127.0.0.1"
        addr_text = f"{best_ip}:{snap.listen_port}"
        addr_row = tk.Frame(card, bg=p.card_bg)
        addr_row.pack(pady=(6, 0))
        tk.Label(
            addr_row,
            text=f"Manual Fallback Address:  {addr_text}",
            font=FONT_MONO,
            fg=p.text,
            bg=p.card_bg,
        ).pack(side=tk.LEFT)
        make_flat_button(
            addr_row,
            text="Copy",
            command=lambda a=addr_text: (self.win.clipboard_clear(), self.win.clipboard_append(a)),
            palette=p,
            font=FONT_SMALL,
            padx=8,
            pady=2,
        ).pack(side=tk.LEFT, padx=(8, 0))

        footer = tk.Frame(self.container, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(14, 0))
        make_flat_button(
            footer,
            text="<- Back",
            command=lambda: (self.controller.cancel_pairing(), self._show_step_choose()),
            palette=p,
        ).pack(side=tk.LEFT)
        make_flat_button(
            footer,
            text="Cancel",
            command=lambda: (self.controller.cancel_pairing(), self._close()),
            palette=p,
        ).pack(side=tk.RIGHT)

        def poll_wait() -> None:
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
                lbl_timer.config(text="PIN expired or locked. Click Back to generate a new PIN.", fg=p.warning)
                return
            lbl_timer.config(text=f"Expires in {active.seconds_remaining()}s · Up to {active.remaining_attempts} attempt(s)")
            self._poll_job = self.win.after(400, poll_wait)

        self._poll_job = self.win.after(400, poll_wait)

    def _show_step_discover(self) -> None:
        self._clear()
        p = self.palette
        self._header(
            "Step 2 of 3 · Discover & Select",
            "Nearby Devices",
            "Select the device you want to pair with, or expand Manual Connection if discovery is blocked.",
        )

        # Pack bottom footer BEFORE expanding cards so buttons never clip on smaller windows.
        footer = tk.Frame(self.container, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))

        card = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=12,
            pady=12,
        )
        card.pack(fill=tk.BOTH, expand=True)

        self.list_nearby = tk.Listbox(
            card,
            height=4,
            font=FONT_BODY,
            bg=p.input_bg,
            fg=p.text,
            selectbackground=p.accent,
            selectforeground=p.accent_fg,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=p.border,
        )
        self.list_nearby.pack(fill=tk.BOTH, expand=True)

        lbl_empty = tk.Label(
            card,
            text="Scanning local network (mDNS)...",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
            wraplength=460,
            justify=tk.LEFT,
        )
        lbl_empty.pack(anchor=tk.W, pady=(6, 0))

        # Advanced manual host/port disclosure
        adv_box = tk.Frame(self.container, bg=p.bg, pady=6)
        adv_box.pack(fill=tk.X)

        manual_frame = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=12,
            pady=10,
        )

        row = tk.Frame(manual_frame, bg=p.card_bg)
        row.pack(fill=tk.X)
        tk.Label(row, text="IP / Host:", font=FONT_SMALL, fg=p.muted, bg=p.card_bg).pack(side=tk.LEFT)
        entry_host = tk.Entry(row, width=18, font=FONT_MONO, bg=p.input_bg, fg=p.text, insertbackground=p.text)
        entry_host.insert(0, "127.0.0.1")
        entry_host.pack(side=tk.LEFT, padx=(6, 12))

        tk.Label(row, text="Port:", font=FONT_SMALL, fg=p.muted, bg=p.card_bg).pack(side=tk.LEFT)
        entry_port = tk.Entry(row, width=8, font=FONT_MONO, bg=p.input_bg, fg=p.text, insertbackground=p.text)
        entry_port.pack(side=tk.LEFT, padx=(6, 0))

        lbl_err = tk.Label(self.container, text="", font=FONT_SMALL, fg=p.danger, bg=p.bg, wraplength=480, justify=tk.LEFT)
        lbl_err.pack(anchor=tk.W)

        def toggle_manual() -> None:
            self._manual_expanded = not self._manual_expanded
            if self._manual_expanded:
                manual_frame.pack(fill=tk.X, before=lbl_err)
                btn_adv.config(text="▾ Hide Manual IP & Port")
            else:
                manual_frame.pack_forget()
                btn_adv.config(text="▸ Advanced: Enter IP Address & Port Manually")

        btn_adv = make_flat_button(
            adv_box,
            text="▸ Advanced: Enter IP Address & Port Manually",
            command=toggle_manual,
            palette=p,
            font=FONT_SMALL,
            padx=8,
            pady=4,
        )
        btn_adv.pack(anchor=tk.W)
        if self._manual_expanded:
            manual_frame.pack(fill=tk.X, before=lbl_err)
            btn_adv.config(text="▾ Hide Manual IP & Port")

        def refresh_list() -> None:
            snap = self.controller.snapshot()
            self._discovered_cache = snap.discovered_peers
            sel = self.list_nearby.curselection()
            prev_idx = sel[0] if sel else None
            self.list_nearby.delete(0, tk.END)
            for cand in self._discovered_cache:
                kind = "Simulated" if cand.is_simulated else "Physical"
                self.list_nearby.insert(
                    tk.END,
                    f"{cand.device_name}  [{kind}]  ({cand.host}:{cand.port})",
                )
            if prev_idx is not None and 0 <= prev_idx < len(self._discovered_cache):
                self.list_nearby.selection_set(prev_idx)
            if self._discovered_cache:
                lbl_empty.config(text=f"Found {len(self._discovered_cache)} nearby device(s). Select one to continue.")
            else:
                lbl_empty.config(text="No nearby mDNS devices found yet — use Advanced Manual Entry if needed.")
            self._poll_job = self.win.after(900, refresh_list)

        def go_next() -> None:
            sel = self.list_nearby.curselection()
            if sel and 0 <= sel[0] < len(self._discovered_cache):
                cand = self._discovered_cache[sel[0]]
                self._selected_host = cand.host
                self._selected_port = cand.port
                tag = "Simulated" if cand.is_simulated else "Physical"
                self._selected_label = f"{cand.device_name} [{tag}]"
                self._show_step_pin_entry()
                return
            if self._manual_expanded:
                host = entry_host.get().strip()
                port_s = entry_port.get().strip()
                if not host or not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
                    lbl_err.config(text="Enter a valid host/IP and port (1–65535).")
                    return
                self._selected_host = host
                self._selected_port = int(port_s)
                self._selected_label = f"{host}:{port_s}"
                self._show_step_pin_entry()
                return
            lbl_err.config(text="Select a discovered device above, or open Advanced Manual Entry.")

        make_flat_button(footer, text="<- Back", command=self._show_step_choose, palette=p).pack(side=tk.LEFT)
        make_flat_button(
            footer,
            text="Network Help",
            command=lambda: NetworkHelpDialog(self.win, self.controller, p),
            palette=p,
            font=FONT_SMALL,
        ).pack(side=tk.LEFT, padx=(8, 0))
        make_flat_button(footer, text="Next: Enter PIN ->", command=go_next, palette=p, primary=True).pack(
            side=tk.RIGHT
        )

        refresh_list()

    def _show_step_pin_entry(self) -> None:
        self._clear()
        p = self.palette
        self._header(
            "Step 3 of 3 · Verify & Pair",
            f"Pair with {self._selected_label}",
            "Enter the 6-digit PIN displayed on the other device. Both devices will verify cryptographic fingerprints over TLS 1.3.",
        )

        card = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=16,
            pady=16,
        )
        card.pack(fill=tk.X)

        tk.Label(card, text="6-Digit Pairing PIN", font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(anchor=tk.W)
        entry_pin = tk.Entry(
            card,
            font=FONT_PIN,
            width=8,
            justify=tk.CENTER,
            bg=p.input_bg,
            fg=p.text,
            insertbackground=p.text,
            relief=tk.FLAT,
            highlightbackground=p.border,
            highlightthickness=1,
        )
        entry_pin.pack(pady=(10, 8))
        entry_pin.focus_set()

        lbl_status = tk.Label(
            card,
            text=f"Target: {self._selected_host}:{self._selected_port}",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
            wraplength=400,
        )
        lbl_status.pack()

        footer = tk.Frame(self.container, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(14, 0))
        btn_back = make_flat_button(footer, text="<- Back", command=self._show_step_discover, palette=p)
        btn_back.pack(side=tk.LEFT)

        def submit_pin() -> None:
            if self._pairing_in_flight:
                return
            pin = entry_pin.get().replace(" ", "").strip()
            if len(pin) < 4:
                lbl_status.config(text="Please enter the 6-digit PIN from the other device.", fg=p.danger)
                return
            self._pairing_in_flight = True
            btn_pair.config(state=tk.DISABLED, text="Verifying...")
            btn_back.config(state=tk.DISABLED)
            lbl_status.config(text="Establishing encrypted handshake & verifying PIN...", fg=p.muted)

            def worker() -> None:
                try:
                    peer, sas = self.controller.pair_with_sync(self._selected_host, self._selected_port, pin)
                    self.win.after(
                        0,
                        lambda: self._show_step_confirmed(
                            peer_name=peer.device_name,
                            is_simulated=peer.is_simulated,
                            sas_code=sas,
                            cert_fp_short=peer.cert_fingerprint_sha256[:16],
                        ),
                    )
                except Exception as exc:
                    err_msg = str(exc) or exc.__class__.__name__
                    if isinstance(exc, (TimeoutError, ConnectionRefusedError, OSError)) or "timed out" in err_msg.lower():
                        friendly = (
                            f"Could not reach {self._selected_host}:{self._selected_port} ({err_msg}). "
                            "Make sure Universal Clipboard is open on the other PC, both are on the same Wi-Fi, "
                            "and Windows Firewall allows Private network access."
                        )
                    else:
                        friendly = f"Verification failed: {err_msg}"
                    def on_fail(msg_text: str = friendly) -> None:
                        self._pairing_in_flight = False
                        btn_pair.config(state=tk.NORMAL, text="Verify & Pair")
                        btn_back.config(state=tk.NORMAL)
                        lbl_status.config(text=msg_text, fg=p.danger)
                    self.win.after(0, on_fail)

            threading.Thread(target=worker, daemon=True).start()

        btn_pair = make_flat_button(footer, text="Verify & Pair", command=submit_pin, palette=p, primary=True)
        btn_pair.pack(side=tk.RIGHT)
        entry_pin.bind("<Return>", lambda _e: submit_pin())

    def _show_step_confirmed(
        self,
        *,
        peer_name: str,
        is_simulated: bool,
        sas_code: str | None,
        cert_fp_short: str = "",
    ) -> None:
        self._clear()
        p = self.palette
        self._pairing_in_flight = False
        self._header(
            "Pairing Complete",
            "Device Connected & Encrypted",
            "Your clipboard will now synchronize automatically when both devices are online.",
        )

        card = tk.Frame(
            self.container,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=18,
            pady=20,
        )
        card.pack(fill=tk.X)

        tk.Label(card, text="✓", font=("Segoe UI", 26, "bold"), fg=p.success, bg=p.card_bg).pack()
        kind = "Simulated Device" if is_simulated else "Physical Device"
        tk.Label(
            card,
            text=f"{peer_name}",
            font=FONT_TITLE,
            fg=p.text,
            bg=p.card_bg,
        ).pack(pady=(4, 2))
        tk.Label(card, text=kind, font=FONT_SMALL, fg=p.muted, bg=p.card_bg).pack()

        if sas_code:
            tk.Label(
                card,
                text=f"Security Verification Code (SAS): {sas_code}",
                font=FONT_BODY_BOLD,
                fg=p.accent,
                bg=p.card_bg,
            ).pack(pady=(12, 2))
            if cert_fp_short:
                tk.Label(
                    card,
                    text=f"Pinned Peer Fingerprint: {cert_fp_short}...",
                    font=FONT_MONO,
                    fg=p.muted,
                    bg=p.card_bg,
                ).pack(pady=(0, 4))
            tk.Label(
                card,
                text="Verify this 6-digit code matches the other computer to confirm no intermediary intercepted pairing.",
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_bg,
                wraplength=410,
            ).pack()

        footer = tk.Frame(self.container, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(14, 0))
        make_flat_button(footer, text="Done", command=self._close, palette=p, primary=True).pack(side=tk.RIGHT)
