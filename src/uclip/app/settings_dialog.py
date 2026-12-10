"""Plain-language Settings window for sync rules, privacy protection, theme, and paired devices."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from uclip.app.controller import ApplicationController
from uclip.app.network_help_dialog import NetworkHelpDialog
from uclip.app.startup import StartupError
from uclip.app.theme import (
    FONT_BODY,
    FONT_BODY_BOLD,
    FONT_HEADING,
    FONT_SMALL,
    FONT_TITLE,
    ThemePalette,
    apply_window_icon,
    make_flat_button,
)


class SettingsDialog:
    """User-friendly preferences and per-device permissions dialog."""

    def __init__(
        self,
        parent: tk.Misc,
        controller: ApplicationController,
        palette: ThemePalette,
        *,
        on_theme_change,
        on_changed=None,
    ) -> None:
        self.controller = controller
        self.palette = palette
        self.on_theme_change = on_theme_change
        self.on_changed = on_changed

        self.win = tk.Toplevel(parent)
        self.win.title("Settings — Universal Clipboard")
        self.win.geometry("560x680")
        self.win.minsize(490, 540)
        self.win.configure(bg=palette.bg)
        apply_window_icon(self.win)
        self.win.transient(parent)
        self.win.grab_set()

        snap = self.controller.snapshot()
        self.var_sync = tk.BooleanVar(master=self.win, value=snap.sync_enabled)
        self.var_send = tk.BooleanVar(master=self.win, value=snap.send_enabled)
        self.var_recv = tk.BooleanVar(master=self.win, value=snap.receive_enabled)
        self.var_auto = tk.BooleanVar(master=self.win, value=snap.auto_apply_remote)
        self.var_priv = tk.BooleanVar(
            master=self.win,
            value=snap.respect_os_privacy_formats and snap.sensitive_pattern_filter,
        )
        self.var_lock_pause = tk.BooleanVar(master=self.win, value=snap.pause_on_screen_lock)
        self.var_hide_tray = tk.BooleanVar(master=self.win, value=snap.hide_to_tray_on_close)
        self.var_start_boot = tk.BooleanVar(master=self.win, value=snap.start_on_boot)
        self.var_notifications = tk.BooleanVar(master=self.win, value=snap.notifications_enabled)
        self.var_file_sync = tk.BooleanVar(master=self.win, value=snap.file_sync_enabled)
        self.var_auto_files = tk.BooleanVar(master=self.win, value=snap.auto_accept_files)
        self.var_max_file_mb = tk.StringVar(
            master=self.win,
            value=str(max(1, snap.max_file_transfer_bytes // (1024 * 1024))),
        )
        self.var_theme = tk.StringVar(master=self.win, value=palette.name)

        self._build()
        self.win.protocol("WM_DELETE_WINDOW", self._close)

    def _build(self) -> None:
        p = self.palette
        outer = tk.Frame(self.win, bg=p.bg, padx=16, pady=14)
        outer.pack(fill=tk.BOTH, expand=True)

        tk.Label(outer, text="Settings", font=FONT_TITLE, fg=p.text, bg=p.bg).pack(anchor=tk.W, pady=(0, 8))

        footer = tk.Frame(outer, bg=p.bg)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))
        make_flat_button(
            footer,
            text="Network & Firewall Help",
            command=lambda: NetworkHelpDialog(self.win, self.controller, p),
            palette=p,
            font=FONT_SMALL,
        ).pack(side=tk.LEFT)
        make_flat_button(footer, text="Close", command=self._close, palette=p, primary=True).pack(side=tk.RIGHT)

        # Scrollable middle container so every setting and device row remains accessible
        scroll_host = tk.Frame(outer, bg=p.bg)
        scroll_host.pack(fill=tk.BOTH, expand=True)

        canvas = tk.Canvas(scroll_host, bg=p.bg, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(scroll_host, orient=tk.VERTICAL, command=canvas.yview)
        wrap = tk.Frame(canvas, bg=p.bg)
        wrap_id = canvas.create_window((0, 0), window=wrap, anchor="nw")

        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        wrap.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(wrap_id, width=e.width))

        def _on_mousewheel(event: tk.Event) -> None:
            if canvas.winfo_exists():
                canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        self.win.bind("<MouseWheel>", _on_mousewheel)

        # Section 1: Sync Behavior
        sync_card = self._make_card(wrap, "Synchronization")
        self._add_toggle(
            sync_card,
            "Automatic clipboard synchronization",
            "Watch for copied text and sync with connected devices.",
            self.var_sync,
        )
        self._add_toggle(
            sync_card,
            "Send copied text to paired devices",
            "Allow this device to share local text copies.",
            self.var_send,
        )
        self._add_toggle(
            sync_card,
            "Receive clipboard text from paired devices",
            "Allow incoming items from trusted devices.",
            self.var_recv,
        )
        self._add_toggle(
            sync_card,
            "Automatically apply incoming content",
            "When off, incoming items wait in your Clipboard Inbox for manual approval.",
            self.var_auto,
        )

        # Section 2: Privacy & Sensitive Content
        priv_card = self._make_card(wrap, "Privacy & Sensitive Content")
        self._add_toggle(
            priv_card,
            "Sensitive clipboard protection (recommended)",
            "Honors OS clipboard exclusion markers and blocks recognizable private keys and API tokens.",
            self.var_priv,
        )
        self._add_toggle(
            priv_card,
            "Pause sync while Windows screen is locked (recommended)",
            "Suppresses automatic clipboard capture and holds incoming updates in your Inbox while locked.",
            self.var_lock_pause,
        )
        tk.Label(
            priv_card,
            text="Important: Sensitive-content detection cannot guarantee catching every password, PIN, or personal secret. Pause sync before copying sensitive credentials.",
            font=FONT_SMALL,
            fg=p.warning,
            bg=p.warning_bg,
            wraplength=460,
            justify=tk.LEFT,
            padx=10,
            pady=8,
        ).pack(fill=tk.X, pady=(6, 0))

        # Section 3: File & Folder Transfers (V0.4)
        file_card = self._make_card(wrap, "File & Folder Transfers")
        self._add_toggle(
            file_card,
            "Enable file & folder clipboard transfers",
            "Streams copied File Explorer selections directly across connected devices cleanly over TLS 1.3 + AEAD.",
            self.var_file_sync,
        )
        self._add_toggle(
            file_card,
            "Automatically accept incoming files",
            "When off, incoming file offers pause until you click Accept in the main window.",
            self.var_auto_files,
        )
        f_lim = tk.Frame(file_card, bg=p.card_bg)
        f_lim.pack(fill=tk.X, pady=(4, 0))
        tk.Label(f_lim, text="Max transfer limit (MiB):", font=FONT_SMALL, fg=p.text, bg=p.card_bg).pack(side=tk.LEFT)
        tk.Entry(
            f_lim,
            textvariable=self.var_max_file_mb,
            width=7,
            font=FONT_SMALL,
            bg=p.input_bg,
            fg=p.text,
            relief=tk.FLAT,
            highlightbackground=p.border,
            highlightthickness=1,
        ).pack(side=tk.LEFT, padx=(6, 6))
        make_flat_button(
            f_lim,
            text="Apply Limit",
            command=self._save_file_limit,
            palette=p,
            font=FONT_SMALL,
            padx=8,
            pady=2,
        ).pack(side=tk.LEFT)
        make_flat_button(
            f_lim,
            text="Clear Staged Files",
            command=self._clear_staging,
            palette=p,
            font=FONT_SMALL,
            padx=8,
            pady=2,
        ).pack(side=tk.RIGHT)

        # Section 4: Background, System Tray & Startup (V0.2.3)
        tray_card = self._make_card(wrap, "System Tray, Startup & Notifications")
        self._add_toggle(
            tray_card,
            "Keep running in system tray when closing window",
            "Clicking X hides Universal Clipboard so sync continues in background. Use Exit in the tray menu or main footer to quit completely.",
            self.var_hide_tray,
        )
        self._add_toggle(
            tray_card,
            "Start automatically when I sign in to Windows",
            "Launches silently in the system tray via standard user startup (no administrator privileges required).",
            self.var_start_boot,
        )
        self._add_toggle(
            tray_card,
            "Show nonintrusive Windows notifications",
            "Notifies on pairing, unexpected disconnects/reconnections, and security errors. Never triggers for routine copies.",
            self.var_notifications,
        )

        # Section 4: Appearance
        theme_card = self._make_card(wrap, "Appearance")
        trow = tk.Frame(theme_card, bg=p.card_bg)
        trow.pack(fill=tk.X)
        tk.Label(trow, text="Theme:", font=FONT_BODY, fg=p.text, bg=p.card_bg).pack(side=tk.LEFT)
        for label, val in [("Light", "light"), ("Dark", "dark")]:
            tk.Radiobutton(
                trow,
                text=label,
                value=val,
                variable=self.var_theme,
                command=lambda: self.on_theme_change(self.var_theme.get()),
                bg=p.card_bg,
                fg=p.text,
                selectcolor=p.card_alt_bg,
                activebackground=p.card_bg,
                activeforeground=p.text,
                font=FONT_BODY,
            ).pack(side=tk.LEFT, padx=(14, 0))

        # Section 4: Device Permissions & Removal
        dev_card = self._make_card(wrap, "Device Permissions, Disconnect & Revocation", expand=False)
        tk.Label(
            dev_card,
            text="Pause Sync stops all clipboard sharing temporarily. Disconnect closes one device's connection while keeping trust keys. Remove permanently revokes trust until re-paired.",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
            wraplength=470,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(0, 8))
        self.devices_frame = tk.Frame(dev_card, bg=p.card_bg)
        self.devices_frame.pack(fill=tk.X)
        self._render_devices()

    def _make_card(self, parent: tk.Misc, title: str, *, expand: bool = False) -> tk.Frame:
        p = self.palette
        card = tk.Frame(
            parent,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        card.pack(fill=tk.BOTH if expand else tk.X, expand=expand, pady=(0, 10))
        tk.Label(card, text=title, font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(anchor=tk.W, pady=(0, 6))
        return card

    def _add_toggle(self, parent: tk.Misc, label: str, hint: str, var: tk.BooleanVar) -> None:
        p = self.palette
        row = tk.Frame(parent, bg=p.card_bg)
        row.pack(fill=tk.X, pady=(2, 4))
        ttk.Checkbutton(row, text=label, variable=var, command=self._save_flags).pack(anchor=tk.W)
        tk.Label(
            row,
            text=hint,
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
            wraplength=420,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, padx=(22, 0))

    def _save_flags(self) -> None:
        priv = self.var_priv.get()
        want_boot = self.var_start_boot.get()
        try:
            self.controller.set_sync_flags(
                sync_enabled=self.var_sync.get(),
                send_enabled=self.var_send.get(),
                receive_enabled=self.var_recv.get(),
                auto_apply_remote=self.var_auto.get(),
                respect_os_privacy_formats=priv,
                sensitive_pattern_filter=priv,
                pause_on_screen_lock=self.var_lock_pause.get(),
                hide_to_tray_on_close=self.var_hide_tray.get(),
                start_on_boot=want_boot,
                notifications_enabled=self.var_notifications.get(),
                file_sync_enabled=self.var_file_sync.get(),
                auto_accept_files=self.var_auto_files.get(),
            )
        except StartupError as exc:
            self.var_start_boot.set(self.controller.config.start_on_boot)
            messagebox.showerror("Startup Setting Error", str(exc), parent=self.win)
        if self.on_changed is not None:
            self.on_changed()

    def _save_file_limit(self) -> None:
        try:
            mb = int(self.var_max_file_mb.get().strip())
            if mb < 1 or mb > 16384:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid Limit", "Enter a whole number between 1 and 16384 MiB.", parent=self.win)
            self.var_max_file_mb.set(str(max(1, self.controller.config.max_file_transfer_bytes // (1024 * 1024))))
            return
        self.controller.set_sync_flags(max_file_transfer_bytes=mb * 1024 * 1024)
        if self.on_changed is not None:
            self.on_changed()

    def _clear_staging(self) -> None:
        removed = self.controller.clear_file_staging()
        messagebox.showinfo("Staging Cleared", f"Removed {removed} staged transfer folder(s).", parent=self.win)
        if self.on_changed is not None:
            self.on_changed()

    def _render_devices(self) -> None:
        p = self.palette
        for child in self.devices_frame.winfo_children():
            child.destroy()

        snap = self.controller.snapshot()
        peers = snap.paired_peers
        disconnected_ids = snap.temporarily_disconnected_peer_ids
        if not peers:
            tk.Label(
                self.devices_frame,
                text="No paired devices yet.",
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_bg,
            ).pack(anchor=tk.W, pady=6)
            return

        for peer in peers:
            row = tk.Frame(
                self.devices_frame,
                bg=p.card_alt_bg,
                highlightbackground=p.border,
                highlightthickness=1,
                padx=10,
                pady=6,
            )
            row.pack(fill=tk.X, pady=3)
            kind = "Simulated" if peer.is_simulated else "Physical"
            is_temp_off = peer.device_id in disconnected_ids
            tk.Label(
                row,
                text=f"{peer.device_name} ({kind} · {peer.short_id})",
                font=FONT_BODY_BOLD,
                fg=p.text,
                bg=p.card_alt_bg,
            ).pack(side=tk.LEFT)

            v_send = tk.BooleanVar(master=self.win, value=peer.allow_send)
            v_recv = tk.BooleanVar(master=self.win, value=peer.allow_receive)

            def make_perm_cb(did: str, s_var: tk.BooleanVar, r_var: tk.BooleanVar):
                return lambda: self.controller.set_peer_permissions(
                    did, allow_send=s_var.get(), allow_receive=r_var.get()
                )

            cb = make_perm_cb(peer.device_id, v_send, v_recv)
            make_flat_button(
                row,
                text="Revoke Trust",
                command=lambda did=peer.device_id, nm=peer.device_name: self._remove_peer(did, nm),
                palette=p,
                danger=True,
                font=FONT_SMALL,
                padx=8,
                pady=3,
            ).pack(side=tk.RIGHT)
            make_flat_button(
                row,
                text="Reconnect" if is_temp_off else "Disconnect",
                command=lambda did=peer.device_id, off=is_temp_off: self._toggle_disconnect_peer(did, off),
                palette=p,
                font=FONT_SMALL,
                padx=8,
                pady=3,
            ).pack(side=tk.RIGHT, padx=(0, 6))
            tk.Checkbutton(
                row,
                text="Receive",
                variable=v_recv,
                command=cb,
                bg=p.card_alt_bg,
                fg=p.text,
                selectcolor=p.card_bg,
                activebackground=p.card_alt_bg,
                font=FONT_SMALL,
            ).pack(side=tk.RIGHT, padx=(4, 8))
            tk.Checkbutton(
                row,
                text="Send",
                variable=v_send,
                command=cb,
                bg=p.card_alt_bg,
                fg=p.text,
                selectcolor=p.card_bg,
                activebackground=p.card_alt_bg,
                font=FONT_SMALL,
            ).pack(side=tk.RIGHT, padx=(4, 4))

    def _toggle_disconnect_peer(self, device_id: str, currently_disconnected: bool) -> None:
        if currently_disconnected:
            self.controller.reconnect_peer_sync(device_id)
        else:
            self.controller.disconnect_peer_sync(device_id)
        self._render_devices()
        if self.on_changed is not None:
            self.on_changed()

    def _remove_peer(self, device_id: str, device_name: str) -> None:
        if messagebox.askyesno(
            "Remove Paired Device",
            f"Disconnect and remove '{device_name}'? Future clipboard sync with this device will be blocked until paired again.",
            parent=self.win,
        ):
            self.controller.revoke_peer_sync(device_id)
            self._render_devices()
            if self.on_changed is not None:
                self.on_changed()

    def _close(self) -> None:
        if self.on_changed is not None:
            self.on_changed()
        self.win.destroy()
