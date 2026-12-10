"""Minimalist desktop utility UI for Universal Clipboard v0.2.2."""

from __future__ import annotations

import os
import queue
import sys
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import TYPE_CHECKING

from uclip import __version__
from uclip.app.controller import AppStatusSnapshot, ApplicationController
from uclip.app.developer_window import DeveloperModeWindow
from uclip.app.network_help_dialog import NetworkHelpDialog
from uclip.app.pairing_dialog import GuidedPairingDialog
from uclip.app.settings_dialog import SettingsDialog
from uclip.app.tray_icon import WindowsSystemTray, build_tray_status_model
from uclip.files import TransferDirection, TransferProgress, TransferState
from uclip.network import PeerConnectionState

if TYPE_CHECKING:
    from uclip.app.single_instance import SingleInstanceGuard
from uclip.app.theme import (
    DARK_THEME,
    FONT_BODY,
    FONT_BODY_BOLD,
    FONT_HEADING,
    FONT_SMALL,
    FONT_TITLE,
    LIGHT_THEME,
    ThemePalette,
    apply_ttk_theme,
    apply_window_icon,
    make_flat_button,
)
from uclip.sync import EventOutcome, InboxItem


def _format_age(received_monotonic: float) -> str:
    secs = max(0, int(time.monotonic() - received_monotonic))
    if secs < 5:
        return "just now"
    if secs < 60:
        return f"{secs}s ago"
    mins = secs // 60
    return f"{mins}m ago"


def _format_bytes(num: int) -> str:
    if num >= 1_073_741_824:
        return f"{num / (1024 * 1024 * 1024):.2f} GiB"
    if num >= 1_048_576:
        return f"{num / (1024 * 1024):.1f} MiB"
    if num >= 1024:
        return f"{num / 1024:.1f} KiB"
    return f"{num} B"


def _format_transfer_detail(tr: TransferProgress) -> str:
    if tr.state == TransferState.AWAITING_APPROVAL:
        return f"Waiting your approval · {_format_bytes(tr.total_bytes)}"
    if tr.state in (TransferState.QUEUED, TransferState.OFFERING):
        return f"Preparing encrypted transfer · {_format_bytes(tr.total_bytes)}"
    if tr.state == TransferState.TRANSFERRING:
        pct = int(tr.fraction * 100)
        spd = f"{tr.speed_bps / (1024 * 1024):.1f} MB/s" if tr.speed_bps >= 1024 * 1024 else f"{tr.speed_bps / 1024:.0f} KB/s"
        eta = f" · ~{max(1, int(tr.eta_seconds))}s" if tr.eta_seconds is not None and tr.eta_seconds > 0.5 else ""
        return f"{pct}% · {_format_bytes(tr.bytes_transferred)} / {_format_bytes(tr.total_bytes)} · {spd}{eta}"
    if tr.state == TransferState.FINALIZING:
        return f"Verifying SHA-256 & staging ({_format_bytes(tr.total_bytes)})"
    if tr.state == TransferState.COMPLETED:
        if tr.direction == TransferDirection.INCOMING:
            return f"Ready to paste (Ctrl+V) · {_format_bytes(tr.total_bytes)}"
        return f"Delivered & verified · {_format_bytes(tr.total_bytes)}"
    if tr.state == TransferState.CANCELLED:
        return f"Cancelled ({tr.error or 'stopped'})"
    if tr.state == TransferState.REJECTED:
        return f"Declined ({tr.error or 'rejected'})"
    return f"Failed: {tr.error or 'error'}"


def _friendly_inbox_reason(reason: str) -> str:
    mapping = {
        "fresh_local_copy_protected": "Held to protect your recent local copy",
        "manual_inbox_mode": "Waiting for your approval",
        "stale_relative_to_newer_clipboard": "Newer clipboard item already active",
        "screen_locked_held": "Held while Windows screen was locked",
        "system_suspended_held": "Held while computer was entering sleep",
    }
    return mapping.get(reason, "Waiting for approval")


class UniversalClipboardGUI:
    """Clean, minimalist desktop utility UI with progressive disclosure."""

    def __init__(
        self,
        controller: ApplicationController,
        *,
        initial_theme: str = "light",
        single_instance_guard: SingleInstanceGuard | None = None,
        start_hidden: bool = False,
        enable_tray: bool = True,
    ) -> None:
        self.controller = controller
        self._single_instance_guard = single_instance_guard
        self._start_hidden = start_hidden
        self._enable_tray = enable_tray and (sys.platform == "win32")
        self._tray: WindowsSystemTray | None = None
        self._hidden_notice_shown = False
        self._is_closing = False
        self._ui_actions: queue.SimpleQueue = queue.SimpleQueue()
        self.palette: ThemePalette = DARK_THEME if initial_theme == "dark" else LIGHT_THEME

        self.root = tk.Tk()
        self.root.title(f"Universal Clipboard — {controller.config.device_name}")
        self.root.geometry("660x830")
        self.root.minsize(560, 620)
        apply_window_icon(self.root)

        self._dev_window: DeveloperModeWindow | None = None
        self._inbox_render_sig: tuple[tuple[str, str, bool], ...] | None = None
        self._devices_render_sig: tuple[tuple[str, bool, bool, bool, bool, bool, str, int], ...] | None = None
        self._transfers_render_sig: tuple[tuple[str, str], ...] | None = None
        self._transfer_widgets: dict[str, tuple[tk.Label, ttk.Progressbar | None]] = {}

        self._build_ui()
        self.controller.add_ui_listener(self._schedule_refresh)
        self.controller.set_system_shutdown_callback(self._schedule_close_from_os)
        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close_requested)

    def _schedule_close_from_os(self) -> None:
        try:
            self.root.after(0, self.exit_application)
        except tk.TclError:
            pass

    def _init_tray(self) -> None:
        if not self._enable_tray or self._tray is not None:
            return
        snap = self.controller.snapshot()
        tray = WindowsSystemTray(
            build_tray_status_model(snap),
            data_dir=self.controller.config.data_dir,
            on_open=lambda: self._dispatch_tk(self.show_from_tray),
            on_toggle_pause=lambda: self._dispatch_tk(self._toggle_pause_resume),
            on_open_settings=lambda: self._dispatch_tk(self._open_settings_from_tray),
            on_exit=lambda: self._dispatch_tk(self.exit_application),
        )
        tray_hwnd = tray.start()
        if tray_hwnd == 0:
            tray.stop()
            self._tray = None
            return
        self._tray = tray
        self.controller.set_notification_callback(self._on_controller_notification)

    def _dispatch_tk(self, fn) -> None:
        if self._is_closing:
            return
        self._ui_actions.put(fn)
        try:
            self.root.after(0, self._drain_ui_actions)
        except (tk.TclError, RuntimeError):
            pass

    def _drain_ui_actions(self) -> None:
        while not self._ui_actions.empty():
            try:
                fn = self._ui_actions.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except tk.TclError:
                pass

    def _on_controller_notification(self, title: str, message: str, level: str) -> None:
        if self._tray is not None and self.controller.config.notifications_enabled:
            self._tray.show_notification(title, message, level=level)

    def _open_settings_from_tray(self) -> None:
        self.show_from_tray()
        self.open_settings()

    def _on_window_close_requested(self) -> None:
        if (
            self.controller.config.hide_to_tray_on_close
            and self._tray is not None
            and self._tray.hwnd != 0
        ):
            self.hide_to_tray()
            return
        self.exit_application()

    def hide_to_tray(self) -> None:
        if not self.root.winfo_exists():
            return
        self.root.withdraw()
        if self._tray is not None and not self._hidden_notice_shown and self.controller.config.notifications_enabled:
            self._hidden_notice_shown = True
            self._tray.show_notification(
                "Running in Background",
                "Universal Clipboard continues syncing in the system tray. Right-click the tray icon to Exit.",
                level="info",
            )

    def show_from_tray(self) -> None:
        if not self.root.winfo_exists():
            return
        self.root.deiconify()
        try:
            if self.root.state() == "iconic":
                self.root.state("normal")
        except tk.TclError:
            pass
        self.root.lift()
        self.root.focus_force()
        self.refresh()

    def _register_native_hwnd(self) -> None:
        if self._single_instance_guard is None or sys.platform != "win32":
            return
        try:
            import ctypes
            from ctypes import wintypes

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
            user32.GetAncestor.restype = wintypes.HWND
            self.root.update_idletasks()
            top_hwnd = user32.GetAncestor(wintypes.HWND(self.root.winfo_id()), 2)  # GA_ROOT = 2
            tray_hwnd = self._tray.hwnd if self._tray is not None else 0
            if top_hwnd:
                self._single_instance_guard.record_window_hwnd(int(top_hwnd), tray_hwnd=tray_hwnd)
        except Exception:
            pass

    def _build_ui(self) -> None:
        for child in self.root.winfo_children():
            child.destroy()
        self._inbox_render_sig = None
        self._devices_render_sig = None

        p = self.palette
        self.root.configure(bg=p.bg)
        apply_ttk_theme(self.root, p)

        outer = tk.Frame(self.root, bg=p.bg, padx=16, pady=14)
        outer.pack(fill=tk.BOTH, expand=True)

        # 1. Top Header Bar (actions right, title left; subtitle on dedicated full-width row)
        hdr = tk.Frame(outer, bg=p.bg)
        hdr.pack(fill=tk.X, pady=(0, 2))

        actions = tk.Frame(hdr, bg=p.bg)
        actions.pack(side=tk.RIGHT)
        theme_icon = "☀" if p.name == "dark" else "🌙"
        make_flat_button(
            actions,
            text=theme_icon,
            command=self.toggle_theme,
            palette=p,
            font=FONT_BODY,
            padx=8,
            pady=5,
        ).pack(side=tk.LEFT, padx=(0, 6))
        make_flat_button(
            actions,
            text=">_ Dev",
            command=self.open_developer_mode,
            palette=p,
            font=FONT_SMALL,
            padx=9,
            pady=6,
        ).pack(side=tk.LEFT, padx=(0, 6))
        make_flat_button(
            actions,
            text="⚙ Settings",
            command=self.open_settings,
            palette=p,
            font=FONT_SMALL,
            padx=10,
            pady=6,
        ).pack(side=tk.LEFT)

        top_line = tk.Frame(hdr, bg=p.bg)
        top_line.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 12))
        tk.Label(
            top_line,
            text="📋 Universal Clipboard",
            font=("Segoe UI", 12, "bold"),
            fg=p.text,
            bg=p.bg,
        ).pack(side=tk.LEFT)
        tk.Label(
            top_line,
            text=f"v{__version__}",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.btn_bg,
            padx=6,
            pady=1,
        ).pack(side=tk.LEFT, padx=(8, 0))

        sub_line = tk.Frame(outer, bg=p.bg)
        sub_line.pack(fill=tk.X, pady=(0, 12))
        tk.Label(
            sub_line,
            text=f"This device: {self.controller.config.device_name}",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.bg,
        ).pack(side=tk.LEFT)

        if self.controller.snapshot().local_is_simulated:
            tk.Label(
                sub_line,
                text="SIMULATED",
                font=FONT_SMALL,
                fg=p.sim_badge_fg,
                bg=p.sim_badge_bg,
                padx=6,
                pady=0,
            ).pack(side=tk.LEFT, padx=(8, 0))

        # 2. Synchronization Status + Security Hero Card
        status_card = tk.Frame(
            outer,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=16,
            pady=14,
        )
        status_card.pack(fill=tk.X, pady=(0, 12))

        status_top = tk.Frame(status_card, bg=p.card_bg)
        status_top.pack(fill=tk.X)

        status_text_col = tk.Frame(status_top, bg=p.card_bg)
        status_text_col.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.lbl_sync_status = tk.Label(
            status_text_col,
            text="● Sync Active",
            font=("Segoe UI", 12, "bold"),
            fg=p.success,
            bg=p.card_bg,
        )
        self.lbl_sync_status.pack(anchor=tk.W)

        self.lbl_sync_subtitle = tk.Label(
            status_text_col,
            text="Ready on your local network",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
        )
        self.lbl_sync_subtitle.pack(anchor=tk.W, pady=(2, 0))

        self.btn_toggle_sync = make_flat_button(
            status_top,
            text="Pause Sync",
            command=self._toggle_pause_resume,
            palette=p,
            primary=True,
            padx=14,
            pady=8,
        )
        self.btn_toggle_sync.pack(side=tk.RIGHT, padx=(10, 0))

        self.lbl_security = tk.Label(
            status_card,
            text="🔒 Encryption ready · Protected when devices connect",
            font=FONT_SMALL,
            fg=p.success,
            bg=p.success_bg,
            anchor=tk.W,
            justify=tk.LEFT,
            wraplength=480,
            padx=10,
            pady=6,
        )
        self.lbl_security.pack(fill=tk.X, pady=(12, 0))

        # 3. Paired Devices Card
        dev_card = tk.Frame(
            outer,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        dev_card.pack(fill=tk.BOTH, expand=True, pady=(0, 12))

        dev_hdr = tk.Frame(dev_card, bg=p.card_bg)
        dev_hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(dev_hdr, text="Paired Devices", font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(
            side=tk.LEFT
        )
        make_flat_button(
            dev_hdr,
            text="+ Add Device",
            command=self.open_add_device,
            palette=p,
            primary=True,
            font=FONT_SMALL,
            padx=10,
            pady=4,
        ).pack(side=tk.RIGHT)
        make_flat_button(
            dev_hdr,
            text="Network Help",
            command=self.open_network_help,
            palette=p,
            font=FONT_SMALL,
            padx=8,
            pady=4,
        ).pack(side=tk.RIGHT, padx=(0, 6))

        self.devices_container = tk.Frame(dev_card, bg=p.card_bg)
        self.devices_container.pack(fill=tk.BOTH, expand=True)

        # 4. Clipboard Inbox Card (incoming items needing manual approval)
        inbox_card = tk.Frame(
            outer,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=12,
        )
        inbox_card.pack(fill=tk.BOTH, expand=True)

        inbox_hdr = tk.Frame(inbox_card, bg=p.card_bg)
        inbox_hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(inbox_hdr, text="Clipboard Inbox", font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(
            side=tk.LEFT
        )
        self.lbl_inbox_caption = tk.Label(
            inbox_hdr,
            text="Items needing approval",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
        )
        self.lbl_inbox_caption.pack(side=tk.RIGHT)

        self.inbox_container = tk.Frame(inbox_card, bg=p.card_bg)
        self.inbox_container.pack(fill=tk.BOTH, expand=True)

        # 5. File & Folder Transfers Card (V0.4 dedicated streaming queue)
        ft_card = tk.Frame(
            outer,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        ft_card.pack(fill=tk.BOTH, expand=True, pady=(10, 0))

        ft_hdr = tk.Frame(ft_card, bg=p.card_bg)
        ft_hdr.pack(fill=tk.X, pady=(0, 6))
        tk.Label(ft_hdr, text="File & Folder Transfers", font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(
            side=tk.LEFT
        )
        make_flat_button(
            ft_hdr,
            text="Clear Finished",
            command=self._clear_finished_transfers,
            palette=p,
            font=FONT_SMALL,
            padx=8,
            pady=2,
        ).pack(side=tk.RIGHT)
        self.lbl_ft_caption = tk.Label(
            ft_hdr,
            text="Ready",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
        )
        self.lbl_ft_caption.pack(side=tk.RIGHT, padx=(0, 8))

        self.transfers_container = tk.Frame(ft_card, bg=p.card_bg)
        self.transfers_container.pack(fill=tk.BOTH, expand=True)

        # 6. Subtle Background / Exit Distinction Bar
        footer_bar = tk.Frame(outer, bg=p.bg)
        footer_bar.pack(fill=tk.X, pady=(10, 0))
        self.lbl_close_hint = tk.Label(
            footer_bar,
            text="Closing window (X) hides to system tray · Sync stays active",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.bg,
        )
        self.lbl_close_hint.pack(side=tk.LEFT)
        make_flat_button(
            footer_bar,
            text="Exit App",
            command=self.exit_application,
            palette=p,
            font=FONT_SMALL,
            padx=9,
            pady=3,
        ).pack(side=tk.RIGHT)

    def _toggle_pause_resume(self) -> None:
        snap = self.controller.snapshot()
        self.controller.set_sync_flags(sync_enabled=not snap.sync_enabled)
        self.refresh()

    def set_theme(self, theme_name: str) -> None:
        self.palette = DARK_THEME if theme_name == "dark" else LIGHT_THEME
        self.controller.set_theme_preference(self.palette.name)
        self._build_ui()
        self.refresh()
        if self._dev_window is not None and self._dev_window.win.winfo_exists():
            self._dev_window.win.destroy()
            self._dev_window = DeveloperModeWindow(
                self.root,
                self.controller,
                self.palette,
                on_closed=self._on_dev_closed,
            )

    def toggle_theme(self) -> None:
        self.set_theme("dark" if self.palette.name == "light" else "light")

    def open_add_device(self) -> GuidedPairingDialog:
        return GuidedPairingDialog(self.root, self.controller, self.palette, on_done=self.refresh)

    def open_network_help(self) -> NetworkHelpDialog:
        return NetworkHelpDialog(self.root, self.controller, self.palette, on_refreshed=self.refresh)

    def open_settings(self) -> SettingsDialog:
        return SettingsDialog(
            self.root,
            self.controller,
            self.palette,
            on_theme_change=self.set_theme,
            on_changed=self.refresh,
        )

    def open_developer_mode(self) -> DeveloperModeWindow:
        if self._dev_window is not None and self._dev_window.win.winfo_exists():
            self._dev_window.win.lift()
            return self._dev_window
        self._dev_window = DeveloperModeWindow(
            self.root,
            self.controller,
            self.palette,
            on_closed=self._on_dev_closed,
        )
        return self._dev_window

    def _on_dev_closed(self) -> None:
        self._dev_window = None

    def _schedule_refresh(self) -> None:
        if self._is_closing:
            return
        try:
            self.root.after(0, self.refresh)
        except (tk.TclError, RuntimeError):
            pass

    def _periodic_tick(self) -> None:
        self.refresh()
        self.root.after(600, self._periodic_tick)

    def refresh(self) -> None:
        self._drain_ui_actions()
        if self._is_closing or not self.root.winfo_exists():
            return
        snap = self.controller.snapshot()
        self._refresh_status_and_security(snap)
        self._refresh_devices(snap)
        self._refresh_inbox(snap)
        self._refresh_transfers(snap)
        if hasattr(self, "lbl_close_hint"):
            hint = (
                "Closing window (X) hides to system tray · Sync stays active"
                if (snap.hide_to_tray_on_close and self._enable_tray and self._tray is not None and self._tray.hwnd != 0)
                else "Closing window (X) exits Universal Clipboard"
            )
            self.lbl_close_hint.config(text=hint)
        if self._tray is not None:
            self._tray.update(build_tray_status_model(snap))
        if self._dev_window is not None and self._dev_window.win.winfo_exists():
            self._dev_window.refresh()

    def _refresh_status_and_security(self, snap: AppStatusSnapshot) -> None:
        p = self.palette
        connected_count = len(snap.active_sessions)
        paired_count = len(snap.paired_peers)

        if not snap.sync_enabled:
            self.lbl_sync_status.config(text="⏸  Synchronization Paused", fg=p.warning)
            self.lbl_sync_subtitle.config(text="Copies remain strictly on this device")
            self.btn_toggle_sync.config(text="Resume Sync")
            self.lbl_security.config(
                text="⏸  Sync paused · Encrypted channel idle",
                fg=p.warning,
                bg=p.warning_bg,
            )
            return

        if snap.system_suspended:
            self.lbl_sync_status.config(text="⏸  System Entering Sleep", fg=p.warning)
            self.lbl_sync_subtitle.config(text="Connections will recover automatically after wake")
            self.btn_toggle_sync.config(text="Pause Sync")
            self.lbl_security.config(
                text="🔒  Connections cleanly suspended for sleep",
                fg=p.warning,
                bg=p.warning_bg,
            )
            return

        if snap.screen_locked:
            self.lbl_sync_status.config(text="🔒  Paused (Screen Locked)", fg=p.warning)
            self.lbl_sync_subtitle.config(text="Clipboard sync automatically resumes when Windows is unlocked")
            self.btn_toggle_sync.config(text="Pause Sync")
            self.lbl_security.config(
                text="🔒  Screen-lock privacy protection active",
                fg=p.warning,
                bg=p.warning_bg,
            )
            return

        self.btn_toggle_sync.config(text="Pause Sync")
        if not snap.send_enabled and not snap.receive_enabled:
            self.lbl_sync_status.config(text="⏸  Send & Receive Disabled", fg=p.warning)
        elif not snap.send_enabled:
            self.lbl_sync_status.config(text="●  Receive Only", fg=p.accent)
        elif not snap.receive_enabled:
            self.lbl_sync_status.config(text="●  Send Only", fg=p.accent)
        else:
            self.lbl_sync_status.config(text="●  Sync Active", fg=p.success)

        saver_suffix = " · Battery Saver active" if snap.battery_saver else ""
        if paired_count == 0:
            self.lbl_sync_subtitle.config(text=f"Add another device to start syncing{saver_suffix}")
        elif connected_count > 0:
            self.lbl_sync_subtitle.config(
                text=f"{connected_count} of {paired_count} paired device(s) connected{saver_suffix}"
            )
        else:
            self.lbl_sync_subtitle.config(
                text=f"0 of {paired_count} paired device(s) currently reachable{saver_suffix}"
            )

        at_rest = "DPAPI protected" if "dpapi" in snap.secret_protection_level else "file-scoped keys"
        if connected_count > 0:
            self.lbl_security.config(
                text=f"🔒  End-to-End Encrypted (TLS 1.3 + ChaCha20-Poly1305 · {at_rest})",
                fg=p.success,
                bg=p.success_bg,
            )
        else:
            self.lbl_security.config(
                text=f"🔒  Encryption Ready (E2EE active when paired devices connect · {at_rest})",
                fg=p.muted,
                bg=p.card_alt_bg,
            )

    def _refresh_devices(self, snap: AppStatusSnapshot) -> None:
        p = self.palette
        session_ids = {s.device_id for s in snap.active_sessions}
        paused_ids = snap.temporarily_disconnected_peer_ids
        sig = tuple(
            (
                peer.device_id,
                peer.device_id in session_ids,
                peer.device_id in paused_ids,
                peer.allow_send,
                peer.allow_receive,
                peer.is_simulated,
                snap.peer_states[peer.device_id].state.value if peer.device_id in snap.peer_states else "",
                snap.peer_states[peer.device_id].attempt_count if peer.device_id in snap.peer_states else 0,
            )
            for peer in snap.paired_peers
        )
        if sig == self._devices_render_sig:
            return
        self._devices_render_sig = sig

        for child in self.devices_container.winfo_children():
            child.destroy()

        if not snap.paired_peers:
            tk.Label(
                self.devices_container,
                text="No paired devices yet.\nClick + Add Device to connect another computer on your network.",
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_bg,
                justify=tk.LEFT,
            ).pack(anchor=tk.W, pady=12)
            return

        for peer in snap.paired_peers:
            online = peer.device_id in session_ids
            temp_disconnected = peer.device_id in paused_ids
            peer_status = snap.peer_states.get(peer.device_id)
            row = tk.Frame(
                self.devices_container,
                bg=p.card_alt_bg,
                highlightbackground=p.border,
                highlightthickness=1,
                padx=10,
                pady=8,
            )
            row.pack(fill=tk.X, pady=(0, 6))

            icon = "🧪" if peer.is_simulated else "🖥"
            tk.Label(row, text=icon, font=FONT_BODY, bg=p.card_alt_bg, fg=p.text).pack(
                side=tk.LEFT, padx=(0, 8)
            )

            info_col = tk.Frame(row, bg=p.card_alt_bg)
            info_col.pack(side=tk.LEFT, fill=tk.X, expand=True)

            name_row = tk.Frame(info_col, bg=p.card_alt_bg)
            name_row.pack(anchor=tk.W)
            tk.Label(
                name_row,
                text=peer.device_name,
                font=FONT_BODY_BOLD,
                fg=p.text,
                bg=p.card_alt_bg,
            ).pack(side=tk.LEFT)
            if peer.is_simulated:
                tk.Label(
                    name_row,
                    text="Simulated",
                    font=FONT_SMALL,
                    fg=p.sim_badge_fg,
                    bg=p.sim_badge_bg,
                    padx=5,
                    pady=0,
                ).pack(side=tk.LEFT, padx=(6, 0))

            if online or (peer_status is not None and peer_status.state == PeerConnectionState.CONNECTED):
                status_dot = "● Connected"
                status_color = p.success
            elif temp_disconnected or (
                peer_status is not None and peer_status.state == PeerConnectionState.TEMPORARILY_DISCONNECTED
            ):
                status_dot = "⏸ Disconnected (Temporary)"
                status_color = p.warning
            elif peer_status is not None and peer_status.state == PeerConnectionState.SYNC_PAUSED:
                status_dot = "⏸ Sync Paused"
                status_color = p.warning
            elif peer_status is not None and peer_status.state == PeerConnectionState.AUTH_FAILED:
                status_dot = "⚠ Authentication Failed — Remove & Re-pair"
                status_color = p.danger
            elif peer_status is not None and peer_status.state == PeerConnectionState.AUTHENTICATING:
                status_dot = "⟳ Authenticating..."
                status_color = p.accent
            elif peer_status is not None and peer_status.state == PeerConnectionState.CONNECTING:
                status_dot = "⟳ Connecting..."
                status_color = p.accent
            elif peer_status is not None and peer_status.state == PeerConnectionState.RECONNECTING:
                attempt_label = peer_status.attempt_count + 1
                status_dot = f"⟳ Reconnecting (attempt {attempt_label})..."
                status_color = p.accent
            elif peer_status is not None and peer_status.state == PeerConnectionState.DISCOVERING:
                status_dot = "◎ Discovering on Wi-Fi..."
                status_color = p.muted
            elif peer_status is not None and peer_status.state == PeerConnectionState.PEER_UNAVAILABLE:
                status_dot = "○ Peer Unavailable (retrying in background)"
                status_color = p.muted
            elif peer_status is not None and peer_status.state == PeerConnectionState.TRUST_REVOKED:
                status_dot = "✕ Trust Revoked"
                status_color = p.danger
            else:
                status_dot = "○ Offline"
                status_color = p.muted
            perms = []
            if not peer.allow_send:
                perms.append("send off")
            if not peer.allow_receive:
                perms.append("receive off")
            perm_suffix = f" ({', '.join(perms)})" if perms else ""
            tk.Label(
                info_col,
                text=f"{status_dot}{perm_suffix}",
                font=FONT_SMALL,
                fg=status_color,
                bg=p.card_alt_bg,
            ).pack(anchor=tk.W)

            btn_col = tk.Frame(row, bg=p.card_alt_bg)
            btn_col.pack(side=tk.RIGHT, padx=(8, 0))
            make_flat_button(
                btn_col,
                text="Revoke Trust",
                command=lambda did=peer.device_id, nm=peer.device_name: self._confirm_revoke_peer(did, nm),
                palette=p,
                danger=True,
                font=FONT_SMALL,
                padx=8,
                pady=3,
            ).pack(side=tk.RIGHT)
            make_flat_button(
                btn_col,
                text="Reconnect" if temp_disconnected else "Disconnect",
                command=lambda did=peer.device_id, off=temp_disconnected: self._toggle_disconnect_peer(did, off),
                palette=p,
                font=FONT_SMALL,
                padx=8,
                pady=3,
            ).pack(side=tk.RIGHT, padx=(0, 6))

    def _toggle_disconnect_peer(self, device_id: str, currently_disconnected: bool) -> None:
        if currently_disconnected:
            self.controller.reconnect_peer_sync(device_id)
        else:
            self.controller.disconnect_peer_sync(device_id)
        self.refresh()

    def _confirm_revoke_peer(self, device_id: str, device_name: str) -> None:
        if messagebox.askyesno(
            "Revoke Device Trust",
            f"Permanently revoke trust for '{device_name}'?\n\nThis closes the encrypted session immediately and blocks future connections until you pair again.",
            parent=self.root,
        ):
            self.controller.revoke_peer_sync(device_id)
            self.refresh()

    def _refresh_inbox(self, snap: AppStatusSnapshot) -> None:
        p = self.palette
        pending: list[InboxItem] = [
            item for item in snap.inbox if item.outcome == EventOutcome.HELD_IN_INBOX
        ]
        auto_count = snap.stats.remote_applied_to_os
        self.lbl_inbox_caption.config(
            text=f"{len(pending)} pending · {auto_count} applied"
        )

        sig = tuple(
            (item.event.event_id, item.outcome.value, item.applied_manually)
            for item in pending[:5]
        )
        if sig == self._inbox_render_sig:
            return
        self._inbox_render_sig = sig

        for child in self.inbox_container.winfo_children():
            child.destroy()

        if not pending:
            tk.Label(
                self.inbox_container,
                text="No items waiting for manual approval.\nIncoming text, formatted text, and images apply automatically unless paused or held to protect a fresh local copy.",
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_bg,
                wraplength=390,
                justify=tk.LEFT,
            ).pack(anchor=tk.W, pady=10)
            return

        for item in pending[:5]:
            ev = item.event
            row = tk.Frame(
                self.inbox_container,
                bg=p.card_alt_bg,
                highlightbackground=p.border,
                highlightthickness=1,
                padx=10,
                pady=8,
            )
            row.pack(fill=tk.X, pady=(0, 6))

            top = tk.Frame(row, bg=p.card_alt_bg)
            top.pack(fill=tk.X)
            tk.Label(
                top,
                text=f"From {ev.origin_device_name} · {_format_age(item.received_monotonic)}",
                font=FONT_BODY_BOLD,
                fg=p.text,
                bg=p.card_alt_bg,
            ).pack(side=tk.LEFT)
            size_label = (
                f"{len(ev.text)} chars"
                if not ev.representations or ev.format_ids() == ("text/plain",)
                else (
                    f"{ev.display_summary()} · {ev.byte_length / 1024:.1f} KiB"
                    if ev.byte_length >= 1024
                    else f"{ev.display_summary()} · {ev.byte_length} B"
                )
            )
            tk.Label(
                top,
                text=size_label,
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_alt_bg,
            ).pack(side=tk.RIGHT)

            tk.Label(
                row,
                text=_friendly_inbox_reason(item.reason),
                font=FONT_SMALL,
                fg=p.warning,
                bg=p.card_alt_bg,
            ).pack(anchor=tk.W, pady=(2, 6))

            btns = tk.Frame(row, bg=p.card_alt_bg)
            btns.pack(fill=tk.X)
            make_flat_button(
                btns,
                text="Apply to Clipboard",
                command=lambda eid=ev.event_id: self._apply_inbox(eid),
                palette=p,
                primary=True,
                font=FONT_SMALL,
                padx=10,
                pady=4,
            ).pack(side=tk.LEFT)
            make_flat_button(
                btns,
                text="Dismiss",
                command=lambda eid=ev.event_id: self.controller.dismiss_inbox_item(eid),
                palette=p,
                font=FONT_SMALL,
                padx=8,
                pady=4,
            ).pack(side=tk.LEFT, padx=(6, 0))

    def _apply_inbox(self, event_id: str) -> None:
        if not self.controller.apply_inbox_item(event_id):
            messagebox.showerror("Clipboard Busy", "Could not write the item to your OS clipboard.", parent=self.root)
        self.refresh()

    def _clear_finished_transfers(self) -> None:
        self.controller.clear_finished_file_transfers()
        self.refresh()

    def _open_staged_folder(self, folder_path: str) -> None:
        if not folder_path or not os.path.isdir(folder_path):
            messagebox.showinfo("Folder Unavailable", "Staged transfer folder is no longer on disk.", parent=self.root)
            return
        try:
            if sys.platform == "win32" and hasattr(os, "startfile"):
                os.startfile(folder_path)
        except OSError as exc:
            messagebox.showerror("Cannot Open Folder", str(exc), parent=self.root)

    def _copy_staged_to_clipboard(self, paths: tuple[str, ...]) -> None:
        ok, detail = self.controller.copy_staged_files_to_clipboard(paths)
        if not ok:
            messagebox.showerror("Clipboard Busy", detail or "Could not place staged files on clipboard.", parent=self.root)
        self.refresh()

    def _refresh_transfers(self, snap: AppStatusSnapshot) -> None:
        if not hasattr(self, "transfers_container"):
            return
        p = self.palette
        items = snap.file_transfers[:4]
        active_n = sum(1 for t in snap.file_transfers if not t.is_terminal)
        if not snap.file_sync_enabled:
            self.lbl_ft_caption.config(text="File sync off")
        elif active_n > 0:
            self.lbl_ft_caption.config(text=f"{active_n} active")
        else:
            self.lbl_ft_caption.config(text=f"{len(snap.file_transfers)} recent")

        sig = tuple((tr.transfer_id, tr.state.value) for tr in items)
        if sig == self._transfers_render_sig:
            for tr in items:
                widgets = self._transfer_widgets.get(tr.transfer_id)
                if widgets is not None:
                    lbl_det, bar = widgets
                    lbl_det.config(text=_format_transfer_detail(tr))
                    if bar is not None:
                        bar["value"] = int(tr.fraction * 100)
            return

        self._transfers_render_sig = sig
        self._transfer_widgets.clear()
        for child in self.transfers_container.winfo_children():
            child.destroy()

        if not items:
            tk.Label(
                self.transfers_container,
                text="Copy files or folders in File Explorer (Ctrl+C) to send them directly to connected devices.",
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_bg,
                wraplength=460,
                justify=tk.LEFT,
            ).pack(anchor=tk.W, pady=6)
            return

        for tr in items:
            row = tk.Frame(
                self.transfers_container,
                bg=p.card_alt_bg,
                highlightbackground=p.border,
                highlightthickness=1,
                padx=10,
                pady=6,
            )
            row.pack(fill=tk.X, pady=(0, 5))

            arrow = "↑" if tr.direction == TransferDirection.OUTGOING else "↓"
            verb = "To" if tr.direction == TransferDirection.OUTGOING else "From"
            top = tk.Frame(row, bg=p.card_alt_bg)
            top.pack(fill=tk.X)
            tk.Label(
                top,
                text=f"{arrow} {tr.label} ({verb} {tr.peer_device_name})",
                font=FONT_BODY_BOLD,
                fg=p.text,
                bg=p.card_alt_bg,
            ).pack(side=tk.LEFT)

            btns = tk.Frame(top, bg=p.card_alt_bg)
            btns.pack(side=tk.RIGHT)
            if tr.state == TransferState.AWAITING_APPROVAL:
                make_flat_button(
                    btns,
                    text="Accept",
                    command=lambda tid=tr.transfer_id: self.controller.accept_file_transfer_sync(tid),
                    palette=p,
                    primary=True,
                    font=FONT_SMALL,
                    padx=8,
                    pady=2,
                ).pack(side=tk.LEFT)
                make_flat_button(
                    btns,
                    text="Decline",
                    command=lambda tid=tr.transfer_id: self.controller.reject_file_transfer_sync(tid),
                    palette=p,
                    danger=True,
                    font=FONT_SMALL,
                    padx=8,
                    pady=2,
                ).pack(side=tk.LEFT, padx=(4, 0))
            elif not tr.is_terminal:
                make_flat_button(
                    btns,
                    text="Cancel",
                    command=lambda tid=tr.transfer_id: self.controller.cancel_file_transfer_sync(tid),
                    palette=p,
                    danger=True,
                    font=FONT_SMALL,
                    padx=8,
                    pady=2,
                ).pack(side=tk.LEFT)
            elif tr.state == TransferState.COMPLETED and tr.direction == TransferDirection.INCOMING:
                if tr.staged_paths:
                    make_flat_button(
                        btns,
                        text="Copy to Clipboard",
                        command=lambda ps=tr.staged_paths: self._copy_staged_to_clipboard(ps),
                        palette=p,
                        primary=True,
                        font=FONT_SMALL,
                        padx=8,
                        pady=2,
                    ).pack(side=tk.LEFT)
                if tr.stage_dir:
                    make_flat_button(
                        btns,
                        text="Open Folder",
                        command=lambda fd=tr.stage_dir: self._open_staged_folder(fd),
                        palette=p,
                        font=FONT_SMALL,
                        padx=8,
                        pady=2,
                    ).pack(side=tk.LEFT, padx=(4, 0))

            det_fg = p.danger if tr.state == TransferState.FAILED else (p.success if tr.state == TransferState.COMPLETED else p.muted)
            lbl_det = tk.Label(
                row,
                text=_format_transfer_detail(tr),
                font=FONT_SMALL,
                fg=det_fg,
                bg=p.card_alt_bg,
            )
            lbl_det.pack(anchor=tk.W, pady=(2, 0))

            bar: ttk.Progressbar | None = None
            if not tr.is_terminal:
                bar = ttk.Progressbar(row, orient=tk.HORIZONTAL, mode="determinate", maximum=100)
                bar["value"] = int(tr.fraction * 100)
                bar.pack(fill=tk.X, pady=(4, 0))
            self._transfer_widgets[tr.transfer_id] = (lbl_det, bar)

    def exit_application(self) -> None:
        self._on_close()

    def _on_close(self) -> None:
        if self._is_closing:
            return
        self._is_closing = True
        self.controller.set_notification_callback(None)
        if self._tray is not None:
            self._tray.stop()
            self._tray = None
        if self._dev_window is not None and self._dev_window.win.winfo_exists():
            self._dev_window.win.destroy()
        self.controller.stop_background_thread()
        try:
            if self.root.winfo_exists():
                self.root.destroy()
        except tk.TclError:
            pass

    def run(self) -> None:
        self.controller.start_in_background_thread()
        self._init_tray()
        self._register_native_hwnd()
        self.refresh()
        if self._start_hidden and self._tray is not None:
            self.root.withdraw()
        self.root.after(600, self._periodic_tick)
        self.root.mainloop()
