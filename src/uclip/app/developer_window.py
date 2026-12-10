"""Advanced & Developer Mode window preserving full engineering diagnostics and simulation tools."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import scrolledtext, ttk

from uclip.app.controller import ApplicationController
from uclip.app.theme import (
    FONT_BODY_BOLD,
    FONT_HEADING,
    FONT_MONO,
    FONT_SMALL,
    FONT_TITLE,
    ThemePalette,
    apply_window_icon,
    make_flat_button,
)
from uclip.clipboard import VirtualClipboardAdapter


class DeveloperModeWindow:
    """Separate non-modal diagnostics window for engineering telemetry, testing, and logs."""

    def __init__(
        self,
        parent: tk.Misc,
        controller: ApplicationController,
        palette: ThemePalette,
        *,
        on_closed=None,
    ) -> None:
        self.controller = controller
        self.palette = palette
        self.on_closed = on_closed

        self.win = tk.Toplevel(parent)
        self.win.title(f"Developer Diagnostics — {controller.config.device_name}")
        self.win.geometry("920x680")
        self.win.minsize(800, 560)
        self.win.configure(bg=palette.bg)
        apply_window_icon(self.win)

        self._last_trace_count = -1
        self.var_redact = tk.BooleanVar(master=self.win, value=controller.config.redact_clipboard_in_logs)

        self._build()
        self.refresh()
        self.win.protocol("WM_DELETE_WINDOW", self._close)

    def _build(self) -> None:
        p = self.palette
        wrap = tk.Frame(self.win, bg=p.bg, padx=14, pady=12)
        wrap.pack(fill=tk.BOTH, expand=True)

        hdr = tk.Frame(wrap, bg=p.bg)
        hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(hdr, text="Developer & Diagnostics Mode", font=FONT_TITLE, fg=p.text, bg=p.bg).pack(
            side=tk.LEFT
        )
        snap = self.controller.snapshot()
        mode_text = "SIMULATED VIRTUAL CLIPBOARD" if snap.local_is_simulated else "PHYSICAL OS CLIPBOARD"
        mode_bg = p.sim_badge_bg if snap.local_is_simulated else p.success_bg
        mode_fg = p.sim_badge_fg if snap.local_is_simulated else p.success
        tk.Label(
            hdr,
            text=mode_text,
            font=FONT_SMALL,
            fg=mode_fg,
            bg=mode_bg,
            padx=8,
            pady=3,
        ).pack(side=tk.RIGHT)

        nb = ttk.Notebook(wrap)
        nb.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Telemetry & Connection Details
        tab_tel = tk.Frame(nb, bg=p.bg, padx=8, pady=8)
        nb.add(tab_tel, text="Telemetry & Connections")

        id_card = self._card(tab_tel, "Node Identity & Transport")
        self.lbl_identity_mono = tk.Label(
            id_card,
            text="",
            font=FONT_MONO,
            fg=p.text,
            bg=p.card_bg,
            anchor=tk.W,
            justify=tk.LEFT,
        )
        self.lbl_identity_mono.pack(fill=tk.X, anchor=tk.W)

        sync_card = self._card(tab_tel, "Distributed Sync Counters & Latency")
        self.lbl_sync_mono = tk.Label(
            sync_card,
            text="",
            font=FONT_MONO,
            fg=p.text,
            bg=p.card_bg,
            anchor=tk.W,
            justify=tk.LEFT,
        )
        self.lbl_sync_mono.pack(fill=tk.X, anchor=tk.W)

        conn_card = self._card(tab_tel, "Detailed Peer & Session Connections", expand=True)
        self.list_conns = tk.Listbox(
            conn_card,
            height=6,
            font=FONT_MONO,
            bg=p.input_bg,
            fg=p.text,
            relief=tk.FLAT,
            highlightbackground=p.border,
            highlightthickness=1,
        )
        self.list_conns.pack(fill=tk.BOTH, expand=True)

        # Tab 2: Synthetic Testing & Virtual Simulator
        tab_sim = tk.Frame(nb, bg=p.bg, padx=8, pady=8)
        nb.add(tab_sim, text="Testing & Simulator")

        syn_card = self._card(tab_sim, "Synthetic Clipboard Testing")
        tk.Label(
            syn_card,
            text="Send a synthetic Unicode probe without exposing real personal clipboard data:",
            font=FONT_SMALL,
            fg=p.muted,
            bg=p.card_bg,
        ).pack(anchor=tk.W, pady=(0, 8))
        make_flat_button(
            syn_card,
            text="Send Synthetic Test Clip (ENG-lab café ✓)",
            command=self._send_synthetic_sample,
            palette=p,
            primary=True,
        ).pack(anchor=tk.W)

        sim_card = self._card(tab_sim, "Virtual Clipboard Simulator")
        if isinstance(self.controller.clipboard, VirtualClipboardAdapter):
            tk.Label(
                sim_card,
                text="This instance is running an isolated SIMULATED virtual clipboard (safe for single-PC multi-instance testing).",
                font=FONT_SMALL,
                fg=p.sim_badge_fg,
                bg=p.sim_badge_bg,
                padx=8,
                pady=6,
            ).pack(fill=tk.X, pady=(0, 8))
            row = tk.Frame(sim_card, bg=p.card_bg)
            row.pack(fill=tk.X, pady=(0, 6))
            self.entry_virtual = tk.Entry(
                row,
                font=FONT_MONO,
                bg=p.input_bg,
                fg=p.text,
                insertbackground=p.text,
                relief=tk.FLAT,
                highlightbackground=p.border,
                highlightthickness=1,
            )
            self.entry_virtual.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
            make_flat_button(
                row,
                text="Copy to Virtual Clipboard",
                command=self._copy_virtual,
                palette=p,
            ).pack(side=tk.RIGHT)
            self.lbl_virtual_val = tk.Label(
                sim_card,
                text="Current Virtual Clipboard: <empty>",
                font=FONT_MONO,
                fg=p.muted,
                bg=p.card_bg,
            )
            self.lbl_virtual_val.pack(anchor=tk.W)
        else:
            self.entry_virtual = None
            self.lbl_virtual_val = None
            tk.Label(
                sim_card,
                text="Physical OS clipboard adapter is active on this instance. Launch a second instance with `--backend virtual` to simulate another device.",
                font=FONT_SMALL,
                fg=p.muted,
                bg=p.card_bg,
                wraplength=700,
                justify=tk.LEFT,
            ).pack(anchor=tk.W)

        # Tab 3: Pipeline & Security Logs
        tab_logs = tk.Frame(nb, bg=p.bg, padx=8, pady=8)
        nb.add(tab_logs, text="Pipeline & Security Logs")

        lbar = tk.Frame(tab_logs, bg=p.bg)
        lbar.pack(fill=tk.X, pady=(0, 6))
        tk.Checkbutton(
            lbar,
            text="Redact clipboard text in logs (recommended)",
            variable=self.var_redact,
            command=lambda: self.controller.set_sync_flags(redact_clipboard_in_logs=self.var_redact.get()),
            bg=p.bg,
            fg=p.text,
            selectcolor=p.card_bg,
            activebackground=p.bg,
            font=FONT_SMALL,
        ).pack(side=tk.LEFT)

        self.txt_logs = scrolledtext.ScrolledText(
            tab_logs,
            state=tk.DISABLED,
            font=FONT_MONO,
            bg=p.input_bg,
            fg=p.text,
            relief=tk.FLAT,
            highlightbackground=p.border,
            highlightthickness=1,
        )
        self.txt_logs.pack(fill=tk.BOTH, expand=True)

    def _card(self, parent: tk.Misc, title: str, *, expand: bool = False) -> tk.Frame:
        p = self.palette
        card = tk.Frame(
            parent,
            bg=p.card_bg,
            highlightbackground=p.border,
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        card.pack(fill=tk.BOTH if expand else tk.X, expand=expand, pady=(0, 8))
        tk.Label(card, text=title, font=FONT_HEADING, fg=p.text, bg=p.card_bg).pack(anchor=tk.W, pady=(0, 6))
        return card

    def _send_synthetic_sample(self) -> None:
        sample = f"ENG-lab café ✓ synthetic-{int(time.time()) % 10000}"
        self.controller.send_synthetic_text(sample)

    def _copy_virtual(self) -> None:
        if self.entry_virtual is not None:
            txt = self.entry_virtual.get()
            if txt:
                self.controller.send_synthetic_text(txt)

    def refresh(self) -> None:
        if not self.win.winfo_exists():
            return
        snap = self.controller.snapshot()
        st = snap.stats

        self.lbl_identity_mono.config(
            text=(
                f"Device Name : {snap.device_name}  ({'SIMULATED' if snap.local_is_simulated else 'PHYSICAL'})\n"
                f"Device ID   : {snap.device_id}\n"
                f"Cert SHA256 : {snap.cert_fingerprint_sha256}\n"
                f"Endpoint    : {snap.listen_host}:{snap.listen_port} (TLS 1.3)\n"
                f"Adapter     : {snap.capabilities.backend_name} ({snap.capabilities.change_detection})\n"
                f"Formats     : {', '.join(snap.capabilities.supported_formats)}\n"
                f"SecretStore : {snap.secret_protection_level}"
            )
        )

        apply_lat = f"{st.last_local_apply_latency_ms:.2f} ms" if st.last_local_apply_latency_ms is not None else "n/a"
        rtt_lat = f"{st.last_receipt_rtt_ms:.2f} ms" if st.last_receipt_rtt_ms is not None else "n/a"
        f_speed = (
            f"{snap.file_last_speed_bps / (1024 * 1024):.2f} MB/s"
            if snap.file_last_speed_bps > 0
            else "n/a"
        )
        stg_mib = snap.staging_usage_bytes / (1024 * 1024)
        self.lbl_sync_mono.config(
            text=(
                f"Lamport Clock : L={snap.lamport_clock}   |  OS Clipboard Seq : {snap.clipboard_seq}\n"
                f"Tx Emitted    : {st.local_events_emitted:<5} |  Rx Received      : {st.remote_events_received}  "
                f"(Rich={st.rich_events_synced}, Img={st.image_events_synced})\n"
                f"Applied to OS : {st.remote_applied_to_os:<5} |  Held in Inbox    : {st.remote_held_in_inbox}\n"
                f"Echo Suppr.   : {st.suppressed_echoes:<5} |  Dup Suppr.       : {st.suppressed_duplicates}\n"
                f"Policy Block  : {st.suppressed_policy:<5} |  OS Privacy Skip  : {st.suppressed_sensitive_os}  | Dedup Hits: {st.remote_dedup_hits}\n"
                f"Files TX/RX   : {snap.files_sent_count} / {snap.files_received_count}  |  File Speed: {f_speed:<11} | Staging: {stg_mib:.1f} MiB\n"
                f"Apply Latency : {apply_lat:<10} |  Receipt RTT      : {rtt_lat}"
            )
        )

        sess_map = {s.device_id: s for s in snap.active_sessions}
        self.list_conns.delete(0, tk.END)
        for peer in snap.paired_peers:
            sess = sess_map.get(peer.device_id)
            kind = "SIMULATED" if peer.is_simulated else "PHYSICAL"
            if sess:
                rtt_str = f" rtt={sess.last_rtt_ms:.1f}ms" if sess.last_rtt_ms is not None else ""
                self.list_conns.insert(
                    tk.END,
                    f"{peer.device_name} [{kind}] id={peer.short_id} ONLINE {sess.direction} "
                    f"addr={sess.host}:{sess.port} sid={sess.session_id[:10]}{rtt_str}",
                )
            else:
                ep = f"{peer.last_host}:{peer.last_port}" if peer.last_host else "unknown"
                self.list_conns.insert(
                    tk.END,
                    f"{peer.device_name} [{kind}] id={peer.short_id} OFFLINE last_addr={ep} "
                    f"send={peer.allow_send} recv={peer.allow_receive}",
                )

        if self.lbl_virtual_val is not None and isinstance(self.controller.clipboard, VirtualClipboardAdapter):
            bundle = self.controller.clipboard.read_bundle()
            if bundle.ok:
                if bundle.plain_text is not None:
                    cur = bundle.plain_text
                    if len(cur) > 64:
                        cur = cur[:64] + "..."
                    fmts = ",".join(r.format_id for r in bundle.representations)
                    self.lbl_virtual_val.config(text=f"Current Virtual Clipboard [{fmts}]: {cur!r}")
                else:
                    fmts = ",".join(r.format_id for r in bundle.representations)
                    total_b = sum(len(r.data) for r in bundle.representations)
                    self.lbl_virtual_val.config(text=f"Current Virtual Clipboard [{fmts}]: <{total_b} bytes>")
            else:
                self.lbl_virtual_val.config(text="Current Virtual Clipboard: <empty>")

        entries = self.controller.trace_entries()
        if len(entries) != self._last_trace_count:
            self._last_trace_count = len(entries)
            self.txt_logs.config(state=tk.NORMAL)
            self.txt_logs.delete("1.0", tk.END)
            for e in entries[-200:]:
                self.txt_logs.insert(tk.END, f"{e.timestamp_iso} [{e.level}] [{e.stage}] {e.message}\n")
            self.txt_logs.see(tk.END)
            self.txt_logs.config(state=tk.DISABLED)

    def _close(self) -> None:
        if self.on_closed is not None:
            self.on_closed()
        self.win.destroy()
