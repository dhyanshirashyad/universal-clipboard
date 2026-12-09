"""Tkinter desktop interface for Universal Clipboard v0.1."""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig


class UniversalClipboardGUI:
    """Educational, privacy-preserving Tkinter control panel for one instance."""

    def __init__(self, controller: ApplicationController) -> None:
        self.controller = controller
        self.root = tk.Tk()
        self.root.title(f"Universal Clipboard v0.1 — {controller.config.device_name}")
        self.root.geometry("1040x720")
        self.root.minsize(900, 620)

        self._last_trace_count = 0
        self._build_widgets()
        self.controller.add_ui_listener(self._schedule_refresh)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_widgets(self) -> None:
        main = ttk.Frame(self.root, padding=10)
        main.pack(fill=tk.BOTH, expand=True)

        # Header identity & status bar
        hdr = ttk.LabelFrame(main, text="Device Identity & Runtime", padding=8)
        hdr.pack(fill=tk.X, pady=(0, 8))

        self.lbl_identity = ttk.Label(hdr, text="Initializing...", font=("Consolas", 10, "bold"))
        self.lbl_identity.pack(anchor=tk.W)
        self.lbl_caps = ttk.Label(hdr, text="", font=("Segoe UI", 9))
        self.lbl_caps.pack(anchor=tk.W, pady=(2, 0))

        # Control switches
        ctrl = ttk.LabelFrame(main, text="Synchronization & Privacy Controls", padding=8)
        ctrl.pack(fill=tk.X, pady=(0, 8))

        self.var_sync = tk.BooleanVar(value=self.controller.config.sync_enabled)
        self.var_send = tk.BooleanVar(value=self.controller.config.send_enabled)
        self.var_recv = tk.BooleanVar(value=self.controller.config.receive_enabled)
        self.var_auto = tk.BooleanVar(value=self.controller.config.auto_apply_remote)
        self.var_filt = tk.BooleanVar(value=self.controller.config.sensitive_pattern_filter)
        self.var_redact = tk.BooleanVar(value=self.controller.config.redact_clipboard_in_logs)

        for label, var in [
            ("Sync Active", self.var_sync),
            ("Allow Send", self.var_send),
            ("Allow Receive", self.var_recv),
            ("Auto-Apply Incoming", self.var_auto),
            ("Secret Heuristic Filter", self.var_filt),
            ("Redact Logs", self.var_redact),
        ]:
            ttk.Checkbutton(ctrl, text=label, variable=var, command=self._apply_flags).pack(
                side=tk.LEFT, padx=(0, 12)
            )

        ttk.Button(
            ctrl,
            text="Send Synthetic Test Clip",
            command=self._send_synthetic_sample,
        ).pack(side=tk.RIGHT)

        # Optional virtual clipboard simulator panel for single-PC multi-instance testing
        if isinstance(self.controller.clipboard, VirtualClipboardAdapter):
            vframe = ttk.LabelFrame(main, text="Virtual Peer Clipboard Simulator (Isolated)", padding=8)
            vframe.pack(fill=tk.X, pady=(0, 8))
            self.entry_virtual = ttk.Entry(vframe)
            self.entry_virtual.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
            ttk.Button(
                vframe,
                text="Copy to Virtual Clipboard",
                command=self._copy_virtual_text,
            ).pack(side=tk.LEFT, padx=(0, 8))
            self.lbl_virtual_current = ttk.Label(vframe, text="Current: <empty>", width=36)
            self.lbl_virtual_current.pack(side=tk.RIGHT)

        # Split middle panes
        panes = ttk.PanedWindow(main, orient=tk.HORIZONTAL)
        panes.pack(fill=tk.BOTH, expand=True)

        left = ttk.Frame(panes, padding=(0, 0, 6, 0))
        right = ttk.Frame(panes, padding=(6, 0, 0, 0))
        panes.add(left, weight=1)
        panes.add(right, weight=1)

        # Pairing section
        pair_box = ttk.LabelFrame(left, text="Device Pairing (TLS 1.3 + X25519 + PIN)", padding=8)
        pair_box.pack(fill=tk.X, pady=(0, 8))

        pin_row = ttk.Frame(pair_box)
        pin_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Button(pin_row, text="Start Pairing (Generate PIN)", command=self._start_pairing).pack(
            side=tk.LEFT
        )
        ttk.Button(pin_row, text="Cancel", command=self.controller.cancel_pairing).pack(
            side=tk.LEFT, padx=(6, 10)
        )
        self.lbl_pin = ttk.Label(pin_row, text="PIN: none", font=("Consolas", 11, "bold"))
        self.lbl_pin.pack(side=tk.LEFT)

        join_row = ttk.Frame(pair_box)
        join_row.pack(fill=tk.X)
        ttk.Label(join_row, text="Host:").pack(side=tk.LEFT)
        self.entry_host = ttk.Entry(join_row, width=16)
        self.entry_host.insert(0, "127.0.0.1")
        self.entry_host.pack(side=tk.LEFT, padx=(4, 8))

        ttk.Label(join_row, text="Port:").pack(side=tk.LEFT)
        self.entry_port = ttk.Entry(join_row, width=7)
        self.entry_port.pack(side=tk.LEFT, padx=(4, 8))

        ttk.Label(join_row, text="PIN:").pack(side=tk.LEFT)
        self.entry_pin = ttk.Entry(join_row, width=8)
        self.entry_pin.pack(side=tk.LEFT, padx=(4, 8))

        ttk.Button(join_row, text="Pair Peer", command=self._pair_peer).pack(side=tk.LEFT)

        # Discovered peers (mDNS)
        disc_box = ttk.LabelFrame(left, text="Discovered LAN Candidates (mDNS)", padding=8)
        disc_box.pack(fill=tk.BOTH, expand=True, pady=(0, 8))
        self.list_discovered = tk.Listbox(disc_box, height=5, font=("Consolas", 9))
        self.list_discovered.pack(fill=tk.BOTH, expand=True)
        ttk.Button(
            disc_box,
            text="Use Selected Candidate Host/Port",
            command=self._use_selected_discovered,
        ).pack(anchor=tk.E, pady=(4, 0))

        # Paired devices
        paired_box = ttk.LabelFrame(left, text="Trusted Paired Devices", padding=8)
        paired_box.pack(fill=tk.BOTH, expand=True)
        self.list_paired = tk.Listbox(paired_box, height=7, font=("Consolas", 9))
        self.list_paired.pack(fill=tk.BOTH, expand=True)
        pbtns = ttk.Frame(paired_box)
        pbtns.pack(fill=tk.X, pady=(4, 0))
        ttk.Button(pbtns, text="Toggle Send", command=self._toggle_peer_send).pack(side=tk.LEFT)
        ttk.Button(pbtns, text="Toggle Recv", command=self._toggle_peer_recv).pack(
            side=tk.LEFT, padx=6
        )
        ttk.Button(pbtns, text="Unpair / Revoke", command=self._revoke_selected_peer).pack(
            side=tk.RIGHT
        )

        # Right side: Received Inbox + Redacted Pipeline Logs
        inbox_box = ttk.LabelFrame(right, text="Received Clipboard Inbox & Conflict Guard", padding=8)
        inbox_box.pack(fill=tk.BOTH, expand=True, pady=(0, 8))
        self.list_inbox = tk.Listbox(inbox_box, height=8, font=("Consolas", 9))
        self.list_inbox.pack(fill=tk.BOTH, expand=True)
        ibtn = ttk.Frame(inbox_box)
        ibtn.pack(fill=tk.X, pady=(4, 0))
        self.lbl_stats = ttk.Label(ibtn, text="Stats: ...", font=("Segoe UI", 8))
        self.lbl_stats.pack(side=tk.LEFT)
        ttk.Button(
            ibtn,
            text="Apply Selected to OS Clipboard",
            command=self._apply_selected_inbox,
        ).pack(side=tk.RIGHT)

        log_box = ttk.LabelFrame(right, text="Pipeline Trace & Security Log (Redacted by Default)", padding=8)
        log_box.pack(fill=tk.BOTH, expand=True)
        self.txt_logs = scrolledtext.ScrolledText(
            log_box,
            height=12,
            state=tk.DISABLED,
            font=("Consolas", 9),
        )
        self.txt_logs.pack(fill=tk.BOTH, expand=True)

    def _schedule_refresh(self) -> None:
        try:
            self.root.after(0, self.refresh)
        except tk.TclError:
            pass

    def _periodic_tick(self) -> None:
        self.refresh()
        self.root.after(500, self._periodic_tick)

    def _apply_flags(self) -> None:
        self.controller.set_sync_flags(
            sync_enabled=self.var_sync.get(),
            send_enabled=self.var_send.get(),
            receive_enabled=self.var_recv.get(),
            auto_apply_remote=self.var_auto.get(),
            sensitive_pattern_filter=self.var_filt.get(),
            redact_clipboard_in_logs=self.var_redact.get(),
        )

    def _send_synthetic_sample(self) -> None:
        sample = f"ENG-lab café ✓ synthetic-{int(time.time()) % 10000}"
        self.controller.send_synthetic_text(sample)

    def _copy_virtual_text(self) -> None:
        txt = self.entry_virtual.get()
        if txt:
            self.controller.send_synthetic_text(txt)

    def _start_pairing(self) -> None:
        ch = self.controller.start_pairing()
        self.lbl_pin.config(text=f"PIN: {ch.pin} ({ch.seconds_remaining()}s)")

    def _pair_peer(self) -> None:
        host = self.entry_host.get().strip()
        port_str = self.entry_port.get().strip()
        pin = self.entry_pin.get().strip()
        if not host or not port_str.isdigit() or not pin:
            messagebox.showwarning("Invalid Pairing Input", "Enter valid Host, numeric Port, and PIN.")
            return
        try:
            peer, sas = self.controller.pair_with_sync(host, int(port_str), pin)
            messagebox.showinfo(
                "Pairing Complete",
                f"Paired with {peer.device_name} ({peer.short_id}).\nVerification SAS: {sas}",
            )
            self.entry_pin.delete(0, tk.END)
        except Exception as exc:
            messagebox.showerror("Pairing Failed", str(exc))
        self.refresh()

    def _use_selected_discovered(self) -> None:
        sel = self.list_discovered.curselection()
        if not sel:
            return
        snap = self.controller.snapshot()
        idx = sel[0]
        if 0 <= idx < len(snap.discovered_peers):
            cand = snap.discovered_peers[idx]
            self.entry_host.delete(0, tk.END)
            self.entry_host.insert(0, cand.host)
            self.entry_port.delete(0, tk.END)
            self.entry_port.insert(0, str(cand.port))

    def _selected_paired_device_id(self) -> str | None:
        sel = self.list_paired.curselection()
        if not sel:
            return None
        snap = self.controller.snapshot()
        idx = sel[0]
        if 0 <= idx < len(snap.paired_peers):
            return snap.paired_peers[idx].device_id
        return None

    def _toggle_peer_send(self) -> None:
        did = self._selected_paired_device_id()
        if not did:
            return
        peer = self.controller.trust_store.get(did)
        if peer:
            self.controller.set_peer_permissions(did, allow_send=not peer.allow_send)

    def _toggle_peer_recv(self) -> None:
        did = self._selected_paired_device_id()
        if not did:
            return
        peer = self.controller.trust_store.get(did)
        if peer:
            self.controller.set_peer_permissions(did, allow_receive=not peer.allow_receive)

    def _revoke_selected_peer(self) -> None:
        did = self._selected_paired_device_id()
        if did and messagebox.askyesno("Revoke Peer", f"Unpair and revoke device {did[:12]}?"):
            self.controller.revoke_peer_sync(did)

    def _apply_selected_inbox(self) -> None:
        sel = self.list_inbox.curselection()
        if not sel:
            return
        snap = self.controller.snapshot()
        idx = sel[0]
        if 0 <= idx < len(snap.inbox):
            item = snap.inbox[idx]
            ok = self.controller.apply_inbox_item(item.event.event_id)
            if not ok:
                messagebox.showerror("Apply Failed", "Could not write selected item to OS clipboard.")

    def refresh(self) -> None:
        snap = self.controller.snapshot()
        self.lbl_identity.config(
            text=(
                f"Device: {snap.device_name} | ID: {snap.short_id} | "
                f"TLS Port: {snap.listen_port} | Lamport L={snap.lamport_clock} | OS Seq={snap.clipboard_seq}"
            )
        )
        self.lbl_caps.config(
            text=(
                f"Backend: {snap.capabilities.backend_name} ({snap.capabilities.change_detection}) | "
                f"Secret Store: {snap.secret_protection_level}"
            )
        )

        if snap.active_challenge and snap.active_challenge.is_active():
            self.lbl_pin.config(
                text=f"PIN: {snap.active_challenge.pin} ({snap.active_challenge.seconds_remaining()}s)"
            )
        else:
            self.lbl_pin.config(text="PIN: none")

        if isinstance(self.controller.clipboard, VirtualClipboardAdapter):
            rd = self.controller.clipboard.read_text()
            preview = (rd.text[:28] + "...") if (rd.ok and rd.text and len(rd.text) > 28) else (rd.text or "<empty>")
            self.lbl_virtual_current.config(text=f"Current: {preview}")

        self.list_discovered.delete(0, tk.END)
        for cand in snap.discovered_peers:
            self.list_discovered.insert(
                tk.END,
                f"{cand.device_name} ({cand.short_id}) @ {cand.host}:{cand.port}",
            )

        session_map = {s.device_id: s for s in snap.active_sessions}
        self.list_paired.delete(0, tk.END)
        for p in snap.paired_peers:
            sess = session_map.get(p.device_id)
            state = f"ONLINE ({sess.direction})" if sess else "OFFLINE"
            self.list_paired.insert(
                tk.END,
                f"{p.device_name} ({p.short_id}) [{state}] send={'Y' if p.allow_send else 'N'} recv={'Y' if p.allow_receive else 'N'}",
            )

        self.list_inbox.delete(0, tk.END)
        for item in snap.inbox:
            ev = item.event
            self.list_inbox.insert(
                tk.END,
                f"[{item.outcome.value}] from {ev.origin_device_name} ({ev.origin_device_id[:8]}) "
                f"L={ev.lamport_clock} {ev.byte_length}B ({item.reason})",
            )

        st = snap.stats
        self.lbl_stats.config(
            text=(
                f"Tx={st.local_events_emitted} Rx={st.remote_events_received} "
                f"Applied={st.remote_applied_to_os} Held={st.remote_held_in_inbox} "
                f"EchoSuppr={st.suppressed_echoes} Dedup={st.remote_dedup_hits}"
            )
        )

        entries = self.controller.trace_entries()
        if len(entries) != self._last_trace_count:
            self._last_trace_count = len(entries)
            self.txt_logs.config(state=tk.NORMAL)
            self.txt_logs.delete("1.0", tk.END)
            for e in entries[-120:]:
                self.txt_logs.insert(tk.END, f"{e.timestamp_iso} [{e.level}] [{e.stage}] {e.message}\n")
            self.txt_logs.see(tk.END)
            self.txt_logs.config(state=tk.DISABLED)

    def _on_close(self) -> None:
        self.controller.stop_background_thread()
        self.root.destroy()

    def run(self) -> None:
        self.controller.start_in_background_thread()
        self.refresh()
        self.root.after(500, self._periodic_tick)
        self.root.mainloop()
