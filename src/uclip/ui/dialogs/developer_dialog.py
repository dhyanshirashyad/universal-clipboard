"""Themed Developer & Engineering Diagnostics Console."""

from __future__ import annotations

import time

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.ui.components import ActionButton, StatusPill, SurfaceCard, ToggleSwitch
from uclip.ui.icons import render_svg_icon
from uclip.ui.tokens import DesignSystem, apply_dwm_window_theme


class DeveloperDialog(QDialog):
    """Non-modal engineering diagnostics window preserving full V0.1-V0.4 telemetry."""

    closed_signal = Signal()

    def __init__(
        self,
        controller: ApplicationController,
        ds: DesignSystem,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.controller = controller
        self._ds = ds
        self._last_trace_count = -1

        self.setWindowTitle(f"Developer Console — {controller.config.device_name}")
        self.setMinimumSize(820, 560)
        self.resize(940, 680)
        self.setWindowIcon(render_svg_icon("dev", size=32))

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.setSpacing(12)
        t_lbl = QLabel("Developer & Diagnostics Console")
        t_lbl.setProperty("role", "title")
        hdr.addWidget(t_lbl, 1)
        self.mode_pill = StatusPill("PHYSICAL CLIPBOARD", icon_name="laptop")
        hdr.addWidget(self.mode_pill)
        root.addLayout(hdr)

        # Clean segmented tabs
        tab_bar = QHBoxLayout()
        tab_bar.setSpacing(8)
        self._tab_buttons: list[ActionButton] = []
        self.stack = QStackedWidget()

        tab_specs = [
            ("Telemetry & Connections", self._build_telemetry_tab()),
            ("Synthetic & Virtual Testing", self._build_testing_tab()),
            ("Pipeline & Security Trace", self._build_logs_tab()),
        ]
        for idx, (label, widget) in enumerate(tab_specs):
            btn = ActionButton(label, variant="primary" if idx == 0 else "secondary")
            btn.setCheckable(True)
            btn.setChecked(idx == 0)
            btn.clicked.connect(lambda _chk=False, i=idx: self._select_tab(i))
            self._tab_buttons.append(btn)
            tab_bar.addWidget(btn)
            self.stack.addWidget(widget)
        tab_bar.addStretch(1)
        btn_refresh = ActionButton("Refresh Now", variant="ghost", icon_name="refresh")
        btn_refresh.clicked.connect(self.refresh)
        tab_bar.addWidget(btn_refresh)
        root.addLayout(tab_bar)
        root.addWidget(self.stack, 1)

        self._timer = QTimer(self)
        self._timer.setInterval(800)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()

        self.refresh_theme()
        self.refresh()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        try:
            apply_dwm_window_theme(int(self.winId()), dark=self._ds.effective_dark)
        except Exception:
            pass

    def closeEvent(self, event) -> None:
        self._timer.stop()
        self.closed_signal.emit()
        super().closeEvent(event)

    def _select_tab(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, btn in enumerate(self._tab_buttons):
            active = i == idx
            btn.setChecked(active)
            btn.setProperty("variant", "primary" if active else "secondary")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _build_telemetry_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.setSpacing(12)

        id_card = SurfaceCard(padding=(14, 12, 14, 12))
        lbl1 = QLabel("Node Identity & Transport")
        lbl1.setProperty("role", "heading")
        self.lbl_identity = QLabel("")
        self.lbl_identity.setProperty("role", "mono")
        self.lbl_identity.setWordWrap(True)
        id_card.body_layout.addWidget(lbl1)
        id_card.body_layout.addWidget(self.lbl_identity)
        lay.addWidget(id_card)

        sync_card = SurfaceCard(padding=(14, 12, 14, 12))
        lbl2 = QLabel("Distributed Sync Counters, Logical Clock & Latency")
        lbl2.setProperty("role", "heading")
        self.lbl_sync = QLabel("")
        self.lbl_sync.setProperty("role", "mono")
        self.lbl_sync.setWordWrap(True)
        sync_card.body_layout.addWidget(lbl2)
        sync_card.body_layout.addWidget(self.lbl_sync)
        lay.addWidget(sync_card)

        conn_card = SurfaceCard(padding=(14, 12, 14, 12))
        lbl3 = QLabel("Peer Connections (Physical vs. Simulated)")
        lbl3.setProperty("role", "heading")
        self.list_conns = QListWidget()
        conn_card.body_layout.addWidget(lbl3)
        conn_card.body_layout.addWidget(self.list_conns, 1)
        lay.addWidget(conn_card, 1)
        return w

    def _build_testing_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.setSpacing(12)

        syn_card = SurfaceCard(padding=(16, 14, 16, 14))
        lbl = QLabel("Synthetic Clipboard Synchronization Test")
        lbl.setProperty("role", "heading")
        hint = QLabel(
            "Emit a safe synthetic payload directly through the sync pipeline to verify end-to-end delivery "
            "without touching your real clipboard."
        )
        hint.setProperty("role", "muted")
        hint.setWordWrap(True)
        syn_card.body_layout.addWidget(lbl)
        syn_card.body_layout.addWidget(hint)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.edit_synth = QLineEdit()
        self.edit_synth.setPlaceholderText("Enter synthetic test payload or leave blank for auto-stamped sample…")
        self.btn_emit_synth = ActionButton("Send Synthetic Payload", variant="primary", icon_name="play")
        self.btn_emit_synth.clicked.connect(self._send_synthetic)
        row.addWidget(self.edit_synth, 1)
        row.addWidget(self.btn_emit_synth)
        syn_card.body_layout.addLayout(row)
        lay.addWidget(syn_card)

        self.virt_card = SurfaceCard(padding=(16, 14, 16, 14))
        vlbl = QLabel("Virtual Clipboard State")
        vlbl.setProperty("role", "heading")
        self.lbl_virtual_state = QLabel("")
        self.lbl_virtual_state.setProperty("role", "mono")
        self.lbl_virtual_state.setWordWrap(True)
        self.virt_card.body_layout.addWidget(vlbl)
        self.virt_card.body_layout.addWidget(self.lbl_virtual_state)
        lay.addWidget(self.virt_card)
        lay.addStretch(1)
        return w

    def _build_logs_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.setSpacing(10)

        top = QHBoxLayout()
        top.setSpacing(10)
        self.edit_log_filter = QLineEdit()
        self.edit_log_filter.setPlaceholderText("Filter trace entries by stage, level, or keyword…")
        self.edit_log_filter.textChanged.connect(lambda: setattr(self, "_last_trace_count", -1) or self.refresh())
        top.addWidget(self.edit_log_filter, 1)

        self.sw_redact = ToggleSwitch(
            self.controller.config.redact_clipboard_in_logs,
            colors=self._ds.colors,
            reduced_motion=self._ds.reduced_motion,
        )
        self.sw_redact.toggled.connect(lambda chk: self.controller.set_sync_flags(redact_clipboard_in_logs=chk))
        top.addWidget(self.sw_redact)
        top.addWidget(QLabel("Redact clipboard previews"))
        lay.addLayout(top)

        self.txt_logs = QPlainTextEdit()
        self.txt_logs.setReadOnly(True)
        lay.addWidget(self.txt_logs, 1)
        return w

    def _send_synthetic(self) -> None:
        custom = self.edit_synth.text().strip()
        sample = custom or f"ENG-lab cafe check synthetic-{int(time.time()) % 10000}"
        self.controller.send_synthetic_text(sample)
        self.refresh()

    def refresh_theme(self) -> None:
        c = self._ds.colors
        self.setStyleSheet(self._ds.compile_stylesheet())
        self.sw_redact.set_theme(c, reduced_motion=self._ds.reduced_motion)
        for btn in self.findChildren(ActionButton):
            btn.refresh_icon(c)

    def refresh(self) -> None:
        c = self._ds.colors
        snap = self.controller.snapshot()
        st = snap.stats

        if snap.local_is_simulated:
            self.mode_pill.update_pill("SIMULATED VIRTUAL CLIPBOARD", fg=c.sim_fg, bg=c.sim_bg, icon_name="virtual_device")
        else:
            self.mode_pill.update_pill("PHYSICAL OS CLIPBOARD", fg=c.success, bg=c.success_bg, border=c.success_border, icon_name="laptop")

        self.lbl_identity.setText(
            f"Device Name : {snap.device_name}  ({'SIMULATED' if snap.local_is_simulated else 'PHYSICAL'})\n"
            f"Device ID   : {snap.device_id}\n"
            f"Cert SHA256 : {snap.cert_fingerprint_sha256}\n"
            f"Endpoint    : {snap.listen_host}:{snap.listen_port} (TLS 1.3)\n"
            f"Adapter     : {snap.capabilities.backend_name} ({snap.capabilities.change_detection})\n"
            f"Formats     : {', '.join(snap.capabilities.supported_formats)}\n"
            f"SecretStore : {snap.secret_protection_level}"
        )

        apply_lat = f"{st.last_local_apply_latency_ms:.2f} ms" if st.last_local_apply_latency_ms is not None else "n/a"
        rtt_lat = f"{st.last_receipt_rtt_ms:.2f} ms" if st.last_receipt_rtt_ms is not None else "n/a"
        f_speed = f"{snap.file_last_speed_bps / (1024 * 1024):.2f} MB/s" if snap.file_last_speed_bps > 0 else "n/a"
        stg_mib = snap.staging_usage_bytes / (1024 * 1024)
        self.lbl_sync.setText(
            f"Lamport Clock : L={snap.lamport_clock}   |  OS Clipboard Seq : {snap.clipboard_seq}\n"
            f"Tx Emitted    : {st.local_events_emitted:<5} |  Rx Received      : {st.remote_events_received}  "
            f"(Rich={st.rich_events_synced}, Img={st.image_events_synced})\n"
            f"Applied to OS : {st.remote_applied_to_os:<5} |  Held in Inbox    : {st.remote_held_in_inbox}\n"
            f"Echo Suppr.   : {st.suppressed_echoes:<5} |  Dup Suppr.       : {st.suppressed_duplicates}\n"
            f"Policy Block  : {st.suppressed_policy:<5} |  OS Privacy Skip  : {st.suppressed_sensitive_os}  | Dedup Hits: {st.remote_dedup_hits}\n"
            f"Files TX/RX   : {snap.files_sent_count} / {snap.files_received_count}  |  File Speed: {f_speed:<11} | Staging: {stg_mib:.1f} MiB\n"
            f"Multi-Peer    : wire_cache_saves={snap.wire_cache_saves} | blocked_rej={snap.blocked_rejections} | blocked={len(snap.blocked_peers)}\n"
            f"Apply Latency : {apply_lat:<10} |  Receipt RTT      : {rtt_lat}"
        )

        sess_map = {s.device_id: s for s in snap.active_sessions}
        self.list_conns.clear()
        for peer in snap.paired_peers:
            sess = sess_map.get(peer.device_id)
            kind = "SIMULATED" if peer.is_simulated else "PHYSICAL"
            short = peer.device_id[:8]
            flags = []
            if peer.suspended:
                flags.append("SUSPENDED")
            if sess:
                if sess.is_degraded:
                    flags.append("DEGRADED")
                flag_txt = f" [{','.join(flags)}]" if flags else ""
                rtt_str = f" rtt={sess.last_rtt_ms:.1f}ms" if sess.last_rtt_ms is not None else ""
                q_str = f" queue={sess.queue_depth}" if sess.queue_depth else ""
                self.list_conns.addItem(
                    f"{peer.device_name} [{kind}] id={short} ONLINE{flag_txt} {sess.direction} addr={sess.host}:{sess.port} sid={sess.session_id[:10]}{rtt_str}{q_str}"
                )
            else:
                flag_txt = f" [{','.join(flags)}]" if flags else ""
                ep = f"{peer.last_host}:{peer.last_port}" if peer.last_host else "unknown"
                self.list_conns.addItem(
                    f"{peer.device_name} [{kind}] id={short} OFFLINE{flag_txt} last_addr={ep} send={peer.allow_send} recv={peer.allow_receive}"
                )

        if isinstance(self.controller.clipboard, VirtualClipboardAdapter):
            self.virt_card.show()
            bundle = self.controller.clipboard.read_bundle()
            if bundle.ok:
                fmts = ",".join(r.format_id for r in bundle.representations)
                if bundle.plain_text is not None:
                    cur = bundle.plain_text[:64] + ("..." if len(bundle.plain_text) > 64 else "")
                    self.lbl_virtual_state.setText(f"Current Virtual Clipboard [{fmts}]: {cur!r}")
                else:
                    total_b = sum(len(r.data) for r in bundle.representations)
                    self.lbl_virtual_state.setText(f"Current Virtual Clipboard [{fmts}]: <{total_b} bytes>")
            else:
                self.lbl_virtual_state.setText("Current Virtual Clipboard: <empty>")
        else:
            self.virt_card.hide()

        entries = self.controller.trace_entries()
        flt = self.edit_log_filter.text().strip().lower()
        if len(entries) != self._last_trace_count:
            self._last_trace_count = len(entries)
            lines = [
                f"{e.timestamp_iso} [{e.level}] [{e.stage}] {e.message}"
                for e in entries[-200:]
                if not flt or flt in f"{e.level} {e.stage} {e.message}".lower()
            ]
            self.txt_logs.setPlainText("\n".join(lines))
            sb = self.txt_logs.verticalScrollBar()
            if sb is not None:
                sb.setValue(sb.maximum())
