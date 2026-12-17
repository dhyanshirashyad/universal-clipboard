"""Core distributed synchronization engine (Lamport clock, conflict guard, inbox, metrics)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import logging
import threading
import time
from typing import Callable
import uuid

from uclip.clipboard.base import (
    ClipboardAdapter,
    ClipboardFormatKind,
    ClipboardReadStatus,
    ClipboardRepresentation,
    compute_bundle_sha256,
)
from uclip.clipboard.win_files import compute_file_selection_sha256
from uclip.config import AppConfig
from uclip.logging_setup import summarize_event_redacted, summarize_text_redacted
from uclip.sync.loop_guard import LoopGuard
from uclip.sync.models import ClipboardEvent, EventOutcome, InboxItem, SyncReceipt
from uclip.sync.policy import SharingPolicy


@dataclass(frozen=True, slots=True)
class PendingSensitiveApproval:
    approval_id: str
    summary: str
    reason: str
    source_app: str
    created_at_ms: int
    representations: tuple[ClipboardRepresentation, ...]
    seq: int
    bundle_sha256: str


@dataclass(slots=True)
class SyncStats:
    local_changes_observed: int = 0
    local_events_emitted: int = 0
    suppressed_echoes: int = 0
    suppressed_duplicates: int = 0
    suppressed_policy: int = 0
    suppressed_sensitive_os: int = 0
    remote_events_received: int = 0
    remote_applied_to_os: int = 0
    remote_held_in_inbox: int = 0
    remote_dedup_hits: int = 0
    remote_rejected: int = 0
    rich_events_synced: int = 0
    image_events_synced: int = 0
    last_local_apply_latency_ms: float | None = None
    last_receipt_rtt_ms: float | None = None
    last_receipt_peer_id: str | None = None


class SyncEngine:
    """Coordinates local clipboard capture, remote application, Lamport ordering, and conflict policy."""

    def __init__(
        self,
        *,
        device_id: str,
        device_name: str,
        config: AppConfig,
        clipboard: ClipboardAdapter,
        logger: logging.Logger,
        has_eligible_peers: Callable[[], bool] | None = None,
    ) -> None:
        self.device_id = device_id
        self.device_name = device_name
        self.config = config
        self.clipboard = clipboard
        self.logger = logger

        self.policy = SharingPolicy(config)
        self.loop_guard = LoopGuard(
            duplicate_debounce_seconds=config.duplicate_debounce_seconds,
            dedup_cache_size=config.dedup_cache_size,
        )

        self._lock = threading.RLock()
        self._lamport_clock = 0
        self._origin_seq = 0
        self._last_local_copy_monotonic: float = 0.0
        self._last_local_copy_lamport: int = 0
        self._last_remote_order_by_origin: dict[str, tuple[int, int, str]] = {}
        self._last_applied_global_order: tuple[int, str] | None = None
        self._last_remote_apply_monotonic: float = 0.0
        self._screen_locked_paused: bool = False
        self._system_suspended: bool = False
        self._private_mode_active: bool = False
        self._private_next_copy_armed: bool = False
        self._locked_privacy_suspend: bool = False
        self._baseline_seq: int | None = None
        self._baseline_sha256: str | None = None
        self._baseline_set_monotonic: float = 0.0
        self._latest_pull_candidate: ClipboardEvent | None = None
        self._pull_max_ttl_seconds: int = 120
        self.last_outgoing_source_app: str = ""

        self._inbox: deque[InboxItem] = deque(maxlen=config.inbox_max_items)
        self._pending_sensitive: deque[PendingSensitiveApproval] = deque(maxlen=10)
        self.stats = SyncStats()
        self.last_local_read_status: ClipboardReadStatus | None = None

        self._has_eligible_peers: Callable[[], bool] | None = has_eligible_peers
        self._on_outgoing_event: Callable[[ClipboardEvent], None] | None = None
        self._on_local_file_selection: Callable[[tuple[str, ...]], None] | None = None
        self._on_history_bundle: Callable[[tuple[ClipboardRepresentation, ...], str, str, str, bool, bool], None] | None = None
        self._on_history_files: Callable[[tuple[str, ...], str, str, str, bool], None] | None = None
        self._on_privacy_event: Callable[[str, str, str, str], None] | None = None
        self._on_state_change: Callable[[], None] | None = None

    def set_has_eligible_peers_callback(self, callback: Callable[[], bool] | None) -> None:
        self._has_eligible_peers = callback

    def establish_clipboard_baseline(self) -> None:
        """Snapshot current OS clipboard as silent baseline so offline copies never replay."""
        try:
            bundle = self.clipboard.read_bundle()
        except Exception:
            bundle = None
        seq = self.clipboard.get_sequence_number()
        file_sha: str | None = None
        file_seq = seq
        if (
            (bundle is None or not bundle.ok)
            and self.clipboard.capabilities().supports_files
            and (bundle is None or "CF_HDROP" in bundle.available_format_names)
        ):
            try:
                fsel = self.clipboard.read_file_selection()
                if fsel.ok and fsel.selection_sha256:
                    file_sha = fsel.selection_sha256
                    file_seq = max(seq, fsel.sequence_number)
            except Exception:
                pass
        now = time.monotonic()
        with self._lock:
            if bundle is not None and bundle.ok and bundle.bundle_sha256:
                self._baseline_seq = max(seq, bundle.sequence_number)
                self._baseline_sha256 = bundle.bundle_sha256
            elif file_sha is not None:
                self._baseline_seq = file_seq
                self._baseline_sha256 = file_sha
            else:
                self._baseline_seq = seq
            self._baseline_set_monotonic = now

    def set_callbacks(
        self,
        *,
        on_outgoing_event: Callable[[ClipboardEvent], None] | None = None,
        on_local_file_selection: Callable[[tuple[str, ...]], None] | None = None,
        on_history_bundle: Callable[[tuple[ClipboardRepresentation, ...], str, str, str, bool, bool], None] | None = None,
        on_history_files: Callable[[tuple[str, ...], str, str, str, bool], None] | None = None,
        on_privacy_event: Callable[[str, str, str, str], None] | None = None,
        on_state_change: Callable[[], None] | None = None,
    ) -> None:
        self._on_outgoing_event = on_outgoing_event
        self._on_local_file_selection = on_local_file_selection
        if on_history_bundle is not None:
            self._on_history_bundle = on_history_bundle
        if on_history_files is not None:
            self._on_history_files = on_history_files
        if on_privacy_event is not None:
            self._on_privacy_event = on_privacy_event
        self._on_state_change = on_state_change

    def _emit_privacy_event(self, category: str, summary: str, severity: str = "info", source_app: str = "") -> None:
        cb = self._on_privacy_event
        if cb is not None:
            try:
                cb(category, summary, severity, source_app)
            except Exception:
                pass

    def set_private_mode(self, active: bool) -> None:
        with self._lock:
            changed = self._private_mode_active != bool(active)
            self._private_mode_active = bool(active)
            if active:
                self._pending_sensitive.clear()
                self._latest_pull_candidate = None
        if changed:
            self.establish_clipboard_baseline()
            self._emit_privacy_event(
                "private_mode",
                "Private Copy Mode activated (outgoing sync suspended)"
                if active
                else "Private Copy Mode deactivated (baseline updated cleanly)",
                "info",
            )
            self._notify_state_change()

    def arm_private_next_copy(self, armed: bool = True) -> None:
        with self._lock:
            self._private_next_copy_armed = bool(armed)
        if armed:
            self.establish_clipboard_baseline()
            self._emit_privacy_event("private_mode", "Next local copy armed as Private Copy", "info")
        self._notify_state_change()

    def set_locked_privacy_suspend(self, suspended: bool) -> None:
        with self._lock:
            was = self._locked_privacy_suspend
            self._locked_privacy_suspend = bool(suspended)
            if suspended:
                self._pending_sensitive.clear()
                self._latest_pull_candidate = None
        if was and not suspended:
            self.establish_clipboard_baseline()
        self._notify_state_change()

    def is_private_mode(self) -> bool:
        with self._lock:
            return self._private_mode_active

    def is_next_copy_private(self) -> bool:
        with self._lock:
            return self._private_next_copy_armed

    def list_pending_sensitive(self) -> list[PendingSensitiveApproval]:
        with self._lock:
            self._prune_sensitive_approvals()
            return list(self._pending_sensitive)

    def _prune_sensitive_approvals(self) -> None:
        cutoff_ms = int(time.time() * 1000) - self.config.default_ttl_seconds * 1000
        while self._pending_sensitive and self._pending_sensitive[-1].created_at_ms <= cutoff_ms:
            self._pending_sensitive.pop()

    def approve_sensitive_outgoing(self, approval_id: str) -> ClipboardEvent | None:
        target: PendingSensitiveApproval | None = None
        with self._lock:
            if self._private_mode_active or self._locked_privacy_suspend or not self.config.sync_enabled or not self.config.send_enabled:
                return None
            self._prune_sensitive_approvals()
            remaining = deque(maxlen=10)
            for item in self._pending_sensitive:
                if item.approval_id == approval_id and target is None:
                    target = item
                else:
                    remaining.append(item)
            self._pending_sensitive = remaining
            if target is None:
                return None
            if not self.policy.evaluate_source(target.source_app).allowed:
                return None
            self._lamport_clock += 1
            self._origin_seq += 1
            clock = self._lamport_clock
            origin_seq = self._origin_seq
            self.last_outgoing_source_app = target.source_app
            self.stats.local_events_emitted += 1
        event = ClipboardEvent.create_bundle(
            origin_device_id=self.device_id,
            origin_device_name=self.device_name,
            lamport_clock=clock,
            origin_seq=origin_seq,
            representations=target.representations,
            ttl_seconds=self.config.default_ttl_seconds,
        )
        self._emit_privacy_event(
            "privacy_block",
            f"User explicitly approved sensitive item ({target.reason})",
            "warning",
            target.source_app,
        )
        if self._on_outgoing_event is not None:
            self._on_outgoing_event(event)
        self._notify_state_change()
        return event

    def dismiss_sensitive_outgoing(self, approval_id: str) -> bool:
        removed = False
        with self._lock:
            remaining = deque(maxlen=10)
            for item in self._pending_sensitive:
                if item.approval_id == approval_id and not removed:
                    removed = True
                else:
                    remaining.append(item)
            self._pending_sensitive = remaining
        if removed:
            self._emit_privacy_event("privacy_block", "User discarded held sensitive clipboard item", "info")
            self._notify_state_change()
        return removed

    def _emit_history_bundle(
        self,
        representations: tuple[ClipboardRepresentation, ...],
        origin_device_id: str,
        origin_device_name: str,
        source_app: str,
        is_remote: bool,
        local_only: bool = False,
    ) -> None:
        if self._on_history_bundle is not None:
            try:
                self._on_history_bundle(
                    representations,
                    origin_device_id,
                    origin_device_name,
                    source_app,
                    is_remote,
                    local_only,
                )
            except Exception:
                pass

    def _notify_state_change(self) -> None:
        cb = self._on_state_change
        if cb is not None:
            try:
                cb()
            except Exception:
                pass

    @property
    def lamport_clock(self) -> int:
        with self._lock:
            return self._lamport_clock

    def list_inbox(self) -> list[InboxItem]:
        with self._lock:
            return list(self._inbox)

    def set_power_or_lock_pause(
        self,
        *,
        screen_locked: bool | None = None,
        system_suspended: bool | None = None,
    ) -> None:
        should_baseline = False
        with self._lock:
            was_paused = self._screen_locked_paused or self._system_suspended
            if screen_locked is not None:
                self._screen_locked_paused = screen_locked and self.config.pause_on_screen_lock
            if system_suspended is not None:
                self._system_suspended = system_suspended
            now_paused = self._screen_locked_paused or self._system_suspended
            if now_paused:
                self._latest_pull_candidate = None
            if was_paused and not now_paused:
                should_baseline = True
        if should_baseline:
            self.establish_clipboard_baseline()
        self._notify_state_change()

    def handle_local_change(
        self,
        observed_seq: int | None = None,
        *,
        bypass_offline_gate: bool = False,
    ) -> ClipboardEvent | None:
        """Called when the OS clipboard notifies of a change (Stage 1 -> Stage 4)."""
        with self._lock:
            self.stats.local_changes_observed += 1
            if self._system_suspended or self._screen_locked_paused or self._locked_privacy_suspend:
                self.stats.suppressed_policy += 1
                reason = (
                    "privacy_locked"
                    if self._locked_privacy_suspend
                    else ("system_suspended" if self._system_suspended else "screen_locked")
                )
                self.logger.debug(
                    "Stage 4 Power/Lock: suppressed local capture (%s)",
                    reason,
                    extra={"stage": "policy"},
                )
                return None

        bundle = self.clipboard.read_bundle()
        self.last_local_read_status = bundle.status
        if bundle.status == ClipboardReadStatus.SENSITIVE_EXCLUDED:
            with self._lock:
                self.stats.suppressed_sensitive_os += 1
                self._last_local_copy_monotonic = time.monotonic()
            self.logger.info(
                "Stage 2 Retrieve: skipped OS-marked sensitive clipboard (%s)",
                bundle.detail,
                extra={"stage": "retrieve"},
            )
            self._notify_state_change()
            return None

        if not bundle.ok or not bundle.representations:
            if (
                bundle.status == ClipboardReadStatus.UNSUPPORTED_FORMAT
                and "CF_HDROP" in bundle.available_format_names
                and self.clipboard.capabilities().supports_files
            ):
                return self._handle_local_file_drop(observed_seq=observed_seq, bypass_offline_gate=bypass_offline_gate)
            self.logger.debug(
                "Stage 2 Retrieve: skipped clipboard (%s: %s)",
                bundle.status.value,
                bundle.detail,
                extra={"stage": "retrieve"},
            )
            return None

        seq = bundle.sequence_number if observed_seq is None else observed_seq
        content_sha256 = bundle.bundle_sha256
        plain_fallback = bundle.plain_text
        if plain_fallback is not None and len(bundle.representations) == 1:
            log_summary = summarize_text_redacted(plain_fallback, redact=self.config.redact_clipboard_in_logs)
        else:
            log_summary = summarize_event_redacted(
                format_ids=tuple(r.format_id for r in bundle.representations),
                total_bytes=sum(len(r.data) for r in bundle.representations),
                sha256_hex=content_sha256,
                redact=self.config.redact_clipboard_in_logs,
            )

        if self.loop_guard.is_own_write_echo(seq, content_sha256):
            with self._lock:
                self.stats.suppressed_echoes += 1
            self.logger.debug(
                "Stage 1/LoopGuard: suppressed own-write echo seq=%s",
                seq,
                extra={"stage": "loop_guard"},
            )
            return None

        if self.loop_guard.should_suppress_duplicate_capture(content_sha256):
            with self._lock:
                self.stats.suppressed_duplicates += 1
            self.logger.debug(
                "Stage 3 Dedup: suppressed rapid duplicate capture",
                extra={"stage": "dedup"},
            )
            return None

        source_app = self._source_app_for_sequence(bundle.sequence_number)
        # Always record the fresh local-copy timestamp regardless of outbound send/exclusion policy (D02).
        with self._lock:
            self._last_local_copy_monotonic = time.monotonic()

        # Check Private Copy Mode / Single-Shot Private Copy cleanly before sync or history.
        with self._lock:
            is_priv = self._private_mode_active or self._private_next_copy_armed
            consumed_shot = self._private_next_copy_armed
            if consumed_shot:
                self._private_next_copy_armed = False
            if is_priv:
                self.stats.suppressed_policy += 1
                self._baseline_seq = seq
                self._baseline_sha256 = content_sha256
                self._baseline_set_monotonic = time.monotonic()
                self._latest_pull_candidate = None
        if is_priv:
            if (
                self.config.private_copy_record_history
                and self._on_history_bundle is not None
                and self.config.history_enabled
                and not self.config.history_paused
            ):
                self._emit_history_bundle(
                    bundle.representations,
                    self.device_id,
                    self.device_name,
                    source_app,
                    False,
                    local_only=True,
                )
            self._emit_privacy_event(
                "private_mode",
                "Blocked outgoing sync in Single-Shot Private Copy"
                if consumed_shot
                else "Blocked outgoing sync while Private Copy Mode is active",
                "info",
                source_app,
            )
            self._notify_state_change()
            return None

        app_decision = self.policy.evaluate_source(source_app)
        if not app_decision.allowed:
            with self._lock:
                self.stats.suppressed_policy += 1
                self._baseline_seq = seq
                self._baseline_sha256 = content_sha256
                self._baseline_set_monotonic = time.monotonic()
                self._latest_pull_candidate = None
            # Record in history only if history policy allows (history evaluates its own app exclusions).
            if self._on_history_bundle is not None and self.config.history_enabled and not self.config.history_paused:
                self._emit_history_bundle(
                    bundle.representations,
                    self.device_id,
                    self.device_name,
                    source_app,
                    False,
                    local_only=True,
                )
            self._emit_privacy_event(
                "privacy_block",
                f"Blocked outgoing sync ({app_decision.reason})",
                "info",
                source_app,
            )
            self._notify_state_change()
            return None

        decision = self.policy.evaluate_outgoing_bundle(bundle)
        allow_hist_for_item = True
        if not decision.allowed:
            is_sensitive_hit = decision.reason.startswith("sensitive_heuristic:")
            if is_sensitive_hit and self.config.sensitive_content_action == "require_approval":
                pending = PendingSensitiveApproval(
                    approval_id=uuid.uuid4().hex[:12],
                    summary="Clipboard content requires approval",
                    reason=decision.reason,
                    source_app=source_app,
                    created_at_ms=int(time.time() * 1000),
                    representations=bundle.representations,
                    seq=seq,
                    bundle_sha256=content_sha256,
                )
                with self._lock:
                    self._prune_sensitive_approvals()
                    self._pending_sensitive.appendleft(pending)
                    retained_bytes = sum(
                        len(rep.data) for item in self._pending_sensitive for rep in item.representations
                    )
                    while retained_bytes > self.config.max_clipboard_payload_bytes and len(self._pending_sensitive) > 1:
                        retained_bytes -= sum(len(rep.data) for rep in self._pending_sensitive.pop().representations)
                    self.stats.suppressed_policy += 1
                    self._baseline_seq = seq
                    self._baseline_sha256 = content_sha256
                    self._baseline_set_monotonic = time.monotonic()
                self._emit_privacy_event(
                    "privacy_block",
                    f"Sensitive item held for explicit user approval ({decision.reason})",
                    "warning",
                    source_app,
                )
                self._notify_state_change()
                return None
            if is_sensitive_hit and self.config.sensitive_content_action == "warn_only":
                allow_hist_for_item = False
                log_summary = "Sensitive clipboard content"
                self._emit_privacy_event(
                    "sensitive_warning",
                    f"Allowed sensitive copy under warn_only setting ({decision.reason})",
                    "warning",
                    source_app,
                )
            else:
                with self._lock:
                    self.stats.suppressed_policy += 1
                    if decision.reason in ("sync_paused", "send_disabled") or is_sensitive_hit:
                        self._baseline_seq = seq
                        self._baseline_sha256 = content_sha256
                        self._baseline_set_monotonic = time.monotonic()
                self.logger.info(
                    "Stage 4 Policy: blocked outgoing capture (%s) %s",
                    decision.reason,
                    "Sensitive clipboard content" if is_sensitive_hit else log_summary,
                    extra={"stage": "policy"},
                )
                if is_sensitive_hit:
                    self._emit_privacy_event(
                        "privacy_block",
                        f"Blocked sensitive clipboard copy ({decision.reason})",
                        "warning",
                        source_app,
                    )
                self._notify_state_change()
                return None

        # Never transmit stale/re-emitted offline baseline copies right after reconnect/resume.
        with self._lock:
            now_mono = time.monotonic()
            if (
                self._baseline_sha256 is not None
                and self._baseline_sha256 == content_sha256
                and (
                    (self._baseline_seq is not None and seq <= self._baseline_seq)
                    or (now_mono - self._baseline_set_monotonic) < 1.5
                )
            ):
                self.stats.suppressed_policy += 1
                self.logger.debug(
                    "Stage 4 Baseline: suppressed offline/reconnect baseline seq=%d %s",
                    seq,
                    log_summary,
                    extra={"stage": "policy"},
                )
                return None

        # Record safe local copy in encrypted history even while offline (never queued for replay).
        if (
            allow_hist_for_item
            and self._on_history_bundle is not None
            and self.config.history_enabled
            and not self.config.history_paused
        ):
            self._emit_history_bundle(
                bundle.representations,
                self.device_id,
                self.device_name,
                source_app,
                False,
            )

        # When disconnected (zero eligible online peers), record as local baseline & do NOT emit/queue
        # automatic background copies. Explicit manual triggers (`bypass_offline_gate=True`) still
        # update local baseline so nothing is replayed later upon reconnection.
        offline_now = self._has_eligible_peers is not None and not self._has_eligible_peers()
        if offline_now and not bypass_offline_gate:
            with self._lock:
                self._lamport_clock += 1
                clock = self._lamport_clock
                self._baseline_seq = seq
                self._baseline_sha256 = content_sha256
                self._baseline_set_monotonic = time.monotonic()
                self._latest_pull_candidate = None
                self.stats.suppressed_policy += 1
                candidate = self._build_pull_candidate_locked(bundle, clock)
                self._latest_pull_candidate = candidate
                self._latest_pull_source_app = source_app
            self.logger.debug(
                "Stage 4 Offline: ignored copy while disconnected (seq=%d); recorded baseline %s",
                seq,
                log_summary,
                extra={"stage": "policy"},
            )
            self._notify_state_change()
            return None

        fmt_ids = {r.format_id for r in bundle.representations}
        with self._lock:
            if offline_now:
                self._baseline_seq = seq
                self._baseline_sha256 = content_sha256
                self._baseline_set_monotonic = time.monotonic()
                self._latest_pull_candidate = None
            else:
                self._baseline_seq = None
                self._baseline_sha256 = None
            self._lamport_clock += 1
            self._origin_seq += 1
            clock = self._lamport_clock
            origin_seq = self._origin_seq
            self.last_outgoing_source_app = source_app
            self._last_local_copy_monotonic = time.monotonic()
            self._last_local_copy_lamport = clock
            if not offline_now:
                self._last_applied_global_order = (clock, self.device_id)
            self.stats.local_events_emitted += 1
            if ClipboardFormatKind.IMAGE_PNG.value in fmt_ids:
                self.stats.image_events_synced += 1
            elif (
                ClipboardFormatKind.HTML.value in fmt_ids
                or ClipboardFormatKind.RTF.value in fmt_ids
            ):
                self.stats.rich_events_synced += 1

        event = ClipboardEvent.create_bundle(
            origin_device_id=self.device_id,
            origin_device_name=self.device_name,
            lamport_clock=clock,
            origin_seq=origin_seq,
            representations=bundle.representations,
            ttl_seconds=self.config.default_ttl_seconds,
        )
        from uclip.network.capabilities import fits_text_profile

        with self._lock:
            self._latest_pull_candidate = (
                event if fits_text_profile(event, self.config.max_frame_bytes) else None
            )
            self._latest_pull_source_app = source_app if self._latest_pull_candidate is not None else ""
        self.logger.info(
            "Stage 1-4 Capture: event=%s L=%d seq=%d %s",
            event.event_id[:8],
            event.lamport_clock,
            seq,
            log_summary,
            extra={"stage": "capture"},
        )
        if self._on_outgoing_event is not None:
            self._on_outgoing_event(event)
        self._notify_state_change()
        return event

    def emit_manual_text(self, text: str) -> ClipboardEvent | None:
        """Write `text` locally and publish it (used by UI synthetic test button)."""
        res = self.clipboard.write_text(text)
        if not res.success:
            return None
        return self.handle_local_change(res.sequence_number, bypass_offline_gate=True)

    def on_peer_session_ready(self, peer_device_id: str, peer_lamport_clock: int) -> None:
        """Align Lamport floor, clear stale restart cursors, and snapshot clipboard baseline."""
        with self._lock:
            if peer_lamport_clock > self._lamport_clock:
                self._lamport_clock = peer_lamport_clock
            prior = self._last_remote_order_by_origin.get(peer_device_id)
            # If the peer restarted cleanly (its logical clock fell behind what we
            # last saw from it before disconnect), reset its stale baseline on this new session.
            if prior is not None and peer_lamport_clock < prior[0]:
                self._last_remote_order_by_origin.pop(peer_device_id, None)
                if (
                    self._last_applied_global_order is not None
                    and self._last_applied_global_order[1] == peer_device_id
                ):
                    self._last_applied_global_order = None
                    self._last_remote_apply_monotonic = 0.0
        self.establish_clipboard_baseline()

    def handle_remote_event(
        self,
        event: ClipboardEvent,
        *,
        peer_allow_receive: bool = True,
        peer_allow_text: bool = True,
        peer_allow_rich: bool = True,
        peer_allow_images: bool = True,
        peer_require_approval: bool = False,
        peer_trust_expired: bool = False,
    ) -> SyncReceipt:
        """Process a verified, decrypted remote event (Stage 7 -> Stage 10)."""
        t0 = time.perf_counter()

        # Never accept self-originated events bounced back by a misbehaving peer.
        if event.origin_device_id == self.device_id:
            return SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.device_id,
                outcome=EventOutcome.REJECTED_POLICY,
                applied_to_os=False,
                responder_lamport_clock=self.lamport_clock,
                reason="loopback_origin_rejected",
            )

        # Stage 7: Idempotent retry deduplication.
        prior = self.loop_guard.get_processed_receipt(event.origin_device_id, event.event_id)
        if prior is not None:
            with self._lock:
                self.stats.remote_dedup_hits += 1
            self.logger.info(
                "Stage 7 Reconcile: duplicate event=%s returned cached outcome=%s",
                event.event_id[:8],
                prior.outcome.value,
                extra={"stage": "reconcile"},
            )
            return SyncReceipt(
                event_id=prior.event_id,
                responder_device_id=self.device_id,
                outcome=EventOutcome.ALREADY_PROCESSED,
                applied_to_os=prior.applied_to_os,
                responder_lamport_clock=self.lamport_clock,
                reason=f"duplicate_of:{prior.outcome.value}",
            )

        if peer_trust_expired:
            with self._lock:
                self.stats.remote_rejected += 1
            receipt = SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.device_id,
                outcome=EventOutcome.REJECTED_POLICY,
                applied_to_os=False,
                responder_lamport_clock=self.lamport_clock,
                reason="peer_trust_expired",
            )
            self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
            self._emit_privacy_event("trust_expiry", "Rejected clipboard event from expired peer", "security")
            return receipt

        if not peer_allow_receive:
            with self._lock:
                self.stats.remote_rejected += 1
            receipt = SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.device_id,
                outcome=EventOutcome.REJECTED_POLICY,
                applied_to_os=False,
                responder_lamport_clock=self.lamport_clock,
                reason="peer_receive_disabled",
            )
            self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
            return receipt

        fmt_set = set(event.format_ids())
        cat_blocked_reason: str | None = None
        if not peer_allow_images and ClipboardFormatKind.IMAGE_PNG.value in fmt_set:
            cat_blocked_reason = "peer_content_type_blocked:image"
        elif not peer_allow_rich and fmt_set.intersection((ClipboardFormatKind.HTML.value, ClipboardFormatKind.RTF.value)):
            cat_blocked_reason = "peer_content_type_blocked:rich"
        elif not peer_allow_text and ClipboardFormatKind.PLAIN_TEXT.value in fmt_set:
            cat_blocked_reason = "peer_content_type_blocked:text"
        if cat_blocked_reason is not None:
            with self._lock:
                self.stats.remote_rejected += 1
            receipt = SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.device_id,
                outcome=EventOutcome.REJECTED_POLICY,
                applied_to_os=False,
                responder_lamport_clock=self.lamport_clock,
                reason=cat_blocked_reason,
            )
            self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
            return receipt

        if self._system_suspended or self._screen_locked_paused:
            hold_reason = "screen_locked_held" if self._screen_locked_paused else "system_suspended_held"
            with self._lock:
                self._inbox.appendleft(
                    InboxItem(
                        event=event,
                        outcome=EventOutcome.HELD_IN_INBOX,
                        reason=hold_reason,
                    )
                )
                self.stats.remote_held_in_inbox += 1
            receipt = SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.device_id,
                outcome=EventOutcome.HELD_IN_INBOX,
                applied_to_os=False,
                responder_lamport_clock=self.lamport_clock,
                reason=hold_reason,
            )
            self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
            self._notify_state_change()
            return receipt

        decision = self.policy.evaluate_incoming(event)
        if not decision.allowed:
            outcome = (
                EventOutcome.REJECTED_EXPIRED
                if decision.reason == "expired_ttl"
                else EventOutcome.REJECTED_POLICY
            )
            with self._lock:
                self.stats.remote_rejected += 1
            receipt = SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.device_id,
                outcome=outcome,
                applied_to_os=False,
                responder_lamport_clock=self.lamport_clock,
                reason=decision.reason,
            )
            self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
            self.logger.info(
                "Stage 9 Policy: rejected incoming event=%s (%s)",
                event.event_id[:8],
                decision.reason,
                extra={"stage": "policy"},
            )
            return receipt

        with self._lock:
            self.stats.remote_events_received += 1
            now_mono = time.monotonic()
            self._lamport_clock = max(self._lamport_clock, event.lamport_clock) + 1
            new_lamport = self._lamport_clock

            # Conflict & fresh-local-copy protection (Research Part II.4 & Part V):
            # 1. If auto_apply_remote is off -> hold in Inbox for deliberate user apply.
            # 2. If user copied something locally within `local_copy_guard_seconds`
            #    and the remote event is concurrent/stale relative to that copy ->
            #    protect the fresh local copy and hold the remote item in Inbox.
            # 3. Causal order check: both per-origin and deterministic multi-device
            #    total order `(lamport_clock, origin_device_id)` during active cluster bursts
            #    so concurrent edits across 3..10+ devices always converge identically.
            incoming_origin_order = (event.lamport_clock, event.origin_seq, event.event_id)
            prior_origin_order = self._last_remote_order_by_origin.get(event.origin_device_id)
            incoming_global = (event.lamport_clock, event.origin_device_id)
            fresh_local = (
                self._last_local_copy_monotonic > 0
                and (now_mono - self._last_local_copy_monotonic) < self.config.local_copy_guard_seconds
                and event.lamport_clock <= self._last_local_copy_lamport
            )
            out_of_order_origin = (
                prior_origin_order is not None
                and incoming_origin_order < prior_origin_order
            )
            out_of_order_global = (
                self._last_applied_global_order is not None
                and self._last_remote_apply_monotonic > 0.0
                and (now_mono - self._last_remote_apply_monotonic) < 10.0
                and incoming_global < self._last_applied_global_order
            )
            out_of_order_stale = out_of_order_origin or out_of_order_global

            hold_reason: str | None = None
            if not self.config.auto_apply_remote:
                hold_reason = "manual_inbox_mode"
            elif peer_require_approval:
                hold_reason = "peer_approval_required"
            elif fresh_local:
                hold_reason = "fresh_local_copy_protected"
            elif out_of_order_stale:
                hold_reason = "stale_relative_to_newer_clipboard"

            if hold_reason is not None:
                self._inbox.appendleft(
                    InboxItem(
                        event=event,
                        outcome=EventOutcome.HELD_IN_INBOX,
                        reason=hold_reason,
                    )
                )
                self.stats.remote_held_in_inbox += 1
                receipt = SyncReceipt(
                    event_id=event.event_id,
                    responder_device_id=self.device_id,
                    outcome=EventOutcome.HELD_IN_INBOX,
                    applied_to_os=False,
                    responder_lamport_clock=new_lamport,
                    reason=hold_reason,
                )
                self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
                self.logger.info(
                    "Stage 7/10 Reconcile: held event=%s in Inbox (%s) %s",
                    event.event_id[:8],
                    hold_reason,
                    summarize_event_redacted(
                        format_ids=event.format_ids(),
                        total_bytes=event.byte_length,
                        sha256_hex=event.content_sha256,
                        summary_label=event.display_summary(),
                        redact=self.config.redact_clipboard_in_logs,
                    ),
                    extra={"stage": "reconcile"},
                )
                self._notify_state_change()
                return receipt

        # Stage 10: Apply all representations to OS clipboard with own-write provenance registered BEFORE write.
        write_ok, write_detail = self._apply_with_loop_guard(
            event.effective_representations(),
            event.content_sha256,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        fmt_ids = set(event.format_ids())
        with self._lock:
            if write_ok:
                self._last_remote_order_by_origin[event.origin_device_id] = (
                    event.lamport_clock,
                    event.origin_seq,
                    event.event_id,
                )
                self._last_applied_global_order = (event.lamport_clock, event.origin_device_id)
                self._last_remote_apply_monotonic = time.monotonic()
                self.stats.remote_applied_to_os += 1
                self.stats.last_local_apply_latency_ms = elapsed_ms
                if ClipboardFormatKind.IMAGE_PNG.value in fmt_ids:
                    self.stats.image_events_synced += 1
                elif (
                    ClipboardFormatKind.HTML.value in fmt_ids
                    or ClipboardFormatKind.RTF.value in fmt_ids
                ):
                    self.stats.rich_events_synced += 1
                outcome = EventOutcome.APPLIED_TO_OS
                reason = "applied"
            else:
                outcome = EventOutcome.WRITE_FAILED
                reason = write_detail

            self._inbox.appendleft(
                InboxItem(
                    event=event,
                    outcome=outcome,
                    reason=reason,
                )
            )

        if write_ok:
            self._emit_history_bundle(
                event.effective_representations(),
                event.origin_device_id,
                event.origin_device_name,
                "",
                True,
            )
        receipt = SyncReceipt(
            event_id=event.event_id,
            responder_device_id=self.device_id,
            outcome=outcome,
            applied_to_os=write_ok,
            responder_lamport_clock=new_lamport,
            reason=reason,
        )
        self.loop_guard.record_processed_receipt(event.origin_device_id, receipt)
        log_msg = (
            summarize_text_redacted(event.text, redact=self.config.redact_clipboard_in_logs)
            if not event.representations or event.format_ids() == (ClipboardFormatKind.PLAIN_TEXT.value,)
            else summarize_event_redacted(
                format_ids=event.format_ids(),
                total_bytes=event.byte_length,
                sha256_hex=event.content_sha256,
                summary_label=event.display_summary(),
                redact=self.config.redact_clipboard_in_logs,
            )
        )
        self.logger.info(
            "Stage 10 Apply: event=%s outcome=%s (%.2f ms) %s",
            event.event_id[:8],
            outcome.value,
            elapsed_ms,
            log_msg,
            extra={"stage": "apply"},
        )
        self._notify_state_change()
        return receipt

    def apply_inbox_item(self, event_id: str) -> bool:
        """Manually apply a held Inbox item to the local OS clipboard without re-broadcasting."""
        target: InboxItem | None = None
        with self._lock:
            for item in self._inbox:
                if item.event.event_id == event_id:
                    target = item
                    break
        if target is None:
            return False
        decision = self.policy.evaluate_incoming(target.event)
        if not decision.allowed and decision.reason not in ("sync_paused", "receive_disabled"):
            self.dismiss_inbox_item(event_id)
            return False

        ok, detail = self._apply_with_loop_guard(
            target.event.effective_representations(),
            target.event.content_sha256,
        )
        with self._lock:
            if ok:
                target.applied_manually = True
                target.outcome = EventOutcome.APPLIED_TO_OS
                target.reason = "applied_manually_from_inbox"
                self.stats.remote_applied_to_os += 1
            else:
                target.reason = detail
        self._notify_state_change()
        return ok

    def dismiss_inbox_item(self, event_id: str) -> bool:
        """Remove an item from the Inbox without applying it to the OS clipboard."""
        with self._lock:
            for idx, item in enumerate(self._inbox):
                if item.event.event_id == event_id:
                    del self._inbox[idx]
                    removed = True
                    break
            else:
                removed = False
        if removed:
            self._notify_state_change()
        return removed

    def purge_peer_state(self, peer_device_id: str, *, discard_order: bool = True) -> int:
        """Remove held Inbox items and session cursors for a revoked/removed peer."""
        removed_count = 0
        with self._lock:
            if discard_order:
                self._last_remote_order_by_origin.pop(peer_device_id, None)
            kept = [item for item in self._inbox if item.event.origin_device_id != peer_device_id]
            removed_count = len(self._inbox) - len(kept)
            self._inbox.clear()
            self._inbox.extend(kept)
        if removed_count:
            self._notify_state_change()
        return removed_count

    def clear_inbox(self) -> int:
        """Clear all items from the in-memory Inbox (minimizes retained clipboard text)."""
        with self._lock:
            count = len(self._inbox)
            self._inbox.clear()
        if count:
            self._notify_state_change()
        return count

    def write_private_text(self, text: str) -> bool:
        reps = (ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, text.encode("utf-8")),)
        content_hash = compute_bundle_sha256(reps)
        self.loop_guard.begin_own_write(content_hash)
        result = None
        try:
            result = self.clipboard.write_private_text(text)
            return result.success
        finally:
            self.loop_guard.finish_own_write(
                result.sequence_number if result is not None else None,
                content_hash,
                success=result is not None and result.success,
            )

    def _apply_with_loop_guard(
        self,
        representations: tuple[ClipboardRepresentation, ...],
        content_sha256: str,
    ) -> tuple[bool, str]:
        with self._lock:
            # Never re-serve remote clipboard content through on-demand pull.
            self._latest_pull_candidate = None
        self.loop_guard.begin_own_write(content_sha256)
        seq_after: int | None = None
        success = False
        detail = ""
        try:
            res = self.clipboard.write_bundle(representations)
            success = res.success
            seq_after = res.sequence_number
            detail = res.detail
        finally:
            self.loop_guard.finish_own_write(seq_after, content_sha256, success=success)
        return success, detail

    def clear_pull_candidate(self) -> None:
        with self._lock:
            self._latest_pull_candidate = None

    def _build_pull_candidate_locked(self, bundle, clock: int) -> ClipboardEvent | None:
        from uclip.network.capabilities import fits_text_profile

        self._origin_seq += 1
        candidate = ClipboardEvent.create_bundle(
            origin_device_id=self.device_id,
            origin_device_name=self.device_name,
            lamport_clock=clock,
            origin_seq=self._origin_seq,
            representations=bundle.representations,
            ttl_seconds=min(self.config.default_ttl_seconds, self._pull_max_ttl_seconds),
        )
        return candidate if fits_text_profile(candidate, self.config.max_frame_bytes) else None

    def clear_pull_candidate(self) -> None:
        """Clear any cached pull candidate (e.g. on send disable, privacy mode, or lock)."""
        with self._lock:
            self._latest_pull_candidate = None
            self._latest_pull_source_app = ""

    def get_pull_candidate_for_peer(
        self,
        peer_device_id: str,
        *,
        peer_paired_at_ms: int | None = None,
        excluded_apps: tuple[str, ...] = (),
    ) -> tuple[str, ClipboardEvent | None]:
        """Return (status, event) for an authenticated mobile on-demand pull."""
        with self._lock:
            if (
                not self.config.sync_enabled
                or not self.config.send_enabled
                or self._private_mode_active
                or self._locked_privacy_suspend
                or self._screen_locked_paused
                or self._system_suspended
            ):
                self._latest_pull_candidate = None
                return "rejected_policy", None
            candidate = self._latest_pull_candidate
            if candidate is None:
                return "empty", None
            if candidate.origin_device_id != self.device_id:
                self._latest_pull_candidate = None
                return "empty", None
            if peer_paired_at_ms is not None and candidate.created_at_ms < peer_paired_at_ms:
                return "empty", None
            src_app = getattr(self, "_latest_pull_source_app", "")
            if src_app and any(src_app.lower() == ex.strip().lower() for ex in excluded_apps if ex.strip()):
                return "rejected_policy", None
            if not self.policy.evaluate_source(src_app, files=False).allowed:
                return "rejected_policy", None
            now_ms = int(time.time() * 1000)
            lifetime_ms = min(candidate.ttl_seconds, self._pull_max_ttl_seconds) * 1000
            if candidate.created_at_ms > now_ms + 120_000 or (now_ms - candidate.created_at_ms) > lifetime_ms:
                self._latest_pull_candidate = None
                return "expired", None
            return "available", candidate

    def _handle_local_file_drop(
        self,
        *,
        observed_seq: int | None = None,
        bypass_offline_gate: bool = False,
    ) -> None:
        fsel = self.clipboard.read_file_selection()
        if fsel.status == ClipboardReadStatus.SENSITIVE_EXCLUDED:
            with self._lock:
                self.stats.suppressed_sensitive_os += 1
                self._last_local_copy_monotonic = time.monotonic()
            return None
        if not fsel.ok or not fsel.paths:
            return None

        seq = fsel.sequence_number if observed_seq is None else observed_seq
        sel_sha = fsel.selection_sha256 or compute_file_selection_sha256(fsel.paths)

        if self.loop_guard.is_own_write_echo(seq, sel_sha):
            with self._lock:
                self.stats.suppressed_echoes += 1
            return None

        if self.loop_guard.should_suppress_duplicate_capture(sel_sha):
            with self._lock:
                self.stats.suppressed_duplicates += 1
            return None

        # Always record the fresh local-copy timestamp for file selections even if outbound sharing is off (E05).
        with self._lock:
            self._last_local_copy_monotonic = time.monotonic()

        if not self.config.sync_enabled or not self.config.send_enabled or not self.config.file_sync_enabled:
            with self._lock:
                self.stats.suppressed_policy += 1
                self._baseline_seq = seq
                self._baseline_sha256 = sel_sha
                self._baseline_set_monotonic = time.monotonic()
            return None

        with self._lock:
            now_mono = time.monotonic()
            if (
                self._baseline_sha256 is not None
                and self._baseline_sha256 == sel_sha
                and (
                    (self._baseline_seq is not None and seq <= self._baseline_seq)
                    or (now_mono - self._baseline_set_monotonic) < 1.5
                )
            ):
                self.stats.suppressed_policy += 1
                return None

        source_app = self._source_app_for_sequence(fsel.sequence_number)
        with self._lock:
            is_priv = self._private_mode_active or self._private_next_copy_armed
            consumed_shot = self._private_next_copy_armed
            if consumed_shot:
                self._private_next_copy_armed = False
            if is_priv:
                self.stats.suppressed_policy += 1
                self._baseline_seq = seq
                self._baseline_sha256 = sel_sha
                self._baseline_set_monotonic = time.monotonic()
        if is_priv:
            if self.config.private_copy_record_history and self._on_history_files is not None:
                self._on_history_files(fsel.paths, self.device_id, self.device_name, source_app, True)
            self._emit_privacy_event("private_mode", "Suppressed outgoing file copy in Private Copy Mode", "info", source_app)
            self._notify_state_change()
            return None

        app_dec = self.policy.evaluate_source(source_app, files=True)
        if not app_dec.allowed:
            with self._lock:
                self.stats.suppressed_policy += 1
                self._baseline_seq = seq
                self._baseline_sha256 = sel_sha
                self._baseline_set_monotonic = time.monotonic()
            self._emit_privacy_event("privacy_block", f"Blocked outgoing file transfer ({app_dec.reason})", "info", source_app)
            if self._on_history_files is not None:
                self._on_history_files(fsel.paths, self.device_id, self.device_name, source_app, True)
            self._notify_state_change()
            return None

        if self._on_history_files is not None:
            try:
                self._on_history_files(fsel.paths, self.device_id, self.device_name, source_app, False)
            except Exception:
                pass

        offline_now = self._has_eligible_peers is not None and not self._has_eligible_peers()
        if offline_now and not bypass_offline_gate:
            with self._lock:
                self._baseline_seq = seq
                self._baseline_sha256 = sel_sha
                self._baseline_set_monotonic = time.monotonic()
                self.stats.suppressed_policy += 1
            return None

        with self._lock:
            self._baseline_seq = None
            self._baseline_sha256 = None
            self._lamport_clock += 1
            self.last_outgoing_source_app = source_app

        if self._on_local_file_selection is not None:
            self._on_local_file_selection(fsel.paths)
        return None

    def _source_app_for_sequence(self, captured_seq: int) -> str:
        owner = self.clipboard.get_source_app_name(verified_only=True)
        return (owner or "") if self.clipboard.get_sequence_number() == captured_seq else ""

    def apply_staged_files_to_clipboard(
        self, paths: tuple[str, ...], *, explicit_user_copy: bool = False
    ) -> tuple[bool, str]:
        """Publish staged file/folder paths (`CF_HDROP` + `DROPEFFECT_COPY`) cleanly with LoopGuard."""
        if not paths:
            return False, "No paths provided"
        with self._lock:
            if (
                self._private_mode_active
                or self._locked_privacy_suspend
                or self._screen_locked_paused
                or self._system_suspended
            ):
                return False, "Clipboard publication blocked by privacy/lock policy"
            if not explicit_user_copy:
                if (
                    not self.config.sync_enabled
                    or not self.config.receive_enabled
                    or not self.config.auto_apply_remote
                ):
                    return False, "Clipboard publication blocked by receive/auto-apply policy"
                if (
                    self.config.local_copy_guard_seconds > 0
                    and self._last_local_copy_monotonic > 0
                    and (time.monotonic() - self._last_local_copy_monotonic) < self.config.local_copy_guard_seconds
                ):
                    return False, "Deferred file clipboard publication to protect fresh local copy"
        sel_sha = compute_file_selection_sha256(paths)
        self.loop_guard.begin_own_write(sel_sha)
        seq_after: int | None = None
        success = False
        detail = ""
        try:
            res = self.clipboard.write_file_selection(paths)
            success = res.success
            seq_after = res.sequence_number
            detail = res.detail
        finally:
            self.loop_guard.finish_own_write(seq_after, sel_sha, success=success)
        if success:
            self._notify_state_change()
        return success, detail
