"""Pure presentation ViewModels projecting AppStatusSnapshot into UI-friendly models.

Zero GUI toolkit imports: keeps business state formatting, human-readable wording,
and UI action availability cleanly testable and decoupled from PySide6 widgets.
"""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import TYPE_CHECKING

from uclip.network import PeerConnectionState

if TYPE_CHECKING:
    from uclip.app.controller import AppStatusSnapshot
    from uclip.history.models import HistoryEntry
    from uclip.storage.privacy_log import PrivacyEvent


PRIVACY_HEURISTIC_NOTE = (
    "Local-only heuristic secret filtering checks clipboard text, HTML, and RTF for API keys, "
    "tokens, private keys, Luhn-verified credit cards, recovery codes, and password assignments. "
    "No heuristic can detect all secrets or eliminate false positives; use Private Copy Mode or "
    "Manual Approval for critical secrets."
)


def format_bytes(num_bytes: int) -> str:
    val = max(0, int(num_bytes))
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024.0:.1f} KB"
    if val < 1024 * 1024 * 1024:
        return f"{val / (1024.0 * 1024.0):.1f} MB"
    return f"{val / (1024.0 * 1024.0 * 1024.0):.2f} GB"


def format_speed(speed_bps: float) -> str:
    if speed_bps <= 0:
        return "0 KB/s"
    if speed_bps < 1024 * 1024:
        return f"{speed_bps / 1024.0:.0f} KB/s"
    return f"{speed_bps / (1024.0 * 1024.0):.1f} MB/s"


def format_eta(seconds: float | None) -> str:
    if seconds is None or seconds < 0:
        return ""
    total = int(round(seconds))
    if total < 60:
        return f"{total}s left"
    mins, secs = divmod(total, 60)
    if mins < 60:
        return f"{mins}m {secs}s left"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins}m left"


def format_age(created_monotonic: float, now_monotonic: float | None = None) -> str:
    now = time.monotonic() if now_monotonic is None else now_monotonic
    delta = max(0, int(now - created_monotonic))
    if delta < 5:
        return "Just now"
    if delta < 60:
        return f"{delta}s ago"
    mins = delta // 60
    if mins < 60:
        return f"{mins}m ago"
    hours = mins // 60
    return f"{hours}h ago"


def state_badge_spec(state: PeerConnectionState | str) -> tuple[str, str]:
    val = state.value if isinstance(state, PeerConnectionState) else str(state)
    mapping: dict[str, tuple[str, str]] = {
        PeerConnectionState.CONNECTED.value: ("Connected", "success"),
        PeerConnectionState.DEGRADED.value: ("Degraded", "warning"),
        PeerConnectionState.DISCOVERING.value: ("Discovering", "accent"),
        PeerConnectionState.CONNECTING.value: ("Connecting", "accent"),
        PeerConnectionState.AUTHENTICATING.value: ("Authenticating", "accent"),
        PeerConnectionState.RECONNECTING.value: ("Reconnecting", "warning"),
        PeerConnectionState.SYNC_PAUSED.value: ("Paused", "warning"),
        PeerConnectionState.TEMPORARILY_DISCONNECTED.value: ("Disconnected", "neutral"),
        PeerConnectionState.PEER_UNAVAILABLE.value: ("Offline", "neutral"),
        PeerConnectionState.DISCONNECTED.value: ("Disconnected", "neutral"),
        PeerConnectionState.AUTH_FAILED.value: ("Security Rejected", "danger"),
        PeerConnectionState.TRUST_REVOKED.value: ("Revoked", "danger"),
        PeerConnectionState.SHUTTING_DOWN.value: ("Closing", "neutral"),
    }
    return mapping.get(val, (val.replace("_", " ").title(), "neutral"))


def _platform_icon_name(platform_family: str, is_simulated: bool) -> str:
    if is_simulated or platform_family == "virtual":
        return "virtual_device"
    if platform_family in ("ios", "ipados", "android"):
        return "smartphone"
    return "laptop"


@dataclass(frozen=True, slots=True)
class DashboardVM:
    sync_state_tone: str
    sync_state_label: str
    sync_headline: str
    sync_subtext: str
    pause_resume_label: str
    pause_resume_icon: str
    security_pill_label: str
    security_pill_tone: str
    security_detail: str
    alert_tone: str | None
    alert_title: str
    alert_message: str
    connected_count: int
    paired_count: int
    pending_inbox_count: int
    active_transfer_count: int
    items_sent_count: int
    items_received_count: int
    staging_usage_text: str
    lan_address_text: str
    local_device_name: str
    local_short_id: str
    local_is_simulated: bool
    file_sync_enabled: bool
    degraded_count: int = 0
    suspended_count: int = 0
    blocked_count: int = 0
    wire_cache_saves: int = 0
    private_mode_active: bool = False
    private_mode_remaining_text: str = ""
    private_next_copy_armed: bool = False
    privacy_locked: bool = False
    lock_enabled: bool = False
    pending_sensitive_count: int = 0
    cert_days_remaining: int = 0
    cert_expires_iso: str = ""


@dataclass(frozen=True, slots=True)
class PendingSensitiveVM:
    approval_id: str
    reason: str
    summary_label: str
    content_type: str
    byte_length: int
    age_text: str
    source_app: str = ""


@dataclass(frozen=True, slots=True)
class PrivacyEventVM:
    event_id: str
    timestamp_iso: str
    category: str
    action: str
    outcome: str
    peer_id: str
    peer_name: str
    detail: str
    tone: str


@dataclass(frozen=True, slots=True)
class DeviceItemVM:
    device_id: str
    device_name: str
    short_id: str
    cert_fingerprint_short: str
    cert_fingerprint_full: str
    platform_family: str
    platform_label: str
    is_simulated: bool
    is_connected: bool
    can_reconnect: bool
    can_disconnect: bool
    state_value: str
    state_label: str
    state_tone: str
    endpoint_text: str
    rtt_text: str
    allow_send: bool
    allow_receive: bool
    last_error: str
    attempt_count: int
    paired_at_iso: str
    icon_name: str
    suspended: bool = False
    is_degraded: bool = False
    queue_depth: int = 0
    active_transfer_summary: str = ""
    allow_text: bool = True
    allow_rich: bool = True
    allow_images: bool = True
    allow_files: bool = True
    allow_folders: bool = True
    require_approval_for_incoming: bool = False
    trust_mode_label: str = "Bidirectional"
    trust_expires_at_ms: int | None = None
    trust_expiry_label: str = "Permanent"
    trust_expired: bool = False
    excluded_apps_text: str = ""
    key_epoch: int = 1


@dataclass(frozen=True, slots=True)
class BlockedPeerVM:
    device_id: str
    device_name: str
    short_id: str
    reason: str
    blocked_at_iso: str


@dataclass(frozen=True, slots=True)
class ActivityItemVM:
    event_id: str
    origin_device_name: str
    content_type: str
    type_badge: str
    icon_name: str
    outcome: str
    outcome_label: str
    outcome_tone: str
    summary_label: str
    preview_text: str
    byte_size_text: str
    format_chips: tuple[str, ...]
    age_text: str
    can_apply: bool
    is_pending: bool
    lamport_clock: int
    origin_seq: int
    reason: str


@dataclass(frozen=True, slots=True)
class TransferItemVM:
    transfer_id: str
    label: str
    peer_device_name: str
    direction: str
    direction_label: str
    icon_name: str
    is_folder: bool
    file_count: int
    dir_count: int
    count_summary: str
    state: str
    state_label: str
    state_tone: str
    progress_ratio: float
    progress_percent: int
    progress_text: str
    speed_text: str
    eta_text: str
    error: str
    staged_paths: tuple[str, ...]
    stage_dir: str
    can_accept: bool
    can_reject: bool
    can_cancel: bool
    can_copy_to_clipboard: bool
    can_open_folder: bool
    can_clear: bool


@dataclass(frozen=True, slots=True)
class SettingsVM:
    sync_enabled: bool
    send_enabled: bool
    receive_enabled: bool
    auto_apply_remote: bool
    respect_os_privacy_formats: bool
    sensitive_pattern_filter: bool
    redact_clipboard_in_logs: bool
    pause_on_screen_lock: bool
    hide_to_tray_on_close: bool
    start_on_boot: bool
    notifications_enabled: bool
    file_sync_enabled: bool
    auto_accept_files: bool
    max_file_transfer_mib: int
    staging_usage_text: str
    saved_theme: str
    local_device_name: str
    local_short_id: str
    cert_fingerprint_sha256: str
    secret_protection_level: str
    clipboard_backend_name: str
    history_enabled: bool = True
    history_paused: bool = False
    history_sync_enabled: bool = False
    history_encrypt_at_rest: bool = True
    history_max_entries: int = 5000
    history_max_storage_mib: int = 256
    history_retention_days: int = 30
    history_retention_days_images: int = 14
    history_retention_days_files: int = 14
    history_expire_pinned: bool = False
    history_dedupe_mode: str = "promote"
    history_excluded_apps_text: str = ""
    history_excluded_types: tuple[str, ...] = ()
    history_hotkey_enabled: bool = True
    history_hotkey: str = "Ctrl+Alt+V"
    history_direct_paste: bool = False
    history_usage_text: str = "0 B"
    history_total_count: int = 0
    privacy_limitation_note: str = PRIVACY_HEURISTIC_NOTE
    sensitive_content_action: str = "block"
    sync_excluded_apps_text: str = ""
    sync_app_allowlist_text: str = ""
    file_excluded_apps_text: str = ""
    file_app_allowlist_text: str = ""
    strict_attribution_mode: bool = False
    private_mode_duration_minutes: int = 15
    private_copy_record_history: bool = False
    private_copy_hotkey: str = "Ctrl+Alt+X"
    privacy_log_enabled: bool = True
    privacy_log_retention_days: int = 30
    lock_enabled: bool = False
    lock_method: str = "windows_hello_or_passcode"
    lock_protects_history: bool = True
    lock_protects_devices_settings: bool = True
    lock_suspends_sync: bool = False
    passcode_configured: bool = False
    cert_expires_iso: str = ""
    cert_days_remaining: int = 0


@dataclass(frozen=True, slots=True)
class HistoryItemVM:
    item_id: str
    title: str
    type_label: str
    content_type: str
    availability_label: str
    availability_tone: str
    sync_label: str
    source_summary: str
    age_text: str
    size_text: str
    is_pinned: bool
    is_favorite: bool
    is_snippet: bool
    has_thumbnail: bool
    tags_text: str
    collection_id: str


_HISTORY_TYPE_LABELS: dict[str, str] = {
    "plain_text": "Text",
    "rich_text": "Rich Text",
    "html": "HTML",
    "link": "Link",
    "image": "Image",
    "file": "File",
    "files": "Files",
    "folder": "Folder",
}


def format_epoch_ms_relative(epoch_ms: int, now_ms: int | None = None) -> str:
    now = int(time.time() * 1000) if now_ms is None else now_ms
    delta_s = max(0, (now - int(epoch_ms)) // 1000)
    if delta_s < 10:
        return "Just now"
    if delta_s < 60:
        return f"{delta_s}s ago"
    mins = delta_s // 60
    if mins < 60:
        return f"{mins}m ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    return f"{days}d ago"


def build_history_item_vm(entry: HistoryEntry, now_ms: int | None = None) -> HistoryItemVM:
    type_val = entry.content_type.value if hasattr(entry.content_type, "value") else str(entry.content_type)
    avail_val = entry.availability.value if hasattr(entry.availability, "value") else str(entry.availability)
    sync_val = entry.sync_state.value if hasattr(entry.sync_state, "value") else str(entry.sync_state)

    if avail_val == "available":
        avail_label, avail_tone = ("Available", "success")
    elif avail_val == "unavailable_files":
        avail_label, avail_tone = ("Files Missing", "warning")
    elif avail_val == "metadata_only":
        avail_label, avail_tone = ("Metadata Only", "neutral")
    else:
        avail_label, avail_tone = ("Expired", "danger")

    if sync_val == "synced":
        sync_label = "Synced"
    elif sync_val == "remote":
        sync_label = "From Peer"
    elif sync_val == "pending_sync":
        sync_label = "Syncing"
    elif sync_val == "private":
        sync_label = "Private"
    else:
        sync_label = "Local"

    parts: list[str] = []
    if entry.origin_device_name:
        parts.append(entry.origin_device_name)
    if entry.source_app:
        parts.append(entry.source_app)
    if entry.domain:
        parts.append(entry.domain)
    source_summary = " · ".join(parts) if parts else "This device"

    if type_val == "image" and entry.image_width and entry.image_height:
        size_text = f"{entry.image_width}x{entry.image_height} · {format_bytes(entry.byte_length)}"
    elif type_val in ("file", "files", "folder"):
        count = len(entry.file_paths) or len(entry.file_names)
        size_text = f"{count} item(s)"
    else:
        size_text = format_bytes(entry.byte_length)

    return HistoryItemVM(
        item_id=entry.item_id,
        title=entry.display_title(),
        type_label=_HISTORY_TYPE_LABELS.get(type_val, type_val),
        content_type=type_val,
        availability_label=avail_label,
        availability_tone=avail_tone,
        sync_label=sync_label,
        source_summary=source_summary,
        age_text=format_epoch_ms_relative(entry.updated_at_ms, now_ms),
        size_text=size_text,
        is_pinned=entry.is_pinned,
        is_favorite=entry.is_favorite,
        is_snippet=entry.is_snippet,
        has_thumbnail=bool(entry.thumbnail_sha256),
        tags_text=" ".join(f"#{t}" for t in entry.tags),
        collection_id=entry.collection_id,
    )


def build_dashboard_vm(snap: AppStatusSnapshot) -> DashboardVM:
    connected_count = len(snap.active_sessions)
    paired_count = len(snap.paired_peers)
    degraded_count = sum(1 for s in snap.active_sessions if getattr(s, "is_degraded", False))
    suspended_count = sum(1 for p in snap.paired_peers if getattr(p, "suspended", False))
    blocked_count = len(getattr(snap, "blocked_peers", ()))
    wire_cache_saves = int(getattr(snap, "wire_cache_saves", 0))
    pending_inbox_count = sum(
        1 for item in snap.inbox if not item.applied_manually and item.outcome in ("held_in_inbox", "manual_required")
    )
    active_transfer_count = sum(
        1
        for tr in snap.file_transfers
        if tr.state in ("queued", "offering", "awaiting_approval", "transferring", "finalizing")
    )

    alert_tone: str | None = None
    alert_title = ""
    alert_message = ""
    has_auth_error = any(
        st.state == PeerConnectionState.AUTH_FAILED for st in snap.peer_states.values()
    )

    private_mode_active = bool(getattr(snap, "private_mode_active", False))
    private_expires_ms = getattr(snap, "private_mode_expires_at_ms", None)
    private_remaining_text = ""
    if private_mode_active:
        if private_expires_ms is not None:
            rem_s = max(0, int((int(private_expires_ms) - int(time.time() * 1000)) // 1000))
            mins, secs = divmod(rem_s, 60)
            private_remaining_text = f"{mins}m {secs:02d}s left" if mins else f"{secs}s left"
        else:
            private_remaining_text = "Manual"
    private_next_armed = bool(getattr(snap, "private_next_copy_armed", False))
    privacy_locked = bool(getattr(snap, "privacy_locked", False))
    lock_enabled = bool(getattr(snap, "lock_enabled", False))
    pending_sensitive = list(getattr(snap, "pending_sensitive_approvals", None) or [])

    if privacy_locked and getattr(snap, "lock_suspends_sync", False):
        sync_state_tone = "warning"
        sync_state_label = "Privacy Locked"
        sync_headline = "Locked Privacy Mode Active"
        sync_subtext = "Clipboard sync and sensitive views are locked until you authenticate."
        alert_tone = "warning"
        alert_title = "Locked Privacy Mode"
        alert_message = "Unlock with Windows Hello or your passcode to access history and devices."
    elif private_mode_active:
        sync_state_tone = "warning"
        sync_state_label = "Private Copy"
        sync_headline = "Private Copy Mode Active"
        rem_part = f" ({private_remaining_text})" if private_remaining_text and private_remaining_text != "Manual" else ""
        sync_subtext = f"Local copies stay on this PC and are not synced or replayed{rem_part}."
        alert_tone = "accent"
        alert_title = "Private Copy Mode enabled"
        alert_message = "Copies made now stay local only. Exit Private Copy Mode to resume sharing new copies."
    elif snap.system_suspended:
        sync_state_tone = "warning"
        sync_state_label = "Suspended"
        sync_headline = "Synchronization on Standby"
        sync_subtext = "Windows is entering sleep; connections will recover automatically on wake."
        alert_tone = "warning"
        alert_title = "Windows sleep detected"
        alert_message = "Clipboard sync pauses safely during system suspend and resumes after wake."
    elif snap.screen_locked:
        sync_state_tone = "warning"
        sync_state_label = "Locked"
        sync_headline = "Paused While Screen Locked"
        sync_subtext = "Clipboard monitoring is paused to keep your lock-screen session private."
        alert_tone = "warning"
        alert_title = "Session locked"
        alert_message = "Synchronization will resume automatically as soon as you unlock Windows."
    elif not snap.sync_enabled:
        sync_state_tone = "warning"
        sync_state_label = "Paused"
        sync_headline = "Synchronization Paused"
        sync_subtext = "Resume syncing to send and receive clipboard updates with paired devices."
    elif has_auth_error:
        sync_state_tone = "danger"
        sync_state_label = "Attention Needed"
        sync_headline = "Device Verification Failed"
        sync_subtext = "A peer failed certificate verification. Check Devices for details."
        alert_tone = "danger"
        alert_title = "Security verification warning"
        alert_message = "One or more paired peers failed TLS identity verification and were blocked."
    elif connected_count > 0:
        sync_state_tone = "success"
        sync_state_label = "Active"
        noun = "device" if connected_count == 1 else "devices"
        sync_headline = f"Syncing with {connected_count} {noun}"
        sync_subtext = (
            "Copy text, rich formatting, images, or files anywhere on Windows to share automatically."
            if snap.auto_apply_remote
            else "Incoming items are held in Activity until you approve them."
        )
    elif paired_count > 0:
        sync_state_tone = "neutral"
        sync_state_label = "Waiting"
        sync_headline = "Ready — Waiting for Devices"
        sync_subtext = "Paired devices are currently offline or on another network. Reconnects automatically."
    else:
        sync_state_tone = "accent"
        sync_state_label = "Setup Ready"
        sync_headline = "Pair Your First Device"
        sync_subtext = "Connect another Windows PC on your local Wi-Fi or Ethernet to share clipboards."

    dpapi_active = "dpapi" in snap.secret_protection_level.lower()
    if snap.local_is_simulated:
        security_pill_label = "TLS 1.3 Encrypted • Simulated"
        security_pill_tone = "accent"
        security_detail = "Running with virtual test clipboard; LAN transport uses Mutual TLS 1.3."
    elif dpapi_active:
        security_pill_label = "TLS 1.3 + DPAPI Protected"
        security_pill_tone = "success"
        security_detail = "End-to-end authenticated TLS 1.3 transport; device keys sealed via Windows DPAPI."
    else:
        security_pill_label = "TLS 1.3 Encrypted"
        security_pill_tone = "accent"
        security_detail = f"Mutual TLS 1.3 transport; local credential store ({snap.secret_protection_level})."

    lan_ip = snap.local_ipv4_addresses[0] if snap.local_ipv4_addresses else snap.listen_host
    lan_address_text = f"{lan_ip}:{snap.listen_port}" if snap.listen_port > 0 else lan_ip

    return DashboardVM(
        sync_state_tone=sync_state_tone,
        sync_state_label=sync_state_label,
        sync_headline=sync_headline,
        sync_subtext=sync_subtext,
        pause_resume_label="Pause Sync" if snap.sync_enabled else "Resume Sync",
        pause_resume_icon="pause" if snap.sync_enabled else "play",
        security_pill_label=security_pill_label,
        security_pill_tone=security_pill_tone,
        security_detail=security_detail,
        alert_tone=alert_tone,
        alert_title=alert_title,
        alert_message=alert_message,
        connected_count=connected_count,
        paired_count=paired_count,
        pending_inbox_count=pending_inbox_count,
        active_transfer_count=active_transfer_count,
        items_sent_count=snap.stats.local_events_emitted + snap.files_sent_count,
        items_received_count=snap.stats.remote_applied_to_os + snap.files_received_count,
        staging_usage_text=format_bytes(snap.staging_usage_bytes),
        lan_address_text=lan_address_text,
        local_device_name=snap.device_name,
        local_short_id=snap.short_id,
        local_is_simulated=snap.local_is_simulated,
        file_sync_enabled=snap.file_sync_enabled,
        degraded_count=degraded_count,
        suspended_count=suspended_count,
        blocked_count=blocked_count,
        wire_cache_saves=wire_cache_saves,
        private_mode_active=private_mode_active,
        private_mode_remaining_text=private_remaining_text,
        private_next_copy_armed=private_next_armed,
        privacy_locked=privacy_locked,
        lock_enabled=lock_enabled,
        pending_sensitive_count=len(pending_sensitive),
        cert_days_remaining=int(getattr(snap, "cert_days_remaining", 0) or 0),
        cert_expires_iso=str(getattr(snap, "cert_expires_iso", "") or ""),
    )


def build_device_vms(snap: AppStatusSnapshot) -> list[DeviceItemVM]:
    sessions_by_id = {s.device_id: s for s in snap.active_sessions}
    active_xfers_by_peer: dict[str, str] = {}
    for tr in snap.file_transfers:
        if (
            tr.state in ("queued", "offering", "awaiting_approval", "transferring", "finalizing")
            and tr.peer_device_id not in active_xfers_by_peer
        ):
            pct = int(round((tr.bytes_transferred / tr.total_bytes) * 100.0)) if tr.total_bytes > 0 else 0
            verb = "Sending" if tr.direction == "outgoing" else "Receiving"
            active_xfers_by_peer[tr.peer_device_id] = f"{verb} {tr.label} ({pct}%)"

    items: list[DeviceItemVM] = []
    for peer in snap.paired_peers:
        session = sessions_by_id.get(peer.device_id)
        status = snap.peer_states.get(peer.device_id)
        state = status.state if status is not None else (
            PeerConnectionState.CONNECTED if session is not None else PeerConnectionState.DISCONNECTED
        )
        is_suspended = bool(getattr(peer, "suspended", False))
        is_degraded = bool(getattr(session, "is_degraded", False)) or state == PeerConnectionState.DEGRADED
        queue_depth = int(getattr(session, "queue_depth", 0)) if session is not None else 0
        state_label, state_tone = state_badge_spec(state)
        if is_suspended:
            state_label, state_tone = ("Suspended", "warning")
        is_connected = session is not None
        if peer.is_simulated or peer.platform_family == "virtual":
            platform_label = "Simulated Device"
        elif peer.platform_family == "windows":
            platform_label = "Windows PC"
        else:
            platform_label = peer.platform_family.title() or "Desktop"

        if session is not None:
            endpoint_text = f"{session.host}:{session.port}"
            rtt_text = f"{session.last_rtt_ms:.0f} ms" if session.last_rtt_ms is not None else "Live"
        elif peer.last_host:
            endpoint_text = f"{peer.last_host}:{peer.last_port}" if peer.last_port else peer.last_host
            rtt_text = ""
        else:
            endpoint_text = "Auto-discover via mDNS"
            rtt_text = ""

        can_disconnect = is_connected or state in (
            PeerConnectionState.CONNECTING,
            PeerConnectionState.AUTHENTICATING,
            PeerConnectionState.RECONNECTING,
        )
        can_reconnect = (not is_connected) and (
            state
            in (
                PeerConnectionState.TEMPORARILY_DISCONNECTED,
                PeerConnectionState.PEER_UNAVAILABLE,
                PeerConnectionState.DISCONNECTED,
                PeerConnectionState.RECONNECTING,
                PeerConnectionState.AUTH_FAILED,
            )
            or peer.device_id in snap.temporarily_disconnected_peer_ids
        )

        is_expired = peer.is_trust_expired() if hasattr(peer, "is_trust_expired") else False
        sec_rem = peer.seconds_until_expiry() if hasattr(peer, "seconds_until_expiry") else None
        if is_expired:
            expiry_label = "Expired"
        elif sec_rem is None:
            expiry_label = "Permanent"
        elif sec_rem >= 86400:
            expiry_label = f"Expires in {sec_rem // 86400}d"
        elif sec_rem >= 3600:
            expiry_label = f"Expires in {sec_rem // 3600}h"
        else:
            expiry_label = f"Expires in {max(1, sec_rem // 60)}m"

        mode_label = peer.trust_mode_label() if hasattr(peer, "trust_mode_label") else "Bidirectional"
        if is_expired:
            state_label, state_tone = ("Trust Expired", "danger")

        items.append(
            DeviceItemVM(
                device_id=peer.device_id,
                device_name=peer.device_name,
                short_id=peer.device_id[:8],
                cert_fingerprint_short=peer.cert_fingerprint_sha256[:16],
                cert_fingerprint_full=peer.cert_fingerprint_sha256,
                platform_family=peer.platform_family,
                platform_label=platform_label,
                is_simulated=peer.is_simulated or peer.platform_family == "virtual",
                is_connected=is_connected,
                can_reconnect=can_reconnect,
                can_disconnect=can_disconnect,
                state_value=state.value,
                state_label=state_label,
                state_tone=state_tone,
                endpoint_text=endpoint_text,
                rtt_text=rtt_text,
                allow_send=peer.allow_send,
                allow_receive=peer.allow_receive,
                last_error=status.last_error if status is not None else "",
                attempt_count=status.attempt_count if status is not None else 0,
                paired_at_iso=peer.paired_at_iso,
                icon_name=_platform_icon_name(peer.platform_family, peer.is_simulated),
                suspended=is_suspended,
                is_degraded=is_degraded,
                queue_depth=queue_depth,
                active_transfer_summary=active_xfers_by_peer.get(peer.device_id, ""),
                allow_text=bool(getattr(peer, "allow_text", True)),
                allow_rich=bool(getattr(peer, "allow_rich", True)),
                allow_images=bool(getattr(peer, "allow_images", True)),
                allow_files=bool(getattr(peer, "allow_files", True)),
                allow_folders=bool(getattr(peer, "allow_folders", True)),
                require_approval_for_incoming=bool(getattr(peer, "require_approval_for_incoming", False)),
                trust_mode_label=mode_label,
                trust_expires_at_ms=getattr(peer, "trust_expires_at_ms", None),
                trust_expiry_label=expiry_label,
                trust_expired=is_expired,
                excluded_apps_text=", ".join(getattr(peer, "excluded_apps", ()) or ()),
                key_epoch=int(getattr(peer, "key_epoch", 1) or 1),
            )
        )
    items.sort(key=lambda d: (0 if d.is_connected else 1, d.device_name.lower()))
    return items


def build_blocked_peer_vms(snap: AppStatusSnapshot) -> list[BlockedPeerVM]:
    blocked = [
        BlockedPeerVM(
            device_id=b.device_id,
            device_name=b.device_name,
            short_id=b.device_id[:8],
            reason=b.reason or "Blocked by user",
            blocked_at_iso=b.blocked_at_iso,
        )
        for b in getattr(snap, "blocked_peers", ())
    ]
    blocked.sort(key=lambda b: b.device_name.lower())
    return blocked


def build_activity_vms(
    snap: AppStatusSnapshot,
    filter_mode: str = "all",
    now_monotonic: float | None = None,
) -> list[ActivityItemVM]:
    now = time.monotonic() if now_monotonic is None else now_monotonic
    vms: list[ActivityItemVM] = []
    for entry in reversed(snap.inbox):
        ev = entry.event
        is_pending = (not entry.applied_manually) and entry.outcome in ("held_in_inbox", "manual_required")
        if filter_mode == "pending" and not is_pending:
            continue
        if filter_mode == "applied" and is_pending:
            continue

        fids = [(r.format_id or "").lower() for r in (ev.representations or ())]
        ctype = (ev.content_type or "").lower()
        if any("image/" in f for f in fids) or "image" in ctype:
            type_badge = "Image"
            icon_name = "image"
        elif any(("html" in f or "rtf" in f) for f in fids) or ctype in ("rich_bundle", "html", "rtf"):
            type_badge = "Rich Text"
            icon_name = "rich_text"
        else:
            type_badge = "Plain Text"
            icon_name = "plain_text"

        chips: list[str] = []
        if ev.representations:
            fmt_aliases = {
                "text/plain": "Text",
                "text/html": "HTML",
                "text/rtf": "RTF",
                "image/png": "PNG",
                "application/x-uclip-files": "Files",
            }
            for rep in ev.representations:
                fid = (rep.format_id or "").lower()
                fmt = fmt_aliases.get(fid, fid.split("/")[-1].upper() or "Data")
                if fmt not in chips:
                    chips.append(fmt)
        if not chips:
            chips.append(type_badge)

        if entry.applied_manually or entry.outcome == "applied":
            outcome_label = "Applied"
            outcome_tone = "success"
        elif is_pending:
            outcome_label = "Pending Approval"
            outcome_tone = "warning"
        elif "rejected" in entry.outcome or "blocked" in entry.outcome:
            outcome_label = "Blocked"
            outcome_tone = "danger"
        else:
            outcome_label = entry.outcome.replace("_", " ").title()
            outcome_tone = "neutral"

        raw_preview = ev.text.strip() if ev.text else ev.summary_label
        if not raw_preview:
            raw_preview = f"{type_badge} item ({format_bytes(ev.byte_length)})"
        preview_single_line = " ".join(raw_preview.splitlines())
        if len(preview_single_line) > 140:
            preview_single_line = preview_single_line[:137] + "..."

        vms.append(
            ActivityItemVM(
                event_id=ev.event_id,
                origin_device_name=ev.origin_device_name or ev.origin_device_id[:8],
                content_type=ctype,
                type_badge=type_badge,
                icon_name=icon_name,
                outcome=entry.outcome,
                outcome_label=outcome_label,
                outcome_tone=outcome_tone,
                summary_label=ev.summary_label or type_badge,
                preview_text=preview_single_line,
                byte_size_text=format_bytes(ev.byte_length),
                format_chips=tuple(chips[:4]),
                age_text=format_age(entry.received_monotonic, now),
                can_apply=is_pending,
                is_pending=is_pending,
                lamport_clock=ev.lamport_clock,
                origin_seq=ev.origin_seq,
                reason=entry.reason,
            )
        )
    return vms


def build_transfer_vms(snap: AppStatusSnapshot) -> list[TransferItemVM]:
    vms: list[TransferItemVM] = []
    for tr in reversed(snap.file_transfers):
        state = tr.state
        state_map: dict[str, tuple[str, str]] = {
            "queued": ("Queued", "neutral"),
            "offering": ("Offering", "accent"),
            "awaiting_approval": ("Awaiting Approval", "warning"),
            "transferring": ("Transferring", "accent"),
            "finalizing": ("Verifying SHA-256", "accent"),
            "completed": ("Completed", "success"),
            "cancelled": ("Cancelled", "neutral"),
            "failed": ("Failed", "danger"),
            "rejected": ("Declined", "neutral"),
        }
        state_label, state_tone = state_map.get(state, (state.title(), "neutral"))
        ratio = (tr.bytes_transferred / tr.total_bytes) if tr.total_bytes > 0 else (1.0 if state == "completed" else 0.0)
        ratio = max(0.0, min(1.0, ratio))
        pct = int(round(ratio * 100))

        is_folder = tr.dir_count > 0 or tr.file_count > 1
        parts: list[str] = []
        if tr.file_count > 0:
            parts.append(f"{tr.file_count} file" if tr.file_count == 1 else f"{tr.file_count} files")
        if tr.dir_count > 0:
            parts.append(f"{tr.dir_count} folder" if tr.dir_count == 1 else f"{tr.dir_count} folders")
        count_summary = ", ".join(parts) if parts else "0 items"

        progress_text = f"{format_bytes(tr.bytes_transferred)} / {format_bytes(tr.total_bytes)}"
        speed_text = format_speed(tr.speed_bps) if state in ("transferring", "finalizing") else ""
        eta_text = format_eta(tr.eta_seconds) if state == "transferring" else ""
        is_incoming = tr.direction == "incoming"

        vms.append(
            TransferItemVM(
                transfer_id=tr.transfer_id,
                label=tr.label or count_summary,
                peer_device_name=tr.peer_device_name or tr.peer_device_id[:8],
                direction=tr.direction,
                direction_label="Incoming" if is_incoming else "Outgoing",
                icon_name="folder" if is_folder else "file",
                is_folder=is_folder,
                file_count=tr.file_count,
                dir_count=tr.dir_count,
                count_summary=count_summary,
                state=state,
                state_label=state_label,
                state_tone=state_tone,
                progress_ratio=ratio,
                progress_percent=pct,
                progress_text=progress_text,
                speed_text=speed_text,
                eta_text=eta_text,
                error=tr.error,
                staged_paths=tuple(tr.staged_paths),
                stage_dir=tr.stage_dir,
                can_accept=is_incoming and state == "awaiting_approval",
                can_reject=is_incoming and state == "awaiting_approval",
                can_cancel=state in ("queued", "offering", "awaiting_approval", "transferring", "finalizing"),
                can_copy_to_clipboard=is_incoming and state == "completed" and len(tr.staged_paths) > 0,
                can_open_folder=is_incoming and state == "completed" and bool(tr.stage_dir),
                can_clear=state in ("completed", "cancelled", "failed", "rejected"),
            )
        )
    return vms


def build_settings_vm(snap: AppStatusSnapshot, saved_theme: str) -> SettingsVM:
    caps = snap.capabilities
    stats = getattr(snap, "history_stats", None)
    hist_bytes = stats.total_bytes if stats is not None else 0
    hist_count = stats.total_items if stats is not None else 0
    return SettingsVM(
        sync_enabled=snap.sync_enabled,
        send_enabled=snap.send_enabled,
        receive_enabled=snap.receive_enabled,
        auto_apply_remote=snap.auto_apply_remote,
        respect_os_privacy_formats=snap.respect_os_privacy_formats,
        sensitive_pattern_filter=snap.sensitive_pattern_filter,
        redact_clipboard_in_logs=snap.redact_clipboard_in_logs,
        pause_on_screen_lock=snap.pause_on_screen_lock,
        hide_to_tray_on_close=snap.hide_to_tray_on_close,
        start_on_boot=snap.start_on_boot,
        notifications_enabled=snap.notifications_enabled,
        file_sync_enabled=snap.file_sync_enabled,
        auto_accept_files=snap.auto_accept_files,
        max_file_transfer_mib=max(1, int(round(snap.max_file_transfer_bytes / (1024 * 1024)))),
        staging_usage_text=format_bytes(snap.staging_usage_bytes),
        saved_theme=saved_theme if saved_theme in ("light", "dark", "system") else "system",
        local_device_name=snap.device_name,
        local_short_id=snap.short_id,
        cert_fingerprint_sha256=snap.cert_fingerprint_sha256,
        secret_protection_level=snap.secret_protection_level,
        clipboard_backend_name=caps.backend_name,
        history_enabled=getattr(snap, "history_enabled", True),
        history_paused=getattr(snap, "history_paused", False),
        history_sync_enabled=getattr(snap, "history_sync_enabled", False),
        history_encrypt_at_rest=getattr(snap, "history_encrypt_at_rest", True),
        history_max_entries=getattr(snap, "history_max_entries", 5000),
        history_max_storage_mib=max(8, int(round(getattr(snap, "history_max_storage_bytes", 268_435_456) / (1024 * 1024)))),
        history_retention_days=getattr(snap, "history_retention_days", 30),
        history_retention_days_images=getattr(snap, "history_retention_days_images", 14),
        history_retention_days_files=getattr(snap, "history_retention_days_files", 14),
        history_expire_pinned=getattr(snap, "history_expire_pinned", False),
        history_dedupe_mode=getattr(snap, "history_dedupe_mode", "promote"),
        history_excluded_apps_text=", ".join(getattr(snap, "history_excluded_apps", ()) or ()),
        history_excluded_types=tuple(getattr(snap, "history_excluded_types", ()) or ()),
        history_hotkey_enabled=getattr(snap, "history_hotkey_enabled", True),
        history_hotkey=getattr(snap, "history_hotkey", "Ctrl+Alt+V"),
        history_direct_paste=getattr(snap, "history_direct_paste", False),
        history_usage_text=f"{format_bytes(hist_bytes)} ({hist_count} items)",
        history_total_count=hist_count,
        sensitive_content_action=getattr(snap, "sensitive_content_action", "block"),
        sync_excluded_apps_text=", ".join(getattr(snap, "sync_excluded_apps", ()) or ()),
        sync_app_allowlist_text=", ".join(getattr(snap, "sync_app_allowlist", ()) or ()),
        file_excluded_apps_text=", ".join(snap.file_excluded_apps),
        file_app_allowlist_text=", ".join(snap.file_app_allowlist),
        strict_attribution_mode=bool(getattr(snap, "strict_attribution_mode", False)),
        private_mode_duration_minutes=int(getattr(snap, "private_mode_duration_minutes", 15) or 15),
        private_copy_record_history=bool(getattr(snap, "private_copy_record_history", False)),
        private_copy_hotkey=str(getattr(snap, "private_copy_hotkey", "Ctrl+Alt+X") or "Ctrl+Alt+X"),
        privacy_log_enabled=bool(getattr(snap, "privacy_log_enabled", True)),
        privacy_log_retention_days=int(getattr(snap, "privacy_log_retention_days", 30) or 30),
        lock_enabled=bool(getattr(snap, "lock_enabled", False)),
        lock_method=str(getattr(snap, "lock_method", "windows_hello_or_passcode") or "windows_hello_or_passcode"),
        lock_protects_history=bool(getattr(snap, "lock_protects_history", True)),
        lock_protects_devices_settings=bool(getattr(snap, "lock_protects_devices_settings", True)),
        lock_suspends_sync=bool(getattr(snap, "lock_suspends_sync", False)),
        passcode_configured=bool(getattr(snap, "passcode_configured", False)),
        cert_expires_iso=str(getattr(snap, "cert_expires_iso", "") or ""),
        cert_days_remaining=int(getattr(snap, "cert_days_remaining", 0) or 0),
    )


def build_pending_sensitive_vms(snap: AppStatusSnapshot) -> list[PendingSensitiveVM]:
    now = time.monotonic()
    items = getattr(snap, "pending_sensitive_approvals", None) or []
    result: list[PendingSensitiveVM] = []
    for item in reversed(items):
        ctype = item.bundle.content_type.value if hasattr(item.bundle.content_type, "value") else str(item.bundle.content_type)
        summary = item.bundle.summary_label or f"{ctype} ({format_bytes(item.bundle.byte_length)})"
        result.append(
            PendingSensitiveVM(
                approval_id=item.approval_id,
                reason=item.reason,
                summary_label=summary,
                content_type=ctype,
                byte_length=item.bundle.byte_length,
                age_text=format_age(item.created_monotonic, now),
                source_app=item.source_app,
            )
        )
    return result


def build_privacy_log_vms(events: list[PrivacyEvent]) -> list[PrivacyEventVM]:
    out: list[PrivacyEventVM] = []
    for ev in reversed(events):
        outcome_l = (ev.outcome or "").lower()
        if any(k in outcome_l for k in ("blocked", "denied", "failed", "expired", "revoked", "rejected")):
            tone = "danger"
        elif any(k in outcome_l for k in ("warn", "pending", "locked", "private")):
            tone = "warning"
        elif any(k in outcome_l for k in ("allowed", "approved", "paired", "unlocked", "rotated")):
            tone = "success"
        else:
            tone = "neutral"
        out.append(
            PrivacyEventVM(
                event_id=ev.event_id,
                timestamp_iso=ev.timestamp_iso,
                category=ev.category,
                action=ev.action,
                outcome=ev.outcome,
                peer_id=ev.peer_id,
                peer_name=ev.peer_name,
                detail=ev.detail,
                tone=tone,
            )
        )
    return out
