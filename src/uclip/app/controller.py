"""Application controller unifying identity, storage, clipboard, sync, discovery, and transport."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Any, Callable

from uclip.app.power_monitor import WindowsPowerMonitor
from uclip.app.startup import WindowsStartupManager
from uclip.clipboard import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardReadStatus,
    VirtualClipboardAdapter,
    create_clipboard_adapter,
)
from uclip.config import AppConfig
from uclip.crypto import (
    DeviceIdentity,
    LocalAuthManager,
    PairingChallenge,
    PairingManager,
    build_pairing_uri,
    build_text_companion_invitation,
    parse_pairing_uri,
)
from uclip.discovery import (
    DiscoveredPeer,
    MdnsDiscoveryService,
    NetworkDiagnostics,
    inspect_local_network,
    list_local_ipv4_interfaces,
)
from uclip.files import FileTransferManager, TransferProgress
from uclip.history import (
    HistoryCollection,
    HistoryEntry,
    HistoryManager,
    HistorySearchQuery,
    HistoryStats,
    HistoryStore,
    export_encrypted_history_backup,
    restore_encrypted_history_backup,
)
from uclip.logging_setup import TraceEntry, TraceRingBuffer, configure_logging
from uclip.network import PeerConnectionState, PeerConnectionStatus, PeerSessionInfo, PeerTransportManager
from uclip.network.ws_server import WebSocketBridgeServer
from uclip.storage import (
    BlockedPeer,
    PairedPeer,
    PrivacyEvent,
    PrivacyLogStore,
    SecretStore,
    SettingsStore,
    TrustedPeerStore,
    create_secret_store,
)
from uclip.storage.trust_store import _UNSET
from uclip.sync import ClipboardEvent, InboxItem, PendingSensitiveApproval, SyncEngine, SyncReceipt, SyncStats
from uclip.sync.models import EventOutcome


@dataclass(frozen=True, slots=True)
class AppStatusSnapshot:
    device_id: str
    short_id: str
    cert_fingerprint_sha256: str
    device_name: str
    listen_host: str
    listen_port: int
    local_ipv4_addresses: list[str]
    secret_protection_level: str
    capabilities: AdapterCapabilities
    local_is_simulated: bool
    lamport_clock: int
    clipboard_seq: int
    active_challenge: PairingChallenge | None
    discovered_peers: list[DiscoveredPeer]
    paired_peers: list[PairedPeer]
    active_sessions: list[PeerSessionInfo]
    temporarily_disconnected_peer_ids: frozenset[str]
    peer_states: dict[str, PeerConnectionStatus]
    inbox: list[InboxItem]
    stats: SyncStats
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
    screen_locked: bool
    system_suspended: bool
    battery_saver: bool
    file_transfers: list[TransferProgress]
    file_sync_enabled: bool
    auto_accept_files: bool
    max_file_transfer_bytes: int
    staging_usage_bytes: int
    files_sent_count: int
    files_received_count: int
    file_bytes_sent: int
    file_bytes_received: int
    file_last_speed_bps: float
    blocked_peers: list[BlockedPeer] = None  # type: ignore[assignment]
    wire_cache_saves: int = 0
    blocked_rejections: int = 0
    history_enabled: bool = True
    history_paused: bool = False
    history_sync_enabled: bool = False
    history_encrypt_at_rest: bool = True
    history_max_entries: int = 5000
    history_max_storage_bytes: int = 268_435_456
    history_retention_days: int = 30
    history_retention_days_images: int = 14
    history_retention_days_files: int = 14
    history_expire_pinned: bool = False
    history_dedupe_mode: str = "promote"
    history_excluded_apps: tuple[str, ...] = ()
    history_excluded_types: tuple[str, ...] = ()
    history_hotkey_enabled: bool = True
    history_hotkey: str = "Ctrl+Alt+V"
    history_direct_paste: bool = False
    history_stats: HistoryStats | None = None
    history_collections: list[HistoryCollection] | None = None
    private_mode_active: bool = False
    private_mode_expires_at_ms: int | None = None
    private_next_copy_armed: bool = False
    privacy_locked: bool = False
    lock_enabled: bool = False
    lock_method: str = "windows_hello_or_passcode"
    lock_protects_history: bool = True
    lock_protects_devices_settings: bool = True
    lock_suspends_sync: bool = False
    passcode_configured: bool = False
    sensitive_content_action: str = "block"
    sync_excluded_apps: tuple[str, ...] = ()
    sync_app_allowlist: tuple[str, ...] = ()
    file_excluded_apps: tuple[str, ...] = ()
    file_app_allowlist: tuple[str, ...] = ()
    strict_attribution_mode: bool = False
    private_mode_duration_minutes: int = 15
    private_copy_record_history: bool = False
    private_copy_hotkey: str = "Ctrl+Alt+X"
    privacy_log_enabled: bool = True
    privacy_log_retention_days: int = 30
    pending_sensitive_approvals: list[PendingSensitiveApproval] | None = None
    cert_expires_iso: str = ""
    cert_days_remaining: int = 0


class ApplicationController:
    """High-level coordinator runnable either in an existing asyncio loop or a dedicated background thread."""

    def __init__(
        self,
        config: AppConfig,
        *,
        clipboard_adapter: ClipboardAdapter | None = None,
        startup_manager: WindowsStartupManager | None = None,
        log_level: int = logging.INFO,
        load_persisted_settings: bool = True,
    ) -> None:
        self.config = config
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.logger, self.trace_buffer = configure_logging(
            logger_name=f"uclip.{config.device_name}.{id(self)}",
            level=log_level,
        )

        self.settings_store = SettingsStore(config.data_dir)
        self._saved_theme: str = "system"
        if load_persisted_settings:
            self._apply_persisted_settings()

        self.secret_store: SecretStore = create_secret_store(config.data_dir / "secrets")
        self.identity: DeviceIdentity = DeviceIdentity.load_or_create(config.data_dir, self.secret_store)
        self.trust_store = TrustedPeerStore(self.secret_store)
        self.privacy_log = PrivacyLogStore(data_dir=config.data_dir, secret_store=self.secret_store)
        self.local_auth = LocalAuthManager(self.secret_store)
        self._rotation_lock = asyncio.Lock()
        self._rotating_identity = False
        self.pairing_manager = PairingManager(
            self.identity,
            config.device_name,
            ttl_seconds=config.pairing_ttl_seconds,
            max_attempts=config.pairing_max_attempts,
        )

        self.clipboard: ClipboardAdapter = clipboard_adapter or create_clipboard_adapter(
            config.clipboard_backend,
            respect_os_privacy_formats=config.respect_os_privacy_formats,
            virtual_label=config.device_name,
        )
        self.sync_engine = SyncEngine(
            device_id=self.identity.device_id,
            device_name=config.device_name,
            config=config,
            clipboard=self.clipboard,
            logger=self.logger,
        )
        caps = self.clipboard.capabilities()
        local_is_sim = caps.platform_family == "virtual"
        from uclip.clipboard.base import ClipboardFormatKind
        from uclip.network.capabilities import (
            FILES_PROFILE,
            HTML_PROFILE,
            IMAGE_PROFILE,
            PULL_PROFILE,
            TEXT_PROFILE,
        )

        supported_fmts = set(caps.supported_formats)
        local_features_list = ["bin_aead_v1", "ft_batch_v1", TEXT_PROFILE, PULL_PROFILE]
        if ClipboardFormatKind.HTML.value in supported_fmts:
            local_features_list.append(HTML_PROFILE)
        if ClipboardFormatKind.IMAGE_PNG.value in supported_fmts:
            local_features_list.append(IMAGE_PROFILE)
        if ClipboardFormatKind.FILE_DROP.value in supported_fmts or caps.platform_family in ("windows", "virtual"):
            local_features_list.append(FILES_PROFILE)
        self.transport = PeerTransportManager(
            config=config,
            identity=self.identity,
            trust_store=self.trust_store,
            pairing_manager=self.pairing_manager,
            logger=self.logger,
            on_remote_event=self._handle_remote_event,
            on_receipt=self._handle_receipt,
            on_peers_changed=self._notify_ui,
            on_peer_revoked=self._handle_peer_revoked,
            get_lamport_clock=lambda: self.sync_engine.lamport_clock,
            on_peer_sync_ready=self._on_peer_sync_ready,
            on_file_message=self._handle_file_message,
            on_history_message=self._handle_history_message,
            on_peer_session_closed=self._handle_peer_session_closed,
            local_is_simulated=local_is_sim,
            local_platform_family=caps.platform_family,
            privacy_paused=self._network_privacy_paused,
            pairing_allowed=lambda: not self._is_admin_locked() and not self._rotating_identity,
            on_pull_request=self._handle_pull_request,
            local_features=tuple(local_features_list),
        )
        self.history_store = HistoryStore(
            history_dir=config.data_dir / "history",
            secret_store=self.secret_store,
            encrypt_at_rest=config.history_encrypt_at_rest,
            logger=self.logger,
        )
        self.history_manager = HistoryManager(
            config=config,
            store=self.history_store,
            local_device_id=self.identity.device_id,
            local_device_name=config.device_name,
            policy=self.sync_engine.policy,
            logger=self.logger,
            on_change=self._notify_ui,
            on_sync_publish=self._publish_history_sync,
        )
        self.file_manager = FileTransferManager(
            local_device_id=self.identity.device_id,
            local_device_name=config.device_name,
            config=config,
            logger=self.logger,
            send_file_control=self.transport.send_file_control,
            send_file_chunk=self.transport.send_file_chunk,
            get_eligible_file_peers=self.transport.eligible_file_peers,
            on_files_staged=self._on_files_staged_locally,
            on_history_files=self._on_remote_history_files,
            on_state_change=self._notify_ui,
            peer_supports_feature=self.transport.session_supports_feature,
        )
        self.ws_bridge: WebSocketBridgeServer | None = (
            WebSocketBridgeServer(
                config=config,
                identity=self.identity,
                trust_store=self.trust_store,
                pairing_manager=self.pairing_manager,
                logger=self.logger,
                on_remote_event=self._handle_remote_event,
                on_pull_request=self._handle_pull_request,
                get_lamport_clock=lambda: self.sync_engine.lamport_clock,
                privacy_paused=self._network_privacy_paused,
                pairing_allowed=lambda: not self._is_admin_locked() and not self._rotating_identity,
                is_peer_paused=self.transport.is_peer_paused,
            )
            if config.enable_ws_bridge
            else None
        )
        self.sync_engine.set_has_eligible_peers_callback(
            lambda: (
                self.transport.eligible_connected_peer_count() > 0
                or (self.ws_bridge is not None and self.ws_bridge.connected_count() > 0)
            )
        )
        self.discovery = MdnsDiscoveryService(
            device_id=self.identity.device_id,
            device_name=config.device_name,
            logger=self.logger,
            is_simulated=local_is_sim,
            platform_family=caps.platform_family,
            max_peers=config.max_discovered_peers,
            on_peers_updated=self._on_discovered_peers_updated,
        )

        self._loop: asyncio.AbstractEventLoop | None = None
        self._bg_thread: threading.Thread | None = None
        self._network_watch_task: asyncio.Task[None] | None = None
        self._wake_recovery_task: asyncio.Task[None] | None = None
        self._clipboard_settle_handle: asyncio.TimerHandle | None = None
        self._pending_clipboard_seq: int | None = None
        self._clipboard_busy_retries: int = 0
        self._private_mode_timer: asyncio.TimerHandle | None = None
        self._private_mode_expires_at_ms: int | None = None
        self._privacy_state_lock = threading.RLock()
        self._private_mode_generation = 0
        self._cached_lan_ips: list[str] = self._compute_lan_ipv4_list()
        self._ui_callbacks: list[Callable[[], None]] = []
        self._notification_cb: Callable[[str, str, str], None] | None = None
        self._system_shutdown_cb: Callable[[], None] | None = None
        self._started = False

        self.startup_manager = startup_manager or WindowsStartupManager()
        self._known_paired_ids: set[str] = {p.device_id for p in self.trust_store.list_peers()}
        self._prev_peer_states: dict[str, PeerConnectionState] = {}
        self._unexpected_dropped_peers: set[str] = set()
        self._last_notification_ts: dict[tuple[str, str], float] = {}

        self.power_monitor = WindowsPowerMonitor(
            on_suspend=self._on_power_suspend,
            on_resume=self._on_power_resume,
            on_session_lock_changed=self._on_session_lock_changed,
            on_power_status_changed=self._on_power_status_changed,
            on_system_shutdown=self._on_system_shutdown,
        )
        self.transport.set_battery_saver(self.power_monitor.snapshot().battery_saver)
        self.transport.set_sync_paused(not self.config.sync_enabled)
        if self.config.lock_enabled:
            self.local_auth.lock()
            self.sync_engine.set_locked_privacy_suspend(self.config.lock_suspends_sync)
        if self.config.privacy_log_enabled and self.config.privacy_log_retention_days > 0:
            self.privacy_log.enforce_retention(self.config.privacy_log_retention_days)

    def _apply_persisted_settings(self) -> None:
        saved = self.settings_store.load()
        if not saved:
            return
        if "theme" in saved:
            self._saved_theme = str(saved["theme"])
        for attr in (
            "sync_enabled",
            "send_enabled",
            "receive_enabled",
            "auto_apply_remote",
            "respect_os_privacy_formats",
            "sensitive_pattern_filter",
            "redact_clipboard_in_logs",
            "pause_on_screen_lock",
            "hide_to_tray_on_close",
            "start_on_boot",
            "notifications_enabled",
            "file_sync_enabled",
            "auto_accept_files",
            "history_enabled",
            "history_paused",
            "history_sync_enabled",
            "history_encrypt_at_rest",
            "history_expire_pinned",
            "history_hotkey_enabled",
            "history_direct_paste",
            "strict_attribution_mode",
            "private_copy_record_history",
            "privacy_log_enabled",
            "lock_enabled",
            "lock_protects_history",
            "lock_protects_devices_settings",
            "lock_suspends_sync",
        ):
            if attr in saved:
                setattr(self.config, attr, bool(saved[attr]))
        if "max_file_transfer_bytes" in saved:
            val = int(saved["max_file_transfer_bytes"])
            if val >= 1_048_576:
                self.config.max_file_transfer_bytes = val
                self.config.max_auto_accept_file_bytes = val
        for int_attr in (
            "history_max_entries",
            "history_max_storage_bytes",
            "history_retention_days",
            "history_retention_days_images",
            "history_retention_days_files",
            "private_mode_duration_minutes",
            "privacy_log_retention_days",
        ):
            if int_attr in saved:
                setattr(self.config, int_attr, int(saved[int_attr]))
        if "history_dedupe_mode" in saved and saved["history_dedupe_mode"] in ("promote", "skip", "allow"):
            self.config.history_dedupe_mode = str(saved["history_dedupe_mode"])
        if "sensitive_content_action" in saved and saved["sensitive_content_action"] in ("block", "require_approval", "warn_only"):
            self.config.sensitive_content_action = str(saved["sensitive_content_action"])
        if "lock_method" in saved and saved["lock_method"] in ("windows_hello_or_passcode", "passcode"):
            self.config.lock_method = str(saved["lock_method"])
        if "history_excluded_apps" in saved:
            self.config.history_excluded_apps = tuple(saved["history_excluded_apps"])
        if "history_excluded_types" in saved:
            self.config.history_excluded_types = tuple(saved["history_excluded_types"])
        if "sync_excluded_apps" in saved:
            self.config.sync_excluded_apps = tuple(saved["sync_excluded_apps"])
        if "sync_app_allowlist" in saved:
            self.config.sync_app_allowlist = tuple(saved["sync_app_allowlist"])
        if "file_excluded_apps" in saved:
            self.config.file_excluded_apps = tuple(saved["file_excluded_apps"])
        if "file_app_allowlist" in saved:
            self.config.file_app_allowlist = tuple(saved["file_app_allowlist"])
        if "history_hotkey" in saved:
            self.config.history_hotkey = str(saved["history_hotkey"])
        if "private_copy_hotkey" in saved:
            self.config.private_copy_hotkey = str(saved["private_copy_hotkey"])

    def _persist_settings(self) -> None:
        self.settings_store.save(
            {
                "sync_enabled": self.config.sync_enabled,
                "send_enabled": self.config.send_enabled,
                "receive_enabled": self.config.receive_enabled,
                "auto_apply_remote": self.config.auto_apply_remote,
                "respect_os_privacy_formats": self.config.respect_os_privacy_formats,
                "sensitive_pattern_filter": self.config.sensitive_pattern_filter,
                "redact_clipboard_in_logs": self.config.redact_clipboard_in_logs,
                "pause_on_screen_lock": self.config.pause_on_screen_lock,
                "hide_to_tray_on_close": self.config.hide_to_tray_on_close,
                "start_on_boot": self.config.start_on_boot,
                "notifications_enabled": self.config.notifications_enabled,
                "file_sync_enabled": self.config.file_sync_enabled,
                "auto_accept_files": self.config.auto_accept_files,
                "max_file_transfer_bytes": self.config.max_file_transfer_bytes,
                "theme": self._saved_theme,
                "history_enabled": self.config.history_enabled,
                "history_paused": self.config.history_paused,
                "history_sync_enabled": self.config.history_sync_enabled,
                "history_encrypt_at_rest": self.config.history_encrypt_at_rest,
                "history_max_entries": self.config.history_max_entries,
                "history_max_storage_bytes": self.config.history_max_storage_bytes,
                "history_retention_days": self.config.history_retention_days,
                "history_retention_days_images": self.config.history_retention_days_images,
                "history_retention_days_files": self.config.history_retention_days_files,
                "history_expire_pinned": self.config.history_expire_pinned,
                "history_dedupe_mode": self.config.history_dedupe_mode,
                "history_excluded_apps": self.config.history_excluded_apps,
                "history_excluded_types": self.config.history_excluded_types,
                "history_hotkey_enabled": self.config.history_hotkey_enabled,
                "history_hotkey": self.config.history_hotkey,
                "history_direct_paste": self.config.history_direct_paste,
                "sensitive_content_action": self.config.sensitive_content_action,
                "sync_excluded_apps": self.config.sync_excluded_apps,
                "sync_app_allowlist": self.config.sync_app_allowlist,
                "file_excluded_apps": self.config.file_excluded_apps,
                "file_app_allowlist": self.config.file_app_allowlist,
                "strict_attribution_mode": self.config.strict_attribution_mode,
                "private_mode_duration_minutes": self.config.private_mode_duration_minutes,
                "private_copy_record_history": self.config.private_copy_record_history,
                "private_copy_hotkey": self.config.private_copy_hotkey,
                "privacy_log_enabled": self.config.privacy_log_enabled,
                "privacy_log_retention_days": self.config.privacy_log_retention_days,
                "lock_enabled": self.config.lock_enabled,
                "lock_method": self.config.lock_method,
                "lock_protects_history": self.config.lock_protects_history,
                "lock_protects_devices_settings": self.config.lock_protects_devices_settings,
                "lock_suspends_sync": self.config.lock_suspends_sync,
            }
        )

    @property
    def saved_theme(self) -> str:
        return self._saved_theme

    def set_theme_preference(self, theme_name: str) -> None:
        if theme_name in ("light", "dark", "system"):
            self._saved_theme = theme_name
            self._persist_settings()
            self._notify_ui()

    @staticmethod
    def _compute_lan_ipv4_list() -> list[str]:
        ifaces = list_local_ipv4_interfaces()
        lan = [item.ip for item in ifaces if not item.is_virtual_or_vpn]
        if not lan:
            lan = [item.ip for item in ifaces]
        return lan

    def _on_peer_sync_ready(self, peer_device_id: str, peer_lamport_clock: int) -> None:
        self.sync_engine.on_peer_session_ready(peer_device_id, peer_lamport_clock)

    def add_ui_listener(self, callback: Callable[[], None]) -> None:
        self._ui_callbacks.append(callback)

    def set_notification_callback(self, callback: Callable[[str, str, str], None] | None) -> None:
        self._notification_cb = callback
        self._known_paired_ids = {p.device_id for p in self.trust_store.list_peers()}
        self._prev_peer_states = {did: st.state for did, st in self.transport.peer_states().items()}

    def _emit_user_notification(self, key: str, kind: str, title: str, message: str, level: str = "info") -> None:
        if not self.config.notifications_enabled or self._notification_cb is None:
            return
        now = time.monotonic()
        last = self._last_notification_ts.get((key, kind), 0.0)
        if kind != "paired" and (now - last) < 15.0:
            return
        if len(self._last_notification_ts) >= 256:
            cutoff = now - 300.0
            for stale_k in [k for k, ts in self._last_notification_ts.items() if ts < cutoff]:
                self._last_notification_ts.pop(stale_k, None)
        self._last_notification_ts[(key, kind)] = now
        try:
            self._notification_cb(title, message, level)
        except Exception:
            pass

    def _evaluate_notifications(self) -> None:
        if self._notification_cb is None:
            return
        peers_by_id = {p.device_id: p for p in self.trust_store.list_peers()}
        current_states = self.transport.peer_states()
        psnap = self.power_monitor.snapshot()

        for did, peer in peers_by_id.items():
            if did not in self._known_paired_ids:
                self._known_paired_ids.add(did)
                self._emit_user_notification(
                    did,
                    "paired",
                    "Device Paired",
                    f"{peer.device_name} is paired and end-to-end encrypted.",
                    "info",
                )

        # Clean up revoked/removed peer tracking
        for old_did in list(self._known_paired_ids):
            if old_did not in peers_by_id:
                self._known_paired_ids.discard(old_did)
                self._unexpected_dropped_peers.discard(old_did)

        for did, st_obj in current_states.items():
            prev = self._prev_peer_states.get(did)
            cur = st_obj.state
            peer = peers_by_id.get(did)
            peer_name = peer.device_name if peer is not None else did[:12]

            if cur == prev:
                continue

            if cur == PeerConnectionState.AUTH_FAILED:
                self._emit_user_notification(
                    did,
                    "auth_failed",
                    "Security Alert: Authentication Failed",
                    f"Could not verify {peer_name}. Open Settings to Remove & re-pair.",
                    "error",
                )
            elif (
                prev == PeerConnectionState.CONNECTED
                and cur in (PeerConnectionState.RECONNECTING, PeerConnectionState.PEER_UNAVAILABLE)
                and not psnap.suspended
                and self.config.sync_enabled
            ):
                self._unexpected_dropped_peers.add(did)
                self._emit_user_notification(
                    did,
                    "disconnected",
                    "Device Connection Lost",
                    f"{peer_name} disconnected unexpectedly. Reconnecting in background.",
                    "warning",
                )
            elif cur == PeerConnectionState.CONNECTED and did in self._unexpected_dropped_peers:
                self._unexpected_dropped_peers.discard(did)
                self._emit_user_notification(
                    did,
                    "reconnected",
                    "Device Reconnected",
                    f"{peer_name} reconnected and encrypted.",
                    "info",
                )

        self._prev_peer_states = {did: st.state for did, st in current_states.items()}

    def set_system_shutdown_callback(self, callback: Callable[[], None] | None) -> None:
        self._system_shutdown_cb = callback

    def _on_power_suspend(self) -> None:
        self.sync_engine.set_power_or_lock_pause(system_suspended=True)
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(self.file_manager.cancel_all, "System suspending for sleep")
            loop.call_soon_threadsafe(self._schedule_suspend_transport)
        self._notify_ui()

    def _schedule_suspend_transport(self) -> None:
        self.logger.info("OS entering sleep/suspend; pausing sync and closing sockets", extra={"stage": "power"})
        if self._wake_recovery_task is not None and not self._wake_recovery_task.done():
            self._wake_recovery_task.cancel()
        asyncio.create_task(self.transport.suspend_connections_for_sleep(), name="uclip-sleep-suspend")

    def _on_power_resume(self) -> None:
        self.sync_engine.set_power_or_lock_pause(system_suspended=False)
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(self._schedule_wake_recovery)
        self._notify_ui()

    def _schedule_wake_recovery(self) -> None:
        if not self._started:
            return
        if self._wake_recovery_task is not None and not self._wake_recovery_task.done():
            self._wake_recovery_task.cancel()
        self._wake_recovery_task = asyncio.create_task(
            self._perform_wake_recovery(),
            name="uclip-wake-recovery",
        )

    async def _perform_wake_recovery(self) -> None:
        self.logger.info("OS resumed from sleep; restoring clipboard listener, discovery, and connections", extra={"stage": "power"})
        if hasattr(self.clipboard, "ensure_listener_alive"):
            try:
                self.clipboard.ensure_listener_alive()  # type: ignore[attr-defined]
            except Exception:
                pass
        self._cached_lan_ips = self._compute_lan_ipv4_list()
        if self.config.enable_mdns and self.transport.bound_port:
            try:
                await self.discovery.refresh(self.transport.bound_port)
            except Exception:
                pass
        self.transport.resume_after_wake()
        self._notify_ui()
        # Staged retry after DHCP / Wi-Fi association settles.
        await asyncio.sleep(2.5)
        if not self._started:
            return
        cur_ips = self._compute_lan_ipv4_list()
        if cur_ips != self._cached_lan_ips:
            self._cached_lan_ips = cur_ips
        if self.config.enable_mdns and self.transport.bound_port:
            try:
                await self.discovery.refresh(self.transport.bound_port)
            except Exception:
                pass
        self.transport.trigger_reconnect_all()
        self._notify_ui()

    def _on_session_lock_changed(self, locked: bool) -> None:
        self.sync_engine.set_power_or_lock_pause(screen_locked=locked)
        if locked and self.config.lock_enabled:
            self.lock_privacy()
        if not locked:
            if hasattr(self.clipboard, "ensure_listener_alive"):
                try:
                    self.clipboard.ensure_listener_alive()  # type: ignore[attr-defined]
                except Exception:
                    pass
            loop = self._loop
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(self.transport.trigger_reconnect_all)
        self.logger.info(
            "Windows session %s (pause_on_screen_lock=%s)",
            "locked" if locked else "unlocked",
            self.config.pause_on_screen_lock,
            extra={"stage": "power"},
        )
        self._notify_ui()

    def _on_power_status_changed(self, battery_saver: bool) -> None:
        self.transport.set_battery_saver(battery_saver)
        self.logger.info(
            "Windows power status updated (battery_saver=%s)",
            battery_saver,
            extra={"stage": "power"},
        )
        self._notify_ui()

    def _on_system_shutdown(self) -> None:
        self.logger.info("Windows session ending; triggering clean controller shutdown", extra={"stage": "power"})
        cb = self._system_shutdown_cb
        if cb is not None:
            try:
                cb()
                return
            except Exception:
                pass
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(lambda: asyncio.create_task(self.stop_async()))

    def _notify_ui(self) -> None:
        self._evaluate_notifications()
        for cb in list(self._ui_callbacks):
            try:
                cb()
            except Exception:
                pass

    def _on_discovered_peers_updated(self, peers: list[DiscoveredPeer]) -> None:
        # Automatically reconnect to paired peers if their LAN IP/port changed.
        for candidate in peers:
            if self.trust_store.get(candidate.device_id) is not None:
                self.transport.ensure_peer_connection(
                    candidate.device_id,
                    candidate.host,
                    candidate.port,
                )
        self._notify_ui()

    def _handle_peer_revoked(self, peer_device_id: str) -> None:
        self.sync_engine.purge_peer_state(peer_device_id)
        self.file_manager.cancel_for_peer(peer_device_id, reason="Device trust revoked")
        self.history_store.purge_remote_items_from_peer(peer_device_id)

    def _publish_history_sync(self, msg_type: str, payload: dict[str, object]) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            def publish() -> None:
                if not self.config.sync_enabled or not self.config.send_enabled or self._network_privacy_paused():
                    return
                item = payload.get("item")
                if isinstance(item, dict):
                    files = item.get("content_type") in ("file", "files", "folder")
                    source = str(item.get("source_app", ""))
                    if not self.sync_engine.policy.evaluate_source(source, files=files).allowed:
                        return
                self.transport.broadcast_history_message(msg_type, payload)
            loop.call_soon_threadsafe(publish)

    def _handle_history_message(self, peer: PairedPeer, msg_type: str, payload: dict[str, object]) -> None:
        current = self.trust_store.get(peer.device_id)
        if (
            current is None or current.suspended or current.is_trust_expired() or not current.allow_receive
            or current.require_approval_for_incoming or self._network_privacy_paused()
        ):
            return
        self.history_manager.handle_remote_sync_message(
            peer_device_id=peer.device_id,
            msg_type=msg_type,
            payload=payload,
        )

    def _on_history_bundle(
        self,
        representations,
        origin_device_id: str,
        origin_device_name: str,
        source_app: str,
        is_remote: bool,
        local_only: bool = False,
    ) -> None:
        self.history_manager.record_bundle_async(
            representations=representations,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            source_app=source_app,
            is_remote=is_remote,
            local_only=local_only,
        )

    def _on_local_history_files(
        self,
        paths: tuple[str, ...],
        origin_device_id: str,
        origin_device_name: str,
        source_app: str,
        local_only: bool = False,
    ) -> None:
        self.history_manager.record_file_selection_async(
            paths=paths,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            source_app=source_app,
            is_remote=False,
            local_only=local_only,
        )

    def _on_remote_history_files(
        self,
        staged_paths: tuple[str, ...],
        peer_device_id: str,
        peer_device_name: str,
        total_bytes: int,
    ) -> None:
        self.history_manager.record_file_selection_async(
            paths=staged_paths,
            origin_device_id=peer_device_id,
            origin_device_name=peer_device_name,
            source_app="",
            is_remote=True,
            total_bytes=total_bytes,
            transfer_state="completed",
        )

    def _handle_peer_session_closed(self, peer_device_id: str) -> None:
        self.file_manager.cancel_for_peer(peer_device_id, reason="Peer disconnected")

    async def _handle_file_message(self, peer: PairedPeer, msg_type: str, payload: dict[str, object]) -> None:
        fresh = self.trust_store.get(peer.device_id)
        if fresh is None or fresh.suspended or self._network_privacy_paused():
            return
        await self.file_manager.handle_peer_message(
            fresh.device_id,
            fresh.device_name,
            peer_allow_receive=fresh.allow_receive,
            peer_allow_files=fresh.allow_files,
            peer_allow_folders=fresh.allow_folders,
            peer_require_approval=fresh.require_approval_for_incoming,
            peer_trust_expired=fresh.is_trust_expired(),
            msg_type=msg_type,
            payload=payload,
        )

    def _on_local_file_selection(self, paths: tuple[str, ...]) -> None:
        if not self._network_privacy_paused():
            self.file_manager.submit_file_selection(paths, source_app=self.sync_engine.last_outgoing_source_app)

    def _on_files_staged_locally(self, staged_paths: tuple[str, ...]) -> None:
        if (
            self.config.sync_enabled
            and self.config.receive_enabled
            and self.config.auto_apply_remote
            and not self._network_privacy_paused()
            and not self._is_admin_locked()
        ):
            self.sync_engine.apply_staged_files_to_clipboard(staged_paths)

    async def _handle_remote_event(self, event: ClipboardEvent, peer: PairedPeer) -> SyncReceipt:
        fresh = self.trust_store.get(peer.device_id)
        if fresh is None or fresh.suspended or self._network_privacy_paused():
            return SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.identity.device_id,
                outcome=EventOutcome.REJECTED_POLICY,
                applied_to_os=False,
                responder_lamport_clock=self.sync_engine.lamport_clock,
                reason="privacy_suspended" if fresh is not None and not fresh.suspended else "peer_not_authorized",
            )
        return self.sync_engine.handle_remote_event(
            event,
            peer_allow_receive=fresh.allow_receive,
            peer_allow_text=fresh.allow_text,
            peer_allow_rich=fresh.allow_rich,
            peer_allow_images=fresh.allow_images,
            peer_require_approval=fresh.require_approval_for_incoming,
            peer_trust_expired=fresh.is_trust_expired(),
        )

    def _handle_receipt(self, receipt: SyncReceipt, peer_device_id: str, rtt_ms: float | None) -> None:
        if rtt_ms is not None:
            self.sync_engine.stats.last_receipt_rtt_ms = rtt_ms
            self.sync_engine.stats.last_receipt_peer_id = peer_device_id
        rtt_text = f" rtt={rtt_ms:.1f}ms" if rtt_ms is not None else ""
        self.logger.info(
            "Stage 8 Receipt: peer=%s event=%s outcome=%s applied_to_os=%s%s",
            peer_device_id[:12],
            receipt.event_id[:8],
            receipt.outcome.value,
            receipt.applied_to_os,
            rtt_text,
            extra={"stage": "receipt"},
        )
        self._notify_ui()

    def _handle_pull_request(self, peer: PairedPeer) -> tuple[str, ClipboardEvent | None]:
        from datetime import datetime
        from uclip.sync.policy import authorize_peer_outbound

        fresh = self.trust_store.get(peer.device_id)
        src_app = getattr(self.sync_engine, "_latest_pull_source_app", "")
        decision = authorize_peer_outbound(
            fresh,
            config=self.config,
            is_blocked=self.trust_store.is_blocked(peer.device_id),
            is_peer_paused=self.transport.is_peer_paused(peer.device_id),
            privacy_paused=self._network_privacy_paused(),
            admin_locked=self._is_admin_locked(),
            categories=("text",),
            source_app=src_app,
        )
        if not decision.allowed or fresh is None:
            return "rejected_policy", None
        paired_ms: int | None = None
        if fresh.paired_at_iso:
            try:
                paired_ms = int(datetime.fromisoformat(fresh.paired_at_iso).timestamp() * 1000)
            except Exception:
                return "rejected_policy", None
        return self.sync_engine.get_pull_candidate_for_peer(
            fresh.device_id,
            peer_paired_at_ms=paired_ms,
            excluded_apps=fresh.excluded_apps,
        )

    def _on_outgoing_event(self, event: ClipboardEvent) -> None:
        loop = self._loop
        if loop is None:
            return
        src_app = self.sync_engine.last_outgoing_source_app
        if loop.is_running():
            def broadcast() -> None:
                if not self._network_privacy_paused():
                    self.transport.broadcast_event(event, source_app=src_app)
                    if self.ws_bridge is not None and self.ws_bridge.connected_count() > 0:
                        asyncio.create_task(self.ws_bridge.broadcast_event(event, source_app=src_app))
            loop.call_soon_threadsafe(broadcast)

    def _on_clipboard_changed(self, seq: int) -> None:
        loop = self._loop
        if loop is None or not loop.is_running():
            return
        if self.clipboard.capabilities().platform_family == "windows":
            loop.call_soon_threadsafe(self._schedule_settled_clipboard_capture, seq)
        else:
            loop.call_soon_threadsafe(self.sync_engine.handle_local_change, seq)

    def _schedule_settled_clipboard_capture(self, seq: int) -> None:
        loop = self._loop
        if loop is None or not loop.is_running():
            return
        self._pending_clipboard_seq = seq
        self._clipboard_busy_retries = 0
        if self._clipboard_settle_handle is not None:
            self._clipboard_settle_handle.cancel()
        self._clipboard_settle_handle = loop.call_later(
            0.008,
            self._flush_settled_clipboard_capture,
        )

    def _flush_settled_clipboard_capture(self) -> None:
        self._clipboard_settle_handle = None
        seq = self._pending_clipboard_seq
        self._pending_clipboard_seq = None
        if not self._started:
            return
        self.sync_engine.handle_local_change(seq)
        # Recover if another Windows app, shell notification, or ClipSvc transiently held OpenClipboard()
        # or if EmptyClipboard()->SetClipboardData() extended past initial 25ms settle window.
        last_status = self.sync_engine.last_local_read_status
        max_retries = 20 if last_status == ClipboardReadStatus.BUSY_LOCKED else (4 if last_status == ClipboardReadStatus.EMPTY else 0)
        if (
            self._started
            and self._pending_clipboard_seq is None
            and self._clipboard_busy_retries < max_retries
            and self._loop is not None
            and self._loop.is_running()
        ):
            self._clipboard_busy_retries += 1
            self._pending_clipboard_seq = seq
            self._clipboard_settle_handle = self._loop.call_later(
                0.05,
                self._flush_settled_clipboard_capture,
            )

    async def start_async(self) -> int:
        if self._started:
            return self.transport.bound_port
        self._loop = asyncio.get_running_loop()
        self.history_manager.start()
        self.file_manager.bind_loop(self._loop)
        self.sync_engine.set_callbacks(
            on_outgoing_event=self._on_outgoing_event,
            on_local_file_selection=self._on_local_file_selection,
            on_history_bundle=self._on_history_bundle,
            on_history_files=self._on_local_history_files,
            on_privacy_event=self._record_privacy_event,
            on_state_change=self._notify_ui,
        )
        self.sync_engine.establish_clipboard_baseline()
        port = await self.transport.start()
        if self.ws_bridge is not None:
            await self.ws_bridge.start(host=self.config.ws_listen_host, port=self.config.listen_ws_port)
        self.clipboard.start(self._on_clipboard_changed)
        if sys.platform == "win32" and self.clipboard.capabilities().platform_family == "windows":
            self.power_monitor.start()
        if self.config.enable_mdns:
            await self.discovery.start(port)
        self._cached_lan_ips = self._compute_lan_ipv4_list()
        self._started = True
        self._network_watch_task = asyncio.create_task(
            self._network_watch_loop(),
            name="uclip-netwatch",
        )
        self._notify_ui()
        return port

    async def stop_async(self) -> None:
        if not self._started:
            return
        self._started = False
        if self._clipboard_settle_handle is not None:
            self._clipboard_settle_handle.cancel()
            self._clipboard_settle_handle = None
        if self._private_mode_timer is not None:
            self._private_mode_timer.cancel()
            self._private_mode_timer = None
        self._private_mode_expires_at_ms = None
        self._pending_clipboard_seq = None
        if self._wake_recovery_task is not None:
            self._wake_recovery_task.cancel()
            try:
                await self._wake_recovery_task
            except asyncio.CancelledError:
                pass
            self._wake_recovery_task = None
        if self._network_watch_task is not None:
            self._network_watch_task.cancel()
            try:
                await self._network_watch_task
            except asyncio.CancelledError:
                pass
            self._network_watch_task = None
        self.power_monitor.stop()
        self.clipboard.stop()
        self.file_manager.cancel_all(reason="Application stopping")
        self.file_manager.bind_loop(None)
        await self.discovery.stop()
        if self.ws_bridge is not None:
            await self.ws_bridge.stop()
        await self.transport.stop()
        self.history_manager.stop()
        self.history_store.close()
        self.sync_engine.clear_inbox()
        self._notify_ui()

    async def _network_watch_loop(self) -> None:
        """Detect Wi-Fi/LAN IP changes or sleep/wake time jumps and refresh connections."""
        last_wall = time.time()
        last_mono = time.monotonic()
        last_ips = list(self._cached_lan_ips)
        try:
            while self._started:
                await asyncio.sleep(15.0)
                now_wall = time.time()
                now_mono = time.monotonic()
                wall_delta = now_wall - last_wall
                mono_delta = now_mono - last_mono
                last_wall, last_mono = now_wall, now_mono

                woke_from_sleep = (wall_delta - mono_delta) > 12.0 or mono_delta > 45.0
                cur_ips = self._compute_lan_ipv4_list()
                ips_changed = cur_ips != last_ips
                if cur_ips != self._cached_lan_ips:
                    self._cached_lan_ips = cur_ips
                    self._notify_ui()

                if woke_from_sleep or ips_changed:
                    last_ips = cur_ips
                    self.transport.purge_all_outbound_queues()
                    self.sync_engine.establish_clipboard_baseline()
                    self.logger.info(
                        "Network/power change detected (wake=%s, ip_changed=%s); refreshing discovery and peer connections",
                        woke_from_sleep,
                        ips_changed,
                        extra={"stage": "transport"},
                    )
                    if self.config.enable_mdns and self.transport.bound_port:
                        await self.discovery.refresh(self.transport.bound_port)
                    self.transport.trigger_reconnect_all()
                await self._expire_peer_trust()
                if self.config.privacy_log_enabled:
                    self.privacy_log.enforce_retention(self.config.privacy_log_retention_days)
        except asyncio.CancelledError:
            return

    async def _expire_peer_trust(self) -> None:
        for device_id in await self.transport.enforce_trust_expirations():
            self._record_privacy_event(
                "trust_expiry", "Temporary device trust expired and was removed", "security",
                device_id=device_id,
            )

    def get_network_diagnostics(self) -> NetworkDiagnostics:
        return inspect_local_network(
            listen_port=self.transport.bound_port,
            mdns_active=self.discovery.is_running,
        )

    def refresh_network_and_reconnect(self, timeout: float = 5.0) -> None:
        """Manually refresh mDNS & retry connections after Wi-Fi/firewall updates."""
        self._cached_lan_ips = self._compute_lan_ipv4_list()

        async def _do_refresh() -> None:
            if self.config.enable_mdns and self.transport.bound_port:
                await self.discovery.refresh(self.transport.bound_port)
            self.transport.trigger_reconnect_all()
            self._notify_ui()

        if self._loop is not None and self._loop.is_running():
            fut = self.submit_coro(_do_refresh())
            try:
                fut.result(timeout=timeout)
            except Exception:
                pass
        else:
            self._notify_ui()

    def start_in_background_thread(self) -> int:
        """Start the asyncio loop in a dedicated daemon thread (ideal for Tkinter GUI)."""
        if self._bg_thread is not None and self._bg_thread.is_alive():
            return self.transport.bound_port
        ready = threading.Event()
        result: dict[str, object] = {}

        def runner() -> None:
            # Runner cancels and drains any remaining peer tasks before closing the loop.
            with asyncio.Runner() as owner:
                loop = owner.get_loop()
                self._loop = loop
                try:
                    result["port"] = owner.run(self.start_async())
                except Exception as exc:
                    result["error"] = exc
                    ready.set()
                    return
                ready.set()
                try:
                    loop.run_forever()
                finally:
                    owner.run(self.stop_async())

        self._bg_thread = threading.Thread(target=runner, name="uclip-asyncio", daemon=True)
        self._bg_thread.start()
        ready.wait(timeout=10.0)
        if "error" in result:
            raise result["error"]  # type: ignore[misc]
        if "port" not in result:
            raise RuntimeError("Timed out starting Universal Clipboard controller")
        return int(result["port"])  # type: ignore[arg-type]

    def stop_background_thread(self) -> None:
        if self._bg_thread is None:
            return
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if self._bg_thread.is_alive():
            self._bg_thread.join(timeout=5.0)
        self._bg_thread = None

    def submit_coro(self, coro) -> asyncio.Future:
        if self._loop is None:
            raise RuntimeError("Controller loop is not running")
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def _record_privacy_event(
        self,
        category: str,
        summary: str,
        severity: str = "info",
        source_app: str = "",
        *,
        device_id: str = "",
    ) -> None:
        if category == "sensitive_warning":
            self._emit_user_notification(
                "sensitive_warning", "privacy", "Sensitive clipboard content detected",
                "Your warning policy allowed sharing and skipped history recording.", level="warning",
            )
        if not self.config.privacy_log_enabled:
            return
        try:
            self.privacy_log.record(
                category=category,
                summary=summary,
                severity=severity,
                device_id=device_id,
                source_app=source_app,
            )
        except Exception:
            pass

    def is_privacy_locked(self) -> bool:
        return self.config.lock_enabled and not self.local_auth.is_unlocked

    def _network_privacy_paused(self) -> bool:
        return (
            self._rotating_identity or self.sync_engine.is_private_mode()
            or (self.is_privacy_locked() and self.config.lock_suspends_sync)
        )

    def _is_history_locked(self) -> bool:
        return self.config.lock_protects_history and self.is_privacy_locked()

    def _is_admin_locked(self) -> bool:
        return self.config.lock_protects_devices_settings and self.is_privacy_locked()

    def start_pairing(self, custom_pin: str | None = None) -> PairingChallenge:
        if self._is_admin_locked() or self._rotating_identity:
            raise PermissionError("Unlock privacy lock before pairing a new device")
        ch = self.pairing_manager.start_challenge(custom_pin=custom_pin)
        self._record_privacy_event("pairing", "Opened 6-digit PIN/QR pairing window", "info")
        self.logger.info(
            "Pairing window opened (TTL=%ds); share PIN with peer",
            self.config.pairing_ttl_seconds,
            extra={"stage": "pairing"},
        )
        self._notify_ui()
        return ch

    def get_active_pairing_uri(self, *, text_companion: bool = False) -> str | None:
        if self._is_admin_locked():
            return None
        ch = self.pairing_manager.active_challenge()
        if ch is None or not self.transport.bound_port:
            return None
        host = self._cached_lan_ips[0] if self._cached_lan_ips else self.config.listen_host
        if host == "0.0.0.0":
            host = "127.0.0.1"
        if text_companion:
            return build_text_companion_invitation(
                host=host, port=self.transport.bound_port, pin=ch.pin,
                fingerprint=self.identity.cert_fingerprint_sha256,
            )
        return build_pairing_uri(
            host=host,
            port=self.transport.bound_port,
            pin=ch.pin,
            short_id=self.identity.short_id,
            cert_fp_prefix=self.identity.cert_fingerprint_sha256[:16],
        )

    def copy_pairing_text(self, text: str) -> bool:
        if not text or self._is_admin_locked() or self._rotating_identity:
            return False
        return self.sync_engine.write_private_text(text)

    def cancel_pairing(self) -> None:
        self.pairing_manager.cancel_challenge()
        self._notify_ui()

    def pair_with_uri_sync(self, pairing_uri: str, timeout: float = 10.0) -> tuple[PairedPeer, str]:
        info = parse_pairing_uri(pairing_uri)
        return self.pair_with_sync(
            info["host"], info["port"], info["pin"], timeout=timeout,
            expected_fingerprint=info["cert_fp_prefix"], expected_device_prefix=info["short_id"],
        )

    def pair_with_sync(
        self, host: str, port: int, pin: str, timeout: float = 10.0,
        *, expected_fingerprint: str = "", expected_device_prefix: str = "",
        confirm_sas=None,
    ) -> tuple[PairedPeer, str]:
        if self._is_admin_locked():
            raise PermissionError("Unlock privacy lock before pairing a new device")
        fut = self.submit_coro(self.transport.pair_with_peer(
            host, port, pin,
            expected_fingerprint=expected_fingerprint, expected_device_prefix=expected_device_prefix,
            confirm_sas=confirm_sas,
        ))
        peer, sas = fut.result(timeout=timeout)
        self._record_privacy_event("pairing", "Paired trusted device", "info", device_id=peer.device_id)
        return peer, sas

    def revoke_peer_sync(self, device_id: str, timeout: float = 5.0) -> bool:
        if self._is_admin_locked():
            return False
        self.sync_engine.purge_peer_state(device_id)
        fut = self.submit_coro(self.transport.revoke_peer(device_id))
        ok = bool(fut.result(timeout=timeout))
        if self.ws_bridge is not None:
            self.submit_coro(self.ws_bridge.close_peer(device_id)).result(timeout=timeout)
        if ok:
            self._record_privacy_event("revocation", f"Permanently revoked device trust ({device_id[:12]})", "security", device_id=device_id)
        return ok

    def disconnect_peer_sync(self, device_id: str, timeout: float = 5.0) -> bool:
        """Temporarily disconnect a paired peer while keeping its trust credentials intact."""
        fut = self.submit_coro(self.transport.disconnect_peer(device_id))
        return bool(fut.result(timeout=timeout))

    def reconnect_peer_sync(self, device_id: str) -> bool:
        """Reconnect a temporarily disconnected peer without re-pairing."""
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self.transport.reconnect_peer, device_id)
            return True
        return self.transport.reconnect_peer(device_id)

    def clear_inbox(self) -> int:
        return self.sync_engine.clear_inbox()

    def connect_peer_sync(self, host: str, port: int, device_id: str) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(
                self.transport.ensure_peer_connection,
                device_id,
                host,
                port,
            )

    def set_peer_permissions(
        self,
        device_id: str,
        *,
        allow_send: bool | None = None,
        allow_receive: bool | None = None,
        suspended: bool | None = None,
        allow_text: bool | None = None,
        allow_rich: bool | None = None,
        allow_images: bool | None = None,
        allow_files: bool | None = None,
        allow_folders: bool | None = None,
        require_approval_for_incoming: bool | None = None,
        trust_expires_at_ms: Any = _UNSET,
        excluded_apps: tuple[str, ...] | None = None,
    ) -> bool:
        if self._is_admin_locked():
            return False
        ok = self.trust_store.set_permissions(
            device_id,
            allow_send=allow_send,
            allow_receive=allow_receive,
            suspended=suspended,
            allow_text=allow_text,
            allow_rich=allow_rich,
            allow_images=allow_images,
            allow_files=allow_files,
            allow_folders=allow_folders,
            require_approval_for_incoming=require_approval_for_incoming,
            trust_expires_at_ms=trust_expires_at_ms,
            excluded_apps=excluded_apps,
        )
        if ok:
            self._record_privacy_event("permission_change", f"Updated trust/content permissions for {device_id[:12]}", "info", device_id=device_id)
            if self._loop is not None and self._loop.is_running():
                def apply_permissions() -> None:
                    self.transport.refresh_live_peer(device_id)
                    self.file_manager.cancel_for_peer(device_id, reason="Device sharing permissions changed")
                    self.sync_engine.purge_peer_state(device_id, discard_order=False)
                    asyncio.create_task(self._expire_peer_trust())
                self._loop.call_soon_threadsafe(apply_permissions)
            else:
                self.transport.refresh_live_peer(device_id)
        self._notify_ui()
        return ok

    def suspend_peer_sync(self, device_id: str, suspended: bool) -> bool:
        """Temporarily suspend or resume synchronization for one device without disconnecting trust."""
        return self.set_peer_permissions(device_id, suspended=suspended)

    def block_peer_sync(self, device_id: str, *, reason: str = "Blocked by user", timeout: float = 5.0) -> bool:
        """Revoke trust, terminate active sessions, and persistently block `device_id`."""
        if self._is_admin_locked():
            return False
        self.sync_engine.purge_peer_state(device_id)
        if self._loop is not None and self._loop.is_running():
            fut = self.submit_coro(self.transport.block_peer(device_id, reason=reason))
            ok = bool(fut.result(timeout=timeout))
            if self.ws_bridge is not None:
                self.submit_coro(self.ws_bridge.close_peer(device_id)).result(timeout=timeout)
            if ok:
                self._record_privacy_event("revocation", f"Blocked peer ({reason})", "security", device_id=device_id)
            return ok
        peer = self.trust_store.get(device_id)
        self.trust_store.block(device_id, device_name=peer.device_name if peer else device_id[:12], reason=reason)
        self._record_privacy_event("revocation", f"Blocked peer ({reason})", "security", device_id=device_id)
        self._notify_ui()
        return True

    def unblock_peer_sync(self, device_id: str) -> bool:
        """Remove `device_id` from blocklist (still requires explicit PIN pairing to re-trust)."""
        if self._is_admin_locked():
            return False
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self.transport.unblock_peer, device_id)
            self._record_privacy_event("permission_change", f"Unblocked device {device_id[:12]}", "info", device_id=device_id)
            return True
        ok = self.transport.unblock_peer(device_id)
        if ok:
            self._record_privacy_event("permission_change", f"Unblocked device {device_id[:12]}", "info", device_id=device_id)
            self._notify_ui()
        return ok

    def rotate_device_identity_sync(self, *, revoke_peers: bool = True, timeout: float = 20.0) -> DeviceIdentity:
        """Explicitly rotate long-term Ed25519 + X.509 cert identity cleanly."""
        if not revoke_peers:
            raise ValueError("Identity rotation requires paired devices to establish fresh trust")
        return self.submit_coro(self.rotate_device_identity()).result(timeout=timeout)

    async def rotate_device_identity(self) -> DeviceIdentity:
        if self.is_privacy_locked():
            raise PermissionError("Unlock privacy lock before rotating cryptographic identity")
        async with self._rotation_lock:
            if self.is_privacy_locked():
                raise PermissionError("Unlock privacy lock before rotating cryptographic identity")
            self._rotating_identity = True
            try:
                self.pairing_manager.cancel_challenge()
                self.file_manager.cancel_all("Local identity is rotating")
                await self.transport.stop()
                try:
                    for peer in self.trust_store.list_peers():
                        await self.transport.revoke_peer(peer.device_id)
                    new_id = DeviceIdentity.rotate_identity(self.config.data_dir, self.secret_store)
                except Exception:
                    await self.transport.start()
                    raise
                self.transport.replace_identity(new_id)
                if self.ws_bridge is not None:
                    await self.ws_bridge.replace_identity(new_id)
                self.identity = new_id
                self.pairing_manager.replace_identity(new_id)
                self.sync_engine.device_id = new_id.device_id
                self.history_manager.local_device_id = new_id.device_id
                self.file_manager.local_device_id = new_id.device_id
                self.sync_engine.establish_clipboard_baseline()
                port = await self.transport.start()
                if self.config.enable_mdns:
                    await self.discovery.update_identity(new_id.device_id, port)
            finally:
                self._rotating_identity = False
        self._record_privacy_event(
            "key_lifecycle",
            f"Rotated device Ed25519 identity & TLS certificate -> {new_id.short_id}",
            "security",
            device_id=new_id.device_id,
        )
        self._notify_ui()
        return new_id

    def set_private_mode(self, active: bool, *, duration_minutes: int | None = None) -> None:
        mins = self.config.private_mode_duration_minutes if duration_minutes is None else max(0, int(duration_minutes))
        delay = min(mins, 1440) * 60 if active else 0
        with self._privacy_state_lock:
            self._private_mode_generation += 1
            generation = self._private_mode_generation
            self._private_mode_expires_at_ms = int(time.time() * 1000) + delay * 1000 if delay else None
            self.sync_engine.set_private_mode(active)
            loop = self._loop
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(self._update_private_mode_timer, generation, delay, active)
        self._notify_ui()

    def _update_private_mode_timer(self, generation: int, delay: float, active: bool) -> None:
        with self._privacy_state_lock:
            if generation != self._private_mode_generation:
                return
            if self._private_mode_timer is not None:
                self._private_mode_timer.cancel()
                self._private_mode_timer = None
            if active:
                self.transport.purge_all_outbound_queues()
                self.file_manager.cancel_all("Private Copy Mode active")
            if delay:
                def expire() -> None:
                    with self._privacy_state_lock:
                        if generation == self._private_mode_generation:
                            self.set_private_mode(False)
                self._private_mode_timer = asyncio.get_running_loop().call_later(delay, expire)

    def arm_private_next_copy(self, armed: bool = True) -> None:
        self.sync_engine.arm_private_next_copy(armed)
        self._notify_ui()

    def approve_pending_sensitive(self, approval_id: str) -> bool:
        if self.is_privacy_locked():
            return False
        ev = self.sync_engine.approve_sensitive_outgoing(approval_id)
        self._notify_ui()
        return ev is not None

    def dismiss_pending_sensitive(self, approval_id: str) -> bool:
        ok = self.sync_engine.dismiss_sensitive_outgoing(approval_id)
        self._notify_ui()
        return ok

    def lock_privacy(self) -> None:
        with self._privacy_state_lock:
            if not self.config.lock_enabled:
                return
            self.local_auth.lock()
            if self._is_admin_locked():
                self.pairing_manager.cancel_challenge()
            self.sync_engine.set_locked_privacy_suspend(self.config.lock_suspends_sync)
            if self.config.lock_suspends_sync and self._loop is not None and self._loop.is_running():
                self._loop.call_soon_threadsafe(self.transport.purge_all_outbound_queues)
                self._loop.call_soon_threadsafe(self.file_manager.cancel_all, "Privacy Lock active")
        self._record_privacy_event("auth", "Engaged Privacy Lock mode", "info")
        self._notify_ui()

    def unlock_privacy(self, *, passcode: str | None = None, parent_hwnd: int = 0) -> tuple[bool, str]:
        ok, detail = self.local_auth.unlock(
            method=self.config.lock_method,
            passcode=passcode,
            parent_hwnd=parent_hwnd,
        )
        with self._privacy_state_lock:
            if ok and self.is_privacy_locked():
                ok, detail = False, "privacy_lock_changed"
            if ok:
                self.sync_engine.set_locked_privacy_suspend(False)
        if ok:
            self._record_privacy_event("auth", f"Unlocked Privacy Lock ({detail})", "info")
        else:
            self._record_privacy_event("auth", f"Privacy Lock unlock attempt failed ({detail})", "warning")
        self._notify_ui()
        return ok, detail

    def configure_passcode(self, passcode: str) -> None:
        if self.is_privacy_locked():
            raise PermissionError("Unlock privacy controls before changing the passcode")
        self.local_auth.set_passcode(passcode)
        self._record_privacy_event("auth", "Configured Scrypt privacy fallback passcode", "info")
        self._notify_ui()

    def export_encrypted_history_backup(self, dest_path: Path, passphrase: str) -> dict[str, int]:
        if self.is_privacy_locked():
            raise PermissionError("Unlock privacy lock before exporting encrypted history backup")
        res = export_encrypted_history_backup(self.history_store, dest_path, passphrase)
        self._record_privacy_event("backup", f"Exported encrypted history backup ({res['items']} items)", "info")
        return res

    def restore_encrypted_history_backup(self, backup_path: Path, passphrase: str) -> dict[str, int]:
        if self.is_privacy_locked():
            raise PermissionError("Unlock privacy lock before restoring encrypted history backup")
        res = restore_encrypted_history_backup(self.history_store, backup_path, passphrase)
        self._record_privacy_event("backup", f"Restored encrypted history backup ({res['restored']} items)", "info")
        self._notify_ui()
        return res

    def list_privacy_events(self, *, category: str = "", limit: int = 200) -> list[PrivacyEvent]:
        return self.privacy_log.list_events(category=category, limit=limit)

    def clear_privacy_events(self) -> int:
        if self.is_privacy_locked():
            raise PermissionError("Unlock privacy controls before clearing security activity")
        cnt = self.privacy_log.clear()
        self._notify_ui()
        return cnt

    def export_privacy_events_json(self) -> str:
        if self.is_privacy_locked():
            raise PermissionError("Unlock privacy controls before exporting security activity")
        return self.privacy_log.export_sanitized_json()

    def set_sync_flags(
        self,
        *,
        sync_enabled: bool | None = None,
        send_enabled: bool | None = None,
        receive_enabled: bool | None = None,
        auto_apply_remote: bool | None = None,
        respect_os_privacy_formats: bool | None = None,
        sensitive_pattern_filter: bool | None = None,
        redact_clipboard_in_logs: bool | None = None,
        pause_on_screen_lock: bool | None = None,
        hide_to_tray_on_close: bool | None = None,
        start_on_boot: bool | None = None,
        notifications_enabled: bool | None = None,
        file_sync_enabled: bool | None = None,
        auto_accept_files: bool | None = None,
        max_file_transfer_bytes: int | None = None,
        sensitive_content_action: str | None = None,
        sync_excluded_apps: tuple[str, ...] | None = None,
        sync_app_allowlist: tuple[str, ...] | None = None,
        file_excluded_apps: tuple[str, ...] | None = None,
        file_app_allowlist: tuple[str, ...] | None = None,
        strict_attribution_mode: bool | None = None,
        private_mode_duration_minutes: int | None = None,
        private_copy_record_history: bool | None = None,
        private_copy_hotkey: str | None = None,
        privacy_log_enabled: bool | None = None,
        privacy_log_retention_days: int | None = None,
        lock_enabled: bool | None = None,
        lock_method: str | None = None,
        lock_protects_history: bool | None = None,
        lock_protects_devices_settings: bool | None = None,
        lock_suspends_sync: bool | None = None,
    ) -> None:
        if self._is_admin_locked():
            return
        if self.is_privacy_locked() and any(value is not None for value in (
            lock_enabled, lock_method, lock_protects_history, lock_protects_devices_settings, lock_suspends_sync,
        )):
            raise PermissionError("Unlock privacy controls before changing the lock configuration")
        if (lock_enabled or lock_method == "passcode") and not self.local_auth.is_passcode_configured():
            method = lock_method or self.config.lock_method
            if method == "passcode" or sys.platform != "win32" or sys.getwindowsversion().build < 22000:
                raise ValueError("Set a privacy passcode before choosing this lock configuration")
        if sync_enabled is not None:
            was_sync_enabled = self.config.sync_enabled
            self.config.sync_enabled = sync_enabled
            self.transport.set_sync_paused(not sync_enabled)
            if self.ws_bridge is not None:
                self.ws_bridge.set_sync_paused(not sync_enabled)
            if not sync_enabled:
                self.sync_engine.clear_pull_candidate()
                self.transport.purge_all_outbound_queues()
                if self._loop is not None and self._loop.is_running():
                    self._loop.call_soon_threadsafe(self.file_manager.cancel_all, "Synchronization paused")
            elif not was_sync_enabled:
                self.sync_engine.establish_clipboard_baseline()
        if file_sync_enabled is not None:
            self.config.file_sync_enabled = file_sync_enabled
            if not file_sync_enabled and self._loop is not None and self._loop.is_running():
                self._loop.call_soon_threadsafe(self.file_manager.cancel_all, "File transfers disabled")
        if auto_accept_files is not None:
            self.config.auto_accept_files = auto_accept_files
        if max_file_transfer_bytes is not None and max_file_transfer_bytes >= 1_048_576:
            self.config.max_file_transfer_bytes = max_file_transfer_bytes
            self.config.max_auto_accept_file_bytes = max_file_transfer_bytes
        if send_enabled is not None:
            was_send_enabled = self.config.send_enabled
            self.config.send_enabled = send_enabled
            if not send_enabled:
                self.sync_engine.clear_pull_candidate()
                self.transport.purge_all_outbound_queues()
                if self._loop is not None and self._loop.is_running():
                    self._loop.call_soon_threadsafe(self.file_manager.cancel_outgoing, "Send disabled")
            elif not was_send_enabled and send_enabled:
                self.sync_engine.establish_clipboard_baseline()
        if receive_enabled is not None:
            self.config.receive_enabled = receive_enabled
        if auto_apply_remote is not None:
            self.config.auto_apply_remote = auto_apply_remote
        if respect_os_privacy_formats is not None:
            self.config.respect_os_privacy_formats = respect_os_privacy_formats
            if hasattr(self.clipboard, "set_respect_privacy_formats"):
                self.clipboard.set_respect_privacy_formats(respect_os_privacy_formats)  # type: ignore[attr-defined]
        if sensitive_pattern_filter is not None:
            self.config.sensitive_pattern_filter = sensitive_pattern_filter
        if redact_clipboard_in_logs is not None:
            self.config.redact_clipboard_in_logs = redact_clipboard_in_logs
        if pause_on_screen_lock is not None:
            self.config.pause_on_screen_lock = pause_on_screen_lock
            psnap = self.power_monitor.snapshot()
            self.sync_engine.set_power_or_lock_pause(screen_locked=psnap.screen_locked)
        if hide_to_tray_on_close is not None:
            self.config.hide_to_tray_on_close = hide_to_tray_on_close
        if start_on_boot is not None:
            self.startup_manager.set_enabled(start_on_boot)
            self.config.start_on_boot = start_on_boot
        if notifications_enabled is not None:
            self.config.notifications_enabled = notifications_enabled
        if sensitive_content_action in ("block", "require_approval", "warn_only"):
            self.config.sensitive_content_action = str(sensitive_content_action)
        if sync_excluded_apps is not None:
            self.config.sync_excluded_apps = tuple(a.strip() for a in sync_excluded_apps if a.strip())[:128]
            self.transport.purge_all_outbound_queues()
        if sync_app_allowlist is not None:
            self.config.sync_app_allowlist = tuple(a.strip() for a in sync_app_allowlist if a.strip())[:128]
            self.transport.purge_all_outbound_queues()
        if file_excluded_apps is not None:
            self.config.file_excluded_apps = tuple(a.strip() for a in file_excluded_apps if a.strip())[:128]
        if file_app_allowlist is not None:
            self.config.file_app_allowlist = tuple(a.strip() for a in file_app_allowlist if a.strip())[:128]
        if strict_attribution_mode is not None:
            self.config.strict_attribution_mode = strict_attribution_mode
            self.transport.purge_all_outbound_queues()
        if private_mode_duration_minutes is not None and 0 <= private_mode_duration_minutes <= 1440:
            self.config.private_mode_duration_minutes = private_mode_duration_minutes
        if private_copy_record_history is not None:
            self.config.private_copy_record_history = private_copy_record_history
        if private_copy_hotkey is not None and private_copy_hotkey.strip():
            self.config.private_copy_hotkey = private_copy_hotkey.strip()[:40]
        if privacy_log_enabled is not None:
            self.config.privacy_log_enabled = privacy_log_enabled
        if privacy_log_retention_days is not None and 0 <= privacy_log_retention_days <= 3650:
            self.config.privacy_log_retention_days = privacy_log_retention_days
        if lock_enabled is not None:
            self.config.lock_enabled = lock_enabled
            if not lock_enabled:
                self.local_auth.force_unlock_state(True)
                self.sync_engine.set_locked_privacy_suspend(False)
            else:
                self.sync_engine.set_locked_privacy_suspend(self.config.lock_suspends_sync and not self.local_auth.is_unlocked)
        if lock_method in ("windows_hello_or_passcode", "passcode"):
            self.config.lock_method = str(lock_method)
        if lock_protects_history is not None:
            self.config.lock_protects_history = lock_protects_history
        if lock_protects_devices_settings is not None:
            self.config.lock_protects_devices_settings = lock_protects_devices_settings
        if lock_suspends_sync is not None:
            self.config.lock_suspends_sync = lock_suspends_sync
            self.sync_engine.set_locked_privacy_suspend(self.config.lock_enabled and lock_suspends_sync and not self.local_auth.is_unlocked)
        self._persist_settings()
        self._notify_ui()

    def send_synthetic_text(self, text: str) -> None:
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self.sync_engine.emit_manual_text, text)
        else:
            self.sync_engine.emit_manual_text(text)

    def apply_inbox_item(self, event_id: str) -> bool:
        if self._is_history_locked():
            return False
        return not self._network_privacy_paused() and self.sync_engine.apply_inbox_item(event_id)

    def dismiss_inbox_item(self, event_id: str) -> bool:
        return self.sync_engine.dismiss_inbox_item(event_id)

    def send_local_files_sync(self, paths: tuple[str, ...], timeout: float = 5.0) -> list[str]:
        if self._loop is not None and self._loop.is_running():
            async def _go() -> list[str]:
                if self._network_privacy_paused() or not self.sync_engine.policy.evaluate_source("", files=True).allowed:
                    return []
                return self.file_manager.submit_file_selection(paths, manual=True)
            return self.submit_coro(_go()).result(timeout=timeout)
        return []

    def accept_file_transfer_sync(self, transfer_id: str, timeout: float = 5.0) -> bool:
        if not self._network_privacy_paused() and self._loop is not None and self._loop.is_running():
            return bool(self.submit_coro(self.file_manager.accept_incoming_transfer(transfer_id)).result(timeout=timeout))
        return False

    def reject_file_transfer_sync(self, transfer_id: str) -> None:
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self.file_manager.reject_incoming_transfer, transfer_id)

    def cancel_file_transfer_sync(self, transfer_id: str) -> None:
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self.file_manager.cancel_transfer, transfer_id)

    def clear_finished_file_transfers(self) -> int:
        return self.file_manager.clear_finished()

    def copy_staged_files_to_clipboard(self, paths: tuple[str, ...]) -> tuple[bool, str]:
        if self._network_privacy_paused() or self._is_admin_locked():
            return False, "Clipboard publication blocked by privacy/lock policy"
        return self.sync_engine.apply_staged_files_to_clipboard(paths, explicit_user_copy=True)

    def clear_file_staging(self) -> int:
        cnt = self.file_manager.staging.clear_all_ready()
        self._notify_ui()
        return cnt

    # ── V0.7 Persistent Clipboard History API ──
    def search_history(self, query: HistorySearchQuery | None = None) -> list[HistoryEntry]:
        if self._is_history_locked():
            return []
        return self.history_manager.search(query)

    def get_history_entry(self, item_id: str) -> HistoryEntry | None:
        if self._is_history_locked():
            return None
        return self.history_manager.get_entry(item_id)

    def read_history_thumbnail(self, thumbnail_sha256: str) -> bytes | None:
        if self._is_history_locked():
            return None
        return self.history_store.read_thumbnail_bytes(thumbnail_sha256)

    def extract_history_plain_text(self, item_id: str) -> str:
        if self._is_history_locked():
            return ""
        return self.history_store.extract_plain_text(item_id)

    def copy_history_item_sync(self, item_id: str, *, plain_only: bool = False) -> tuple[bool, str]:
        if self._is_history_locked():
            return False, "History is protected by Privacy Lock"
        ok, msg, reps, file_paths, _sha = self.history_manager.load_recall_payload(item_id, plain_only=plain_only)
        if not ok:
            return False, msg
        if file_paths:
            res = self.clipboard.write_file_selection(file_paths)
            return res.success, (msg if res.success else res.detail)
        if reps:
            res = self.clipboard.write_bundle(reps)
            return res.success, (msg if res.success else res.detail)
        return False, "No clipboard payload to apply"

    def create_history_snippet(
        self,
        title: str,
        text: str,
        *,
        tags: tuple[str, ...] = (),
        collection_id: str = "",
        pinned: bool = True,
    ) -> HistoryEntry:
        if self._is_history_locked():
            raise PermissionError("Unlock privacy controls before creating history snippets")
        return self.history_manager.create_snippet(
            title,
            text,
            tags=tags,
            collection_id=collection_id,
            pinned=pinned,
        )

    def update_history_metadata(
        self,
        item_id: str,
        *,
        custom_title: str | None = None,
        is_pinned: bool | None = None,
        is_favorite: bool | None = None,
        is_snippet: bool | None = None,
        tags: tuple[str, ...] | None = None,
        collection_id: str | None = None,
    ) -> HistoryEntry | None:
        if self._is_history_locked():
            return None
        return self.history_manager.update_item_metadata(
            item_id,
            custom_title=custom_title,
            is_pinned=is_pinned,
            is_favorite=is_favorite,
            is_snippet=is_snippet,
            tags=tags,
            collection_id=collection_id,
        )

    def delete_history_items(self, item_ids: list[str] | tuple[str, ...]) -> int:
        if self._is_history_locked():
            return 0
        return self.history_manager.delete_items(item_ids)

    def clear_history_category(self, category: str, *, keep_pinned: bool = True) -> int:
        if self._is_history_locked():
            return 0
        return self.history_manager.clear_category(category, keep_pinned=keep_pinned)

    def clear_all_history(self, *, keep_pinned: bool = False) -> int:
        if self._is_history_locked():
            return 0
        return self.history_manager.clear_all(keep_pinned=keep_pinned)

    def list_history_collections(self) -> list[HistoryCollection]:
        if self._is_history_locked():
            return []
        return self.history_manager.list_collections()

    def create_history_collection(self, name: str, *, color_token: str = "accent") -> HistoryCollection:
        if self._is_history_locked():
            raise PermissionError("Unlock privacy controls before creating history collections")
        return self.history_manager.create_collection(name, color_token=color_token)

    def delete_history_collection(self, collection_id: str) -> bool:
        if self._is_history_locked():
            return False
        return self.history_manager.delete_collection(collection_id)

    def set_history_flags(
        self,
        *,
        history_enabled: bool | None = None,
        history_paused: bool | None = None,
        history_sync_enabled: bool | None = None,
        history_max_entries: int | None = None,
        history_max_storage_bytes: int | None = None,
        history_retention_days: int | None = None,
        history_retention_days_images: int | None = None,
        history_retention_days_files: int | None = None,
        history_expire_pinned: bool | None = None,
        history_dedupe_mode: str | None = None,
        history_excluded_apps: tuple[str, ...] | None = None,
        history_excluded_types: tuple[str, ...] | None = None,
        history_hotkey_enabled: bool | None = None,
        history_hotkey: str | None = None,
        history_direct_paste: bool | None = None,
    ) -> None:
        if self._is_admin_locked() or self._is_history_locked():
            return
        if history_enabled is not None:
            self.config.history_enabled = history_enabled
            if not history_enabled:
                self.transport.purge_all_history_queues()
        if history_paused is not None:
            self.config.history_paused = history_paused
        if history_sync_enabled is not None:
            self.config.history_sync_enabled = history_sync_enabled
            if not history_sync_enabled:
                self.transport.purge_all_history_queues()
        if history_max_entries is not None and 10 <= history_max_entries <= 100_000:
            self.config.history_max_entries = history_max_entries
        if history_max_storage_bytes is not None and history_max_storage_bytes >= 1_048_576:
            self.config.history_max_storage_bytes = history_max_storage_bytes
        if history_retention_days is not None and history_retention_days >= 0:
            self.config.history_retention_days = history_retention_days
        if history_retention_days_images is not None and history_retention_days_images >= 0:
            self.config.history_retention_days_images = history_retention_days_images
        if history_retention_days_files is not None and history_retention_days_files >= 0:
            self.config.history_retention_days_files = history_retention_days_files
        if history_expire_pinned is not None:
            self.config.history_expire_pinned = history_expire_pinned
        if history_dedupe_mode in ("promote", "skip", "allow"):
            self.config.history_dedupe_mode = history_dedupe_mode
        if history_excluded_apps is not None:
            self.config.history_excluded_apps = tuple(a.strip() for a in history_excluded_apps if a.strip())[:128]
        if history_excluded_types is not None:
            self.config.history_excluded_types = tuple(t.strip() for t in history_excluded_types if t.strip())[:32]
        if history_hotkey_enabled is not None:
            self.config.history_hotkey_enabled = history_hotkey_enabled
        if history_hotkey is not None and history_hotkey.strip():
            self.config.history_hotkey = history_hotkey.strip()[:40]
        if history_direct_paste is not None:
            self.config.history_direct_paste = history_direct_paste
        self._persist_settings()
        self._notify_ui()

    def trace_entries(self) -> list[TraceEntry]:
        return self.trace_buffer.snapshot()

    def snapshot(self) -> AppStatusSnapshot:
        caps = self.clipboard.capabilities()
        psnap = self.power_monitor.snapshot()
        return AppStatusSnapshot(
            device_id=self.identity.device_id,
            short_id=self.identity.short_id,
            cert_fingerprint_sha256=self.identity.cert_fingerprint_sha256,
            device_name=self.config.device_name,
            listen_host=self.config.listen_host,
            listen_port=self.transport.bound_port,
            local_ipv4_addresses=list(self._cached_lan_ips),
            secret_protection_level=self.secret_store.protection_level,
            capabilities=caps,
            local_is_simulated=caps.platform_family == "virtual",
            lamport_clock=self.sync_engine.lamport_clock,
            clipboard_seq=self.clipboard.get_sequence_number(),
            active_challenge=self.pairing_manager.active_challenge(),
            discovered_peers=self.discovery.discovered_peers(),
            paired_peers=self.trust_store.list_peers(),
            active_sessions=self.transport.active_sessions(),
            temporarily_disconnected_peer_ids=self.transport.temporarily_disconnected_peers(),
            peer_states=self.transport.peer_states(),
            inbox=[] if self._is_history_locked() else self.sync_engine.list_inbox(),
            stats=self.sync_engine.stats,
            sync_enabled=self.config.sync_enabled,
            send_enabled=self.config.send_enabled,
            receive_enabled=self.config.receive_enabled,
            auto_apply_remote=self.config.auto_apply_remote,
            respect_os_privacy_formats=self.config.respect_os_privacy_formats,
            sensitive_pattern_filter=self.config.sensitive_pattern_filter,
            redact_clipboard_in_logs=self.config.redact_clipboard_in_logs,
            pause_on_screen_lock=self.config.pause_on_screen_lock,
            hide_to_tray_on_close=self.config.hide_to_tray_on_close,
            start_on_boot=self.config.start_on_boot,
            notifications_enabled=self.config.notifications_enabled,
            screen_locked=psnap.screen_locked and self.config.pause_on_screen_lock,
            system_suspended=psnap.suspended,
            battery_saver=psnap.battery_saver,
            file_transfers=self.file_manager.list_transfers(),
            file_sync_enabled=self.config.file_sync_enabled,
            auto_accept_files=self.config.auto_accept_files,
            max_file_transfer_bytes=self.config.max_file_transfer_bytes,
            staging_usage_bytes=self.file_manager.staging.ready_usage_bytes(),
            files_sent_count=self.file_manager.files_sent_count,
            files_received_count=self.file_manager.files_received_count,
            file_bytes_sent=self.file_manager.bytes_sent_total,
            file_bytes_received=self.file_manager.bytes_received_total,
            file_last_speed_bps=self.file_manager.last_speed_bps,
            blocked_peers=self.trust_store.list_blocked(),
            wire_cache_saves=self.transport.wire_cache_saves,
            blocked_rejections=self.transport.blocked_rejections,
            history_enabled=self.config.history_enabled,
            history_paused=self.config.history_paused,
            history_sync_enabled=self.config.history_sync_enabled,
            history_encrypt_at_rest=self.config.history_encrypt_at_rest,
            history_max_entries=self.config.history_max_entries,
            history_max_storage_bytes=self.config.history_max_storage_bytes,
            history_retention_days=self.config.history_retention_days,
            history_retention_days_images=self.config.history_retention_days_images,
            history_retention_days_files=self.config.history_retention_days_files,
            history_expire_pinned=self.config.history_expire_pinned,
            history_dedupe_mode=self.config.history_dedupe_mode,
            history_excluded_apps=self.config.history_excluded_apps,
            history_excluded_types=self.config.history_excluded_types,
            history_hotkey_enabled=self.config.history_hotkey_enabled,
            history_hotkey=self.config.history_hotkey,
            history_direct_paste=self.config.history_direct_paste,
            history_stats=self.history_manager.stats(),
            history_collections=self.list_history_collections(),
            private_mode_active=self.sync_engine.is_private_mode(),
            private_mode_expires_at_ms=self._private_mode_expires_at_ms,
            private_next_copy_armed=self.sync_engine.is_next_copy_private(),
            privacy_locked=self.is_privacy_locked(),
            lock_enabled=self.config.lock_enabled,
            lock_method=self.config.lock_method,
            lock_protects_history=self.config.lock_protects_history,
            lock_protects_devices_settings=self.config.lock_protects_devices_settings,
            lock_suspends_sync=self.config.lock_suspends_sync,
            passcode_configured=self.local_auth.is_passcode_configured(),
            sensitive_content_action=self.config.sensitive_content_action,
            sync_excluded_apps=self.config.sync_excluded_apps,
            sync_app_allowlist=self.config.sync_app_allowlist,
            file_excluded_apps=self.config.file_excluded_apps,
            file_app_allowlist=self.config.file_app_allowlist,
            strict_attribution_mode=self.config.strict_attribution_mode,
            private_mode_duration_minutes=self.config.private_mode_duration_minutes,
            private_copy_record_history=self.config.private_copy_record_history,
            private_copy_hotkey=self.config.private_copy_hotkey,
            privacy_log_enabled=self.config.privacy_log_enabled,
            privacy_log_retention_days=self.config.privacy_log_retention_days,
            pending_sensitive_approvals=self.sync_engine.list_pending_sensitive(),
            cert_expires_iso=self.identity.not_valid_after_iso,
            cert_days_remaining=self.identity.days_until_expiry(),
        )
