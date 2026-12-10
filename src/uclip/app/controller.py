"""Application controller unifying identity, storage, clipboard, sync, discovery, and transport."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import logging
import threading
from typing import Callable

from uclip.clipboard import (
    AdapterCapabilities,
    ClipboardAdapter,
    VirtualClipboardAdapter,
    create_clipboard_adapter,
)
from uclip.config import AppConfig
from uclip.crypto import DeviceIdentity, PairingChallenge, PairingManager
from uclip.discovery import DiscoveredPeer, MdnsDiscoveryService
from uclip.logging_setup import TraceEntry, TraceRingBuffer, configure_logging
from uclip.network import PeerSessionInfo, PeerTransportManager
from uclip.storage import PairedPeer, SecretStore, TrustedPeerStore, create_secret_store
from uclip.sync import ClipboardEvent, InboxItem, SyncEngine, SyncReceipt, SyncStats


@dataclass(frozen=True, slots=True)
class AppStatusSnapshot:
    device_id: str
    short_id: str
    cert_fingerprint_sha256: str
    device_name: str
    listen_host: str
    listen_port: int
    secret_protection_level: str
    capabilities: AdapterCapabilities
    local_is_simulated: bool
    lamport_clock: int
    clipboard_seq: int
    active_challenge: PairingChallenge | None
    discovered_peers: list[DiscoveredPeer]
    paired_peers: list[PairedPeer]
    active_sessions: list[PeerSessionInfo]
    inbox: list[InboxItem]
    stats: SyncStats
    sync_enabled: bool
    send_enabled: bool
    receive_enabled: bool
    auto_apply_remote: bool
    respect_os_privacy_formats: bool
    sensitive_pattern_filter: bool
    redact_clipboard_in_logs: bool


class ApplicationController:
    """High-level coordinator runnable either in an existing asyncio loop or a dedicated background thread."""

    def __init__(
        self,
        config: AppConfig,
        *,
        clipboard_adapter: ClipboardAdapter | None = None,
        log_level: int = logging.INFO,
    ) -> None:
        self.config = config
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.logger, self.trace_buffer = configure_logging(
            logger_name=f"uclip.{config.device_name}.{id(self)}",
            level=log_level,
        )

        self.secret_store: SecretStore = create_secret_store(config.data_dir / "secrets")
        self.identity: DeviceIdentity = DeviceIdentity.load_or_create(config.data_dir, self.secret_store)
        self.trust_store = TrustedPeerStore(self.secret_store)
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
        self.transport = PeerTransportManager(
            config=config,
            identity=self.identity,
            trust_store=self.trust_store,
            pairing_manager=self.pairing_manager,
            logger=self.logger,
            on_remote_event=self._handle_remote_event,
            on_receipt=self._handle_receipt,
            on_peers_changed=self._notify_ui,
            local_is_simulated=local_is_sim,
            local_platform_family=caps.platform_family,
        )
        self.discovery = MdnsDiscoveryService(
            device_id=self.identity.device_id,
            device_name=config.device_name,
            logger=self.logger,
            is_simulated=local_is_sim,
            platform_family=caps.platform_family,
            on_peers_updated=self._on_discovered_peers_updated,
        )

        self._loop: asyncio.AbstractEventLoop | None = None
        self._bg_thread: threading.Thread | None = None
        self._ui_callbacks: list[Callable[[], None]] = []
        self._started = False

    def add_ui_listener(self, callback: Callable[[], None]) -> None:
        self._ui_callbacks.append(callback)

    def _notify_ui(self) -> None:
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

    async def _handle_remote_event(self, event: ClipboardEvent, peer: PairedPeer) -> SyncReceipt:
        return self.sync_engine.handle_remote_event(
            event,
            peer_allow_receive=peer.allow_receive,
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

    def _on_outgoing_event(self, event: ClipboardEvent) -> None:
        loop = self._loop
        if loop is None:
            return
        if loop.is_running():
            loop.call_soon_threadsafe(self.transport.broadcast_event, event)

    def _on_clipboard_changed(self, seq: int) -> None:
        loop = self._loop
        if loop is None or not loop.is_running():
            return
        loop.call_soon_threadsafe(self.sync_engine.handle_local_change, seq)

    async def start_async(self) -> int:
        if self._started:
            return self.transport.bound_port
        self._loop = asyncio.get_running_loop()
        self.sync_engine.set_callbacks(
            on_outgoing_event=self._on_outgoing_event,
            on_state_change=self._notify_ui,
        )
        port = await self.transport.start()
        self.clipboard.start(self._on_clipboard_changed)
        if self.config.enable_mdns:
            await self.discovery.start(port)
        self._started = True
        self._notify_ui()
        return port

    async def stop_async(self) -> None:
        if not self._started:
            return
        self._started = False
        self.clipboard.stop()
        await self.discovery.stop()
        await self.transport.stop()
        self._notify_ui()

    def start_in_background_thread(self) -> int:
        """Start the asyncio loop in a dedicated daemon thread (ideal for Tkinter GUI)."""
        ready = threading.Event()
        result: dict[str, object] = {}

        def runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                port = loop.run_until_complete(self.start_async())
                result["port"] = port
            except Exception as exc:
                result["error"] = exc
                ready.set()
                return
            ready.set()
            try:
                loop.run_forever()
            finally:
                loop.run_until_complete(self.stop_async())
                loop.close()

        self._bg_thread = threading.Thread(target=runner, name="uclip-asyncio", daemon=True)
        self._bg_thread.start()
        ready.wait(timeout=10.0)
        if "error" in result:
            raise result["error"]  # type: ignore[misc]
        if "port" not in result:
            raise RuntimeError("Timed out starting Universal Clipboard controller")
        return int(result["port"])  # type: ignore[arg-type]

    def stop_background_thread(self) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if self._bg_thread is not None and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=5.0)
        self._bg_thread = None

    def submit_coro(self, coro) -> asyncio.Future:
        if self._loop is None:
            raise RuntimeError("Controller loop is not running")
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def start_pairing(self, custom_pin: str | None = None) -> PairingChallenge:
        ch = self.pairing_manager.start_challenge(custom_pin=custom_pin)
        self.logger.info(
            "Pairing window opened (TTL=%ds); share PIN with peer",
            self.config.pairing_ttl_seconds,
            extra={"stage": "pairing"},
        )
        self._notify_ui()
        return ch

    def cancel_pairing(self) -> None:
        self.pairing_manager.cancel_challenge()
        self._notify_ui()

    def pair_with_sync(self, host: str, port: int, pin: str, timeout: float = 10.0) -> tuple[PairedPeer, str]:
        fut = self.submit_coro(self.transport.pair_with_peer(host, port, pin))
        return fut.result(timeout=timeout)

    def revoke_peer_sync(self, device_id: str, timeout: float = 5.0) -> bool:
        fut = self.submit_coro(self.transport.revoke_peer(device_id))
        return bool(fut.result(timeout=timeout))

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
    ) -> bool:
        ok = self.trust_store.set_permissions(
            device_id,
            allow_send=allow_send,
            allow_receive=allow_receive,
        )
        self._notify_ui()
        return ok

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
    ) -> None:
        if sync_enabled is not None:
            self.config.sync_enabled = sync_enabled
        if send_enabled is not None:
            self.config.send_enabled = send_enabled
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
        self._notify_ui()

    def send_synthetic_text(self, text: str) -> None:
        if isinstance(self.clipboard, VirtualClipboardAdapter):
            self.clipboard.set_local_text(text)
        else:
            if self._loop is not None and self._loop.is_running():
                self._loop.call_soon_threadsafe(self.sync_engine.emit_manual_text, text)

    def apply_inbox_item(self, event_id: str) -> bool:
        return self.sync_engine.apply_inbox_item(event_id)

    def dismiss_inbox_item(self, event_id: str) -> bool:
        return self.sync_engine.dismiss_inbox_item(event_id)

    def trace_entries(self) -> list[TraceEntry]:
        return self.trace_buffer.snapshot()

    def snapshot(self) -> AppStatusSnapshot:
        caps = self.clipboard.capabilities()
        return AppStatusSnapshot(
            device_id=self.identity.device_id,
            short_id=self.identity.short_id,
            cert_fingerprint_sha256=self.identity.cert_fingerprint_sha256,
            device_name=self.config.device_name,
            listen_host=self.config.listen_host,
            listen_port=self.transport.bound_port,
            secret_protection_level=self.secret_store.protection_level,
            capabilities=caps,
            local_is_simulated=caps.platform_family == "virtual",
            lamport_clock=self.sync_engine.lamport_clock,
            clipboard_seq=self.clipboard.get_sequence_number(),
            active_challenge=self.pairing_manager.active_challenge(),
            discovered_peers=self.discovery.discovered_peers(),
            paired_peers=self.trust_store.list_peers(),
            active_sessions=self.transport.active_sessions(),
            inbox=self.sync_engine.list_inbox(),
            stats=self.sync_engine.stats,
            sync_enabled=self.config.sync_enabled,
            send_enabled=self.config.send_enabled,
            receive_enabled=self.config.receive_enabled,
            auto_apply_remote=self.config.auto_apply_remote,
            respect_os_privacy_formats=self.config.respect_os_privacy_formats,
            sensitive_pattern_filter=self.config.sensitive_pattern_filter,
            redact_clipboard_in_logs=self.config.redact_clipboard_in_logs,
        )
