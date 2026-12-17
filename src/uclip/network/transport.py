"""TLS 1.3 peer-to-peer transport, pairing handshake, authenticated sync, and reconnect manager."""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from dataclasses import dataclass, field
import hashlib
import hmac
import inspect
import json
import logging
import secrets
import socket
import ssl
import struct
import sys
import time
from typing import Any, Awaitable, Callable
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from uclip.config import AppConfig
from uclip.crypto.e2ee import CipherError, EncryptedEnvelope, SessionCipher
from uclip.crypto.identity import DeviceIdentity, extract_ed25519_pub_from_cert_der
from uclip.crypto.pairing import PairingError, PairingManager
from uclip.network.capabilities import (
    FILES_PROFILE,
    HTML_PROFILE,
    IMAGE_PROFILE,
    PULL_PROFILE,
    TEXT_ONLY,
    TEXT_PROFILE,
    TEXT_PROFILE_MAX_BYTES,
    convert_event_for_peer,
    fits_text_profile,
)
from uclip.network.framing import (
    BINARY_TYPE_TO_MSG_CODE,
    FrameError,
    read_frame,
    write_binary_frame,
    write_frame,
)

_BIN_META_LEN = struct.Struct(">I")
from uclip.network.state_machine import (
    PeerConnectionState,
    PeerConnectionStateTracker,
    PeerConnectionStatus,
    compute_backoff_delay,
)
from uclip.storage.trust_store import PairedPeer, TrustStoreError, TrustedPeerStore
from uclip.sync.models import TEXT_CONTENT_TYPE, ClipboardEvent, EventOutcome, SyncReceipt


_FORMAT_CATEGORY = {
    "text/plain": "text",
    "text/html": "rich",
    "text/rtf": "rich",
    "image/png": "image",
    "application/x-uclip-files": "files",
}


def _history_allowed(peer: PairedPeer, msg_type: str, payload: dict[str, Any], *, sending: bool) -> bool:
    if msg_type == "hist_delete":
        return True
    item = payload.get("item")
    if not isinstance(item, dict):
        return False
    if sending and peer.is_app_excluded(str(item.get("source_app", ""))):
        return False
    fmt_ids = item.get("format_ids")
    if not isinstance(fmt_ids, list):
        return False
    blobs = payload.get("blobs_b64", {})
    if not isinstance(blobs, dict):
        return False
    categories = {_FORMAT_CATEGORY.get(str(fmt), "text") for fmt in (*fmt_ids, *blobs)}
    content_type = item.get("content_type")
    if content_type in ("file", "files", "folder"):
        categories.discard("files")
        categories.add(str(content_type))
    if payload.get("thumb_b64"):
        categories.add("image")
    return all(peer.allows_category(category) for category in categories)


def _configure_tcp_socket(writer: asyncio.StreamWriter) -> None:
    """Enable TCP_NODELAY and OS-level TCP keepalive probes on connected TLS sockets."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    if sys.platform == "win32":
        for opt_name, val in (("TCP_KEEPIDLE", 5), ("TCP_KEEPINTVL", 2), ("TCP_KEEPCNT", 3)):
            opt = getattr(socket, opt_name, None)
            if opt is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, opt, val)
                except (AttributeError, OSError):
                    pass
        if hasattr(sock, "ioctl") and hasattr(socket, "SIO_KEEPALIVE_VALS"):
            try:
                sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 5000, 2000))
            except (AttributeError, OSError):
                pass


class TransportAuthError(RuntimeError):
    """Raised when TLS certificate identity or trusted-peer verification fails."""


def _sync_auth_signature_payload(
    *,
    role: str,
    self_device_id: str,
    peer_device_id: str,
    self_cert_fp: str,
    peer_cert_fp: str,
    self_x25519_pub: bytes,
    self_nonce: bytes,
) -> bytes:
    return b"|".join(
        [
            b"uclip-v1-sync-auth",
            role.encode("ascii"),
            self_device_id.encode("ascii"),
            peer_device_id.encode("ascii"),
            self_cert_fp.lower().encode("ascii"),
            peer_cert_fp.lower().encode("ascii"),
            self_x25519_pub,
            self_nonce,
        ]
    )


@dataclass(slots=True)
class _PendingChunkAssembly:
    total_chunks: int
    total_wire_bytes: int
    wire_sha256: str
    origin_device_id: str
    lamport_clock: int
    created_at_ms: int
    ttl_seconds: int
    chunks: dict[int, bytes] = field(default_factory=dict)
    bytes_buffered: int = 0


@dataclass(slots=True)
class PeerSessionInfo:
    device_id: str
    device_name: str
    host: str
    port: int | None
    direction: str  # "inbound" | "outbound"
    session_id: str
    connected_monotonic: float = field(default_factory=time.monotonic)
    last_rtt_ms: float | None = None
    queue_depth: int = 0
    is_degraded: bool = False


@dataclass(slots=True)
class _PreparedWireEvent:
    """Shared serialized & optionally zlib-compressed wire representation for 1-to-N fanout."""

    event: ClipboardEvent
    payload_dict: dict[str, Any] | None
    single_frame: bool
    total_wire_bytes: int
    wire_sha256: str
    raw_json: bytes = b""
    raw_chunks: tuple[bytes, ...] = ()
    chunks_b64: tuple[str, ...] = ()

    def get_chunks_b64(self) -> tuple[str, ...]:
        if not self.chunks_b64 and self.raw_chunks:
            self.chunks_b64 = tuple(base64.b64encode(c).decode("ascii") for c in self.raw_chunks)
        return self.chunks_b64


def _prepare_wire_event(item: ClipboardEvent, config: AppConfig, *, need_b64: bool = False) -> _PreparedWireEvent:
    payload_dict = item.to_payload_dict(enable_compression=config.enable_compression)
    raw_json = json.dumps(payload_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    chunk_size = max(1024, config.chunk_size_bytes)
    single_frame_threshold = min(chunk_size, max(65_536, config.max_frame_bytes // 2))
    if len(raw_json) <= single_frame_threshold:
        return _PreparedWireEvent(
            event=item,
            payload_dict=payload_dict,
            single_frame=True,
            total_wire_bytes=len(raw_json),
            wire_sha256="",
            raw_json=raw_json,
        )
    wire_sha = hashlib.sha256(raw_json).hexdigest()
    total_chunks = (len(raw_json) + chunk_size - 1) // chunk_size
    raw_chunks = tuple(raw_json[idx * chunk_size : (idx + 1) * chunk_size] for idx in range(total_chunks))
    chunks_b64 = tuple(base64.b64encode(c).decode("ascii") for c in raw_chunks) if need_b64 else ()
    return _PreparedWireEvent(
        event=item,
        payload_dict=None,
        single_frame=False,
        total_wire_bytes=len(raw_json),
        wire_sha256=wire_sha,
        raw_chunks=raw_chunks,
        chunks_b64=chunks_b64,
    )


class _OutboundDeque(deque):
    """Bounded priority deque that exposes Queue-compatible `put_nowait` and wakes writer."""

    def __init__(self, wakeup: asyncio.Event, *, maxlen: int = 64) -> None:
        super().__init__(maxlen=maxlen)
        self._wakeup = wakeup

    def put_nowait(self, item: Any) -> None:
        self.append(item)
        self._wakeup.set()


class ActivePeerSession:
    """Manages one authenticated duplex TLS 1.3 + E2EE ChaCha20-Poly1305 connection."""

    def __init__(
        self,
        *,
        peer: PairedPeer,
        cipher: SessionCipher,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        direction: str,
        remote_host: str,
        remote_port: int | None,
        config: AppConfig,
        logger: logging.Logger,
        on_remote_event: Callable[[ClipboardEvent, PairedPeer], Awaitable[SyncReceipt]],
        on_receipt: Callable[[SyncReceipt, str, float | None], None],
        on_closed: Callable[["ActivePeerSession"], None],
        on_file_message: Callable[[PairedPeer, str, dict[str, Any]], Awaitable[None]] | None = None,
        on_history_message: Callable[[PairedPeer, str, dict[str, Any]], None] | None = None,
        on_health_changed: Callable[["ActivePeerSession"], None] | None = None,
        peer_features: frozenset[str] = frozenset(),
        privacy_paused: Callable[[], bool] | None = None,
        on_pull_request: Callable[[PairedPeer], tuple[str, ClipboardEvent | None]] | None = None,
    ) -> None:
        self.peer = peer
        self.cipher = cipher
        self.reader = reader
        self.writer = writer
        self.direction = direction
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.config = config
        self.logger = logger
        self.peer_features = peer_features
        self.text_only = TEXT_ONLY in peer_features
        self._supports_binary = not self.text_only and "bin_aead_v1" in peer_features
        self._on_remote_event = on_remote_event
        self._on_receipt = on_receipt
        self._on_closed = on_closed
        self._on_file_message = on_file_message
        self._on_history_message = on_history_message
        self._on_health_changed = on_health_changed
        self._privacy_paused = privacy_paused or (lambda: False)
        self._on_pull_request = on_pull_request
        self._outbound_generation = 0

        self._tx_wakeup = asyncio.Event()
        self._outbound_queue: _OutboundDeque = _OutboundDeque(self._tx_wakeup, maxlen=64)
        self._file_ctrl_queue: deque[tuple[str, str, dict[str, Any]]] = deque(maxlen=512)
        self._file_chunk_queue: asyncio.Queue[tuple[str, str, dict[str, Any]]] = asyncio.Queue(maxsize=8)
        self._closed_event = asyncio.Event()
        self._pending_sent_times: dict[str, float] = {}
        self._pending_chunks: dict[str, _PendingChunkAssembly] = {}
        self.connected_monotonic = time.monotonic()
        self._last_rx_monotonic = self.connected_monotonic
        self._last_ping_sent_monotonic: float | None = None
        self.last_rtt_ms: float | None = None
        self._degraded: bool = False
        self._closed = False
        self._tasks: list[asyncio.Task[None]] = []

    def queue_depth(self) -> int:
        queued = sum(1 for x in self._outbound_queue if x is not None)
        return queued + len(self._file_ctrl_queue) + self._file_chunk_queue.qsize()

    def is_degraded(self) -> bool:
        return self._degraded

    def _evaluate_health(self) -> None:
        high_rtt = self.last_rtt_ms is not None and self.last_rtt_ms > self.config.degraded_rtt_ms
        backlogged = self.queue_depth() >= self.config.degraded_queue_threshold
        now_degraded = high_rtt or backlogged
        if now_degraded != self._degraded:
            self._degraded = now_degraded
            if self._on_health_changed is not None:
                try:
                    self._on_health_changed(self)
                except Exception:
                    pass

    def info(self) -> PeerSessionInfo:
        return PeerSessionInfo(
            device_id=self.peer.device_id,
            device_name=self.peer.device_name,
            host=self.remote_host,
            port=self.remote_port,
            direction=self.direction,
            session_id=self.cipher.session_id,
            last_rtt_ms=self.last_rtt_ms,
            queue_depth=self.queue_depth(),
            is_degraded=self._degraded,
        )

    def start(self) -> None:
        self._tasks = [
            asyncio.create_task(self._read_loop(), name=f"uclip-rx-{self.peer.short_id}"),
            asyncio.create_task(self._write_loop(), name=f"uclip-tx-{self.peer.short_id}"),
        ]

    def enqueue_event(
        self,
        event: ClipboardEvent,
        *,
        prepared: _PreparedWireEvent | None = None,
        source_app: str = "",
    ) -> bool:
        if self._closed or self.peer.suspended or not self.peer.allow_send:
            return False
        self._outbound_queue.append((time.monotonic(), event, prepared, source_app))
        self._evaluate_health()
        self._tx_wakeup.set()
        return True

    def enqueue_file_control(self, msg_type: str, transfer_id: str, payload: dict[str, Any]) -> bool:
        """Queue an encrypted file-transfer control frame cleanly (offers, accepts, acks, cancels)."""
        if self._closed:
            return False
        self._file_ctrl_queue.append((msg_type, transfer_id, payload))
        self._tx_wakeup.set()
        return True

    async def enqueue_file_chunk(self, msg_type: str, transfer_id: str, payload: dict[str, Any]) -> None:
        """Queue one bounded file chunk with backpressure; unblocks immediately if session closes."""
        while not self._closed:
            if not self._file_chunk_queue.full():
                self._file_chunk_queue.put_nowait((msg_type, transfer_id, payload))
                self._tx_wakeup.set()
                return
            put_task = asyncio.create_task(self._file_chunk_queue.put((msg_type, transfer_id, payload)))
            close_task = asyncio.create_task(self._closed_event.wait())
            done, pending = await asyncio.wait(
                {put_task, close_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for p in pending:
                p.cancel()
            if close_task in done or self._closed:
                raise RuntimeError("Peer session closed during file chunk enqueue")
            # put_task succeeded cleanly!
            self._tx_wakeup.set()
            return
        raise RuntimeError("Peer session closed during file chunk enqueue")

    def purge_outbound_queue(self) -> int:
        """Discard any pending unsent clipboard & file-chunk events cleanly."""
        self._outbound_generation += 1
        dropped = 0
        had_sentinel = False
        while self._outbound_queue:
            item = self._outbound_queue.popleft()
            if item is None:
                had_sentinel = True
            else:
                dropped += 1
        if had_sentinel:
            self._outbound_queue.append(None)
        while not self._file_chunk_queue.empty():
            try:
                self._file_chunk_queue.get_nowait()
                dropped += 1
            except asyncio.QueueEmpty:
                break
        self._file_ctrl_queue.clear()
        return dropped

    def purge_history_queue(self) -> int:
        """Discard queued unsent history sync frames."""
        kept: deque[tuple[str, str, dict[str, Any]]] = deque()
        dropped = 0
        while self._file_ctrl_queue:
            entry = self._file_ctrl_queue.popleft()
            if entry[0].startswith("hist_"):
                dropped += 1
            else:
                kept.append(entry)
        self._file_ctrl_queue.extend(kept)
        return dropped

    async def close(self, reason: str = "closed") -> None:
        if self._closed:
            return
        self._closed = True
        self._closed_event.set()
        self._pending_chunks.clear()
        self.purge_outbound_queue()
        self._outbound_queue.append(None)
        self._tx_wakeup.set()
        try:
            cur_task = asyncio.current_task()
        except RuntimeError:
            cur_task = None
        for task in self._tasks:
            if not task.done() and task is not cur_task:
                task.cancel()
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), timeout=1.0)
        except Exception:
            pass
        self.logger.debug(
            "Closed session with %s (%s)",
            self.peer.short_id,
            reason,
            extra={"stage": "transport"},
        )
        self._on_closed(self)

    async def _send_raw(self, payload: dict[str, Any] | bytes) -> None:
        if isinstance(payload, bytes):
            await asyncio.wait_for(
                write_binary_frame(self.writer, payload, max_frame_bytes=self.config.max_frame_bytes),
                timeout=10.0,
            )
            return
        await asyncio.wait_for(
            write_frame(self.writer, payload, max_frame_bytes=self.config.max_frame_bytes),
            timeout=10.0,
        )

    async def _send_clipboard_event(self, item: ClipboardEvent, prepared: _PreparedWireEvent | None = None) -> None:
        if len(self._pending_sent_times) >= 256:
            cutoff = time.perf_counter() - 120.0
            stale_ids = [eid for eid, ts in self._pending_sent_times.items() if ts < cutoff]
            for eid in stale_ids:
                self._pending_sent_times.pop(eid, None)
            while len(self._pending_sent_times) >= 256:
                oldest = next(iter(self._pending_sent_times))
                self._pending_sent_times.pop(oldest, None)
        self._pending_sent_times[item.event_id] = time.perf_counter()
        if self.text_only:
            env = self.cipher.encrypt_json(
                msg_type="clipboard_event",
                event_id=item.event_id,
                origin_device_id=item.origin_device_id,
                lamport_clock=item.lamport_clock,
                origin_seq=item.origin_seq,
                created_at_ms=item.created_at_ms,
                ttl_seconds=item.ttl_seconds,
                payload=item.to_payload_dict(enable_compression=False),
            )
            await self._send_raw({"type": "clipboard_event", "envelope": env.to_dict()})
            return
        generation = self._outbound_generation
        wire = prepared if prepared is not None else _prepare_wire_event(item, self.config)

        if wire.single_frame and wire.payload_dict is not None:
            if self._supports_binary and wire.raw_json:
                raw_body = self.cipher.encrypt_binary(
                    type_code=BINARY_TYPE_TO_MSG_CODE["clipboard_event"],
                    event_id=item.event_id,
                    lamport_clock=item.lamport_clock,
                    origin_seq=item.origin_seq,
                    created_at_ms=item.created_at_ms,
                    ttl_seconds=item.ttl_seconds,
                    raw_plaintext=wire.raw_json,
                )
                await self._send_raw(raw_body)
            else:
                envelope = self.cipher.encrypt_json(
                    msg_type="clipboard_event",
                    event_id=item.event_id,
                    origin_device_id=item.origin_device_id,
                    lamport_clock=item.lamport_clock,
                    origin_seq=item.origin_seq,
                    created_at_ms=item.created_at_ms,
                    ttl_seconds=item.ttl_seconds,
                    payload=wire.payload_dict,
                )
                await self._send_raw({"type": "clipboard_event", "envelope": envelope.to_dict()})
            self.logger.info(
                "Stage 5-6 Transmit: sent encrypted event=%s -> %s",
                item.event_id[:8],
                self.peer.short_id,
                extra={"stage": "transmit"},
            )
        elif self._supports_binary and wire.raw_chunks:
            total_chunks = len(wire.raw_chunks)
            type_code = BINARY_TYPE_TO_MSG_CODE["clipboard_event_chunk"]
            for chunk_idx, chunk_raw in enumerate(wire.raw_chunks):
                if not self._can_continue_clipboard(generation):
                    return
                meta_bytes = json.dumps(
                    {
                        "chunk_index": chunk_idx,
                        "total_chunks": total_chunks,
                        "total_wire_bytes": wire.total_wire_bytes,
                        "wire_sha256": wire.wire_sha256,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                plain = _BIN_META_LEN.pack(len(meta_bytes)) + meta_bytes + chunk_raw
                raw_body = self.cipher.encrypt_binary(
                    type_code=type_code,
                    event_id=item.event_id,
                    lamport_clock=item.lamport_clock,
                    origin_seq=item.origin_seq,
                    created_at_ms=item.created_at_ms,
                    ttl_seconds=item.ttl_seconds,
                    raw_plaintext=plain,
                )
                await self._send_raw(raw_body)
                await asyncio.sleep(0)
            self.logger.info(
                "Stage 5-6 Transmit: sent encrypted chunked event=%s (%d chunks, %dB) -> %s",
                item.event_id[:8],
                total_chunks,
                wire.total_wire_bytes,
                self.peer.short_id,
                extra={"stage": "transmit"},
            )
        else:
            chunks_b64 = wire.get_chunks_b64()
            total_chunks = len(chunks_b64)
            for chunk_idx, chunk_b64 in enumerate(chunks_b64):
                if not self._can_continue_clipboard(generation):
                    return
                chunk_env = self.cipher.encrypt_json(
                    msg_type="clipboard_event_chunk",
                    event_id=item.event_id,
                    origin_device_id=item.origin_device_id,
                    lamport_clock=item.lamport_clock,
                    origin_seq=item.origin_seq,
                    created_at_ms=item.created_at_ms,
                    ttl_seconds=item.ttl_seconds,
                    payload={
                        "event_id": item.event_id,
                        "chunk_index": chunk_idx,
                        "total_chunks": total_chunks,
                        "total_wire_bytes": wire.total_wire_bytes,
                        "wire_sha256": wire.wire_sha256,
                        "chunk_b64": chunk_b64,
                    },
                )
                await self._send_raw({"type": "clipboard_event_chunk", "envelope": chunk_env.to_dict()})
                await asyncio.sleep(0)
            self.logger.info(
                "Stage 5-6 Transmit: sent encrypted chunked event=%s (%d chunks, %dB) -> %s",
                item.event_id[:8],
                total_chunks,
                wire.total_wire_bytes,
                self.peer.short_id,
                extra={"stage": "transmit"},
            )
        self._evaluate_health()

    def _can_continue_clipboard(self, generation: int) -> bool:
        return (
            generation == self._outbound_generation
            and not self._closed and not self.peer.suspended and self.peer.allow_send
            and not self.peer.is_trust_expired() and not self._privacy_paused()
        )

    async def _send_file_frame(self, msg_type: str, transfer_id: str, payload: dict[str, Any]) -> None:
        if self.peer.is_trust_expired():
            return
        if msg_type != "ft_cancel" and (self.peer.suspended or self._privacy_paused()):
            return
        if msg_type.startswith("hist_") and (
            not self.config.sync_enabled
            or not self.config.send_enabled
            or not self.config.history_enabled
            or not self.config.history_sync_enabled
            or not self.peer.allow_send
            or not _history_allowed(self.peer, msg_type, payload, sending=True)
        ):
            return
        if msg_type in ("ft_offer", "ft_chunk", "ft_batch", "ft_complete") and (
            not self.config.sync_enabled
            or not self.config.send_enabled
            or not self.config.file_sync_enabled
            or not self.peer.allow_send
        ):
            return
        if self._supports_binary and msg_type in ("ft_chunk", "ft_batch"):
            raw_blob = payload.get("chunk_bytes")
            if isinstance(raw_blob, (bytes, bytearray)):
                meta = {k: v for k, v in payload.items() if k != "chunk_bytes"}
                meta_bytes = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                plain = _BIN_META_LEN.pack(len(meta_bytes)) + meta_bytes + bytes(raw_blob)
                raw_body = self.cipher.encrypt_binary(
                    type_code=BINARY_TYPE_TO_MSG_CODE[msg_type],
                    event_id=transfer_id,
                    lamport_clock=0,
                    origin_seq=0,
                    created_at_ms=int(time.time() * 1000),
                    ttl_seconds=300,
                    raw_plaintext=plain,
                )
                await self._send_raw(raw_body)
                return
        if "chunk_bytes" in payload and "chunk_b64" not in payload:
            raw_blob = payload["chunk_bytes"]
            payload = {k: v for k, v in payload.items() if k != "chunk_bytes"}
            payload["chunk_b64"] = base64.b64encode(bytes(raw_blob)).decode("ascii")
        env = self.cipher.encrypt_json(
            msg_type=msg_type,
            event_id=transfer_id,
            origin_device_id=self.cipher.local_device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=300,
            payload=payload,
        )
        await self._send_raw({"type": msg_type, "envelope": env.to_dict()})

    async def _write_loop(self) -> None:
        try:
            last_ping_check = time.monotonic()
            while not self._closed:
                # 1. Prioritize regular clipboard text/rich/image events over file chunks cleanly!
                if self._outbound_queue:
                    queued = self._outbound_queue.popleft()
                    if queued is None:
                        break
                    enqueued_mono, item, prepared, source_app = queued
                    queue_age = time.monotonic() - enqueued_mono
                    max_age = self.config.max_outbound_queue_age_seconds
                    from uclip.sync.policy import authorize_peer_outbound

                    auth = authorize_peer_outbound(
                        self.peer,
                        config=self.config,
                        privacy_paused=self._privacy_paused(),
                        source_app=source_app,
                    )
                    if queue_age > max_age or self._closed or not auth.allowed:
                        self.logger.debug(
                            "Dropped stale/ineligible outbound event=%s (age=%.2fs) for %s",
                            item.event_id[:8],
                            queue_age,
                            self.peer.short_id,
                            extra={"stage": "transport"},
                        )
                        continue
                    await self._send_clipboard_event(item, prepared=prepared)
                    last_ping_check = time.monotonic()
                    continue

                # 2. Next drain file-transfer control frames (offers, accepts, acks, cancels).
                if self._file_ctrl_queue:
                    mtype, tid, fpayload = self._file_ctrl_queue.popleft()
                    await self._send_file_frame(mtype, tid, fpayload)
                    last_ping_check = time.monotonic()
                    continue

                # 3. Next send one chunk from the bounded file-chunk queue, yielding afterward so clipboard copies preempt.
                if not self._file_chunk_queue.empty():
                    try:
                        mtype, tid, fpayload = self._file_chunk_queue.get_nowait()
                        await self._send_file_frame(mtype, tid, fpayload)
                        await asyncio.sleep(0)
                        if (time.monotonic() - last_ping_check) >= self.config.heartbeat_interval_seconds:
                            last_ping_check = time.monotonic()
                            if (time.monotonic() - self._last_rx_monotonic) > self.config.heartbeat_timeout_seconds:
                                break
                            self._last_ping_sent_monotonic = time.monotonic()
                            await self._send_raw({"type": "ping", "ts": int(time.time() * 1000)})
                        continue
                    except asyncio.QueueEmpty:
                        pass

                self._tx_wakeup.clear()
                if self._outbound_queue or self._file_ctrl_queue or not self._file_chunk_queue.empty():
                    continue
                try:
                    await asyncio.wait_for(
                        self._tx_wakeup.wait(),
                        timeout=self.config.heartbeat_interval_seconds,
                    )
                except asyncio.TimeoutError:
                    if (time.monotonic() - self._last_rx_monotonic) > self.config.heartbeat_timeout_seconds:
                        self.logger.warning(
                            "Heartbeat timeout with peer %s; closing session",
                            self.peer.short_id,
                            extra={"stage": "transport"},
                        )
                        break
                    last_ping_check = time.monotonic()
                    self._last_ping_sent_monotonic = last_ping_check
                    await self._send_raw({"type": "ping", "ts": int(time.time() * 1000)})
        except (asyncio.CancelledError, EOFError, ConnectionError, OSError, FrameError, asyncio.TimeoutError):
            pass
        finally:
            await self.close("write_loop_exit")

    async def _read_loop(self) -> None:
        try:
            while not self._closed:
                msg = await read_frame(
                    self.reader,
                    max_frame_bytes=self.config.max_frame_bytes,
                    timeout=self.config.heartbeat_timeout_seconds + 5.0,
                )
                self._last_rx_monotonic = time.monotonic()
                mtype = msg.get("type")
                if self.peer.is_trust_expired():
                    break

                if mtype == "ping":
                    await self._send_raw({"type": "pong", "ts": msg.get("ts")})
                    continue

                if mtype == "pong":
                    if self._last_ping_sent_monotonic is not None:
                        self.last_rtt_ms = (time.monotonic() - self._last_ping_sent_monotonic) * 1000.0
                        self._evaluate_health()
                    continue

                if self.text_only and (
                    mtype not in ("clipboard_event", "clipboard_receipt", "clipboard_pull_request")
                    or "_raw_binary" in msg
                ):
                    continue

                if mtype == "clipboard_event":
                    if "_raw_binary" in msg:
                        await self._handle_binary_event(msg["_raw_binary"])
                    else:
                        await self._handle_encrypted_event(msg)
                    continue

                if mtype == "clipboard_event_chunk":
                    if "_raw_binary" in msg:
                        await self._handle_binary_event_chunk(msg["_raw_binary"])
                    else:
                        await self._handle_encrypted_event_chunk(msg)
                    continue

                if mtype == "clipboard_receipt":
                    await self._handle_encrypted_receipt(msg)
                    continue

                if mtype == "clipboard_pull_request":
                    await self._handle_encrypted_pull_request(msg)
                    continue

                if mtype in ("ft_offer", "ft_accept", "ft_chunk", "ft_ack", "ft_complete", "ft_cancel", "ft_batch"):
                    if "_raw_binary" in msg:
                        await self._handle_binary_file_frame(mtype, msg["_raw_binary"])
                    else:
                        await self._handle_encrypted_file_frame(mtype, msg)
                    continue

                if mtype in ("hist_item", "hist_meta", "hist_delete"):
                    await self._handle_encrypted_history_frame(mtype, msg)
                    continue

                self.logger.warning(
                    "Ignored unknown sync message type %r from %s",
                    mtype,
                    self.peer.short_id,
                    extra={"stage": "transport"},
                )
        except (asyncio.CancelledError, EOFError, ConnectionError, OSError, FrameError, asyncio.TimeoutError):
            pass
        finally:
            await self.close("read_loop_exit")

    async def _handle_encrypted_event(self, msg: dict[str, Any]) -> None:
        raw_env = msg.get("envelope")
        if not isinstance(raw_env, dict):
            self.logger.warning(
                "Malformed clipboard_event missing envelope from %s",
                self.peer.short_id,
                extra={"stage": "security"},
            )
            return
        try:
            env = EncryptedEnvelope.from_dict(raw_env)
            if env.msg_type != "clipboard_event":
                raise CipherError("Unexpected envelope msg_type")
            if env.origin_device_id != self.peer.device_id:
                raise CipherError("Envelope origin_device_id spoofing mismatch")
            payload = self.cipher.decrypt_json(env)
            payload_limit = self.config.max_clipboard_payload_bytes
            if self.text_only:
                if (
                    payload.get("content_type") != TEXT_CONTENT_TYPE or "formats" in payload
                    or not isinstance(payload.get("text"), str) or "\0" in payload["text"]
                    or type(payload.get("byte_length")) is not int
                    or any(
                        type(payload.get(field)) is not int or payload[field] != getattr(env, field)
                        for field in ("origin_seq", "lamport_clock", "created_at_ms", "ttl_seconds")
                    )
                ):
                    raise CipherError("Invalid text profile event")
                payload_limit = min(payload_limit, TEXT_PROFILE_MAX_BYTES)
            event = ClipboardEvent.from_payload_dict(
                payload,
                max_payload_bytes=payload_limit,
            )
            await self._deliver_verified_event(env, event)
        except (CipherError, KeyError, TypeError, ValueError) as exc:
            self.logger.warning(
                "Stage 9 Security: rejected tampered/invalid event from %s (%s)",
                self.peer.short_id,
                "invalid text profile event" if self.text_only else exc,
                extra={"stage": "security"},
            )
            return

    async def _deliver_verified_event(self, env: EncryptedEnvelope, event: ClipboardEvent) -> None:
        await self._deliver_verified_metadata(
            event_id=env.event_id,
            origin_device_id=env.origin_device_id,
            lamport_clock=env.lamport_clock,
            created_at_ms=env.created_at_ms,
            ttl_seconds=env.ttl_seconds,
            event=event,
        )

    async def _deliver_verified_metadata(
        self,
        *,
        event_id: str,
        origin_device_id: str,
        lamport_clock: int,
        created_at_ms: int,
        ttl_seconds: int,
        event: ClipboardEvent,
    ) -> None:
        if (
            event.event_id != event_id
            or event.origin_device_id != origin_device_id
            or event.lamport_clock != lamport_clock
            or event.created_at_ms != created_at_ms
            or event.ttl_seconds != ttl_seconds
        ):
            raise CipherError("Inner ClipboardEvent metadata disagrees with authenticated AAD")

        if self.peer.suspended:
            receipt = SyncReceipt(
                event_id=event.event_id,
                responder_device_id=self.cipher.local_device_id,
                outcome=EventOutcome.REJECTED_POLICY,
                applied_to_os=False,
                responder_lamport_clock=event.lamport_clock,
                reason="peer_suspended",
            )
        else:
            receipt = await self._on_remote_event(event, self.peer)
        receipt_env = self.cipher.encrypt_json(
            msg_type="clipboard_receipt",
            event_id=receipt.event_id,
            origin_device_id=self.cipher.local_device_id,
            lamport_clock=receipt.responder_lamport_clock,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=60,
            payload=receipt.to_payload_dict(),
        )
        await self._send_raw({"type": "clipboard_receipt", "envelope": receipt_env.to_dict()})

    async def _handle_binary_event(self, raw_frame: bytes) -> None:
        try:
            plain, meta = self.cipher.decrypt_binary(
                raw_frame,
                expected_type_code=BINARY_TYPE_TO_MSG_CODE["clipboard_event"],
            )
            payload = json.loads(plain.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Binary clipboard_event payload must decode to JSON object")
            event = ClipboardEvent.from_payload_dict(
                payload,
                max_payload_bytes=self.config.max_clipboard_payload_bytes,
            )
            await self._deliver_verified_metadata(
                event_id=meta["event_id"],
                origin_device_id=self.peer.device_id,
                lamport_clock=meta["lamport_clock"],
                created_at_ms=meta["created_at_ms"],
                ttl_seconds=meta["ttl_seconds"],
                event=event,
            )
        except (CipherError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.logger.warning(
                "Stage 9 Security: rejected tampered/invalid binary event from %s (%s)",
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return

    async def _handle_binary_event_chunk(self, raw_frame: bytes) -> None:
        max_wire_bytes = self.config.max_clipboard_payload_bytes * 2 + 65_536
        try:
            plain, meta = self.cipher.decrypt_binary(
                raw_frame,
                expected_type_code=BINARY_TYPE_TO_MSG_CODE["clipboard_event_chunk"],
            )
            if len(plain) < 4:
                raise ValueError("Truncated binary clipboard_event_chunk")
            (meta_len,) = _BIN_META_LEN.unpack_from(plain, 0)
            if meta_len == 0 or meta_len > 65_536 or 4 + meta_len > len(plain):
                raise ValueError("Invalid binary chunk metadata length")
            hdr = json.loads(plain[4 : 4 + meta_len].decode("utf-8"))
            if not isinstance(hdr, dict):
                raise ValueError("Binary chunk metadata must be JSON object")
            chunk_bytes = plain[4 + meta_len :]
            await self._accumulate_event_chunk(
                event_id=meta["event_id"],
                origin_device_id=self.peer.device_id,
                lamport_clock=meta["lamport_clock"],
                created_at_ms=meta["created_at_ms"],
                ttl_seconds=meta["ttl_seconds"],
                chunk_idx=hdr.get("chunk_index"),
                total_chunks=hdr.get("total_chunks"),
                total_wire_bytes=hdr.get("total_wire_bytes"),
                wire_sha256=str(hdr.get("wire_sha256", "")),
                chunk_bytes=chunk_bytes,
                max_wire_bytes=max_wire_bytes,
            )
        except (CipherError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.logger.warning(
                "Stage 9 Security: rejected invalid binary chunked event from %s (%s)",
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return

    async def _accumulate_event_chunk(
        self,
        *,
        event_id: str,
        origin_device_id: str,
        lamport_clock: int,
        created_at_ms: int,
        ttl_seconds: int,
        chunk_idx: Any,
        total_chunks: Any,
        total_wire_bytes: Any,
        wire_sha256: str,
        chunk_bytes: bytes,
        max_wire_bytes: int,
    ) -> None:
        if (
            not isinstance(chunk_idx, int)
            or not isinstance(total_chunks, int)
            or not isinstance(total_wire_bytes, int)
        ):
            raise ValueError("Invalid chunk header types")
        if total_chunks < 2 or total_chunks > 512 or chunk_idx < 0 or chunk_idx >= total_chunks:
            raise ValueError(f"Chunk index {chunk_idx}/{total_chunks} out of bounds")
        if total_wire_bytes <= 0 or total_wire_bytes > max_wire_bytes:
            raise ValueError(f"Chunk total_wire_bytes {total_wire_bytes} exceeds cap")

        total_buffered = sum(a.bytes_buffered for a in self._pending_chunks.values())
        if total_buffered + len(chunk_bytes) > self.config.max_pending_reassembly_bytes:
            self._pending_chunks.clear()
            raise ValueError("Pending chunk reassembly budget exceeded; cleared buffers")

        asm = self._pending_chunks.get(event_id)
        if asm is None:
            if len(self._pending_chunks) >= 8:
                oldest_id = next(iter(self._pending_chunks))
                self._pending_chunks.pop(oldest_id, None)
            asm = _PendingChunkAssembly(
                total_chunks=total_chunks,
                total_wire_bytes=total_wire_bytes,
                wire_sha256=wire_sha256,
                origin_device_id=origin_device_id,
                lamport_clock=lamport_clock,
                created_at_ms=created_at_ms,
                ttl_seconds=ttl_seconds,
            )
            self._pending_chunks[event_id] = asm
        else:
            if (
                asm.total_chunks != total_chunks
                or asm.total_wire_bytes != total_wire_bytes
                or asm.wire_sha256 != wire_sha256
                or chunk_idx in asm.chunks
            ):
                self._pending_chunks.pop(event_id, None)
                raise ValueError("Inconsistent or duplicate chunk metadata")

        if asm.bytes_buffered + len(chunk_bytes) > asm.total_wire_bytes:
            self._pending_chunks.pop(event_id, None)
            raise ValueError("Accumulated chunk bytes exceed declared total_wire_bytes")

        asm.chunks[chunk_idx] = chunk_bytes
        asm.bytes_buffered += len(chunk_bytes)

        if len(asm.chunks) < asm.total_chunks:
            return

        self._pending_chunks.pop(event_id, None)
        full_wire = b"".join(asm.chunks[i] for i in range(asm.total_chunks))
        if len(full_wire) != asm.total_wire_bytes:
            raise ValueError("Reassembled wire length mismatch")
        if hashlib.sha256(full_wire).hexdigest() != asm.wire_sha256:
            raise ValueError("Reassembled wire SHA-256 mismatch")

        full_payload = json.loads(full_wire.decode("utf-8"))
        if not isinstance(full_payload, dict):
            raise ValueError("Reassembled chunk payload must be JSON object")
        event = ClipboardEvent.from_payload_dict(
            full_payload,
            max_payload_bytes=self.config.max_clipboard_payload_bytes,
        )
        await self._deliver_verified_metadata(
            event_id=event_id,
            origin_device_id=origin_device_id,
            lamport_clock=lamport_clock,
            created_at_ms=created_at_ms,
            ttl_seconds=ttl_seconds,
            event=event,
        )

    async def _handle_encrypted_event_chunk(self, msg: dict[str, Any]) -> None:
        raw_env = msg.get("envelope")
        if not isinstance(raw_env, dict):
            return
        max_wire_bytes = self.config.max_clipboard_payload_bytes * 2 + 65_536
        try:
            env = EncryptedEnvelope.from_dict(raw_env)
            if env.msg_type != "clipboard_event_chunk":
                raise CipherError("Unexpected chunk envelope msg_type")
            if env.origin_device_id != self.peer.device_id:
                raise CipherError("Envelope origin_device_id spoofing mismatch")
            payload = self.cipher.decrypt_json(env)

            event_id = str(payload.get("event_id", ""))
            chunk_b64 = payload.get("chunk_b64")
            if event_id != env.event_id:
                raise CipherError("Chunk event_id mismatch with AAD")
            if not isinstance(chunk_b64, str):
                raise ValueError("Invalid chunk header types")
            chunk_bytes = base64.b64decode(chunk_b64.encode("ascii"), validate=True)
            await self._accumulate_event_chunk(
                event_id=event_id,
                origin_device_id=env.origin_device_id,
                lamport_clock=env.lamport_clock,
                created_at_ms=env.created_at_ms,
                ttl_seconds=env.ttl_seconds,
                chunk_idx=payload.get("chunk_index"),
                total_chunks=payload.get("total_chunks"),
                total_wire_bytes=payload.get("total_wire_bytes"),
                wire_sha256=str(payload.get("wire_sha256", "")),
                chunk_bytes=chunk_bytes,
                max_wire_bytes=max_wire_bytes,
            )
        except (CipherError, ValueError) as exc:
            self.logger.warning(
                "Stage 9 Security: rejected invalid chunked event from %s (%s)",
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return

    async def _handle_encrypted_receipt(self, msg: dict[str, Any]) -> None:
        raw_env = msg.get("envelope")
        if not isinstance(raw_env, dict):
            return
        try:
            env = EncryptedEnvelope.from_dict(raw_env)
            if env.msg_type != "clipboard_receipt":
                return
            payload = self.cipher.decrypt_json(env)
            receipt = SyncReceipt.from_payload_dict(payload)
        except (CipherError, ValueError) as exc:
            self.logger.warning(
                "Security: rejected invalid receipt from %s (%s)",
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return

        t_sent = self._pending_sent_times.pop(receipt.event_id, None)
        rtt_ms = (time.perf_counter() - t_sent) * 1000.0 if t_sent is not None else None
        self._on_receipt(receipt, self.peer.device_id, rtt_ms)

    async def _handle_encrypted_pull_request(self, msg: dict[str, Any]) -> None:
        raw_env = msg.get("envelope")
        if not isinstance(raw_env, dict):
            return
        try:
            env = EncryptedEnvelope.from_dict(raw_env)
            if env.msg_type != "clipboard_pull_request":
                return
            payload = self.cipher.decrypt_json(env)
            request_id = payload.get("request_id")
            requester = payload.get("requester_device_id")
            if (
                not isinstance(request_id, str)
                or request_id != env.event_id
                or len(request_id) != 32
                or requester != self.peer.device_id
            ):
                raise ValueError("Invalid clipboard_pull_request metadata")
        except (CipherError, ValueError) as exc:
            self.logger.warning(
                "Security: rejected invalid clipboard_pull_request from %s (%s)",
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return

        if PULL_PROFILE not in self.peer_features:
            status, event = "rejected_policy", None
        elif self.peer.is_trust_expired() or not (self.peer.allow_send and self.peer.allow_text) or self._privacy_paused():
            status, event = "rejected_policy", None
        elif self._on_pull_request is None:
            status, event = "empty", None
        else:
            status, event = self._on_pull_request(self.peer)

        if status not in ("available", "empty", "expired", "rejected_policy"):
            status, event = "empty", None

        resp_clock = event.lamport_clock if event is not None else env.lamport_clock
        resp_env = self.cipher.encrypt_json(
            msg_type="clipboard_pull_response",
            event_id=request_id,
            origin_device_id=self.cipher.local_device_id,
            lamport_clock=resp_clock,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={
                "request_id": request_id,
                "responder_device_id": self.cipher.local_device_id,
                "status": status,
                "lamport_clock": resp_clock,
                "event_id": event.event_id if (status == "available" and event is not None) else "",
            },
        )
        await self._send_raw({"type": "clipboard_pull_response", "envelope": resp_env.to_dict()})
        if (
            status == "available"
            and event is not None
            and not self._closed
            and self.config.sync_enabled
            and self.config.send_enabled
            and not self._privacy_paused()
            and not self.peer.suspended
            and not self.peer.is_trust_expired()
            and self.peer.allow_send
            and self.peer.allow_text
        ):
            await self._send_clipboard_event(event)

    async def _handle_encrypted_file_frame(self, msg_type: str, msg: dict[str, Any]) -> None:
        if self._on_file_message is None:
            return
        raw_env = msg.get("envelope")
        if not isinstance(raw_env, dict):
            return
        try:
            env = EncryptedEnvelope.from_dict(raw_env)
            if env.msg_type != msg_type:
                raise CipherError("Envelope file msg_type mismatch")
            if env.origin_device_id != self.peer.device_id:
                raise CipherError("File frame origin_device_id spoofing mismatch")
            payload = self.cipher.decrypt_json(env)
        except (CipherError, ValueError) as exc:
            self.logger.warning(
                "Security: rejected tampered file frame %s from %s (%s)",
                msg_type,
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return
        if self.peer.suspended and msg_type in ("ft_offer", "ft_chunk", "ft_batch"):
            return
        await self._on_file_message(self.peer, msg_type, payload)

    async def _handle_binary_file_frame(self, msg_type: str, raw_frame: bytes) -> None:
        if self._on_file_message is None:
            return
        type_code = BINARY_TYPE_TO_MSG_CODE.get(msg_type)
        if type_code is None:
            return
        try:
            plain, _meta = self.cipher.decrypt_binary(raw_frame, expected_type_code=type_code)
            if len(plain) < 4:
                raise ValueError("Truncated binary file frame")
            (meta_len,) = _BIN_META_LEN.unpack_from(plain, 0)
            if meta_len == 0 or meta_len > 65_536 or 4 + meta_len > len(plain):
                raise ValueError("Invalid binary file metadata length")
            payload = json.loads(plain[4 : 4 + meta_len].decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Binary file metadata must be JSON object")
            payload["chunk_bytes"] = plain[4 + meta_len :]
        except (CipherError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.logger.warning(
                "Security: rejected tampered binary file frame %s from %s (%s)",
                msg_type,
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return
        if self.peer.suspended and msg_type in ("ft_offer", "ft_chunk", "ft_batch"):
            return
        await self._on_file_message(self.peer, msg_type, payload)

    async def _handle_encrypted_history_frame(self, msg_type: str, msg: dict[str, Any]) -> None:
        if self._on_history_message is None:
            return
        if (
            self.peer.suspended or not self.peer.allow_receive or self.peer.require_approval_for_incoming
            or self._privacy_paused() or self.peer.is_trust_expired()
        ):
            return
        if not self.config.history_enabled or not self.config.history_sync_enabled:
            return
        if self.peer.suspended or not self.peer.allow_receive:
            return
        raw_env = msg.get("envelope")
        if not isinstance(raw_env, dict):
            return
        try:
            env = EncryptedEnvelope.from_dict(raw_env)
            if env.msg_type != msg_type:
                raise CipherError("Envelope history msg_type mismatch")
            if env.origin_device_id != self.peer.device_id:
                raise CipherError("History frame origin_device_id spoofing mismatch")
            payload = self.cipher.decrypt_json(env)
        except (CipherError, ValueError) as exc:
            self.logger.warning(
                "Security: rejected tampered history frame %s from %s (%s)",
                msg_type,
                self.peer.short_id,
                exc,
                extra={"stage": "security"},
            )
            return
        if _history_allowed(self.peer, msg_type, payload, sending=False):
            self._on_history_message(self.peer, msg_type, payload)


class PeerTransportManager:
    """TLS 1.3 TCP server, outbound connector, pairing client/server, and reconnect supervisor."""

    def __init__(
        self,
        *,
        config: AppConfig,
        identity: DeviceIdentity,
        trust_store: TrustedPeerStore,
        pairing_manager: PairingManager,
        logger: logging.Logger,
        on_remote_event: Callable[[ClipboardEvent, PairedPeer], Awaitable[SyncReceipt]],
        on_receipt: Callable[[SyncReceipt, str, float | None], None],
        on_peers_changed: Callable[[], None] | None = None,
        on_peer_revoked: Callable[[str], None] | None = None,
        get_lamport_clock: Callable[[], int] | None = None,
        on_peer_sync_ready: Callable[[str, int], None] | None = None,
        on_file_message: Callable[[PairedPeer, str, dict[str, Any]], Awaitable[None]] | None = None,
        on_history_message: Callable[[PairedPeer, str, dict[str, Any]], None] | None = None,
        on_peer_session_closed: Callable[[str], None] | None = None,
        local_is_simulated: bool = False,
        local_platform_family: str = "unknown",
        privacy_paused: Callable[[], bool] | None = None,
        pairing_allowed: Callable[[], bool] | None = None,
        on_pull_request: Callable[[PairedPeer], tuple[str, ClipboardEvent | None]] | None = None,
        local_features: tuple[str, ...] | None = None,
    ) -> None:
        self._config = config
        self._identity = identity
        self._trust_store = trust_store
        self._pairing = pairing_manager
        self._logger = logger
        self._on_remote_event = on_remote_event
        self._on_receipt = on_receipt
        self._on_peers_changed = on_peers_changed
        self._on_peer_revoked = on_peer_revoked
        self._get_lamport_clock = get_lamport_clock
        self._on_peer_sync_ready = on_peer_sync_ready
        self._on_file_message = on_file_message
        self._on_history_message = on_history_message
        self._on_peer_session_closed = on_peer_session_closed
        self._local_is_simulated = local_is_simulated
        self._local_platform_family = local_platform_family
        self._local_features: tuple[str, ...] = local_features or (
            "bin_aead_v1",
            "ft_batch_v1",
            TEXT_PROFILE,
            PULL_PROFILE,
            HTML_PROFILE,
            IMAGE_PROFILE,
            FILES_PROFILE,
        )
        self._privacy_paused = privacy_paused or (lambda: False)
        self._pairing_allowed = pairing_allowed or (lambda: True)
        self._on_pull_request = on_pull_request

        self._server_ssl: ssl.SSLContext = identity.create_tls_context(is_server=True)
        self._client_ssl: ssl.SSLContext = identity.create_tls_context(is_server=False)
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = config.listen_port

        self._sessions: dict[str, ActivePeerSession] = {}
        self._reconnect_tasks: dict[str, asyncio.Task[None]] = {}
        self._paused_peers: set[str] = set()
        self._state_tracker = PeerConnectionStateTracker()
        self._pairing_lock = asyncio.Lock()
        self._active_inbound_count = 0
        self._auth_failures_by_ip: dict[str, deque[float]] = {}
        self._blocked_ips_until: dict[str, float] = {}
        self._suspended = False
        self._battery_saver = False
        self._sync_paused = not config.sync_enabled
        self._running = False
        self.wire_cache_saves: int = 0
        self.blocked_rejections: int = 0

    def peer_states(self) -> dict[str, PeerConnectionStatus]:
        return self._state_tracker.snapshot_all()

    def is_peer_paused(self, device_id: str) -> bool:
        return device_id in self._paused_peers

    def set_battery_saver(self, active: bool) -> None:
        self._battery_saver = bool(active)

    def set_sync_paused(self, paused: bool) -> None:
        self._sync_paused = bool(paused)
        if self._sync_paused:
            self.purge_all_outbound_queues()
        for peer in self._trust_store.list_peers():
            if peer.device_id in self._paused_peers:
                continue
            if self._sync_paused:
                self._state_tracker.transition(peer.device_id, PeerConnectionState.SYNC_PAUSED)
            elif peer.device_id in self._sessions:
                self._state_tracker.transition(peer.device_id, PeerConnectionState.CONNECTED)
            else:
                self._state_tracker.transition(peer.device_id, PeerConnectionState.DISCONNECTED)
        self._notify_peers_changed()

    def purge_all_outbound_queues(self) -> int:
        """Clear all unsent outbound events across currently open sessions."""
        total = 0
        for session in list(self._sessions.values()):
            total += session.purge_outbound_queue()
        return total

    def eligible_connected_peer_count(self) -> int:
        """Return count of active authenticated sessions allowed to receive local copies right now."""
        if not self._running or self._sync_paused or self._suspended:
            return 0
        count = 0
        now_ms = int(time.time() * 1000)
        for device_id, session in list(self._sessions.items()):
            if session._closed or device_id in self._paused_peers:
                continue
            peer = self._trust_store.get(device_id)
            if peer is not None and peer.allow_send and not peer.suspended and not peer.is_trust_expired(now_ms):
                count += 1
        return count

    def eligible_file_peers(self, source_app: str = "") -> list[tuple[str, str, bool]]:
        """Return `[(device_id, device_name, allow_send), ...]` for active authenticated sessions."""
        if not self._running or self._sync_paused or self._suspended:
            return []
        out: list[tuple[str, str, bool]] = []
        now_ms = int(time.time() * 1000)
        for device_id, session in list(self._sessions.items()):
            if session._closed or session.text_only or FILES_PROFILE not in session.peer_features or device_id in self._paused_peers:
                continue
            peer = self._trust_store.get(device_id)
            if peer is not None and not peer.suspended and not peer.is_trust_expired(now_ms):
                out.append((
                    device_id, peer.device_name,
                    peer.allow_send and (peer.allow_files or peer.allow_folders) and not peer.is_app_excluded(source_app),
                ))
        return out

    async def enforce_trust_expirations(self) -> list[str]:
        """Close active sessions for any peer whose temporary trust TTL has elapsed."""
        removed = []
        for device_id in self._trust_store.expired_device_ids():
            peer = self._trust_store.get(device_id)
            if peer is not None and peer.is_trust_expired() and await self.revoke_peer(device_id):
                removed.append(device_id)
        return removed

    def send_file_control(
        self,
        peer_device_id: str,
        msg_type: str,
        transfer_id: str,
        payload: dict[str, Any],
    ) -> bool:
        session = self._sessions.get(peer_device_id)
        if session is None or session._closed or session.text_only or FILES_PROFILE not in session.peer_features or peer_device_id in self._paused_peers:
            return False
        peer = self._trust_store.get(peer_device_id)
        if peer is None or peer.is_trust_expired():
            return False
        if msg_type != "ft_cancel" and (
            self._privacy_paused()
            or peer.suspended
            or not self._config.sync_enabled
        ):
            return False
        if msg_type in ("ft_offer", "ft_chunk", "ft_batch", "ft_complete") and not self._config.send_enabled:
            return False
        if msg_type == "ft_offer":
            manifest = payload.get("manifest")
            if not isinstance(manifest, dict) or not peer.allow_send:
                return False
            if not (peer.allow_folders if manifest.get("dir_count") else peer.allow_files):
                return False
        return session.enqueue_file_control(msg_type, transfer_id, payload)

    async def send_file_chunk(
        self,
        peer_device_id: str,
        msg_type: str,
        transfer_id: str,
        payload: dict[str, Any],
    ) -> None:
        session = self._sessions.get(peer_device_id)
        if session is None or session._closed or session.text_only or FILES_PROFILE not in session.peer_features or peer_device_id in self._paused_peers:
            raise RuntimeError("Peer disconnected during file transfer")
        peer = self._trust_store.get(peer_device_id)
        if peer is None or peer.is_trust_expired() or peer.suspended or not peer.allow_send or self._privacy_paused():
            raise RuntimeError("File sharing permission changed during transfer")
        await session.enqueue_file_chunk(msg_type, transfer_id, payload)

    def session_supports_feature(self, peer_device_id: str, feature: str) -> bool:
        session = self._sessions.get(peer_device_id)
        return session is not None and not session._closed and feature in session.peer_features

    def temporarily_disconnected_peers(self) -> frozenset[str]:
        return frozenset(self._paused_peers)

    def _is_ip_blocked(self, host: str) -> bool:
        now = time.monotonic()
        until = self._blocked_ips_until.get(host)
        if until is None:
            return False
        if now >= until:
            self._blocked_ips_until.pop(host, None)
            self._auth_failures_by_ip.pop(host, None)
            return False
        return True

    def _record_ip_failure(self, host: str) -> bool:
        if host == "unknown":
            return False
        now = time.monotonic()
        window = self._config.auth_failure_window_seconds
        dq = self._auth_failures_by_ip.setdefault(host, deque(maxlen=64))
        dq.append(now)
        while dq and (now - dq[0]) > window:
            dq.popleft()
        if len(dq) >= self._config.auth_failure_limit_per_ip:
            self._blocked_ips_until[host] = now + self._config.auth_block_duration_seconds
            self._logger.warning(
                "Rate-limited host %s for %.0fs after %d failed/malformed attempts",
                host,
                self._config.auth_block_duration_seconds,
                len(dq),
                extra={"stage": "security"},
            )
            return True
        return False

    def _clear_ip_failures(self, host: str) -> None:
        self._auth_failures_by_ip.pop(host, None)
        self._blocked_ips_until.pop(host, None)

    def active_sessions(self) -> list[PeerSessionInfo]:
        return [s.info() for s in self._sessions.values()]

    def is_connected(self, device_id: str) -> bool:
        return device_id in self._sessions

    def _notify_peers_changed(self) -> None:
        if self._on_peers_changed is not None:
            try:
                self._on_peers_changed()
            except Exception:
                pass

    async def start(self) -> int:
        if self._running:
            return self.bound_port
        self._running = True
        try:
            self._server = await asyncio.start_server(
                self._handle_incoming_connection,
                host=self._config.listen_host,
                port=self._config.listen_port,
                ssl=self._server_ssl,
            )
        except OSError as exc:
            if self._config.listen_port == 0:
                raise
            self._logger.warning(
                "Preferred listen port %d unavailable (%s); falling back to OS-assigned port",
                self._config.listen_port,
                exc,
                extra={"stage": "transport"},
            )
            self._server = await asyncio.start_server(
                self._handle_incoming_connection,
                host=self._config.listen_host,
                port=0,
                ssl=self._server_ssl,
            )
        sockets = self._server.sockets
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])
        self._logger.info(
            "TLS 1.3 transport listening on %s:%d (device_id=%s)",
            self._config.listen_host,
            self.bound_port,
            self._identity.short_id,
            extra={"stage": "transport"},
        )
        # Initialize state tracker & kick off reconnect supervisors for paired peers.
        for peer in self._trust_store.list_peers():
            init_state = PeerConnectionState.SYNC_PAUSED if self._sync_paused else PeerConnectionState.DISCOVERING
            self._state_tracker.ensure_peer(peer.device_id, init_state)
            if peer.last_host and peer.last_port and not self._suspended:
                self.ensure_peer_connection(peer.device_id, peer.last_host, peer.last_port)
        if (
            self._config.remote_enabled
            and self._config.remote_allow_relay
            and self._config.remote_relay_host
            and self._config.remote_relay_port > 0
        ):
            self._start_relay_listener()
        return self.bound_port

    def _start_relay_listener(self) -> None:
        from uclip.network.relay import RelayClient

        if getattr(self, "_relay_task", None) is not None:
            return
        self._relay_stop = asyncio.Event()
        self._relay_bridge_tasks: set[asyncio.Task[None]] = getattr(self, "_relay_bridge_tasks", set())

        async def _on_incoming(app_sock: socket.socket, bridge_task: asyncio.Task[None]) -> None:
            self._relay_bridge_tasks.add(bridge_task)
            bridge_task.add_done_callback(lambda t: self._relay_bridge_tasks.discard(t))
            loop = asyncio.get_running_loop()
            reader = asyncio.StreamReader()
            protocol = asyncio.StreamReaderProtocol(reader, self._handle_incoming_connection, loop)
            try:
                await asyncio.wait_for(
                    loop.connect_accepted_socket(lambda: protocol, app_sock, ssl=self._server_ssl),
                    timeout=self._config.connect_timeout_seconds + 2.0,
                )
            except Exception:
                try:
                    app_sock.close()
                except Exception:
                    pass
                bridge_task.cancel()

        from uclip.network.relay import RelayClient, create_relay_client_ssl_context

        relay_ssl = (
            create_relay_client_ssl_context()
            if self._config.remote_relay_host not in ("127.0.0.1", "::1", "localhost")
            else None
        )
        self._relay_task = asyncio.create_task(
            RelayClient.listen_loop(
                self._identity,
                self._config.remote_relay_host,
                self._config.remote_relay_port,
                _on_incoming,
                auth_token=self._config.remote_relay_token,
                stop_event=self._relay_stop,
                ssl_context=relay_ssl,
            )
        )

    async def stop(self) -> None:
        self._running = False
        self._state_tracker.mark_shutting_down()
        for task in list(self._reconnect_tasks.values()):
            task.cancel()
        self._reconnect_tasks.clear()

        for session in list(self._sessions.values()):
            await session.close("transport_stop")
        self._sessions.clear()

        if getattr(self, "_relay_stop", None) is not None:
            self._relay_stop.set()
        relay_task = getattr(self, "_relay_task", None)
        if relay_task is not None:
            relay_task.cancel()
            await asyncio.gather(relay_task, return_exceptions=True)
            self._relay_task = None
        bridge_tasks = list(getattr(self, "_relay_bridge_tasks", ()))
        for bt in bridge_tasks:
            bt.cancel()
        if bridge_tasks:
            await asyncio.gather(*bridge_tasks, return_exceptions=True)

        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except Exception:
                pass
            self._server = None

    def replace_identity(self, identity: DeviceIdentity) -> None:
        if self._running or self._server is not None:
            raise RuntimeError("Stop peer transport before replacing its identity")
        server_ssl = identity.create_tls_context(is_server=True)
        client_ssl = identity.create_tls_context(is_server=False)
        self._identity = identity
        self._server_ssl = server_ssl
        self._client_ssl = client_ssl
        self._state_tracker = PeerConnectionStateTracker()
        self._paused_peers.clear()

    def broadcast_event(self, event: ClipboardEvent, *, source_app: str = "") -> int:
        """Send `event` to all eligible connected peers, sharing wire serialization across all recipients."""
        if (
            not self._running
            or self._sync_paused
            or not self._config.sync_enabled
            or not self._config.send_enabled
            or self._suspended
            or self._privacy_paused()
        ):
            return 0
        categories = {_FORMAT_CATEGORY.get(fmt, "text") for fmt in event.format_ids()}
        now_ms = int(time.time() * 1000)
        targets: list[tuple[ActivePeerSession, ClipboardEvent]] = []
        converted_text_event: ClipboardEvent | None = None
        for device_id, session in list(self._sessions.items()):
            if session._closed or device_id in self._paused_peers:
                continue
            peer = self._trust_store.get(device_id)
            if (
                peer is None
                or peer.suspended
                or peer.is_trust_expired(now_ms)
                or not peer.allow_send
                or not all(peer.allows_category(category) for category in categories)
                or peer.is_app_excluded(source_app)
            ):
                continue
            deliver_event = event
            if session.text_only:
                if converted_text_event is None:
                    converted_text_event = convert_event_for_peer(
                        event, session.peer_features, frame_limit=self._config.max_frame_bytes
                    )
                if converted_text_event is None:
                    continue
                deliver_event = converted_text_event
            session.peer = peer
            targets.append((session, deliver_event))
        if not targets:
            return 0
        prepared = _prepare_wire_event(event, self._config) if any(not s.text_only for s, _ in targets) else None
        sent_count = 0
        legacy_count = 0
        for session, deliver_event in targets:
            if session.enqueue_event(deliver_event, prepared=None if session.text_only else prepared, source_app=source_app):
                sent_count += 1
                legacy_count += not session.text_only
        if legacy_count > 1:
            self.wire_cache_saves += legacy_count - 1
        return sent_count

    def broadcast_history_message(self, msg_type: str, payload: dict[str, Any]) -> int:
        """Broadcast opt-in encrypted history item/metadata/delete across eligible peers."""
        if (
            not self._running
            or self._sync_paused
            or not self._config.sync_enabled
            or not self._config.send_enabled
            or self._suspended
            or self._privacy_paused()
        ):
            return 0
        if not self._config.history_enabled or not self._config.history_sync_enabled:
            return 0
        if msg_type in ("hist_item", "hist_meta"):
            item = payload.get("item")
            if not isinstance(item, dict) or str(item.get("origin_device_id", "")) != self._identity.device_id:
                return 0
        sent = 0
        now_ms = int(time.time() * 1000)
        msg_id = str(payload.get("item_id") or (payload.get("item") or {}).get("item_id") or uuid.uuid4().hex[:12])
        for device_id, session in list(self._sessions.items()):
            if session._closed or session.text_only or device_id in self._paused_peers:
                continue
            peer = self._trust_store.get(device_id)
            if (
                peer is None or peer.suspended or peer.is_trust_expired(now_ms) or not peer.allow_send
                or not _history_allowed(peer, msg_type, payload, sending=True)
            ):
                continue
            session.peer = peer
            if session.enqueue_file_control(msg_type, msg_id, payload):
                sent += 1
        return sent

    def purge_all_history_queues(self) -> int:
        """Immediately drop all queued unsent history sync frames across active sessions."""
        total = 0
        for session in list(self._sessions.values()):
            total += session.purge_history_queue()
        return total

    def refresh_live_peer(self, device_id: str) -> None:
        """Apply updated trust-store permissions/suspension immediately onto an active session."""
        peer = self._trust_store.get(device_id)
        session = self._sessions.get(device_id)
        if peer is None or session is None:
            return
        session.peer = peer
        session.purge_outbound_queue()
        if not session._closed and device_id not in self._paused_peers:
            if self._sync_paused or peer.suspended:
                self._state_tracker.transition(device_id, PeerConnectionState.SYNC_PAUSED)
            elif session.is_degraded():
                self._state_tracker.transition(device_id, PeerConnectionState.DEGRADED)
            else:
                self._state_tracker.transition(device_id, PeerConnectionState.CONNECTED)
        self._notify_peers_changed()

    def suspend_peer(self, device_id: str, suspended: bool) -> bool:
        """Temporarily suspend or resume synchronization for one trusted peer without dropping its session."""
        ok = self._trust_store.set_permissions(device_id, suspended=suspended)
        if not ok:
            return False
        self.refresh_live_peer(device_id)
        return True

    async def block_peer(self, device_id: str, *, reason: str = "Blocked by user") -> bool:
        """Revoke trust, terminate active sessions, and add `device_id` to persistent blocklist."""
        peer = self._trust_store.get(device_id)
        name = peer.device_name if peer is not None else device_id[:12]
        await self.revoke_peer(device_id)
        self._trust_store.block(device_id, device_name=name, reason=reason)
        self._notify_peers_changed()
        return True

    def unblock_peer(self, device_id: str) -> bool:
        """Remove `device_id` from blocklist (still requires explicit PIN pairing to re-trust)."""
        ok = self._trust_store.unblock(device_id)
        if ok:
            self._notify_peers_changed()
        return ok

    def _on_session_health_changed(self, session: ActivePeerSession) -> None:
        did = session.peer.device_id
        current = self._sessions.get(did)
        if current is not session or session._closed or did in self._paused_peers:
            return
        if self._sync_paused or session.peer.suspended:
            return
        target = PeerConnectionState.DEGRADED if session.is_degraded() else PeerConnectionState.CONNECTED
        self._state_tracker.transition(did, target)
        self._notify_peers_changed()

    async def revoke_peer(self, device_id: str) -> bool:
        """Unpair `device_id`, terminate active session, and cancel reconnection."""
        removed = self._trust_store.revoke(device_id)
        self._paused_peers.discard(device_id)
        task = self._reconnect_tasks.pop(device_id, None)
        if task is not None:
            task.cancel()
        session = self._sessions.pop(device_id, None)
        if session is not None:
            await session.close("peer_revoked")
        self._state_tracker.transition(device_id, PeerConnectionState.TRUST_REVOKED, force=True)
        if self._on_peer_revoked is not None:
            try:
                self._on_peer_revoked(device_id)
            except Exception:
                pass
        self._notify_peers_changed()
        return removed

    async def disconnect_peer(self, device_id: str) -> bool:
        """Temporarily disconnect a trusted peer without revoking its pairing keys."""
        if self._trust_store.get(device_id) is None:
            return False
        self._paused_peers.add(device_id)
        self._state_tracker.transition(device_id, PeerConnectionState.TEMPORARILY_DISCONNECTED, force=True)
        task = self._reconnect_tasks.pop(device_id, None)
        if task is not None:
            task.cancel()
        session = self._sessions.pop(device_id, None)
        if session is not None:
            await session.close("user_temporarily_disconnected")
        self._logger.info(
            "Temporarily disconnected peer %s (pairing preserved)",
            device_id[:12],
            extra={"stage": "transport"},
        )
        self._notify_peers_changed()
        return True

    def reconnect_peer(self, device_id: str) -> bool:
        """Clear temporary disconnect state and resume connection to a trusted peer."""
        peer = self._trust_store.get(device_id)
        if peer is None:
            return False
        self._paused_peers.discard(device_id)
        target = PeerConnectionState.SYNC_PAUSED if self._sync_paused else PeerConnectionState.RECONNECTING
        self._state_tracker.transition(device_id, target, attempt_count=0, force=True)
        if peer.last_host and peer.last_port and not self._suspended:
            self.ensure_peer_connection(device_id, peer.last_host, peer.last_port, force_retry=True)
        self._notify_peers_changed()
        return True

    async def suspend_connections_for_sleep(self) -> None:
        """Pause outbound reconnection and close live TCP sockets prior to OS sleep."""
        self._suspended = True
        self.purge_all_outbound_queues()
        for task in list(self._reconnect_tasks.values()):
            task.cancel()
        self._reconnect_tasks.clear()
        for device_id, session in list(self._sessions.items()):
            self._sessions.pop(device_id, None)
            await session.close("system_suspending")
            if device_id not in self._paused_peers:
                self._state_tracker.transition(device_id, PeerConnectionState.DISCONNECTED, error="system_suspended")
        self._notify_peers_changed()

    def resume_after_wake(self) -> None:
        """Resume reconnection loops cleanly once the OS wakes from sleep."""
        self._suspended = False
        self.trigger_reconnect_all()

    def ensure_peer_connection(
        self,
        device_id: str,
        host: str,
        port: int,
        *,
        force_retry: bool = False,
    ) -> None:
        """Ensure an active connection or background reconnect loop exists for a paired peer."""
        if not self._running or self._suspended or device_id == self._identity.device_id:
            return
        existing_peer = self._trust_store.get(device_id)
        if existing_peer is None or existing_peer.is_trust_expired():
            return
        endpoint_changed = (existing_peer.last_host != host) or (existing_peer.last_port != port)
        self._trust_store.update_endpoint(device_id, host, port)
        if device_id in self._paused_peers:
            return
        if device_id in self._sessions:
            return
        existing_task = self._reconnect_tasks.get(device_id)
        if existing_task is not None and not existing_task.done():
            if not force_retry and not endpoint_changed:
                return
            existing_task.cancel()
        self._state_tracker.transition(device_id, PeerConnectionState.RECONNECTING)
        self._reconnect_tasks[device_id] = asyncio.create_task(
            self._reconnect_supervisor(device_id, host, port),
            name=f"uclip-reconn-{device_id[:12]}",
        )

    def trigger_reconnect_all(self) -> None:
        """Immediately wake/retry connections to all paired offline peers."""
        if not self._running or self._suspended:
            return
        for peer in self._trust_store.list_peers():
            if peer.device_id in self._paused_peers:
                continue
            if peer.device_id not in self._sessions and peer.last_host and peer.last_port:
                self.ensure_peer_connection(peer.device_id, peer.last_host, peer.last_port, force_retry=True)

    async def _reconnect_supervisor(self, device_id: str, host: str, port: int) -> None:
        attempt = 0
        try:
            # Canonical simultaneous-dial stagger: larger device_id yields briefly on
            # initial attempt so symmetric reconnects establish one clean TLS session
            # without concurrent duplicate-session churn.
            if self._identity.device_id > device_id:
                await asyncio.sleep(0.22)
            while self._running and not self._suspended:
                peer = self._trust_store.get(device_id)
                if peer is None or device_id in self._paused_peers:
                    return
                if device_id in self._sessions:
                    return
                target_host = peer.last_host or host
                target_port = peer.last_port or port
                self._state_tracker.transition(
                    device_id,
                    PeerConnectionState.RECONNECTING if attempt > 0 else PeerConnectionState.CONNECTING,
                    attempt_count=attempt,
                )
                self._notify_peers_changed()
                try:
                    await self.connect_sync_peer(target_host, target_port, expected_device_id=device_id)
                    return
                except asyncio.CancelledError:
                    raise
                except TransportAuthError as auth_exc:
                    self._state_tracker.transition(
                        device_id,
                        PeerConnectionState.AUTH_FAILED,
                        error=str(auth_exc),
                        attempt_count=attempt + 1,
                    )
                    self._logger.warning(
                        "Stopping automatic reconnect to %s after authentication failure: %s",
                        device_id[:12],
                        auth_exc,
                        extra={"stage": "security"},
                    )
                    self._notify_peers_changed()
                    return
                except Exception as exc:
                    attempt += 1
                    delay = compute_backoff_delay(
                        attempt - 1,
                        initial_delay=self._config.reconnect_initial_delay_seconds,
                        max_delay=self._config.reconnect_max_delay_seconds,
                        battery_saver=self._battery_saver,
                    )
                    next_at = time.monotonic() + delay
                    state = (
                        PeerConnectionState.PEER_UNAVAILABLE
                        if attempt >= 3
                        else PeerConnectionState.RECONNECTING
                    )
                    self._state_tracker.transition(
                        device_id,
                        state,
                        error=str(exc) or exc.__class__.__name__,
                        attempt_count=attempt,
                        next_retry_monotonic=next_at,
                    )
                    self._notify_peers_changed()
                    self._logger.debug(
                        "Reconnect #%d to %s (%s:%d) failed: %s; retrying in %.2fs",
                        attempt,
                        device_id[:12],
                        target_host,
                        target_port,
                        exc,
                        delay,
                        extra={"stage": "transport"},
                    )
                    await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return

    def _extract_verified_tls_peer(self, writer: asyncio.StreamWriter) -> tuple[str, bytes, str]:
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            raise TransportAuthError("Missing TLS ssl_object")
        cert_der = ssl_obj.getpeercert(binary_form=True)
        if not cert_der:
            raise TransportAuthError("Peer did not present an X.509 certificate")
        try:
            return extract_ed25519_pub_from_cert_der(cert_der)
        except ValueError as exc:
            raise TransportAuthError(f"Invalid peer X.509 certificate: {exc}") from exc

    async def _handle_incoming_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer_addr = writer.get_extra_info("peername")
        remote_host = str(peer_addr[0]) if isinstance(peer_addr, tuple) and peer_addr else "unknown"
        if self._suspended:
            try:
                writer.close()
            except Exception:
                pass
            return
        if self._is_ip_blocked(remote_host):
            try:
                writer.close()
            except Exception:
                pass
            return
        if self._active_inbound_count >= self._config.max_concurrent_inbound_connections:
            self._logger.warning(
                "Rejected connection from %s: max_concurrent_inbound_connections (%d) reached",
                remote_host,
                self._config.max_concurrent_inbound_connections,
                extra={"stage": "security"},
            )
            try:
                writer.close()
            except Exception:
                pass
            return

        _configure_tcp_socket(writer)
        self._active_inbound_count += 1
        keep_open = False
        try:
            mode_msg = await read_frame(
                reader,
                max_frame_bytes=self._config.max_handshake_frame_bytes,
                timeout=self._config.connect_timeout_seconds,
            )
            mtype = mode_msg.get("type")
            if mtype == "pair_request":
                await self._handle_incoming_pairing(reader, writer, remote_host, mode_msg)
                return
            if mtype == "sync_hello":
                keep_open = await self._handle_incoming_sync(reader, writer, remote_host, mode_msg)
                return
            self._record_ip_failure(remote_host)
            await write_frame(
                writer,
                {"type": "error", "reason": f"unexpected_initial_message:{mtype}"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
        except (EOFError, FrameError, TransportAuthError, PairingError, TrustStoreError, asyncio.TimeoutError, OSError) as exc:
            if "temporarily_disconnected" not in str(exc):
                self._record_ip_failure(remote_host)
            self._logger.warning(
                "Inbound connection from %s rejected/closed: %s",
                remote_host,
                exc,
                extra={"stage": "security"},
            )
        finally:
            self._active_inbound_count = max(0, self._active_inbound_count - 1)
            if not keep_open:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
                except Exception:
                    pass

    async def _handle_incoming_pairing(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        remote_host: str,
        first_msg: dict[str, Any],
    ) -> None:
        if not self._pairing_allowed() or self._pairing.active_challenge() is None:
            await write_frame(
                writer,
                {"type": "pair_error", "reason": "No active pairing session on this device (open Add Device -> PIN first)"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            raise PairingError("Rejected pairing attempt while no PIN session is active")
        if self._pairing_lock.locked():
            await write_frame(
                writer,
                {"type": "pair_error", "reason": "Another pairing handshake is already in progress"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            raise PairingError("Rejected concurrent pairing request while another handshake is active")

        async with self._pairing_lock:
            raw_cert_b64 = first_msg.get("cert_der_b64")
            if not isinstance(raw_cert_b64, str):
                raise PairingError("Missing client cert_der_b64 in pair_request")
            try:
                peer_cert_der = base64.b64decode(raw_cert_b64.encode("ascii"), validate=True)
            except Exception as exc:
                raise PairingError("Malformed client cert_der_b64") from exc

            hello = first_msg.get("hello")
            if not isinstance(hello, dict):
                raise PairingError("Missing pairing hello payload")

            v_id, v_name, v_ed25519, v_fp, v_x25519, v_nonce = self._pairing.verify_peer_hello(
                peer_role="initiator",
                hello=hello,
                peer_cert_der=peer_cert_der,
            )
            if self._trust_store.is_blocked(v_id):
                self.blocked_rejections += 1
                await write_frame(
                    writer,
                    {"type": "pair_error", "reason": "This device is blocked by the user"},
                    max_frame_bytes=self._config.max_handshake_frame_bytes,
                )
                raise PairingError(f"Rejected pairing from blocked device {v_id[:12]}")
            if (
                self._trust_store.get(v_id) is None
                and len(self._trust_store.list_peers()) >= self._config.max_paired_peers
            ):
                await write_frame(
                    writer,
                    {"type": "pair_error", "reason": f"Maximum paired devices cap ({self._config.max_paired_peers}) reached"},
                    max_frame_bytes=self._config.max_handshake_frame_bytes,
                )
                raise PairingError("Maximum paired device cap reached")
            listen_port = first_msg.get("listen_port")
            peer_port = int(listen_port) if isinstance(listen_port, int) and 0 < listen_port < 65536 else None
            peer_is_simulated = bool(first_msg.get("is_simulated", False))
            peer_platform_family = str(first_msg.get("platform_family", "unknown"))[:24]
            supports_pair_commit = bool(first_msg.get("supports_pair_commit", False))

            priv, pub_bytes, nonce = self._pairing.create_ephemeral_keypair()
            resp_hello = self._pairing.build_hello_message(
                role="responder",
                peer_device_id=v_id,
                peer_cert_fp=v_fp,
                x25519_pub=pub_bytes,
                nonce=nonce,
            )
            await write_frame(
                writer,
                {
                    "type": "pair_challenge",
                    "hello": resp_hello,
                    "listen_port": self.bound_port,
                    "is_simulated": self._local_is_simulated,
                    "platform_family": self._local_platform_family,
                    "supports_pair_commit": True,
                },
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )

            verify_msg = await read_frame(
                reader,
                max_frame_bytes=self._config.max_handshake_frame_bytes,
                timeout=15.0,
            )
            if verify_msg.get("type") != "pair_verify" or not isinstance(verify_msg.get("proof_b64"), str):
                raise PairingError("Expected pair_verify message")

            try:
                if not self._pairing_allowed():
                    raise PairingError("Privacy Lock closed this pairing session")
                gen_before = self._pairing.generation
                paired_peer, transcript = self._pairing.complete_responder_verification(
                    self_x25519_priv=priv,
                    self_x25519_pub=pub_bytes,
                    self_nonce=nonce,
                    peer_id=v_id,
                    peer_name=v_name,
                    peer_ed25519_pub=v_ed25519,
                    peer_cert_fp=v_fp,
                    peer_x25519_pub=v_x25519,
                    peer_nonce=v_nonce,
                    initiator_proof_b64=verify_msg["proof_b64"],
                    peer_host=remote_host,
                    peer_port=peer_port,
                    peer_is_simulated=peer_is_simulated,
                    peer_platform_family=peer_platform_family,
                )
            except (PairingError, TrustStoreError) as exc:
                await write_frame(
                    writer,
                    {"type": "pair_error", "reason": str(exc)},
                    max_frame_bytes=self._config.max_handshake_frame_bytes,
                )
                raise

            await write_frame(
                writer,
                {
                    "type": "pair_confirm",
                    "proof_b64": base64.b64encode(transcript.responder_proof()).decode("ascii"),
                },
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )

            if supports_pair_commit:
                try:
                    commit_msg = await read_frame(
                        reader,
                        max_frame_bytes=self._config.max_handshake_frame_bytes,
                        timeout=65.0,
                    )
                except Exception as exc:
                    raise PairingError("Initiator did not confirm SAS before timeout/disconnect") from exc
                if commit_msg.get("type") != "pair_commit":
                    reason = str(commit_msg.get("reason", "Pairing aborted by initiator"))
                    raise PairingError(reason)
                if (
                    not self._pairing_allowed()
                    or self._trust_store.is_blocked(paired_peer.device_id)
                    or self._pairing.generation != gen_before
                ):
                    try:
                        await write_frame(
                            writer,
                            {"type": "pair_error", "reason": "Pairing cancelled, locked, or expired before commit"},
                            max_frame_bytes=self._config.max_handshake_frame_bytes,
                        )
                    except Exception:
                        pass
                    raise PairingError("Pairing cancelled, locked, or expired before commit")

            refreshed = self._trust_store.upsert(paired_peer)
            if refreshed:
                self._logger.warning(
                    "Security audit: refreshed pairing secret for existing device %s (%s) after PIN authorization",
                    paired_peer.device_name,
                    paired_peer.short_id,
                    extra={"stage": "security"},
                )
            self._paused_peers.discard(paired_peer.device_id)
            self._clear_ip_failures(remote_host)
            if supports_pair_commit:
                await write_frame(
                    writer,
                    {"type": "pair_committed"},
                    max_frame_bytes=self._config.max_handshake_frame_bytes,
                )
            self._logger.info(
                "Pairing accepted peer %s (%s) SAS=%s",
                paired_peer.device_name,
                paired_peer.short_id,
                transcript.sas_code,
                extra={"stage": "pairing"},
            )
            self._notify_peers_changed()

    async def pair_with_peer(
        self,
        host: str,
        port: int,
        pin: str,
        *,
        expected_fingerprint: str = "",
        expected_device_prefix: str = "",
        confirm_sas: Callable[[str, str, str], bool] | None = None,
    ) -> tuple[PairedPeer, str]:
        """Actively pair with a remote instance listening at `(host, port)` using one-time `pin`."""
        if not self._pairing_allowed():
            raise PairingError("Unlock privacy controls before pairing")
        if not expected_fingerprint and confirm_sas is None:
            raise PairingError("Unpinned pairing requires explicit SAS confirmation")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=self._client_ssl, server_hostname="localhost"),
            timeout=self._config.connect_timeout_seconds,
        )
        _configure_tcp_socket(writer)
        try:
            peer_id, _pub, peer_cert_fp = self._extract_verified_tls_peer(writer)
            if expected_fingerprint and not peer_cert_fp.lower().startswith(expected_fingerprint):
                raise PairingError("Pairing QR certificate fingerprint does not match this device")
            if expected_device_prefix and not peer_id.startswith(expected_device_prefix):
                raise PairingError("Pairing QR device ID does not match this device")
            if self._trust_store.is_blocked(peer_id):
                self.blocked_rejections += 1
                raise PairingError("Target device is in your Blocked list; unblock it before pairing")
            if (
                self._trust_store.get(peer_id) is None
                and len(self._trust_store.list_peers()) >= self._config.max_paired_peers
            ):
                raise PairingError(f"Maximum paired device limit ({self._config.max_paired_peers}) reached")
            ssl_obj = writer.get_extra_info("ssl_object")
            peer_cert_der = ssl_obj.getpeercert(binary_form=True)

            priv, pub_bytes, nonce = self._pairing.create_ephemeral_keypair()
            hello = self._pairing.build_hello_message(
                role="initiator",
                peer_device_id=peer_id,
                peer_cert_fp=peer_cert_fp,
                x25519_pub=pub_bytes,
                nonce=nonce,
            )
            await write_frame(
                writer,
                {
                    "type": "pair_request",
                    "hello": hello,
                    "cert_der_b64": base64.b64encode(self._identity.cert_der).decode("ascii"),
                    "listen_port": self.bound_port,
                    "is_simulated": self._local_is_simulated,
                    "platform_family": self._local_platform_family,
                    "supports_pair_commit": True,
                },
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )

            resp = await read_frame(
                reader,
                max_frame_bytes=self._config.max_handshake_frame_bytes,
                timeout=15.0,
            )
            if resp.get("type") == "pair_error":
                raise PairingError(str(resp.get("reason", "pair_error")))
            if resp.get("type") != "pair_challenge" or not isinstance(resp.get("hello"), dict):
                raise PairingError("Unexpected response during pairing")

            peer_is_simulated = bool(resp.get("is_simulated", False))
            peer_platform_family = str(resp.get("platform_family", "unknown"))[:24]

            v_id, v_name, v_ed25519, v_fp, v_x25519, v_nonce = self._pairing.verify_peer_hello(
                peer_role="responder",
                hello=resp["hello"],
                peer_cert_der=peer_cert_der,
            )
            transcript = self._pairing.build_initiator_transcript(
                pin=pin,
                self_x25519_priv=priv,
                self_x25519_pub=pub_bytes,
                self_nonce=nonce,
                peer_id=v_id,
                peer_cert_fp=v_fp,
                peer_x25519_pub=v_x25519,
                peer_nonce=v_nonce,
            )

            await write_frame(
                writer,
                {
                    "type": "pair_verify",
                    "proof_b64": base64.b64encode(transcript.initiator_proof()).decode("ascii"),
                },
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )

            confirm = await read_frame(
                reader,
                max_frame_bytes=self._config.max_handshake_frame_bytes,
                timeout=15.0,
            )
            if confirm.get("type") == "pair_error":
                raise PairingError(str(confirm.get("reason", "Pairing rejected")))
            if confirm.get("type") != "pair_confirm" or not isinstance(confirm.get("proof_b64"), str):
                raise PairingError("Missing pair_confirm from responder")

            responder_proof = base64.b64decode(confirm["proof_b64"].encode("ascii"), validate=True)
            if not hmac.compare_digest(responder_proof, transcript.responder_proof()):
                raise PairingError("Responder proof verification failed (possible MITM)")

            paired_peer = PairedPeer.create(
                device_id=v_id,
                device_name=v_name,
                ed25519_public_bytes=v_ed25519,
                cert_fingerprint_sha256=v_fp,
                pair_root_secret=transcript.pair_root_secret,
                last_host=host,
                last_port=port,
                is_simulated=peer_is_simulated,
                platform_family=peer_platform_family,
            )
            if not self._pairing_allowed():
                try:
                    await write_frame(
                        writer,
                        {"type": "pair_abort", "reason": "Privacy Lock closed this pairing session"},
                        max_frame_bytes=self._config.max_handshake_frame_bytes,
                    )
                except Exception:
                    pass
                raise PairingError("Privacy Lock closed this pairing session")
            if confirm_sas is not None:
                if inspect.iscoroutinefunction(confirm_sas):
                    sas_ok = bool(await confirm_sas(transcript.sas_code, paired_peer.device_name, v_fp))
                else:
                    res = await asyncio.to_thread(confirm_sas, transcript.sas_code, paired_peer.device_name, v_fp)
                    if inspect.isawaitable(res):
                        sas_ok = bool(await res)
                    else:
                        sas_ok = bool(res)
                if not sas_ok:
                    try:
                        await write_frame(
                            writer,
                            {"type": "pair_abort", "reason": "SAS confirmation rejected"},
                            max_frame_bytes=self._config.max_handshake_frame_bytes,
                        )
                    except Exception:
                        pass
                    raise PairingError("SAS confirmation rejected")
            if not self._pairing_allowed() or self._trust_store.is_blocked(paired_peer.device_id):
                try:
                    await write_frame(
                        writer,
                        {"type": "pair_abort", "reason": "Pairing policy blocked before commit"},
                        max_frame_bytes=self._config.max_handshake_frame_bytes,
                    )
                except Exception:
                    pass
                raise PairingError("Privacy Lock or blocklist closed this pairing session")
            await write_frame(
                writer,
                {"type": "pair_commit"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            commit_ack = await read_frame(
                reader,
                max_frame_bytes=self._config.max_handshake_frame_bytes,
                timeout=15.0,
            )
            if commit_ack.get("type") != "pair_committed":
                raise PairingError(str(commit_ack.get("reason", "Responder aborted pairing")))
            if not self._pairing_allowed() or self._trust_store.is_blocked(paired_peer.device_id):
                raise PairingError("Privacy Lock or blocklist closed this pairing session")
            self._trust_store.upsert(paired_peer)
            self._paused_peers.discard(paired_peer.device_id)
            self._logger.info(
                "Paired with %s (%s) SAS=%s",
                paired_peer.device_name,
                paired_peer.short_id,
                transcript.sas_code,
                extra={"stage": "pairing"},
            )
            self._notify_peers_changed()
        finally:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass

        # Establish the authenticated sync channel immediately.
        await self.connect_sync_peer(host, port, expected_device_id=paired_peer.device_id)
        return paired_peer, transcript.sas_code

    async def _establish_sync_cipher(
        self,
        *,
        role: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        peer: PairedPeer,
        peer_hello: dict[str, Any],
    ) -> tuple[SessionCipher, frozenset[str]]:
        priv = X25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        nonce = secrets.token_bytes(16)
        sig_payload = _sync_auth_signature_payload(
            role=role,
            self_device_id=self._identity.device_id,
            peer_device_id=peer.device_id,
            self_cert_fp=self._identity.cert_fingerprint_sha256,
            peer_cert_fp=peer.cert_fingerprint_sha256,
            self_x25519_pub=pub_bytes,
            self_nonce=nonce,
        )
        my_auth = {
            "type": "sync_hello" if role == "initiator" else "sync_ack",
            "device_id": self._identity.device_id,
            "listen_port": self.bound_port,
            "x25519_pub_b64": base64.b64encode(pub_bytes).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "signature_b64": base64.b64encode(self._identity.sign(sig_payload)).decode("ascii"),
        }
        if role == "responder":
            await write_frame(writer, my_auth, max_frame_bytes=self._config.max_handshake_frame_bytes)
            other_msg = peer_hello
            peer_role = "initiator"
        else:
            await write_frame(writer, my_auth, max_frame_bytes=self._config.max_handshake_frame_bytes)
            other_msg = await read_frame(
                reader,
                max_frame_bytes=self._config.max_handshake_frame_bytes,
                timeout=self._config.connect_timeout_seconds,
            )
            if other_msg.get("type") == "sync_rejected":
                raise TransportAuthError(str(other_msg.get("reason", "sync_rejected")))
            if other_msg.get("type") != "sync_ack":
                raise TransportAuthError(f"Expected sync_ack, got {other_msg.get('type')}")
            peer_role = "responder"

        try:
            peer_x25519_pub = base64.b64decode(str(other_msg["x25519_pub_b64"]).encode("ascii"), validate=True)
            peer_nonce = base64.b64decode(str(other_msg["nonce_b64"]).encode("ascii"), validate=True)
            peer_sig = base64.b64decode(str(other_msg["signature_b64"]).encode("ascii"), validate=True)
        except Exception as exc:
            raise TransportAuthError("Malformed sync handshake fields") from exc

        if len(peer_x25519_pub) != 32 or len(peer_nonce) != 16:
            raise TransportAuthError("Invalid X25519 or nonce length in sync handshake")

        expected_peer_payload = _sync_auth_signature_payload(
            role=peer_role,
            self_device_id=peer.device_id,
            peer_device_id=self._identity.device_id,
            self_cert_fp=peer.cert_fingerprint_sha256,
            peer_cert_fp=self._identity.cert_fingerprint_sha256,
            self_x25519_pub=peer_x25519_pub,
            self_nonce=peer_nonce,
        )
        if not DeviceIdentity.verify_signature(
            peer.ed25519_public_bytes(),
            peer_sig,
            expected_peer_payload,
        ):
            raise TransportAuthError("Ed25519 signature check failed on sync handshake")

        ephemeral_shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_x25519_pub))
        session_salt = SessionCipher.compute_session_salt(nonce, peer_nonce)
        session_id = hashlib.sha256(session_salt + b":uclip-sid").hexdigest()[:24]

        cipher = SessionCipher(
            local_device_id=self._identity.device_id,
            peer_device_id=peer.device_id,
            session_id=session_id,
            pair_root_secret=peer.pair_root_secret_bytes(),
            ephemeral_shared=ephemeral_shared,
            session_salt=session_salt,
        )

        # Prove shared pair_root_secret via encrypted ready handshake and align Lamport floor.
        local_lamport = self._get_lamport_clock() if self._get_lamport_clock is not None else 0
        ready_env = cipher.encrypt_json(
            msg_type="sync_ready",
            event_id=session_id,
            origin_device_id=self._identity.device_id,
            lamport_clock=local_lamport,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=60,
            payload={
                "ready": True,
                "device_id": self._identity.device_id,
                "lamport_clock": local_lamport,
                "features": list(self._local_features),
            },
        )
        await write_frame(
            writer,
            {"type": "sync_ready", "envelope": ready_env.to_dict()},
            max_frame_bytes=self._config.max_handshake_frame_bytes,
        )
        peer_ready_msg = await read_frame(
            reader,
            max_frame_bytes=self._config.max_handshake_frame_bytes,
            timeout=self._config.connect_timeout_seconds,
        )
        if peer_ready_msg.get("type") != "sync_ready" or not isinstance(peer_ready_msg.get("envelope"), dict):
            raise TransportAuthError("Missing encrypted sync_ready proof")
        peer_ready_env = EncryptedEnvelope.from_dict(peer_ready_msg["envelope"])
        ready_payload = cipher.decrypt_json(peer_ready_env)
        if ready_payload.get("device_id") != peer.device_id or ready_payload.get("ready") is not True:
            raise TransportAuthError("Invalid encrypted sync_ready payload")

        raw_features = ready_payload.get("features")
        peer_features = (
            frozenset(str(f) for f in raw_features if isinstance(f, str))
            if isinstance(raw_features, list)
            else frozenset()
        )
        if (peer.platform_family == "android" or TEXT_ONLY in peer_features) and not {
            TEXT_PROFILE, TEXT_ONLY,
        }.issubset(peer_features):
            raise TransportAuthError("Text-only peer did not confirm the supported clipboard profile")
        if self._on_peer_sync_ready is not None:
            raw_peer_lamport = ready_payload.get("lamport_clock", peer_ready_env.lamport_clock)
            peer_lamport = int(raw_peer_lamport) if isinstance(raw_peer_lamport, int) and raw_peer_lamport >= 0 else 0
            self._on_peer_sync_ready(peer.device_id, peer_lamport)
        return cipher, peer_features

    async def _register_session(self, session: ActivePeerSession) -> bool:
        existing = self._sessions.get(session.peer.device_id)
        if existing is not None:
            # Never tear down an established healthy session (> 0.25s old) or one carrying active transfers
            # when a delayed duplicate SYN-retransmit connection arrives; close the redundant duplicate instead.
            age_s = time.monotonic() - existing.connected_monotonic
            if not existing._closed and (
                age_s > 0.25 or existing.queue_depth() > 0 or existing._pending_sent_times
            ):
                return False
            # Deterministic simultaneous-dial resolution during initial burst: smaller device_id owns outbound.
            existing_wins = (
                (existing.direction == "outbound" and self._identity.device_id < session.peer.device_id)
                or (existing.direction == "inbound" and session.peer.device_id < self._identity.device_id)
            )
            if existing_wins:
                return False
            self._sessions[session.peer.device_id] = session
            await existing.close("superseded_by_tiebreak")
        else:
            self._sessions[session.peer.device_id] = session

        session.start()
        connected_state = (
            PeerConnectionState.SYNC_PAUSED
            if (self._sync_paused or session.peer.suspended)
            else PeerConnectionState.CONNECTED
        )
        self._state_tracker.transition(session.peer.device_id, connected_state, attempt_count=0, force=True)
        self._logger.info(
            "Authenticated E2EE sync session active with %s (%s) [%s]",
            session.peer.device_name,
            session.peer.short_id,
            session.direction,
            extra={"stage": "transport"},
        )
        self._notify_peers_changed()
        return True

    def _on_session_closed(self, session: ActivePeerSession) -> None:
        current = self._sessions.get(session.peer.device_id)
        if current is session:
            self._sessions.pop(session.peer.device_id, None)
            did = session.peer.device_id
            if not self._running:
                self._state_tracker.transition(did, PeerConnectionState.SHUTTING_DOWN)
            elif did in self._paused_peers:
                self._state_tracker.transition(did, PeerConnectionState.TEMPORARILY_DISCONNECTED)
            elif self._trust_store.get(did) is None:
                self._state_tracker.transition(did, PeerConnectionState.TRUST_REVOKED, force=True)
            else:
                self._state_tracker.transition(did, PeerConnectionState.DISCONNECTED)
            self._notify_peers_changed()
            if self._on_peer_session_closed is not None:
                try:
                    self._on_peer_session_closed(did)
                except Exception:
                    pass
            if (
                self._running
                and not self._suspended
                and did not in self._paused_peers
                and self._trust_store.get(did) is not None
                and session.remote_host != "unknown"
                and session.remote_port
            ):
                self.ensure_peer_connection(
                    did,
                    session.remote_host,
                    session.remote_port,
                )

    async def _handle_incoming_sync(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        remote_host: str,
        first_msg: dict[str, Any],
    ) -> bool:
        peer_id = str(first_msg.get("device_id") or "")
        if self._trust_store.is_blocked(peer_id):
            self.blocked_rejections += 1
            await write_frame(
                writer,
                {"type": "sync_rejected", "reason": "blocked_device"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            raise TransportAuthError(f"Rejected blocked device {peer_id[:12]}")
        peer = self._trust_store.get(peer_id)
        if peer is None:
            await write_frame(
                writer,
                {"type": "sync_rejected", "reason": "unpaired_or_untrusted_device"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            raise TransportAuthError(f"Rejected unpaired peer {peer_id[:12]}")
        if peer.is_trust_expired():
            await write_frame(
                writer,
                {"type": "sync_rejected", "reason": "trust_expired"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            raise TransportAuthError(f"Rejected peer {peer_id[:12]} whose temporary trust expired")
        if peer_id in self._paused_peers:
            await write_frame(
                writer,
                {"type": "sync_rejected", "reason": "peer_temporarily_disconnected"},
                max_frame_bytes=self._config.max_handshake_frame_bytes,
            )
            raise TransportAuthError(f"Peer {peer_id[:12]} is temporarily_disconnected by user")

        raw_port = first_msg.get("listen_port")
        peer_port = int(raw_port) if isinstance(raw_port, int) and 0 < raw_port < 65536 else peer.last_port

        self._state_tracker.transition(peer.device_id, PeerConnectionState.AUTHENTICATING)
        cipher, peer_features = await self._establish_sync_cipher(
            role="responder",
            reader=reader,
            writer=writer,
            peer=peer,
            peer_hello=first_msg,
        )
        if peer_port:
            self._trust_store.update_endpoint(peer_id, remote_host, peer_port)
        self._clear_ip_failures(remote_host)
        session = ActivePeerSession(
            peer=peer,
            cipher=cipher,
            reader=reader,
            writer=writer,
            direction="inbound",
            remote_host=remote_host,
            remote_port=peer_port,
            config=self._config,
            logger=self._logger,
            on_remote_event=self._on_remote_event,
            on_receipt=self._on_receipt,
            on_closed=self._on_session_closed,
            on_file_message=self._on_file_message,
            on_history_message=self._on_history_message,
            on_health_changed=self._on_session_health_changed,
            peer_features=peer_features,
            privacy_paused=self._privacy_paused,
            on_pull_request=self._on_pull_request,
        )
        accepted = await self._register_session(session)
        return accepted

    async def connect_sync_peer(
        self,
        host: str,
        port: int,
        *,
        expected_device_id: str | None = None,
    ) -> PeerSessionInfo:
        """Open an authenticated TLS 1.3 + E2EE sync session to a paired peer."""
        if expected_device_id is not None:
            self._state_tracker.transition(expected_device_id, PeerConnectionState.CONNECTING)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=self._client_ssl, server_hostname="localhost"),
            timeout=self._config.connect_timeout_seconds,
        )
        _configure_tcp_socket(writer)
        return await self._complete_outbound_sync(
            reader, writer, host=host, port=port, expected_device_id=expected_device_id, update_endpoint=True
        )

    async def connect_sync_peer_via_relay(self, expected_device_id: str) -> PeerSessionInfo:
        """Open an authenticated TLS 1.3 + E2EE sync session through the opt-in blind relay."""
        if not (
            self._config.remote_enabled
            and self._config.remote_allow_relay
            and self._config.remote_relay_host
            and self._config.remote_relay_port > 0
        ):
            raise TransportAuthError("Remote relay connectivity is disabled")
        from uclip.network.relay import RelayClient, create_relay_client_ssl_context

        relay_ssl = (
            create_relay_client_ssl_context()
            if self._config.remote_relay_host not in ("127.0.0.1", "::1", "localhost")
            else None
        )
        self._state_tracker.transition(expected_device_id, PeerConnectionState.CONNECTING)
        app_sock, bridge_task = await RelayClient.dial_peer(
            self._identity,
            self._config.remote_relay_host,
            self._config.remote_relay_port,
            expected_device_id,
            auth_token=self._config.remote_relay_token,
            connect_timeout=self._config.connect_timeout_seconds,
            ssl_context=relay_ssl,
        )
        self._relay_bridge_tasks = getattr(self, "_relay_bridge_tasks", set())
        self._relay_bridge_tasks.add(bridge_task)
        bridge_task.add_done_callback(lambda t: self._relay_bridge_tasks.discard(t))
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(sock=app_sock, ssl=self._client_ssl, server_hostname="localhost"),
                timeout=self._config.connect_timeout_seconds + 2.0,
            )
        except Exception:
            try:
                app_sock.close()
            except Exception:
                pass
            bridge_task.cancel()
            raise
        return await self._complete_outbound_sync(
            reader,
            writer,
            host=f"relay:{self._config.remote_relay_host}",
            port=self._config.remote_relay_port,
            expected_device_id=expected_device_id,
            update_endpoint=False,
        )

    async def connect_peer_auto(
        self,
        peer: PairedPeer,
        *,
        local_host: str | None = None,
        local_port: int | None = None,
    ) -> PeerSessionInfo:
        """Prioritize direct LAN, then direct remote/overlay, then optional blind relay."""
        errors: list[Exception] = []
        host = local_host or peer.last_host
        port = local_port or peer.last_port
        if host and port:
            try:
                return await self.connect_sync_peer(host, port, expected_device_id=peer.device_id)
            except Exception as exc:
                errors.append(exc)
        if self._config.remote_enabled and self._config.remote_allow_direct:
            remote_ep = self._config.remote_peer_endpoints.get(peer.device_id)
            if remote_ep and remote_ep[0] and remote_ep[1] > 0:
                try:
                    return await self.connect_sync_peer(
                        remote_ep[0], remote_ep[1], expected_device_id=peer.device_id
                    )
                except Exception as exc:
                    errors.append(exc)
        if (
            self._config.remote_enabled
            and self._config.remote_allow_relay
            and self._config.remote_relay_host
            and self._config.remote_relay_port > 0
        ):
            return await self.connect_sync_peer_via_relay(peer.device_id)
        if errors:
            raise errors[-1]
        raise TransportAuthError("No direct or enabled remote transport available for peer")

    async def _complete_outbound_sync(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        host: str,
        port: int,
        expected_device_id: str | None,
        update_endpoint: bool,
    ) -> PeerSessionInfo:
        keep_open = False
        try:
            if expected_device_id is not None and expected_device_id in self._sessions:
                return self._sessions[expected_device_id].info()
            peer_id, _pub, peer_cert_fp = self._extract_verified_tls_peer(writer)
            if expected_device_id is not None and peer_id != expected_device_id:
                raise TransportAuthError("Connected peer device_id does not match expected_device_id")
            if self._trust_store.is_blocked(peer_id):
                self.blocked_rejections += 1
                raise TransportAuthError(f"Refusing connection to blocked peer {peer_id[:12]}")

            peer = self._trust_store.get(peer_id)
            if peer is None or peer.cert_fingerprint_sha256 != peer_cert_fp.lower():
                raise TransportAuthError("Peer certificate is not in trusted peer store")
            if peer.is_trust_expired():
                raise TransportAuthError("Temporary trust for peer has expired")

            if update_endpoint:
                self._trust_store.update_endpoint(peer_id, host, port)
            self._state_tracker.transition(peer.device_id, PeerConnectionState.AUTHENTICATING)
            cipher, peer_features = await self._establish_sync_cipher(
                role="initiator",
                reader=reader,
                writer=writer,
                peer=peer,
                peer_hello={},
            )
            session = ActivePeerSession(
                peer=peer,
                cipher=cipher,
                reader=reader,
                writer=writer,
                direction="outbound",
                remote_host=host,
                remote_port=port,
                config=self._config,
                logger=self._logger,
                on_remote_event=self._on_remote_event,
                on_receipt=self._on_receipt,
                on_closed=self._on_session_closed,
                on_file_message=self._on_file_message,
                on_history_message=self._on_history_message,
                on_health_changed=self._on_session_health_changed,
                peer_features=peer_features,
                privacy_paused=self._privacy_paused,
                on_pull_request=self._on_pull_request,
            )
            accepted = await self._register_session(session)
            if accepted:
                keep_open = True
                return session.info()
            existing = self._sessions[peer.device_id]
            return existing.info()
        finally:
            if not keep_open:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
                except Exception:
                    pass
