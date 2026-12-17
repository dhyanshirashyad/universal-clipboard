"""Dedicated bounded-memory encrypted streaming file & folder transfer coordinator."""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from dataclasses import dataclass, field
import hashlib
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any, BinaryIO, Callable, Sequence
import uuid

from uclip.config import AppConfig
from uclip.files.models import (
    FileEntrySpec,
    FileSecurityError,
    TransferDirection,
    TransferLimitError,
    TransferManifest,
    TransferProgress,
    TransferState,
)
from uclip.files.security import (
    check_available_disk_space,
    compute_manifest_sha256,
    safe_resolve_within,
    validate_manifest_dict,
    walk_source_selection,
)
from uclip.files.staging import StagingManager

_MAX_RETAINED_TRANSFERS = 25
_SMALL_FILE_BATCH_THRESHOLD = 32_768
_SMALL_FILE_BATCH_MAX_ITEMS = 64


def _read_single_chunk_file(src_path: Path, expected_size: int, expected_sha256: str) -> bytes:
    """Read an entire single-chunk source file, validate length and SHA-256, and close immediately."""
    with src_path.open("rb") as fh:
        buf = fh.read(expected_size + 1)
    if len(buf) < expected_size:
        raise RuntimeError(f"Source file shrunk mid-transfer: {src_path.name}")
    if len(buf) > expected_size:
        raise RuntimeError(f"Source file grew mid-transfer: {src_path.name}")
    if hashlib.sha256(buf).hexdigest() != expected_sha256:
        raise RuntimeError(f"Source file checksum changed mid-transfer: {src_path.name}")
    return buf


def _read_small_files_batch(
    batch: list[tuple[int, FileEntrySpec, Path]],
) -> tuple[bytes, list[dict[str, Any]]]:
    """Read and verify multiple small files in one executor call without per-file thread hops."""
    chunks: list[bytes] = []
    metas: list[dict[str, Any]] = []
    for fidx, entry, src_path in batch:
        if not os.path.lexists(src_path):
            raise FileNotFoundError(f"Source file missing during transfer: {entry.rel_path}")
        if entry.size == 0:
            data = b""
            with src_path.open("rb") as fh:
                if fh.read(1):
                    raise RuntimeError(f"Source file grew mid-transfer: {entry.rel_path}")
        else:
            data = _read_single_chunk_file(src_path, entry.size, entry.sha256)
        chunks.append(data)
        metas.append(
            {
                "file_index": fidx,
                "rel_path": entry.rel_path,
                "size": entry.size,
                "sha256": entry.sha256,
            }
        )
    return b"".join(chunks), metas


def _write_small_files_batch(
    targets: list[tuple[Path, str, memoryview | bytes]],
) -> None:
    """Verify SHA-256 slices and atomically stage each small file in one executor call."""
    suffix_base = uuid.uuid4().hex[:8]
    for idx, (target_final, expected_sha, data_slice) in enumerate(targets):
        if hashlib.sha256(data_slice).hexdigest() != expected_sha:
            raise FileSecurityError(f"SHA-256 verification failed on {target_final.name}")
        parent = target_final.parent
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
        part_path = target_final.with_name(f".{target_final.name}.{suffix_base}.{idx}.part")
        with part_path.open("wb") as fh:
            if len(data_slice) > 0:
                fh.write(data_slice)
        os.replace(part_path, target_final)


@dataclass(slots=True)
class _OutgoingTransferState:
    transfer_id: str
    peer_device_id: str
    manifest: TransferManifest
    source_map: dict[str, Path]
    progress: TransferProgress
    accepted_event: asyncio.Event = field(default_factory=asyncio.Event)
    accepted: bool | None = None
    accept_reason: str = ""
    complete_event: asyncio.Event = field(default_factory=asyncio.Event)
    remote_complete_ok: bool | None = None
    remote_complete_reason: str = ""
    ack_event: asyncio.Event = field(default_factory=asyncio.Event)
    acked_bytes: int = 0
    task: asyncio.Task[None] | None = None
    cancelled: bool = False


@dataclass(slots=True)
class _IncomingTransferState:
    transfer_id: str
    peer_device_id: str
    manifest: TransferManifest
    progress: TransferProgress
    file_entries: tuple[FileEntrySpec, ...]
    inc_dir: Path | None = None
    cur_file_index: int = 0
    cur_file_bytes: int = 0
    cur_part_path: Path | None = None
    cur_final_path: Path | None = None
    cur_fh: BinaryIO | None = None
    cur_hasher: Any = None
    chunks_since_ack: int = 0
    cancelled: bool = False

    def close_file_handle(self) -> None:
        fh = self.cur_fh
        self.cur_fh = None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass


class FileTransferManager:
    """Orchestrates outgoing & incoming encrypted file/folder transfers with bounded memory."""

    def __init__(
        self,
        *,
        local_device_id: str,
        local_device_name: str,
        config: AppConfig,
        logger: logging.Logger,
        send_file_control: Callable[[str, str, str, dict[str, Any]], bool],
        send_file_chunk: Callable[[str, str, str, dict[str, Any]], asyncio.Future | Any],
        get_eligible_file_peers: Callable[[str], list[tuple[str, str, bool]]],
        on_files_staged: Callable[[tuple[str, ...]], None],
        on_history_files: Callable[[tuple[str, ...], str, str, int], None] | None = None,
        on_state_change: Callable[[], None] | None = None,
        peer_supports_feature: Callable[[str, str], bool] | None = None,
    ) -> None:
        self.local_device_id = local_device_id
        self.local_device_name = local_device_name
        self.config = config
        self.logger = logger
        self._send_control = send_file_control
        self._send_chunk = send_file_chunk
        self._get_eligible_peers = get_eligible_file_peers
        self._on_files_staged = on_files_staged
        self._on_history_files = on_history_files
        self._on_state_change = on_state_change
        self._peer_supports_feature = peer_supports_feature

        self.staging = StagingManager(
            config.data_dir / "staging",
            max_storage_bytes=config.max_staging_storage_bytes,
            disk_reserve_bytes=config.file_disk_reserve_bytes,
        )

        self._lock = threading.RLock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._outgoing: dict[str, _OutgoingTransferState] = {}
        self._incoming: dict[str, _IncomingTransferState] = {}
        self._history_order: deque[str] = deque(maxlen=max(25, config.max_file_transfer_history))
        self._last_notify_monotonic: float = 0.0
        self.shared_walk_saves: int = 0

        # Stats
        self.files_sent_count = 0
        self.files_received_count = 0
        self.bytes_sent_total = 0
        self.bytes_received_total = 0
        self.last_speed_bps = 0.0
        self.failures_count = 0

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        self._loop = loop

    def _notify(self) -> None:
        self._last_notify_monotonic = time.monotonic()
        if self._on_state_change is not None:
            try:
                self._on_state_change()
            except Exception:
                pass

    def _notify_throttled(self, min_interval_s: float = 0.06) -> None:
        if self._on_state_change is None:
            return
        now = time.monotonic()
        if (now - self._last_notify_monotonic) >= min_interval_s:
            self._last_notify_monotonic = now
            try:
                self._on_state_change()
            except Exception:
                pass

    def _remember_transfer(self, transfer_id: str) -> None:
        with self._lock:
            if transfer_id not in self._history_order:
                if len(self._history_order) == self._history_order.maxlen:
                    old_id = self._history_order[0]
                    old_out = self._outgoing.get(old_id)
                    if old_out is not None and old_out.progress.is_terminal:
                        self._outgoing.pop(old_id, None)
                    old_in = self._incoming.get(old_id)
                    if old_in is not None and old_in.progress.is_terminal:
                        self._incoming.pop(old_id, None)
                self._history_order.append(transfer_id)

    def list_transfers(self) -> list[TransferProgress]:
        with self._lock:
            items: list[TransferProgress] = []
            for tid in reversed(self._history_order):
                if tid in self._outgoing:
                    items.append(self._outgoing[tid].progress)
                elif tid in self._incoming:
                    items.append(self._incoming[tid].progress)
            return items

    def active_transfer_count(self) -> int:
        with self._lock:
            n = sum(1 for st in self._outgoing.values() if not st.progress.is_terminal)
            n += sum(1 for st in self._incoming.values() if not st.progress.is_terminal)
            return n

    def clear_finished(self) -> int:
        with self._lock:
            cleared = 0
            for tid in list(self._history_order):
                out = self._outgoing.get(tid)
                inc = self._incoming.get(tid)
                if out is not None and out.progress.is_terminal:
                    self._outgoing.pop(tid, None)
                    self._history_order.remove(tid)
                    cleared += 1
                elif inc is not None and inc.progress.is_terminal:
                    self._incoming.pop(tid, None)
                    self._history_order.remove(tid)
                    cleared += 1
        if cleared:
            self._notify()
        return cleared

    def submit_file_selection(
        self,
        paths: tuple[str, ...],
        *,
        manual: bool = False,
        source_app: str = "",
    ) -> list[str]:
        """Validate selected files/folders and start per-peer streaming transfers asynchronously."""
        if not paths:
            return []
        if not self.config.sync_enabled or not self.config.send_enabled or not self.config.file_sync_enabled:
            self.logger.debug("File selection skipped (sync/send/file_sync disabled)", extra={"stage": "policy"})
            return []

        peers = [(did, name) for did, name, allow_send in self._get_eligible_peers(source_app) if allow_send]
        if not peers and not manual:
            self.logger.debug("File selection skipped cleanly while offline (no eligible connected peers)", extra={"stage": "policy"})
            return []

        loop = self._loop
        if loop is None or not loop.is_running() or not peers:
            return []

        batch_id = uuid.uuid4().hex[:12]
        created_ids: list[str] = []
        # Walk & SHA-256 hash source files ONCE for the entire multi-device fanout batch.
        async def _walk_once():
            return await loop.run_in_executor(
                None,
                lambda: walk_source_selection(
                    paths,
                    origin_device_id=self.local_device_id,
                    origin_device_name=self.local_device_name,
                    max_bytes=self.config.max_file_transfer_bytes,
                    max_files=self.config.max_files_per_transfer,
                    io_chunk_bytes=self.config.file_chunk_bytes,
                    transfer_id=batch_id,
                ),
            )

        shared_walk_task = asyncio.create_task(
            _walk_once(),
            name=f"uclip-ft-walk-{batch_id[:8]}",
        )
        if len(peers) > 1:
            self.shared_walk_saves += len(peers) - 1
        for idx, (peer_id, peer_name) in enumerate(peers):
            tid = f"{batch_id}{idx:04x}{uuid.uuid4().hex[:8]}"
            lead_name = Path(paths[0]).name or "Files"
            label = lead_name if len(paths) == 1 else f"{lead_name} +{len(paths) - 1}"
            prog = TransferProgress(
                transfer_id=tid,
                peer_device_id=peer_id,
                peer_device_name=peer_name,
                direction=TransferDirection.OUTGOING,
                state=TransferState.QUEUED,
                label=label,
                file_count=0,
                dir_count=0,
                total_bytes=0,
            )
            state = _OutgoingTransferState(
                transfer_id=tid,
                peer_device_id=peer_id,
                manifest=TransferManifest(
                    transfer_id=tid,
                    origin_device_id=self.local_device_id,
                    origin_device_name=self.local_device_name,
                    root_items=(lead_name,),
                    entries=(),
                    total_bytes=0,
                    file_count=0,
                    dir_count=0,
                    created_at_ms=int(time.time() * 1000),
                    manifest_sha256="0" * 64,
                ),
                source_map={},
                progress=prog,
            )
            with self._lock:
                self._outgoing[tid] = state
            self._remember_transfer(tid)
            created_ids.append(tid)
            state.task = asyncio.create_task(
                self._run_outgoing_transfer(state, paths, shared_walk_task=shared_walk_task),
                name=f"uclip-ft-out-{tid[:10]}",
            )
        self._notify()
        return created_ids

    async def _run_outgoing_transfer(
        self,
        state: _OutgoingTransferState,
        source_paths: tuple[str, ...],
        *,
        shared_walk_task: asyncio.Task[tuple[TransferManifest, dict[str, Path]]] | None = None,
    ) -> None:
        tid = state.transfer_id
        prog = state.progress
        loop = asyncio.get_running_loop()
        try:
            # Step 1: Reuse shared filesystem walk/hash across peers when available.
            if shared_walk_task is not None:
                base_manifest, shared_source_map = await asyncio.shield(shared_walk_task)
                manifest = TransferManifest(
                    transfer_id=tid,
                    origin_device_id=base_manifest.origin_device_id,
                    origin_device_name=base_manifest.origin_device_name,
                    root_items=base_manifest.root_items,
                    entries=base_manifest.entries,
                    total_bytes=base_manifest.total_bytes,
                    file_count=base_manifest.file_count,
                    dir_count=base_manifest.dir_count,
                    created_at_ms=base_manifest.created_at_ms,
                    manifest_sha256=base_manifest.manifest_sha256
                    or compute_manifest_sha256(
                        root_items=base_manifest.root_items,
                        entries=base_manifest.entries,
                        total_bytes=base_manifest.total_bytes,
                    ),
                )
                source_map = dict(shared_source_map)
            else:
                manifest, source_map = await loop.run_in_executor(
                    None,
                    lambda: walk_source_selection(
                        source_paths,
                        origin_device_id=self.local_device_id,
                        origin_device_name=self.local_device_name,
                        max_bytes=self.config.max_file_transfer_bytes,
                        max_files=self.config.max_files_per_transfer,
                        io_chunk_bytes=self.config.file_chunk_bytes,
                        transfer_id=tid,
                    ),
                )
            if state.cancelled:
                raise asyncio.CancelledError()

            state.manifest = manifest
            state.source_map = source_map
            prog.label = manifest.display_label()
            prog.file_count = manifest.file_count
            prog.dir_count = manifest.dir_count
            prog.total_bytes = manifest.total_bytes
            prog.state = TransferState.OFFERING
            prog.updated_monotonic = time.monotonic()
            self._notify()

            # Step 2: Send encrypted manifest offer cleanly over transport.
            if not self._send_control(
                state.peer_device_id,
                "ft_offer",
                tid,
                {"manifest": manifest.to_payload_dict()},
            ):
                raise RuntimeError("Peer disconnected before file offer could be sent")

            self.logger.info(
                "FileTx Offer: tid=%s peer=%s label=%r files=%d dirs=%d bytes=%d",
                tid[:10],
                state.peer_device_id[:12],
                prog.label,
                manifest.file_count,
                manifest.dir_count,
                manifest.total_bytes,
                extra={"stage": "transmit"},
            )

            # Wait for receiver accept/decline (allows manual confirmation timeout up to 120s).
            await asyncio.wait_for(state.accepted_event.wait(), timeout=120.0)
            if state.cancelled:
                raise asyncio.CancelledError()
            if state.accepted is not True:
                prog.state = TransferState.REJECTED
                prog.error = state.accept_reason or "Declined by peer"
                prog.updated_monotonic = time.monotonic()
                self._notify()
                return

            # Step 3: Stream chunks/batches sequentially with bounded memory window.
            prog.state = TransferState.TRANSFERRING
            prog.started_monotonic = time.monotonic()
            prog.updated_monotonic = prog.started_monotonic
            self._notify()

            chunk_size = self.config.file_chunk_bytes
            window_bytes = chunk_size * 16  # 4 MiB default unacknowledged flow window
            file_entries = [e for e in manifest.entries if not e.is_dir]
            peer_can_batch = (
                self._peer_supports_feature is not None
                and self._peer_supports_feature(state.peer_device_id, "ft_batch_v1")
            )

            file_idx = 0
            total_files = len(file_entries)
            while file_idx < total_files:
                if state.cancelled:
                    raise asyncio.CancelledError()
                entry = file_entries[file_idx]
                src_path = state.source_map.get(entry.rel_path)
                if src_path is None or not os.path.lexists(src_path):
                    raise FileNotFoundError(f"Source file missing during transfer: {entry.rel_path}")

                # Fast path A: Batch consecutive small files into one encrypted `ft_batch` frame.
                if peer_can_batch and entry.size <= _SMALL_FILE_BATCH_THRESHOLD and file_idx + 1 < total_files:
                    batch: list[tuple[int, FileEntrySpec, Path]] = []
                    batch_bytes = 0
                    j = file_idx
                    while j < total_files and len(batch) < _SMALL_FILE_BATCH_MAX_ITEMS:
                        cand = file_entries[j]
                        if cand.size > _SMALL_FILE_BATCH_THRESHOLD:
                            break
                        if batch and (batch_bytes + cand.size) > chunk_size:
                            break
                        cand_path = state.source_map.get(cand.rel_path)
                        if cand_path is None:
                            raise FileNotFoundError(f"Source file missing during transfer: {entry.rel_path}")
                        batch.append((j, cand, cand_path))
                        batch_bytes += cand.size
                        j += 1
                    if len(batch) >= 2:
                        raw_blob, item_metas = await loop.run_in_executor(None, _read_small_files_batch, batch)
                        while (prog.bytes_transferred - state.acked_bytes) > window_bytes and not state.cancelled:
                            state.ack_event.clear()
                            await asyncio.wait_for(state.ack_event.wait(), timeout=15.0)
                        if state.cancelled:
                            raise asyncio.CancelledError()
                        await self._send_chunk(
                            state.peer_device_id,
                            "ft_batch",
                            tid,
                            {
                                "transfer_id": tid,
                                "start_index": file_idx,
                                "items": item_metas,
                                "chunk_bytes": raw_blob,
                            },
                        )
                        prog.bytes_transferred += len(raw_blob)
                        prog.files_completed += len(batch)
                        now = time.monotonic()
                        elapsed = max(0.001, now - (prog.started_monotonic or now))
                        prog.speed_bps = prog.bytes_transferred / elapsed
                        rem = max(0, prog.total_bytes - prog.bytes_transferred)
                        prog.eta_seconds = (rem / prog.speed_bps) if prog.speed_bps > 1.0 else None
                        prog.updated_monotonic = now
                        self._notify_throttled()
                        file_idx += len(batch)
                        continue

                # Zero-byte file sends single empty EOF chunk cleanly.
                if entry.size == 0:
                    await self._send_chunk(
                        state.peer_device_id,
                        "ft_chunk",
                        tid,
                        {
                            "transfer_id": tid,
                            "file_index": file_idx,
                            "rel_path": entry.rel_path,
                            "offset": 0,
                            "chunk_bytes": b"",
                            "eof": True,
                            "file_sha256": entry.sha256,
                        },
                    )
                    prog.files_completed += 1
                    prog.updated_monotonic = time.monotonic()
                    self._notify_throttled()
                    file_idx += 1
                    continue

                # Fast path B: Single-chunk file read/verified/closed in ONE executor hop.
                if entry.size <= chunk_size:
                    buf = await loop.run_in_executor(
                        None,
                        _read_single_chunk_file,
                        src_path,
                        entry.size,
                        entry.sha256,
                    )
                    while (prog.bytes_transferred - state.acked_bytes) > window_bytes and not state.cancelled:
                        state.ack_event.clear()
                        await asyncio.wait_for(state.ack_event.wait(), timeout=15.0)
                    if state.cancelled:
                        raise asyncio.CancelledError()
                    await self._send_chunk(
                        state.peer_device_id,
                        "ft_chunk",
                        tid,
                        {
                            "transfer_id": tid,
                            "file_index": file_idx,
                            "rel_path": entry.rel_path,
                            "offset": 0,
                            "chunk_bytes": buf,
                            "eof": True,
                            "file_sha256": entry.sha256,
                        },
                    )
                    prog.bytes_transferred += len(buf)
                    prog.files_completed += 1
                    now = time.monotonic()
                    elapsed = max(0.001, now - (prog.started_monotonic or now))
                    prog.speed_bps = prog.bytes_transferred / elapsed
                    rem = max(0, prog.total_bytes - prog.bytes_transferred)
                    prog.eta_seconds = (rem / prog.speed_bps) if prog.speed_bps > 1.0 else None
                    prog.updated_monotonic = now
                    self._notify_throttled()
                    file_idx += 1
                    continue

                # Multi-chunk bounded-memory streaming for large files (> chunk_size).
                live_hasher = hashlib.sha256()
                offset = 0
                fh = await loop.run_in_executor(None, lambda p=src_path: p.open("rb"))
                try:
                    while offset < entry.size:
                        if state.cancelled:
                            raise asyncio.CancelledError()
                        buf = await loop.run_in_executor(None, lambda f=fh, n=chunk_size: f.read(n))
                        if not buf:
                            raise RuntimeError(f"Source file shrunk mid-transfer: {entry.rel_path}")
                        next_offset = offset + len(buf)
                        if next_offset > entry.size:
                            raise RuntimeError(f"Source file grew mid-transfer: {entry.rel_path}")

                        live_hasher.update(buf)
                        is_eof = next_offset == entry.size
                        if is_eof:
                            # Confirm source did not have trailing appended data.
                            extra_byte = await loop.run_in_executor(None, lambda f=fh: f.read(1))
                            if extra_byte:
                                raise RuntimeError(f"Source file modified mid-transfer: {entry.rel_path}")
                            if live_hasher.hexdigest() != entry.sha256:
                                raise RuntimeError(f"Source file checksum changed mid-transfer: {entry.rel_path}")

                        # Flow-control window: wait briefly if unacked bytes exceed window.
                        while (prog.bytes_transferred - state.acked_bytes) > window_bytes and not state.cancelled:
                            state.ack_event.clear()
                            await asyncio.wait_for(state.ack_event.wait(), timeout=15.0)
                        if state.cancelled:
                            raise asyncio.CancelledError()

                        payload: dict[str, Any] = {
                            "transfer_id": tid,
                            "file_index": file_idx,
                            "rel_path": entry.rel_path,
                            "offset": offset,
                            "chunk_bytes": buf,
                            "eof": is_eof,
                        }
                        if is_eof:
                            payload["file_sha256"] = entry.sha256

                        await self._send_chunk(state.peer_device_id, "ft_chunk", tid, payload)
                        offset = next_offset
                        prog.bytes_transferred += len(buf)
                        now = time.monotonic()
                        elapsed = max(0.001, now - (prog.started_monotonic or now))
                        prog.speed_bps = prog.bytes_transferred / elapsed
                        rem = max(0, prog.total_bytes - prog.bytes_transferred)
                        prog.eta_seconds = (rem / prog.speed_bps) if prog.speed_bps > 1.0 else None
                        prog.updated_monotonic = now
                        if is_eof:
                            prog.files_completed += 1
                        self._notify_throttled()
                finally:
                    await loop.run_in_executor(None, fh.close)
                file_idx += 1

            # Wait for receiver cryptographic SHA-256 finalization ACK
            prog.state = TransferState.FINALIZING
            prog.updated_monotonic = time.monotonic()
            self._notify()
            await asyncio.wait_for(state.complete_event.wait(), timeout=30.0)
            if state.cancelled:
                raise asyncio.CancelledError()
            if state.remote_complete_ok is not True:
                raise RuntimeError(state.remote_complete_reason or "Peer failed finalizing transfer")

            prog.state = TransferState.COMPLETED
            prog.eta_seconds = 0.0
            prog.updated_monotonic = time.monotonic()
            self.files_sent_count += max(1, manifest.file_count)
            self.bytes_sent_total += manifest.total_bytes
            self.last_speed_bps = prog.speed_bps
            self.logger.info(
                "FileTx Complete: tid=%s peer=%s bytes=%d speed=%.2f MB/s",
                tid[:10],
                state.peer_device_id[:12],
                manifest.total_bytes,
                prog.speed_bps / (1024 * 1024),
                extra={"stage": "transmit"},
            )
            self._notify()
        except asyncio.CancelledError:
            prog.state = TransferState.CANCELLED
            prog.error = prog.error or "Transfer cancelled"
            prog.updated_monotonic = time.monotonic()
            self._send_control(state.peer_device_id, "ft_cancel", tid, {"transfer_id": tid, "reason": prog.error})
            self._notify()
        except (FileSecurityError, TransferLimitError, FileNotFoundError, OSError, asyncio.TimeoutError, RuntimeError) as exc:
            prog.state = TransferState.FAILED
            prog.error = str(exc) or exc.__class__.__name__
            prog.updated_monotonic = time.monotonic()
            self.failures_count += 1
            self._send_control(state.peer_device_id, "ft_cancel", tid, {"transfer_id": tid, "reason": prog.error})
            self.logger.warning(
                "FileTx Failed: tid=%s peer=%s (%s)",
                tid[:10],
                state.peer_device_id[:12],
                prog.error,
                extra={"stage": "transmit"},
            )
            self._notify()

    async def handle_peer_message(
        self,
        peer_device_id: str,
        peer_device_name: str,
        *,
        peer_allow_receive: bool,
        peer_allow_files: bool = True,
        peer_allow_folders: bool = True,
        peer_require_approval: bool = False,
        peer_trust_expired: bool = False,
        msg_type: str,
        payload: dict[str, Any],
    ) -> None:
        """Process one verified encrypted `ft_*` protocol frame from `peer_device_id`."""
        if msg_type == "ft_offer":
            await self._handle_offer(
                peer_device_id,
                peer_device_name,
                peer_allow_receive,
                peer_allow_files=peer_allow_files,
                peer_allow_folders=peer_allow_folders,
                peer_require_approval=peer_require_approval,
                peer_trust_expired=peer_trust_expired,
                payload=payload,
            )
        elif msg_type == "ft_accept":
            self._handle_accept(peer_device_id, payload)
        elif msg_type == "ft_chunk":
            await self._handle_chunk(peer_device_id, payload)
        elif msg_type == "ft_batch":
            await self._handle_batch(peer_device_id, payload)
        elif msg_type == "ft_ack":
            self._handle_ack(peer_device_id, payload)
        elif msg_type == "ft_complete":
            self._handle_complete(peer_device_id, payload)
        elif msg_type == "ft_cancel":
            self._handle_cancel(peer_device_id, payload)

    async def _handle_offer(
        self,
        peer_device_id: str,
        peer_device_name: str,
        peer_allow_receive: bool,
        payload: dict[str, Any],
        *,
        peer_allow_files: bool = True,
        peer_allow_folders: bool = True,
        peer_require_approval: bool = False,
        peer_trust_expired: bool = False,
    ) -> None:
        raw_manifest = payload.get("manifest")
        tid_guess = str(raw_manifest.get("transfer_id", "")) if isinstance(raw_manifest, dict) else ""
        if (
            not self.config.sync_enabled
            or not self.config.receive_enabled
            or not self.config.file_sync_enabled
            or not peer_allow_receive
            or not (peer_allow_files or peer_allow_folders)
            or peer_trust_expired
        ):
            reason = "trust_expired" if peer_trust_expired else "file_receive_disabled"
            if tid_guess:
                self._send_control(peer_device_id, "ft_accept", tid_guess, {"transfer_id": tid_guess, "accepted": False, "reason": reason})
            return
        try:
            manifest = validate_manifest_dict(
                raw_manifest,
                expected_origin_device_id=peer_device_id,
                max_bytes=self.config.max_file_transfer_bytes,
                max_files=self.config.max_files_per_transfer,
            )
        except (FileSecurityError, TransferLimitError) as exc:
            self.logger.warning(
                "Security rejected malicious/invalid file manifest from %s: %s",
                peer_device_id[:12],
                exc,
                extra={"stage": "security"},
            )
            if tid_guess:
                self._send_control(peer_device_id, "ft_accept", tid_guess, {"transfer_id": tid_guess, "accepted": False, "reason": f"invalid_manifest:{exc}"})
            return

        if not (peer_allow_folders if manifest.dir_count else peer_allow_files):
            self._send_control(
                peer_device_id, "ft_accept", manifest.transfer_id,
                {"transfer_id": manifest.transfer_id, "accepted": False, "reason": "file_category_blocked"},
            )
            return
        if manifest.transfer_id in self._incoming:
            return

        # Pre-check staging quota & disk space cleanly.
        try:
            if manifest.total_bytes > self.staging.max_storage_bytes:
                raise TransferLimitError("Exceeds local staging storage quota")
            check_available_disk_space(
                self.staging.staging_root,
                manifest.total_bytes,
                reserve_bytes=self.config.file_disk_reserve_bytes,
            )
        except (FileSecurityError, TransferLimitError) as exc:
            self._send_control(peer_device_id, "ft_accept", manifest.transfer_id, {"transfer_id": manifest.transfer_id, "accepted": False, "reason": str(exc)})
            prog = TransferProgress(
                transfer_id=manifest.transfer_id,
                peer_device_id=peer_device_id,
                peer_device_name=peer_device_name,
                direction=TransferDirection.INCOMING,
                state=TransferState.FAILED,
                label=manifest.display_label(),
                file_count=manifest.file_count,
                dir_count=manifest.dir_count,
                total_bytes=manifest.total_bytes,
                error=str(exc),
            )
            self._incoming[manifest.transfer_id] = _IncomingTransferState(
                transfer_id=manifest.transfer_id,
                peer_device_id=peer_device_id,
                manifest=manifest,
                progress=prog,
                file_entries=tuple(e for e in manifest.entries if not e.is_dir),
            )
            self._remember_transfer(manifest.transfer_id)
            self.failures_count += 1
            self._notify()
            return

        file_entries = tuple(e for e in manifest.entries if not e.is_dir)
        prog = TransferProgress(
            transfer_id=manifest.transfer_id,
            peer_device_id=peer_device_id,
            peer_device_name=peer_device_name,
            direction=TransferDirection.INCOMING,
            state=TransferState.AWAITING_APPROVAL,
            label=manifest.display_label(),
            file_count=manifest.file_count,
            dir_count=manifest.dir_count,
            total_bytes=manifest.total_bytes,
        )
        inc_state = _IncomingTransferState(
            transfer_id=manifest.transfer_id,
            peer_device_id=peer_device_id,
            manifest=manifest,
            progress=prog,
            file_entries=file_entries,
        )
        with self._lock:
            self._incoming[manifest.transfer_id] = inc_state
        self._remember_transfer(manifest.transfer_id)

        if (
            self.config.auto_accept_files
            and not peer_require_approval
            and manifest.total_bytes <= self.config.max_auto_accept_file_bytes
        ):
            await self.accept_incoming_transfer(manifest.transfer_id)
        else:
            self._notify()

    async def accept_incoming_transfer(self, transfer_id: str) -> bool:
        inc = self._incoming.get(transfer_id)
        if inc is None or inc.progress.state != TransferState.AWAITING_APPROVAL:
            return False
        try:
            inc_dir = self.staging.prepare_incomplete_dir(transfer_id, inc.manifest.total_bytes)
            self.staging.create_directory_tree(inc_dir, inc.manifest)
            inc.inc_dir = inc_dir
        except (FileSecurityError, TransferLimitError, OSError) as exc:
            inc.progress.state = TransferState.FAILED
            inc.progress.error = str(exc)
            inc.progress.updated_monotonic = time.monotonic()
            self.failures_count += 1
            self._send_control(inc.peer_device_id, "ft_accept", transfer_id, {"transfer_id": transfer_id, "accepted": False, "reason": str(exc)})
            self._notify()
            return False

        # Edge case: folder-only selection (0 regular files, only empty folders)!
        if not inc.file_entries:
            try:
                staged_roots = self.staging.finalize_transfer(inc.manifest, inc_dir)
                inc.inc_dir = None
                inc.progress.state = TransferState.COMPLETED
                inc.progress.staged_paths = staged_roots
                inc.progress.stage_dir = str(Path(staged_roots[0]).parent) if staged_roots else ""
                inc.progress.updated_monotonic = time.monotonic()
                self._send_control(inc.peer_device_id, "ft_accept", transfer_id, {"transfer_id": transfer_id, "accepted": True, "reason": "ok"})
                self._send_control(inc.peer_device_id, "ft_complete", transfer_id, {"transfer_id": transfer_id, "success": True, "reason": "ok"})
                if staged_roots:
                    if self._on_history_files is not None:
                        try:
                            self._on_history_files(
                                staged_roots,
                                peer_device_id,
                                inc.progress.peer_device_name,
                                inc.manifest.total_bytes,
                            )
                        except Exception:
                            pass
                    try:
                        self._on_files_staged(staged_roots)
                    except Exception as pub_exc:
                        self._logger.warning("Deferred or failed clipboard publication after staging: %s", pub_exc)
                self._notify()
                return True
            except Exception as exc:
                self._fail_incoming(inc, str(exc))
                self._send_control(inc.peer_device_id, "ft_complete", transfer_id, {"transfer_id": transfer_id, "success": False, "reason": str(exc)})
                return False

        inc.progress.state = TransferState.TRANSFERRING
        inc.progress.started_monotonic = time.monotonic()
        inc.progress.updated_monotonic = inc.progress.started_monotonic
        self._send_control(inc.peer_device_id, "ft_accept", transfer_id, {"transfer_id": transfer_id, "accepted": True, "reason": "ok"})
        self._notify()
        return True

    def reject_incoming_transfer(self, transfer_id: str, reason: str = "Declined by user") -> bool:
        inc = self._incoming.get(transfer_id)
        if inc is None or inc.progress.is_terminal:
            return False
        inc.cancelled = True
        inc.close_file_handle()
        self.staging.cleanup_incomplete(transfer_id)
        inc.progress.state = TransferState.REJECTED
        inc.progress.error = reason
        inc.progress.updated_monotonic = time.monotonic()
        self._send_control(inc.peer_device_id, "ft_accept", transfer_id, {"transfer_id": transfer_id, "accepted": False, "reason": reason})
        self._notify()
        return True

    def _handle_accept(self, peer_device_id: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("transfer_id", ""))
        st = self._outgoing.get(tid)
        if st is None or st.peer_device_id != peer_device_id:
            return
        st.accepted = bool(payload.get("accepted", False))
        st.accept_reason = str(payload.get("reason", ""))
        st.accepted_event.set()

    def _handle_ack(self, peer_device_id: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("transfer_id", ""))
        st = self._outgoing.get(tid)
        if st is None or st.peer_device_id != peer_device_id:
            return
        br = payload.get("bytes_received")
        if isinstance(br, int) and br >= st.acked_bytes:
            st.acked_bytes = br
            st.ack_event.set()

    def _handle_complete(self, peer_device_id: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("transfer_id", ""))
        st = self._outgoing.get(tid)
        if st is None or st.peer_device_id != peer_device_id:
            return
        st.remote_complete_ok = bool(payload.get("success", False))
        st.remote_complete_reason = str(payload.get("reason", ""))
        st.complete_event.set()

    async def _finalize_incoming_if_complete(self, inc: _IncomingTransferState, peer_device_id: str) -> None:
        if inc.cur_file_index < len(inc.file_entries) or inc.inc_dir is None:
            return
        tid = inc.transfer_id
        inc.progress.state = TransferState.FINALIZING
        self._notify()
        staged_roots = self.staging.finalize_transfer(inc.manifest, inc.inc_dir)
        inc.inc_dir = None
        inc.progress.state = TransferState.COMPLETED
        inc.progress.staged_paths = staged_roots
        inc.progress.stage_dir = str(Path(staged_roots[0]).parent) if staged_roots else ""
        inc.progress.eta_seconds = 0.0
        inc.progress.updated_monotonic = time.monotonic()
        self.files_received_count += max(1, inc.manifest.file_count)
        self.bytes_received_total += inc.manifest.total_bytes
        self.last_speed_bps = inc.progress.speed_bps
        self._send_control(
            peer_device_id,
            "ft_complete",
            tid,
            {"transfer_id": tid, "success": True, "reason": "ok"},
        )
        self.logger.info(
            "FileRx Complete: tid=%s peer=%s files=%d bytes=%d speed=%.2f MB/s",
            tid[:10],
            peer_device_id[:12],
            inc.manifest.file_count,
            inc.manifest.total_bytes,
            inc.progress.speed_bps / (1024 * 1024),
            extra={"stage": "apply"},
        )
        if staged_roots:
            if self._on_history_files is not None:
                try:
                    self._on_history_files(
                        staged_roots,
                        peer_device_id,
                        inc.progress.peer_device_name,
                        inc.manifest.total_bytes,
                    )
                except Exception:
                    pass
            try:
                self._on_files_staged(staged_roots)
            except Exception as pub_exc:
                self._logger.warning("Deferred or failed clipboard publication after staging: %s", pub_exc)
        self._notify()

    async def _handle_batch(self, peer_device_id: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("transfer_id", ""))
        inc = self._incoming.get(tid)
        if inc is None or inc.peer_device_id != peer_device_id or inc.cancelled or inc.inc_dir is None:
            return
        if inc.progress.state != TransferState.TRANSFERRING:
            return

        try:
            if inc.cur_fh is not None or inc.cur_file_bytes != 0:
                raise FileSecurityError("Cannot accept ft_batch mid-file")
            raw_blob = payload.get("chunk_bytes")
            if isinstance(raw_blob, (bytes, bytearray)):
                blob = bytes(raw_blob)
            else:
                b64 = payload.get("data_b64") or payload.get("chunk_b64")
                if not isinstance(b64, str):
                    raise FileSecurityError("Malformed ft_batch payload")
                blob = base64.b64decode(b64.encode("ascii"), validate=True) if b64 else b""

            if len(blob) > self.config.file_chunk_bytes * 2:
                raise FileSecurityError("ft_batch payload exceeds allowed chunk bound")
            items = payload.get("items")
            if not isinstance(items, list) or not (1 <= len(items) <= _SMALL_FILE_BATCH_MAX_ITEMS):
                raise FileSecurityError("Invalid ft_batch item count")

            blob_mv = memoryview(blob)
            offset = 0
            write_targets: list[tuple[Path, str, memoryview]] = []
            for item in items:
                if not isinstance(item, dict):
                    raise FileSecurityError("Invalid ft_batch item object")
                fidx = item.get("file_index")
                rel_path = item.get("rel_path")
                item_size = item.get("size")
                item_sha = item.get("sha256")
                if (
                    not isinstance(fidx, int)
                    or fidx != inc.cur_file_index + len(write_targets)
                    or fidx >= len(inc.file_entries)
                    or not isinstance(rel_path, str)
                    or not isinstance(item_size, int)
                    or item_size < 0
                    or not isinstance(item_sha, str)
                ):
                    raise FileSecurityError("Invalid or out-of-order ft_batch item metadata")
                entry = inc.file_entries[fidx]
                if rel_path != entry.rel_path or item_size != entry.size or item_sha != entry.sha256:
                    raise FileSecurityError("ft_batch item disagrees with signed manifest")
                if offset + item_size > len(blob):
                    raise FileSecurityError("ft_batch slice exceeds buffer length")
                target_final = safe_resolve_within(inc.inc_dir, entry.rel_path)
                write_targets.append((target_final, entry.sha256, blob_mv[offset : offset + item_size]))
                offset += item_size

            if offset != len(blob):
                raise FileSecurityError("ft_batch trailing unreferenced bytes")

            loop = self._loop or asyncio.get_running_loop()
            await loop.run_in_executor(None, _write_small_files_batch, write_targets)

            inc.cur_file_index += len(write_targets)
            inc.cur_file_bytes = 0
            inc.progress.files_completed += len(write_targets)
            inc.progress.bytes_transferred += len(blob)
            now = time.monotonic()
            elapsed = max(0.001, now - (inc.progress.started_monotonic or now))
            inc.progress.speed_bps = inc.progress.bytes_transferred / elapsed
            rem = max(0, inc.progress.total_bytes - inc.progress.bytes_transferred)
            inc.progress.eta_seconds = (rem / inc.progress.speed_bps) if inc.progress.speed_bps > 1.0 else None
            inc.progress.updated_monotonic = now

            inc.chunks_since_ack = 0
            self._send_control(
                peer_device_id,
                "ft_ack",
                tid,
                {"transfer_id": tid, "bytes_received": inc.progress.bytes_transferred},
            )
            if inc.cur_file_index >= len(inc.file_entries):
                await self._finalize_incoming_if_complete(inc, peer_device_id)
            else:
                self._notify_throttled()
        except Exception as exc:
            err_msg = str(exc) or exc.__class__.__name__
            self._fail_incoming(inc, err_msg)
            self._send_control(peer_device_id, "ft_complete", tid, {"transfer_id": tid, "success": False, "reason": err_msg})

    async def _handle_chunk(self, peer_device_id: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("transfer_id", ""))
        inc = self._incoming.get(tid)
        if inc is None or inc.peer_device_id != peer_device_id or inc.cancelled or inc.inc_dir is None:
            return
        if inc.progress.state != TransferState.TRANSFERRING:
            return

        try:
            fidx = payload.get("file_index")
            rel_path = payload.get("rel_path")
            offset = payload.get("offset")
            raw_blob = payload.get("chunk_bytes")
            chunk_b64 = payload.get("chunk_b64") or payload.get("data_b64")
            eof = bool(payload.get("eof", False))
            if (
                not isinstance(fidx, int)
                or fidx != inc.cur_file_index
                or fidx >= len(inc.file_entries)
                or not isinstance(rel_path, str)
                or not isinstance(offset, int)
            ):
                raise FileSecurityError("Malformed or out-of-order file chunk")
            if isinstance(raw_blob, (bytes, bytearray)):
                raw_chunk = bytes(raw_blob)
            elif isinstance(chunk_b64, str):
                raw_chunk = base64.b64decode(chunk_b64.encode("ascii"), validate=True) if chunk_b64 else b""
            else:
                raise FileSecurityError("Malformed or out-of-order file chunk")
            entry = inc.file_entries[fidx]
            if rel_path != entry.rel_path or offset != inc.cur_file_bytes:
                raise FileSecurityError("File chunk rel_path/offset mismatch")
            if len(raw_chunk) > self.config.file_chunk_bytes * 2:
                raise FileSecurityError("Chunk size exceeds allowed transfer bound")
            if inc.cur_file_bytes + len(raw_chunk) > entry.size:
                raise FileSecurityError("Received chunk exceeds declared file size")

            if inc.cur_fh is None:
                target_final = safe_resolve_within(inc.inc_dir, entry.rel_path)
                if not target_final.parent.exists():
                    target_final.parent.mkdir(parents=True, exist_ok=True)
                part_path = target_final.with_name(f".{target_final.name}.{uuid.uuid4().hex[:8]}.part")
                inc.cur_final_path = target_final
                inc.cur_part_path = part_path
                inc.cur_fh = part_path.open("wb")
                inc.cur_hasher = hashlib.sha256()

            if raw_chunk:
                assert inc.cur_fh is not None and inc.cur_hasher is not None
                inc.cur_fh.write(raw_chunk)
                inc.cur_hasher.update(raw_chunk)
                inc.cur_file_bytes += len(raw_chunk)
                inc.progress.bytes_transferred += len(raw_chunk)

            inc.chunks_since_ack += 1
            now = time.monotonic()
            elapsed = max(0.001, now - (inc.progress.started_monotonic or now))
            inc.progress.speed_bps = inc.progress.bytes_transferred / elapsed
            rem = max(0, inc.progress.total_bytes - inc.progress.bytes_transferred)
            inc.progress.eta_seconds = (rem / inc.progress.speed_bps) if inc.progress.speed_bps > 1.0 else None
            inc.progress.updated_monotonic = now

            if eof:
                if inc.cur_file_bytes != entry.size:
                    raise FileSecurityError("EOF chunk arrived before full expected file size")
                assert inc.cur_hasher is not None
                got_sha = inc.cur_hasher.hexdigest()
                if got_sha != entry.sha256:
                    raise FileSecurityError(f"SHA-256 verification failed on {entry.rel_path}")
                inc.close_file_handle()
                assert inc.cur_part_path is not None and inc.cur_final_path is not None
                os.replace(inc.cur_part_path, inc.cur_final_path)
                inc.cur_part_path = None
                inc.cur_final_path = None
                inc.cur_hasher = None
                inc.cur_file_index += 1
                inc.cur_file_bytes = 0
                inc.progress.files_completed += 1

            if inc.chunks_since_ack >= 12 or eof:
                inc.chunks_since_ack = 0
                self._send_control(
                    peer_device_id,
                    "ft_ack",
                    tid,
                    {"transfer_id": tid, "bytes_received": inc.progress.bytes_transferred},
                )

            if inc.cur_file_index >= len(inc.file_entries):
                await self._finalize_incoming_if_complete(inc, peer_device_id)
            else:
                self._notify_throttled()
        except Exception as exc:
            err_msg = str(exc) or exc.__class__.__name__
            self._fail_incoming(inc, err_msg)
            self._send_control(peer_device_id, "ft_complete", tid, {"transfer_id": tid, "success": False, "reason": err_msg})

    def _fail_incoming(self, inc: _IncomingTransferState, reason: str) -> None:
        inc.cancelled = True
        inc.close_file_handle()
        self.staging.cleanup_incomplete(inc.transfer_id)
        inc.inc_dir = None
        inc.progress.state = TransferState.FAILED
        inc.progress.error = reason
        inc.progress.updated_monotonic = time.monotonic()
        self.failures_count += 1
        self.logger.warning(
            "FileRx Failed: tid=%s peer=%s (%s)",
            inc.transfer_id[:10],
            inc.peer_device_id[:12],
            reason,
            extra={"stage": "apply"},
        )
        self._notify()

    def _handle_cancel(self, peer_device_id: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("transfer_id", ""))
        reason = str(payload.get("reason", "Cancelled by peer")) or "Cancelled by peer"
        out = self._outgoing.get(tid)
        if out is not None and out.peer_device_id == peer_device_id and not out.progress.is_terminal:
            out.cancelled = True
            out.accepted = False
            out.accept_reason = reason
            out.accepted_event.set()
            out.ack_event.set()
            out.complete_event.set()
            out.progress.error = reason
            if out.task is not None:
                out.task.cancel()
        inc = self._incoming.get(tid)
        if inc is not None and inc.peer_device_id == peer_device_id and not inc.progress.is_terminal:
            inc.cancelled = True
            inc.close_file_handle()
            self.staging.cleanup_incomplete(tid)
            inc.inc_dir = None
            inc.progress.state = TransferState.CANCELLED
            inc.progress.error = reason
            inc.progress.updated_monotonic = time.monotonic()
            self._notify()

    def cancel_transfer(self, transfer_id: str, reason: str = "Cancelled by user") -> bool:
        """Cancel any active outgoing or incoming transfer cleanly and remove staged temp files."""
        out = self._outgoing.get(transfer_id)
        if out is not None and not out.progress.is_terminal:
            out.cancelled = True
            out.progress.error = reason
            out.accepted_event.set()
            out.ack_event.set()
            out.complete_event.set()
            if out.task is not None:
                out.task.cancel()
            else:
                out.progress.state = TransferState.CANCELLED
                out.progress.updated_monotonic = time.monotonic()
                self._notify()
            self._send_control(out.peer_device_id, "ft_cancel", transfer_id, {"transfer_id": transfer_id, "reason": reason})
            return True

        inc = self._incoming.get(transfer_id)
        if inc is not None and not inc.progress.is_terminal:
            inc.cancelled = True
            inc.close_file_handle()
            self.staging.cleanup_incomplete(transfer_id)
            inc.inc_dir = None
            inc.progress.state = TransferState.CANCELLED
            inc.progress.error = reason
            inc.progress.updated_monotonic = time.monotonic()
            self._send_control(inc.peer_device_id, "ft_cancel", transfer_id, {"transfer_id": transfer_id, "reason": reason})
            self._notify()
            return True
        return False

    def cancel_for_peer(self, peer_device_id: str, reason: str = "Peer disconnected") -> int:
        """Cancel all active transfers involving `peer_device_id` immediately."""
        count = 0
        for tid, st in list(self._outgoing.items()):
            if st.peer_device_id == peer_device_id and not st.progress.is_terminal:
                if self.cancel_transfer(tid, reason=reason):
                    count += 1
        for tid, st in list(self._incoming.items()):
            if st.peer_device_id == peer_device_id and not st.progress.is_terminal:
                if self.cancel_transfer(tid, reason=reason):
                    count += 1
        return count

    def cancel_outgoing(self, reason: str = "Send disabled") -> int:
        """Cancel all active outgoing file transfers immediately."""
        count = 0
        for tid, st in list(self._outgoing.items()):
            if not st.progress.is_terminal and self.cancel_transfer(tid, reason=reason):
                count += 1
        return count

    def cancel_all(self, reason: str = "Transfers paused") -> int:
        """Cancel all active transfers (used on Pause Sync, Sleep Suspend, or Shutdown)."""
        count = 0
        for tid, st in list(self._outgoing.items()):
            if not st.progress.is_terminal and self.cancel_transfer(tid, reason=reason):
                count += 1
        for tid, st in list(self._incoming.items()):
            if not st.progress.is_terminal and self.cancel_transfer(tid, reason=reason):
                count += 1
        return count
