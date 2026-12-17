"""Asynchronous non-blocking coordinator for clipboard history capture, privacy gating, recall, and opt-in sync."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from pathlib import Path
import queue
import re
import threading
import time
import uuid
from typing import Any, Callable
from urllib.parse import urlparse

from uclip.clipboard.base import (
    ClipboardFormatKind,
    ClipboardRepresentation,
    compute_bundle_sha256,
)
from uclip.clipboard.image_codec import ImageCodecError
from uclip.clipboard.rich_text import extract_policy_inspection_text, html_fragment_to_plain_text
from uclip.clipboard.win_files import compute_file_selection_sha256
from uclip.config import AppConfig
from uclip.history.models import (
    HistoryAvailability,
    HistoryCollection,
    HistoryContentType,
    HistoryEntry,
    HistorySearchQuery,
    HistoryStats,
    HistorySyncState,
)
from uclip.history.store import HistoryStore
from uclip.history.thumbnails import make_png_thumbnail
from uclip.sync.policy import SharingPolicy

_URL_ONLY_RE = re.compile(r"^https?://[^\s<>\"']+$", re.IGNORECASE)


def classify_clipboard_content(
    representations: tuple[ClipboardRepresentation, ...],
) -> tuple[HistoryContentType, str, str]:
    """Return `(content_type, preview_text, domain)` from clipboard representations."""
    by_fmt = {r.format_id: r.data for r in representations}
    if ClipboardFormatKind.IMAGE_PNG.value in by_fmt and not by_fmt.get(ClipboardFormatKind.PLAIN_TEXT.value):
        return HistoryContentType.IMAGE, "Image", ""

    plain = by_fmt.get(ClipboardFormatKind.PLAIN_TEXT.value, b"").decode("utf-8", errors="replace")
    stripped = plain.strip()
    if stripped and _URL_ONLY_RE.match(stripped) and ClipboardFormatKind.HTML.value not in by_fmt and ClipboardFormatKind.RTF.value not in by_fmt:
        parsed = urlparse(stripped)
        return HistoryContentType.LINK, stripped[:512], (parsed.netloc or "").lower()

    if ClipboardFormatKind.IMAGE_PNG.value in by_fmt:
        return HistoryContentType.IMAGE, (stripped[:512] if stripped else "Image"), ""

    if ClipboardFormatKind.HTML.value in by_fmt:
        preview = stripped
        if not preview:
            preview = html_fragment_to_plain_text(by_fmt[ClipboardFormatKind.HTML.value].decode("utf-8", errors="replace"))
        return HistoryContentType.HTML, preview[:512], ""

    if ClipboardFormatKind.RTF.value in by_fmt:
        preview = stripped
        if not preview:
            preview = extract_policy_inspection_text(rtf_bytes=by_fmt[ClipboardFormatKind.RTF.value])
        return HistoryContentType.RICH_TEXT, preview[:512], ""

    return HistoryContentType.PLAIN_TEXT, plain[:512], ""


def _category_group_for_type(ctype: HistoryContentType) -> str:
    if ctype in (HistoryContentType.FILE, HistoryContentType.FILES, HistoryContentType.FOLDER):
        return "file"
    if ctype == HistoryContentType.IMAGE:
        return "image"
    if ctype == HistoryContentType.LINK:
        return "link"
    if ctype in (HistoryContentType.HTML, HistoryContentType.RICH_TEXT):
        return "rich"
    return "text"


class HistoryManager:
    """Non-blocking V0.7 clipboard history manager decoupled from live sync latency."""

    def __init__(
        self,
        *,
        config: AppConfig,
        store: HistoryStore,
        local_device_id: str,
        local_device_name: str,
        policy: SharingPolicy | None = None,
        logger: logging.Logger | None = None,
        on_change: Callable[[], None] | None = None,
        on_sync_publish: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.local_device_id = local_device_id
        self.local_device_name = local_device_name
        self.policy = policy or SharingPolicy(config)
        self.logger = logger or logging.getLogger("uclip.history")
        self._on_change = on_change
        self._on_sync_publish = on_sync_publish

        self._lock = threading.Lock()
        self._queue: queue.SimpleQueue[tuple[str, tuple[Any, ...], int] | None] = queue.SimpleQueue()
        self._worker: threading.Thread | None = None
        self._started = False
        self._retention_counter = 0
        self._capture_count = 0
        self._capture_bytes = 0
        self.dropped_capture_count = 0

        # Suppresses duplicate history capture right after recalling an entry to OS clipboard
        self._recall_suppress_sha: dict[str, float] = {}
        self.suppressed_sensitive_count = 0
        self.suppressed_app_count = 0
        self.suppressed_type_count = 0
        self.remote_history_synced_count = 0

    def set_callbacks(
        self,
        *,
        on_change: Callable[[], None] | None = None,
        on_sync_publish: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        if on_change is not None:
            self._on_change = on_change
        if on_sync_publish is not None:
            self._on_sync_publish = on_sync_publish

    def start(self) -> None:
        with self._lock:
            if self._started or (self._worker is not None and self._worker.is_alive()):
                return
            self._started = True
            self._worker = threading.Thread(
                target=self._worker_loop,
                name="uclip-history-worker",
                daemon=True,
            )
            self._worker.start()

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            worker = self._worker
            self._queue.put(None)
        if worker is not None and worker.is_alive():
            worker.join(timeout=3.0)

    def flush(self, timeout: float = 5.0) -> None:
        """Wait for capture work already queued by the worker."""
        done = threading.Event()
        with self._lock:
            worker = self._worker
            if self._started and worker is not None and worker.is_alive():
                self._queue.put(("__flush__", (done,), 0))
            else:
                return
        done.wait(timeout=timeout)

    def _record_capture(self, command: str, payload: tuple[Any, ...], payload_bytes: int) -> None:
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                if not self._started:
                    return
                if self._capture_count >= 128 or self._capture_bytes + payload_bytes > 64 * 1024 * 1024:
                    self.dropped_capture_count += 1
                    if self.dropped_capture_count & (self.dropped_capture_count - 1) == 0:
                        self.logger.warning("History capture queue full; dropped %d captures", self.dropped_capture_count)
                    return
                self._capture_count += 1
                self._capture_bytes += payload_bytes
                self._queue.put((command, payload, payload_bytes))
                return
        self._process_task(command, payload)

    def _notify(self) -> None:
        cb = self._on_change
        if cb is not None:
            try:
                cb()
            except Exception:
                pass

    def mark_recall_suppression(self, content_sha256: str, ttl_s: float = 3.0) -> None:
        with self._lock:
            now = time.monotonic()
            self._recall_suppress_sha = {k: v for k, v in self._recall_suppress_sha.items() if v > now}
            self._recall_suppress_sha[content_sha256] = now + ttl_s

    def _consume_recall_suppression(self, content_sha256: str) -> bool:
        with self._lock:
            now = time.monotonic()
            exp = self._recall_suppress_sha.get(content_sha256)
            if exp is not None and exp > now:
                self._recall_suppress_sha.pop(content_sha256, None)
                return True
            return False

    def _is_excluded(self, *, source_app: str, ctype: HistoryContentType, sensitive_text: str) -> str | None:
        if not self.config.history_enabled or self.config.history_paused:
            return "history_disabled_or_paused"
        if source_app:
            app_low = os.path.basename(source_app).strip().lower()
            excluded_apps = {os.path.basename(a).strip().lower() for a in self.config.history_excluded_apps if a.strip()}
            if app_low in excluded_apps:
                self.suppressed_app_count += 1
                return f"excluded_app:{app_low}"
        cat_group = _category_group_for_type(ctype)
        excluded_types = {t.strip().lower() for t in self.config.history_excluded_types if t.strip()}
        if cat_group in excluded_types or ctype.value in excluded_types:
            self.suppressed_type_count += 1
            return f"excluded_type:{ctype.value}"
        if sensitive_text and self.config.sensitive_pattern_filter:
            reason = self.policy.sensitive_reason(sensitive_text)
            if reason is not None:
                self.suppressed_sensitive_count += 1
                return reason
        return None

    def record_bundle_async(
        self,
        *,
        representations: tuple[ClipboardRepresentation, ...],
        origin_device_id: str,
        origin_device_name: str,
        source_app: str = "",
        is_remote: bool = False,
        from_history_sync: bool = False,
        local_only: bool = False,
    ) -> None:
        """Enqueue a clipboard bundle (text/rich/HTML/image/link) for non-blocking encrypted storage."""
        if not self.config.history_enabled or self.config.history_paused or not representations:
            return
        total_bytes = sum(len(r.data) for r in representations)
        if total_bytes <= 0 or total_bytes > self.config.history_max_item_bytes:
            return

        payload = (
            representations,
            origin_device_id,
            origin_device_name,
            source_app,
            is_remote,
            from_history_sync,
            int(time.time() * 1000),
            local_only,
        )
        self._record_capture("record_bundle", payload, total_bytes)

    def record_file_selection_async(
        self,
        *,
        paths: tuple[str, ...],
        origin_device_id: str,
        origin_device_name: str,
        source_app: str = "",
        is_remote: bool = False,
        total_bytes: int = 0,
        transfer_state: str = "completed",
        local_only: bool = False,
    ) -> None:
        if not self.config.history_enabled or self.config.history_paused or not paths:
            return
        payload = (
            tuple(str(p) for p in paths),
            origin_device_id,
            origin_device_name,
            source_app,
            is_remote,
            int(total_bytes),
            transfer_state,
            int(time.time() * 1000),
            local_only,
        )
        path_bytes = sum(len(path.encode("utf-8", errors="surrogatepass")) for path in payload[0])
        self._record_capture("record_files", payload, path_bytes)

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            cmd, args, payload_bytes = item
            try:
                self._process_task(cmd, args)
            except Exception as exc:
                self.logger.warning(
                    "History background worker error (%s): %s",
                    cmd,
                    exc,
                    extra={"stage": "storage"},
                )

            finally:
                if cmd != "__flush__":
                    with self._lock:
                        self._capture_count -= 1
                        self._capture_bytes -= payload_bytes

    def _process_task(self, cmd: str, args: tuple[Any, ...]) -> None:
        if cmd == "__flush__":
            ev: threading.Event = args[0]
            ev.set()
            return
        if cmd == "record_bundle":
            self._record_bundle_sync(*args)
            return
        if cmd == "record_files":
            self._record_files_sync(*args)

    def _record_bundle_sync(
        self,
        representations: tuple[ClipboardRepresentation, ...],
        origin_device_id: str,
        origin_device_name: str,
        source_app: str,
        is_remote: bool,
        from_history_sync: bool,
        created_at_ms: int,
        local_only: bool = False,
    ) -> HistoryEntry | None:
        sha = compute_bundle_sha256(representations)
        if not is_remote and self._consume_recall_suppression(sha):
            return None

        ctype, preview, domain = classify_clipboard_content(representations)
        by_fmt = {r.format_id: r.data for r in representations}
        plain_s = by_fmt.get(ClipboardFormatKind.PLAIN_TEXT.value, b"").decode("utf-8", errors="replace") if ClipboardFormatKind.PLAIN_TEXT.value in by_fmt else None
        inspect_txt = extract_policy_inspection_text(
            plain_text=plain_s,
            cf_html_bytes=by_fmt.get(ClipboardFormatKind.HTML.value),
            rtf_bytes=by_fmt.get(ClipboardFormatKind.RTF.value),
        )
        excl = self._is_excluded(source_app=source_app, ctype=ctype, sensitive_text=inspect_txt)
        if excl is not None:
            return None

        thumb_png: bytes | None = None
        img_w = 0
        img_h = 0
        png_bytes = by_fmt.get(ClipboardFormatKind.IMAGE_PNG.value)
        if png_bytes:
            try:
                thumb_png, img_w, img_h = make_png_thumbnail(png_bytes, max_input_bytes=self.config.history_max_item_bytes)
            except (ImageCodecError, Exception):
                thumb_png = None

        total_bytes = sum(len(v) for v in by_fmt.values())
        entry = HistoryEntry(
            item_id=uuid.uuid4().hex,
            content_sha256=sha,
            content_type=ctype,
            availability=HistoryAvailability.AVAILABLE,
            sync_state=self._capture_sync_state(is_remote, local_only),
            created_at_ms=created_at_ms,
            updated_at_ms=created_at_ms,
            byte_length=total_bytes,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            source_app=source_app,
            preview_text=preview,
            domain=domain,
            format_ids=tuple(by_fmt.keys()),
            image_width=img_w,
            image_height=img_h,
        )
        stored = self.store.add_item(
            entry,
            blobs_by_format=by_fmt,
            thumbnail_png=thumb_png,
            dedupe_mode="allow" if local_only else self.config.history_dedupe_mode,
        )
        self._maybe_enforce_retention()

        if (
            not is_remote
            and not from_history_sync
            and stored.sync_state != HistorySyncState.PRIVATE
            and self.config.history_sync_enabled
            and self._on_sync_publish is not None
        ):
            self._publish_item_sync(stored, by_fmt=by_fmt, thumb_png=thumb_png)

        self._notify()
        return stored

    def _record_files_sync(
        self,
        paths: tuple[str, ...],
        origin_device_id: str,
        origin_device_name: str,
        source_app: str,
        is_remote: bool,
        total_bytes: int,
        transfer_state: str,
        created_at_ms: int,
        local_only: bool = False,
    ) -> HistoryEntry | None:
        if not paths:
            return None
        first = Path(paths[0])
        if len(paths) == 1 and first.is_dir():
            ctype = HistoryContentType.FOLDER
        elif len(paths) == 1:
            ctype = HistoryContentType.FILE
        else:
            ctype = HistoryContentType.FILES

        excl = self._is_excluded(source_app=source_app, ctype=ctype, sensitive_text="")
        if excl is not None:
            return None

        sel_sha = compute_file_selection_sha256(paths)
        if not is_remote and self._consume_recall_suppression(sel_sha):
            return None

        file_names = tuple(Path(p).name or str(p) for p in paths)
        computed_bytes = total_bytes
        if computed_bytes <= 0:
            total = 0
            for p in paths:
                try:
                    st = Path(p).stat()
                    if not Path(p).is_dir():
                        total += int(st.st_size)
                except OSError:
                    pass
            computed_bytes = total

        entry = HistoryEntry(
            item_id=uuid.uuid4().hex,
            content_sha256=sel_sha,
            content_type=ctype,
            availability=HistoryAvailability.AVAILABLE,
            sync_state=self._capture_sync_state(is_remote, local_only),
            created_at_ms=created_at_ms,
            updated_at_ms=created_at_ms,
            byte_length=computed_bytes,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            source_app=source_app,
            preview_text=", ".join(file_names[:8]),
            format_ids=(ClipboardFormatKind.FILE_DROP.value,),
            file_paths=paths,
            file_names=file_names,
            transfer_state=transfer_state,
        )
        stored = self.store.add_item(
            entry,
            dedupe_mode="allow" if local_only else self.config.history_dedupe_mode,
        )
        self._maybe_enforce_retention()

        if (
            not is_remote and stored.sync_state != HistorySyncState.PRIVATE
            and self.config.history_sync_enabled and self._on_sync_publish is not None
        ):
            # File metadata sync shares safe names & sizes only (never raw filesystem paths).
            self._on_sync_publish("hist_item", {"item": stored.to_sync_dict(), "blobs_b64": {}})

        self._notify()
        return stored

    @staticmethod
    def _capture_sync_state(is_remote: bool, local_only: bool) -> HistorySyncState:
        if local_only:
            return HistorySyncState.PRIVATE
        return HistorySyncState.REMOTE if is_remote else HistorySyncState.LOCAL_ONLY

    def _publish_item_sync(
        self,
        entry: HistoryEntry,
        *,
        by_fmt: dict[str, bytes],
        thumb_png: bytes | None,
    ) -> None:
        if self._on_sync_publish is None:
            return
        total = sum(len(v) for v in by_fmt.values())
        blobs_b64: dict[str, str] = {}
        # Cap inline history sync blobs safely at 1 MiB to preserve interactive bandwidth
        if total <= 1_048_576:
            blobs_b64 = {k: base64.b64encode(v).decode("ascii") for k, v in by_fmt.items()}
        payload: dict[str, Any] = {
            "item": entry.to_sync_dict(),
            "blobs_b64": blobs_b64,
        }
        if thumb_png and len(thumb_png) <= 131_072:
            payload["thumb_b64"] = base64.b64encode(thumb_png).decode("ascii")
        self._on_sync_publish("hist_item", payload)

    def _maybe_enforce_retention(self) -> None:
        self._retention_counter += 1
        if self._retention_counter % 16 == 0:
            self.enforce_retention_now()

    def enforce_retention_now(self) -> int:
        pruned = self.store.enforce_retention(
            max_entries=self.config.history_max_entries,
            max_storage_bytes=self.config.history_max_storage_bytes,
            retention_days=self.config.history_retention_days,
            retention_days_images=self.config.history_retention_days_images,
            retention_days_files=self.config.history_retention_days_files,
            expire_pinned=self.config.history_expire_pinned,
        )
        if pruned:
            self._notify()
        return pruned

    # ── Query & Content Retrieval ──
    def search(self, query: HistorySearchQuery | None = None) -> list[HistoryEntry]:
        return self.store.search(query)

    def get_entry(self, item_id: str) -> HistoryEntry | None:
        return self.store.get_entry(item_id)

    def stats(self) -> HistoryStats:
        return self.store.stats()

    def list_collections(self) -> list[HistoryCollection]:
        return self.store.list_collections()

    def create_collection(self, name: str, *, color_token: str = "accent") -> HistoryCollection:
        col = self.store.create_collection(name, color_token=color_token)
        self._notify()
        return col

    def delete_collection(self, collection_id: str) -> bool:
        ok = self.store.delete_collection(collection_id)
        if ok:
            self._notify()
        return ok

    def create_snippet(
        self,
        title: str,
        text: str,
        *,
        tags: tuple[str, ...] = (),
        collection_id: str = "",
        pinned: bool = True,
    ) -> HistoryEntry:
        """Explicitly create a reusable text snippet directly in persistent history."""
        raw = text.encode("utf-8")
        reps = (ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, raw),)
        sha = compute_bundle_sha256(reps)
        now_ms = int(time.time() * 1000)
        entry = HistoryEntry(
            item_id=uuid.uuid4().hex,
            content_sha256=sha,
            content_type=HistoryContentType.PLAIN_TEXT,
            availability=HistoryAvailability.AVAILABLE,
            sync_state=HistorySyncState.LOCAL_ONLY,
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            byte_length=len(raw),
            origin_device_id=self.local_device_id,
            origin_device_name=self.local_device_name,
            custom_title=title.strip()[:120] or "Snippet",
            preview_text=text[:512],
            format_ids=(ClipboardFormatKind.PLAIN_TEXT.value,),
            is_pinned=pinned,
            is_favorite=pinned,
            is_snippet=True,
            tags=tags,
            collection_id=collection_id,
        )
        stored = self.store.add_item(
            entry,
            blobs_by_format={ClipboardFormatKind.PLAIN_TEXT.value: raw},
            dedupe_mode="allow",
        )
        if self.config.history_sync_enabled and self._on_sync_publish is not None:
            self._publish_item_sync(stored, by_fmt={ClipboardFormatKind.PLAIN_TEXT.value: raw}, thumb_png=None)
        self._notify()
        return stored

    def update_item_metadata(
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
        updated = self.store.update_metadata(
            item_id,
            custom_title=custom_title,
            is_pinned=is_pinned,
            is_favorite=is_favorite,
            is_snippet=is_snippet,
            tags=tags,
            collection_id=collection_id,
        )
        if updated is not None:
            if (
                updated.origin_device_id == self.local_device_id
                and updated.sync_state != HistorySyncState.PRIVATE
                and self.config.history_sync_enabled and self._on_sync_publish is not None
            ):
                self._on_sync_publish("hist_meta", {"item": updated.to_sync_dict()})
            self._notify()
        return updated

    def delete_items(self, item_ids: list[str] | tuple[str, ...]) -> int:
        shareable_entries = []
        if self.config.history_sync_enabled and self._on_sync_publish is not None:
            for item_id in item_ids:
                entry = self.store.get_entry(item_id)
                if entry is not None and entry.sync_state != HistorySyncState.PRIVATE:
                    shareable_entries.append(entry)
        count = self.store.delete_items(item_ids, keep_tombstone=True)
        if count:
            if shareable_entries and self._on_sync_publish is not None:
                for entry in shareable_entries:
                    version = self.store.deletion_version(entry.item_id)
                    if version is None:
                        continue
                    clock, now_ms = version
                    self._on_sync_publish(
                        "hist_delete",
                        {
                            "item_id": entry.item_id, "updated_at_ms": now_ms, "deleted": True,
                            "meta_clock": clock,
                        },
                    )
            self._notify()
        return count

    def clear_category(self, category: str, *, keep_pinned: bool = True) -> int:
        cnt = self.store.clear_category(category, keep_pinned=keep_pinned)
        if cnt:
            self._notify()
        return cnt

    def clear_all(self, *, keep_pinned: bool = False) -> int:
        cnt = self.store.clear_all(keep_pinned=keep_pinned)
        if cnt:
            self._notify()
        return cnt

    def load_recall_payload(
        self,
        item_id: str,
        *,
        plain_only: bool = False,
    ) -> tuple[bool, str, tuple[ClipboardRepresentation, ...] | None, tuple[str, ...] | None, str]:
        """Decrypt & validate an entry for safe copying back to OS clipboard.

        Returns `(ok, message, representations, file_paths, content_sha256)`.
        """
        entry = self.store.get_entry(item_id)
        if entry is None:
            return False, "History entry no longer exists", None, None, ""
        if entry.availability == HistoryAvailability.EXPIRED:
            return False, "History entry has expired", None, None, ""
        if entry.availability == HistoryAvailability.UNAVAILABLE_FILES:
            return False, "Referenced files or folders no longer exist on disk", None, None, ""

        if entry.content_type in (HistoryContentType.FILE, HistoryContentType.FILES, HistoryContentType.FOLDER):
            existing = tuple(p for p in entry.file_paths if os.path.exists(p))
            if not existing:
                return False, "Referenced files or folders no longer exist on disk", None, None, ""
            sel_sha = compute_file_selection_sha256(existing)
            self.mark_recall_suppression(sel_sha)
            self.store.update_metadata(item_id, bump_use_count=True)
            return True, "Copied file selection to clipboard", None, existing, sel_sha

        reps_map = self.store.read_representation_bytes(item_id)
        if plain_only or not reps_map:
            plain_str = self.store.extract_plain_text(item_id)
            if not plain_str and not reps_map:
                return False, "Content payload is metadata-only and unavailable locally", None, None, ""
            reps = (ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, plain_str.encode("utf-8")),)
        else:
            reps = tuple(ClipboardRepresentation(k, v) for k, v in reps_map.items())

        sha = compute_bundle_sha256(reps)
        self.mark_recall_suppression(sha)
        self.store.update_metadata(item_id, bump_use_count=True)
        return True, "Copied historical entry to clipboard", reps, None, sha

    # ── Remote Opt-In History Sync Ingress (Never writes OS clipboard directly) ──
    def handle_remote_sync_message(
        self,
        *,
        peer_device_id: str,
        msg_type: str,
        payload: dict[str, Any],
    ) -> None:
        if not self.config.history_enabled or not self.config.history_sync_enabled:
            return
        if msg_type == "hist_delete":
            iid = str(payload.get("item_id", "")).strip()
            if iid:
                self.store.upsert_remote_sync_item({
                    "item_id": iid, "deleted": True, "updated_at_ms": payload.get("updated_at_ms", 0),
                    "meta_clock": payload.get("meta_clock", 0),
                })
                self._notify()
            return
        if msg_type == "hist_meta":
            raw_item = payload.get("item")
            if isinstance(raw_item, dict) and self.store.get_entry(str(raw_item.get("item_id", ""))) is not None:
                self.store.upsert_remote_sync_item(raw_item)
                self._notify()
            return
        if msg_type == "hist_item":
            raw_item = payload.get("item")
            if not isinstance(raw_item, dict):
                return
            if str(raw_item.get("origin_device_id", "")) != peer_device_id:
                return
            raw_blobs = payload.get("blobs_b64")
            blobs_by_fmt: dict[str, bytes] = {}
            if isinstance(raw_blobs, dict):
                total = 0
                for k, v in raw_blobs.items():
                    if isinstance(k, str) and isinstance(v, str):
                        try:
                            dec = base64.b64decode(v.encode("ascii"), validate=True)
                            total += len(dec)
                            if total <= self.config.history_max_item_bytes:
                                blobs_by_fmt[k] = dec
                        except Exception:
                            pass
            # Enforce recipient sensitive filter cleanly on synced remote text/HTML/RTF
            plain_chk = blobs_by_fmt.get(ClipboardFormatKind.PLAIN_TEXT.value, b"").decode("utf-8", errors="replace") if ClipboardFormatKind.PLAIN_TEXT.value in blobs_by_fmt else str(raw_item.get("preview_text", ""))
            chk = extract_policy_inspection_text(
                plain_text=plain_chk,
                cf_html_bytes=blobs_by_fmt.get(ClipboardFormatKind.HTML.value),
                rtf_bytes=blobs_by_fmt.get(ClipboardFormatKind.RTF.value),
            )
            if chk and self.config.sensitive_pattern_filter and self.policy.sensitive_reason(chk) is not None:
                return
            thumb_bytes: bytes | None = None
            tb64 = payload.get("thumb_b64")
            if isinstance(tb64, str) and tb64:
                try:
                    thumb_bytes = base64.b64decode(tb64.encode("ascii"), validate=True)
                except Exception:
                    thumb_bytes = None
            stored = self.store.upsert_remote_sync_item(
                raw_item,
                blobs_by_format=blobs_by_fmt or None,
                thumbnail_png=thumb_bytes,
            )
            if stored is not None:
                self.remote_history_synced_count += 1
                self._maybe_enforce_retention()
                self._notify()
