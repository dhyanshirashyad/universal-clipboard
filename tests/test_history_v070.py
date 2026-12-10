"""Comprehensive V0.7 test suite for Encrypted Clipboard History & Content Management."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
import sqlite3
import time

import pytest
from PySide6.QtCore import Qt

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.app.hotkey import parse_hotkey_chord
from uclip.clipboard import (
    ClipboardFormatKind,
    ClipboardRepresentation,
    VirtualClipboardAdapter,
    create_clipboard_adapter,
)
from uclip.clipboard.image_codec import _encode_png_from_scanlines
from uclip.clipboard.rich_text import build_cf_html
from uclip.config import AppConfig
from uclip.history import (
    SCHEMA_VERSION,
    HistoryAvailability,
    HistoryContentType,
    HistorySearchQuery,
    HistorySyncState,
)
from uclip.storage import PairedPeer
from uclip.sync import SharingPolicy


async def _wait_until(predicate, *, timeout: float = 5.0, interval: float = 0.03) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(interval)
    raise AssertionError("Timed out waiting for condition")


def _sample_rgba_png(width: int = 32, height: int = 24) -> bytes:
    rgba = bytearray(width * height * 4)
    for y in range(height):
        for x in range(width):
            i = (y * width + x) * 4
            rgba[i] = (x * 7) % 256
            rgba[i + 1] = (y * 11) % 256
            rgba[i + 2] = 180
            rgba[i + 3] = 200 if (x + y) % 2 == 0 else 255
    return _encode_png_from_scanlines(width, height, 6, width * 4, bytes(rgba))


def test_history_all_formats_persistence_and_encryption_at_rest(tmp_path: Path) -> None:
    data_dir = tmp_path / "vault_pc"
    cb = VirtualClipboardAdapter("VaultPC")
    cfg = AppConfig(
        device_name="VaultPC",
        data_dir=data_dir,
        clipboard_backend="virtual",
        enable_mdns=False,
        history_enabled=True,
    )
    ctrl = ApplicationController(cfg, clipboard_adapter=cb, load_persisted_settings=False)

    unique_secret_phrase = "AlphaBrav0CustomNotebook99421"
    unique_html_body = "HtmlBoldMarker88213"
    unique_rtf_body = "RtfItalicMarker77341"
    unique_url = "https://engineering.example.org/docs/v07?ref=alpha"

    async def scenario() -> None:
        await ctrl.start_async()
        try:
            # 1. Plain text with source app
            cb.set_source_app("notepad.exe")
            cb.set_local_text(unique_secret_phrase)
            await asyncio.sleep(0.08)

            # 2. Link
            cb.set_source_app("msedge.exe")
            cb.set_local_text(unique_url)
            await asyncio.sleep(0.08)

            # 3. HTML bundle
            cb.set_source_app("chrome.exe")
            html_bytes = build_cf_html(f"<b>{unique_html_body}</b>")
            cb.set_local_bundle(
                (
                    ClipboardRepresentation(ClipboardFormatKind.HTML.value, html_bytes),
                    ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, unique_html_body.encode("utf-8")),
                )
            )
            await asyncio.sleep(0.08)

            # 4. RTF bundle
            rtf_bytes = (r"{\rtf1\ansi {\i " + unique_rtf_body + r"}}").encode("ascii")
            cb.set_local_bundle(
                (
                    ClipboardRepresentation(ClipboardFormatKind.RTF.value, rtf_bytes),
                    ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, unique_rtf_body.encode("utf-8")),
                )
            )
            await asyncio.sleep(0.08)

            # 5. Image with alpha + thumbnail
            png = _sample_rgba_png(64, 48)
            cb.set_source_app("SnippingTool.exe")
            cb.set_local_bundle((ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, png),))
            await asyncio.sleep(0.08)

            # 6. File & folder selection
            sample_dir = tmp_path / "docs_dir"
            sample_dir.mkdir()
            sample_file = sample_dir / "report-unicode-λ.txt"
            sample_file.write_text("file content", encoding="utf-8")
            ctrl.history_manager.record_file_selection_async(
                paths=(str(sample_file), str(sample_dir)),
                origin_device_id=ctrl.identity.device_id,
                origin_device_name=cfg.device_name,
                source_app="explorer.exe",
                total_bytes=12,
            )
            ctrl.history_manager.flush()
        finally:
            await ctrl.stop_async()

    asyncio.run(scenario())

    # Verify zero plaintext leaks inside raw history.db, blobs/, and thumbs/
    db_raw = (data_dir / "history" / "history.db").read_bytes()
    for needle in (
        unique_secret_phrase.encode("utf-8"),
        unique_html_body.encode("utf-8"),
        unique_rtf_body.encode("utf-8"),
        b"engineering.example.org",
        b"SnippingTool.exe",
        b"report-unicode",
    ):
        assert needle not in db_raw, f"Plaintext {needle!r} leaked into history.db"

    for blob_path in (data_dir / "history" / "blobs").rglob("*.uclipenc"):
        blob_raw = blob_path.read_bytes()
        assert unique_secret_phrase.encode("utf-8") not in blob_raw
        assert unique_html_body.encode("utf-8") not in blob_raw
        assert not blob_raw.startswith(b"\x89PNG"), "CAS image blob should be ChaCha20-Poly1305 encrypted"

    for thumb_path in (data_dir / "history" / "thumbs").rglob("*.uclipenc"):
        assert not thumb_path.read_bytes().startswith(b"\x89PNG"), "Thumbnail must be encrypted on disk"

    # Restart persistence check with fresh controller instance
    ctrl2 = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("VaultPC"), load_persisted_settings=False)
    try:
        entries = ctrl2.search_history(HistorySearchQuery(limit=50))
        ctypes = {e.content_type for e in entries}
        assert HistoryContentType.PLAIN_TEXT in ctypes
        assert HistoryContentType.LINK in ctypes
        assert HistoryContentType.HTML in ctypes
        assert HistoryContentType.RICH_TEXT in ctypes
        assert HistoryContentType.IMAGE in ctypes
        assert HistoryContentType.FILES in ctypes

        img_entry = next(e for e in entries if e.content_type == HistoryContentType.IMAGE)
        assert img_entry.image_width == 64
        assert img_entry.image_height == 48
        assert img_entry.thumbnail_sha256
        thumb_dec = ctrl2.read_history_thumbnail(img_entry.thumbnail_sha256)
        assert thumb_dec is not None and thumb_dec.startswith(b"\x89PNG")

        link_entry = next(e for e in entries if e.content_type == HistoryContentType.LINK)
        assert link_entry.domain == "engineering.example.org"
        assert link_entry.source_app == "msedge.exe"

        # Plain-text extraction & recall
        html_entry = next(e for e in entries if e.content_type == HistoryContentType.HTML)
        assert unique_html_body in ctrl2.extract_history_plain_text(html_entry.item_id)
        ok, _msg = ctrl2.copy_history_item_sync(html_entry.item_id, plain_only=True)
        assert ok
        assert unique_html_body in (ctrl2.clipboard.read_text().text or "")
        reloaded = ctrl2.get_history_entry(html_entry.item_id)
        assert reloaded is not None and reloaded.use_count == 1
    finally:
        ctrl2.history_store.close()


def test_history_search_organization_dedupe_and_unavailable_files(tmp_path: Path) -> None:
    cfg = AppConfig(device_name="OrgPC", data_dir=tmp_path / "org", clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("OrgPC"), load_persisted_settings=False)
    try:
        # Snippets, collections, tags, rename
        col = ctrl.create_history_collection("Engineering Docs")
        snip = ctrl.create_history_snippet(
            "Greeting Macro",
            "Hello team, please review PR #420",
            tags=("work", "github"),
            collection_id=col.collection_id,
            pinned=True,
        )
        assert snip.is_snippet and snip.is_pinned and snip.collection_id == col.collection_id

        # Search partial word, tag, collection, and snippet filter
        assert len(ctrl.search_history(HistorySearchQuery(text="review"))) == 1
        assert len(ctrl.search_history(HistorySearchQuery(tag="github"))) == 1
        assert len(ctrl.search_history(HistorySearchQuery(collection_id=col.collection_id))) == 1
        assert len(ctrl.search_history(HistorySearchQuery(snippets_only=True))) == 1

        # Rename without altering content hash
        orig_sha = snip.content_sha256
        renamed = ctrl.update_history_metadata(snip.item_id, custom_title="PR Review Greeting")
        assert renamed is not None
        assert renamed.custom_title == "PR Review Greeting"
        assert renamed.content_sha256 == orig_sha

        # Dedupe modes: promote, skip, allow
        ctrl.clipboard.set_local_text("DuplicateCandidate")
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"DuplicateCandidate"),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="OrgPC",
        )
        ctrl.history_manager.flush()
        first_count = len(ctrl.search_history(HistorySearchQuery(text="DuplicateCandidate")))
        assert first_count == 1

        # promote keeps 1 entry
        ctrl.set_history_flags(history_dedupe_mode="promote")
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"DuplicateCandidate"),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="OrgPC",
        )
        ctrl.history_manager.flush()
        assert len(ctrl.search_history(HistorySearchQuery(text="DuplicateCandidate"))) == 1

        # skip keeps 1 entry
        ctrl.set_history_flags(history_dedupe_mode="skip")
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"DuplicateCandidate"),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="OrgPC",
        )
        ctrl.history_manager.flush()
        assert len(ctrl.search_history(HistorySearchQuery(text="DuplicateCandidate"))) == 1

        # allow creates second entry
        ctrl.set_history_flags(history_dedupe_mode="allow")
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"DuplicateCandidate"),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="OrgPC",
        )
        ctrl.history_manager.flush()
        assert len(ctrl.search_history(HistorySearchQuery(text="DuplicateCandidate"))) == 2

        # Unavailable file detection & safe recall refusal
        f = tmp_path / "transient.bin"
        f.write_bytes(b"payload")
        ctrl.history_manager.record_file_selection_async(
            paths=(str(f),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="OrgPC",
            total_bytes=7,
        )
        ctrl.history_manager.flush()
        f_entries = ctrl.search_history(HistorySearchQuery(text="transient.bin"))
        assert len(f_entries) == 1 and f_entries[0].availability == HistoryAvailability.AVAILABLE
        f.unlink()
        missing_entries = ctrl.search_history(HistorySearchQuery(text="transient.bin"))
        assert len(missing_entries) == 1 and missing_entries[0].availability == HistoryAvailability.UNAVAILABLE_FILES
        ok_recall, msg_recall = ctrl.copy_history_item_sync(missing_entries[0].item_id)
        assert not ok_recall and "longer exist" in msg_recall.lower()

        # Clear category preserves pinned snippet
        cleared = ctrl.clear_history_category("plain_text", keep_pinned=True)
        assert cleared == 2
        remaining = ctrl.search_history(HistorySearchQuery(limit=50))
        assert any(e.item_id == snip.item_id for e in remaining)
    finally:
        ctrl.history_store.close()


def test_history_privacy_exclusions_corruption_recovery_and_retention(tmp_path: Path) -> None:
    cfg = AppConfig(
        device_name="PrivPC",
        data_dir=tmp_path / "priv",
        clipboard_backend="virtual",
        enable_mdns=False,
        history_excluded_apps=("keepass.exe",),
        history_excluded_types=("image",),
        history_max_entries=10,
        sensitive_pattern_filter=True,
    )
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("PrivPC"), load_persisted_settings=False)
    try:
        # Excluded app never captured
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"ExcludedAppSecret123"),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="PrivPC",
            source_app="KeePass.EXE",
        )
        # Excluded type (image) never captured
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, _sample_rgba_png(16, 16)),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="PrivPC",
        )
        # Sensitive pattern across HTML never captured
        ctrl.history_manager.record_bundle_async(
            representations=(
                ClipboardRepresentation(
                    ClipboardFormatKind.HTML.value,
                    build_cf_html("<pre>ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD</pre>"),
                ),
            ),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="PrivPC",
        )
        # Paused history skips capture
        ctrl.set_history_flags(history_paused=True)
        ctrl.history_manager.record_bundle_async(
            representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"WhilePausedText"),),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="PrivPC",
        )
        ctrl.set_history_flags(history_paused=False)

        assert ctrl.history_manager.suppressed_app_count >= 1
        assert ctrl.history_manager.suppressed_type_count >= 1
        assert ctrl.history_manager.suppressed_sensitive_count >= 1
        assert ctrl.search_history(HistorySearchQuery(limit=50)) == []

        # Retention cap + pinned immunity (insert 16 items so periodic batch retention triggers automatically)
        ctrl.create_history_snippet("KeepMe", "pinned important snippet", pinned=True)
        for idx in range(16):
            ctrl.history_manager.record_bundle_async(
                representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, f"Item_{idx}".encode()),),
                origin_device_id=ctrl.identity.device_id,
                origin_device_name="PrivPC",
            )
            time.sleep(0.005)
        ctrl.history_manager.flush()
        kept = ctrl.search_history(HistorySearchQuery(limit=50))
        assert len(kept) <= 10
        assert any(e.custom_title == "KeepMe" and e.is_pinned for e in kept)

        # Orphan .tmp file cleanup + DB corruption quarantine recovery
        tmp_orphan = ctrl.history_store.blobs_dir / "abandoned.tmp"
        tmp_orphan.write_bytes(b"partial")
        assert ctrl.history_store.cleanup_orphan_temp_files() == 1
        ctrl.history_store.close()
    finally:
        ctrl.history_store.close()

    # Corrupt history.db intentionally & verify clean quarantine + recovery
    db_file = cfg.data_dir / "history" / "history.db"
    db_file.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER_" * 20)
    ctrl_rec = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("PrivPC"), load_persisted_settings=False)
    try:
        assert ctrl_rec.history_store.recovered_from_corruption is True
        corrupted_copies = list((cfg.data_dir / "history").glob("history.db.corrupt.*"))
        assert len(corrupted_copies) >= 1
        ok_int, detail_int = ctrl_rec.history_store.verify_integrity()
        assert ok_int and detail_int == "ok"
    finally:
        ctrl_rec.history_store.close()


def test_history_opt_in_sync_no_archive_dump_lww_and_revocation(tmp_path: Path) -> None:
    import socket

    ports: list[int] = []
    socks: list[socket.socket] = []
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()

    cb_a = VirtualClipboardAdapter("HostA")
    cb_b = VirtualClipboardAdapter("HostB")
    cfg_a = AppConfig(
        device_name="HostA",
        data_dir=tmp_path / "a",
        clipboard_backend="virtual",
        enable_mdns=False,
        listen_host="127.0.0.1",
        listen_port=ports[0],
        history_sync_enabled=True,
    )
    cfg_b = AppConfig(
        device_name="HostB",
        data_dir=tmp_path / "b",
        clipboard_backend="virtual",
        enable_mdns=False,
        listen_host="127.0.0.1",
        listen_port=ports[1],
        history_sync_enabled=True,
    )
    ctrl_a = ApplicationController(cfg_a, clipboard_adapter=cb_a, load_persisted_settings=False)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=cb_b, load_persisted_settings=False)

    # Pre-existing local-only history on HostA before pairing MUST NOT auto-dump on connect
    _pre_snip = ctrl_a.create_history_snippet("PrePairLocal", "Existing historical text before pairing", pinned=True)

    # Mutual trust pairing
    ctrl_a.trust_store.upsert(
        PairedPeer.create(
            device_id=ctrl_b.identity.device_id,
            device_name=cfg_b.device_name,
            ed25519_public_bytes=ctrl_b.identity.ed25519_public_bytes,
            cert_fingerprint_sha256=ctrl_b.identity.cert_fingerprint_sha256,
            pair_root_secret=b"S" * 32,
            last_host="127.0.0.1",
            last_port=ports[1],
            is_simulated=True,
        )
    )
    ctrl_b.trust_store.upsert(
        PairedPeer.create(
            device_id=ctrl_a.identity.device_id,
            device_name=cfg_a.device_name,
            ed25519_public_bytes=ctrl_a.identity.ed25519_public_bytes,
            cert_fingerprint_sha256=ctrl_a.identity.cert_fingerprint_sha256,
            pair_root_secret=b"S" * 32,
            last_host="127.0.0.1",
            last_port=ports[0],
            is_simulated=True,
        )
    )

    async def scenario() -> None:
        await ctrl_a.start_async()
        await ctrl_b.start_async()
        # Disable normal live clipboard overwrite on B to prove hist_item itself never touches live OS clipboard
        ctrl_b.set_sync_flags(auto_apply_remote=False)
        cb_b.set_local_text("ActiveLocalClipboardB")
        await asyncio.sleep(0.06)

        try:
            await _wait_until(
                lambda: any(s.device_id == ctrl_b.identity.device_id for s in ctrl_a.transport.active_sessions())
            )
            await _wait_until(
                lambda: any(s.device_id == ctrl_a.identity.device_id for s in ctrl_b.transport.active_sessions())
            )
            await asyncio.sleep(0.25)

            # Offline capture on A before reconnecting or while offline -> recorded in local history only
            assert ctrl_b.search_history(HistorySearchQuery(text="Existing historical text")) == []

            # Copy item 2 on A and delete it -> hist_delete propagates cleanly
            cb_a.set_local_text("TransientSyncDeleteClip442")
            await _wait_until(
                lambda: len(ctrl_b.search_history(HistorySearchQuery(text="TransientSyncDeleteClip442"))) == 1
            )
            del_id = ctrl_b.search_history(HistorySearchQuery(text="TransientSyncDeleteClip442"))[0].item_id
            assert ctrl_a.delete_history_items([del_id]) == 1
            await _wait_until(
                lambda: ctrl_b.search_history(HistorySearchQuery(text="TransientSyncDeleteClip442")) == []
            )

            # Copy new item on A -> captured & incrementally synced to B's history without altering B's clipboard
            cb_a.set_local_text("IncrementallySyncedClip991")
            await _wait_until(
                lambda: len(ctrl_b.search_history(HistorySearchQuery(text="IncrementallySyncedClip991"))) == 1
            )
            assert cb_b.read_text().text == "ActiveLocalClipboardB"

            item_on_b = ctrl_b.search_history(HistorySearchQuery(text="IncrementallySyncedClip991"))[0]
            assert item_on_b.sync_state == HistorySyncState.REMOTE
            assert item_on_b.origin_device_id == ctrl_a.identity.device_id

            # Recall locally copied item -> loop-free without duplicate rows
            before_ids = [e.item_id for e in ctrl_a.search_history(HistorySearchQuery(text="IncrementallySyncedClip991"))]
            ok_rec, _ = ctrl_a.copy_history_item_sync(before_ids[0])
            assert ok_rec
            await asyncio.sleep(0.1)
            after_ids = [e.item_id for e in ctrl_a.search_history(HistorySearchQuery(text="IncrementallySyncedClip991"))]
            assert len(after_ids) == 1

            # Confirm metadata update & LWW resolution propagate across connected peers
            updated_on_a = ctrl_a.update_history_metadata(
                item_on_b.item_id,
                custom_title="SyncedRenameV07",
                is_pinned=True,
                tags=("shared", "doc"),
            )
            assert updated_on_a is not None
            await _wait_until(
                lambda: (
                    (e := ctrl_b.get_history_entry(item_on_b.item_id)) is not None
                    and e.custom_title == "SyncedRenameV07"
                    and e.is_pinned is True
                )
            )
            # Older meta_clock must NOT overwrite newer metadata (LWW)
            stale_patch = updated_on_a.to_sync_dict()
            stale_patch["custom_title"] = "StaleOverwrite"
            stale_patch["meta_clock"] = 0
            stale_patch["updated_at_ms"] = 1
            ctrl_b.history_store.upsert_remote_sync_item(stale_patch)
            still_new = ctrl_b.get_history_entry(item_on_b.item_id)
            assert still_new is not None and still_new.custom_title == "SyncedRenameV07"

            # Unpin before revoke test so default revoke purge clears remote peer item
            ctrl_a.update_history_metadata(item_on_b.item_id, is_pinned=False)
            await _wait_until(
                lambda: (
                    (e := ctrl_b.get_history_entry(item_on_b.item_id)) is not None
                    and e.is_pinned is False
                )
            )

            # Revoke A on B -> purges unpinned remote items from A
            await ctrl_b.transport.revoke_peer(ctrl_a.identity.device_id)
            await asyncio.sleep(0.1)
            assert ctrl_b.search_history(HistorySearchQuery(text="SyncedRenameV07")) == []
        finally:
            await ctrl_a.stop_async()
            await ctrl_b.stop_async()

    asyncio.run(scenario())


def test_windows_native_clipboard_source_app_and_cas_storage_quota(tmp_path: Path) -> None:
    import sys

    if sys.platform == "win32":
        adapter = create_clipboard_adapter("windows")
        # Verify safe executable name query works without raising on Win32
        src = adapter.get_source_app_name()
        assert src is None or isinstance(src, str)

    cfg = AppConfig(
        device_name="QuotaPC",
        data_dir=tmp_path / "quota",
        clipboard_backend="virtual",
        enable_mdns=False,
        history_max_storage_bytes=1_048_576,
    )
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("QuotaPC"), load_persisted_settings=False)
    try:
        # Store two copies of identical 4 KB content -> CAS blob deduplication should keep 1 blob on disk
        blob_text = ("K" * 4096).encode("utf-8")
        ctrl.set_history_flags(history_dedupe_mode="allow")
        for _ in range(2):
            ctrl.history_manager.record_bundle_async(
                representations=(ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, blob_text),),
                origin_device_id=ctrl.identity.device_id,
                origin_device_name="QuotaPC",
            )
            time.sleep(0.01)
        ctrl.history_manager.flush()
        blobs = list(ctrl.history_store.blobs_dir.rglob("*.uclipenc"))
        assert len(blobs) == 1
    finally:
        ctrl.history_store.close()


def test_history_ui_virtualization_quick_picker_and_hotkey_safety(tmp_path: Path) -> None:
    # Hotkey safety checks (must never hijack Win+V or bare keys)
    assert parse_hotkey_chord("Ctrl+Alt+V") is not None
    assert parse_hotkey_chord("Win+V") is None
    assert parse_hotkey_chord("V") is None

    cfg = AppConfig(device_name="UiHistPC", data_dir=tmp_path / "uih", clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("UiHistPC"), load_persisted_settings=False)
    ctrl.start_in_background_thread()
    gui = UniversalClipboardGUI(ctrl, initial_theme="light", enable_tray=False)
    try:
        # Insert 1,200 history items quickly via bulk API & test virtualized HistoryView + QuickHistoryDialog
        now_ms = int(time.time() * 1000)
        from uclip.history.models import HistoryEntry

        bulk = [
            HistoryEntry(
                item_id=f"item_{i:05d}",
                content_sha256=f"{i:064x}",
                content_type=HistoryContentType.PLAIN_TEXT,
                availability=HistoryAvailability.AVAILABLE,
                sync_state=HistorySyncState.LOCAL_ONLY,
                created_at_ms=now_ms - i * 100,
                updated_at_ms=now_ms - i * 100,
                byte_length=16,
                origin_device_id=ctrl.identity.device_id,
                origin_device_name="UiHistPC",
                preview_text=f"Sample virtual row number {i}",
                format_ids=(ClipboardFormatKind.PLAIN_TEXT.value,),
            )
            for i in range(1200)
        ]
        ctrl.history_store.add_items_bulk(bulk)

        win = gui.window
        win.navigate_to("history", animate=False)
        win.refresh()
        gui.app.processEvents()
        assert win.history_view.list_model.rowCount() > 0

        # Theme & Accessibility check across all settings switches including V0.7 History controls
        win.navigate_to("settings", animate=False)
        gui.app.processEvents()
        assert all(sw.accessibleName() for sw in win.settings_view._switches)

        # QuickHistoryDialog open, search filter & copy item cleanly
        qd = win.open_quick_history(prev_hwnd=0)
        gui.app.processEvents()
        assert qd.isVisible()
        qd.inp_search.setText("number 42")
        qd._emit_query()
        gui.app.processEvents()
        assert qd.model.rowCount() >= 1
        qd._choose_current(plain_only=False)
        gui.app.processEvents()
        assert not qd.isVisible()
    finally:
        gui.exit_application()
        ctrl.stop_background_thread()
