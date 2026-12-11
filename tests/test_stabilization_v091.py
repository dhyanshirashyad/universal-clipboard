"""Regression gates for the V0.9.1 storage and privacy fixes."""

import sqlite3
import threading

import pytest

from uclip.clipboard import ClipboardRepresentation
from uclip.clipboard.image_codec import _encode_png_from_scanlines
from uclip.clipboard.rich_text import build_cf_html
from uclip.history import HistoryStore
from uclip.history.crypto_vault import HistoryCryptoError
from uclip.history.store import HistoryStoreError
from uclip.storage.privacy_log import PrivacyLogStore
from uclip.storage.settings_store import SettingsRecoveryError, SettingsStore

from test_privacy_v090 import make_controller, pair, wait_for


@pytest.mark.parametrize("damaged", [b"{", b"[]", b'{"lock_enabled":"yes"}'])
def test_invalid_saved_policy_prevents_controller_start(tmp_path, damaged):
    store = SettingsStore(tmp_path)
    assert store.load() == {}
    store.save({"sync_enabled": False, "lock_enabled": True})
    store.path.write_bytes(damaged)
    with pytest.raises(SettingsRecoveryError):
        make_controller(tmp_path)
    assert store.path.read_bytes() == damaged
    assert b'"lock_enabled": true' in store.recovery_path.read_bytes()


def test_settings_read_error_is_not_first_launch(tmp_path, monkeypatch):
    store = SettingsStore(tmp_path)
    store.save({"sync_enabled": False})
    original = type(store.path).read_text

    def deny(path, *args, **kwargs):
        if path == store.path:
            raise PermissionError("Synthetic storage error")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(type(store.path), "read_text", deny)
    with pytest.raises(SettingsRecoveryError):
        make_controller(tmp_path)


@pytest.mark.parametrize("during_migration", [False, True])
def test_history_operational_error_preserves_database(tmp_path, monkeypatch, during_migration):
    controller, _ = make_controller(tmp_path)
    controller.create_history_snippet("Synthetic title", "Synthetic content")
    store = controller.history_store
    store.close()
    before = store.db_path.read_bytes()

    def deny(*args):
        raise sqlite3.OperationalError("Synthetic storage error")

    method = "_apply_migrations" if during_migration else "_connect"
    with monkeypatch.context() as patch:
        patch.setattr(HistoryStore, method, deny)
        with pytest.raises(HistoryStoreError):
            make_controller(tmp_path)
    assert store.db_path.read_bytes() == before
    assert not list(store.history_dir.glob("history.db.corrupt.*"))


def test_corrupt_database_retains_vault_and_failed_quarantine_stops_restart(tmp_path, monkeypatch):
    import uclip.history.store as store_module

    controller, _ = make_controller(tmp_path)
    controller.create_history_snippet("Keep backup", "Fixture metadata and blob")
    store = controller.history_store
    store.close()
    store.db_path.write_bytes(b"synthetic invalid sqlite header" * 12)
    known = next(store.blobs_dir.rglob("*.uclipenc"))
    before = known.read_bytes()
    original = store_module.os.replace

    def deny(source, dest):
        if source == store.blobs_dir:
            raise PermissionError("Synthetic quarantine failure")
        return original(source, dest)

    with monkeypatch.context() as patch:
        patch.setattr(store_module.os, "replace", deny)
        with pytest.raises(HistoryStoreError):
            make_controller(tmp_path)
    assert store.db_path.read_bytes().startswith(b"synthetic")
    assert known.read_bytes() == before
    with pytest.raises(HistoryStoreError):
        make_controller(tmp_path)


def test_backup_rollback_and_missing_blob_preserve_destination(tmp_path, monkeypatch):
    source, _ = make_controller(tmp_path / "source")
    dest, _ = make_controller(tmp_path / "dest")
    collection = source.create_history_collection("Synthetic collection")
    first = source.create_history_snippet("First", "First payload", collection_id=collection.collection_id)
    source.create_history_snippet("Second", "Second payload")
    path = tmp_path / "example.uclipbak"
    password = "synthetic backup passphrase"
    source.export_encrypted_history_backup(path, password)
    prior = path.read_bytes()
    blob = source.history_store._blob_path(first.blob_refs[0].blob_sha256, kind="rep")
    blob.unlink()
    with pytest.raises(HistoryCryptoError, match="missing or damaged"):
        source.export_encrypted_history_backup(path, password)
    assert path.read_bytes() == prior

    add_item = dest.history_store.add_item
    count = 0

    def fail_second(*args, **kwargs):
        nonlocal count
        count += 1
        if count == 2:
            raise OSError("Synthetic disk interruption")
        return add_item(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(dest.history_store, "add_item", fail_second)
        with pytest.raises(OSError):
            dest.restore_encrypted_history_backup(path, password)
    assert not dest.search_history()
    assert not dest.list_history_collections()
    assert not list(dest.history_store.blobs_dir.rglob("*.uclipenc"))
    assert dest.restore_encrypted_history_backup(path, password)["restored"] == 2
    assert dest.extract_history_plain_text(first.item_id) == "First payload"
    assert dest.restore_encrypted_history_backup(path, password)["skipped_existing"] == 2


def test_backup_round_trips_rich_clipboard_and_image(tmp_path):
    source, _ = make_controller(tmp_path / "source")
    dest, _ = make_controller(tmp_path / "dest")
    png = _encode_png_from_scanlines(128, 128, 6, 512, bytes(range(256)) * 256)
    for bundle in (
        (ClipboardRepresentation("text/html", build_cf_html("<strong>Rich sample</strong>")),
         ClipboardRepresentation("text/plain", b"Rich sample")),
        (ClipboardRepresentation("image/png", png),),
    ):
        source.history_manager.record_bundle_async(
            representations=bundle, origin_device_id=source.identity.device_id, origin_device_name="fixture"
        )
    path = tmp_path / "mixed.uclipbak"
    password = "synthetic archive passphrase"
    source.export_encrypted_history_backup(path, password)
    entries = source.search_history()
    assert len(entries) == 2
    assert any(entry.thumbnail_sha256 for entry in entries)
    assert dest.restore_encrypted_history_backup(path, password)["restored"] == 2
    for entry in entries:
        assert source.history_store.read_representation_bytes(entry.item_id) == dest.history_store.read_representation_bytes(entry.item_id)
        if entry.thumbnail_sha256:
            assert source.history_store.read_thumbnail_bytes(entry.thumbnail_sha256) == dest.history_store.read_thumbnail_bytes(entry.thumbnail_sha256)


@pytest.mark.asyncio
async def test_locked_snapshot_hides_inbox_and_collections_until_unlock(tmp_path):
    a, source = make_controller(tmp_path / "a")
    b, _ = make_controller(tmp_path / "b", auto_apply_remote=False)
    try:
        await a.start_async()
        await b.start_async()
        await pair(a, b)
        b.configure_passcode("synthetic-lock-passcode")
        b.set_sync_flags(lock_enabled=True, lock_method="passcode")
        b.create_history_collection("Synthetic collection")
        source.set_local_text("Synthetic preview for privacy regression")
        await wait_for(lambda: bool(b.snapshot().inbox))
        event_id = b.snapshot().inbox[0].event.event_id
        b.lock_privacy()
        assert not b.snapshot().inbox
        assert not b.snapshot().history_collections
        assert not b.apply_inbox_item(event_id)
        assert b.unlock_privacy(passcode="synthetic-lock-passcode")[0]
        assert b.snapshot().inbox[0].event.event_id == event_id
    finally:
        await b.stop_async()
        await a.stop_async()


def test_history_delete_before_item_survives_restart_with_minimal_fields(tmp_path):
    controller, _ = make_controller(tmp_path)
    store = controller.history_store
    store.upsert_remote_sync_item({"item_id": "fixture", "deleted": True, "meta_clock": 5, "updated_at_ms": 99})
    assert store.deletion_version("fixture") == (5, 99)
    store.close()
    store = make_controller(tmp_path)[0].history_store
    store.upsert_remote_sync_item({"item_id": "fixture", "meta_clock": 4, "updated_at_ms": 150})
    assert store.get_entry("fixture") is None
    store.upsert_remote_sync_item({"item_id": "fixture", "deleted": True, "meta_clock": 6, "updated_at_ms": 100})
    assert store.deletion_version("fixture") == (6, 100)
    row = store._conn.execute("SELECT * FROM items WHERE item_id='fixture'").fetchone()
    assert (row["origin_device_id"], row["content_sha256"], row["content_type"], row["byte_length"]) == ("", "", "", 0)
    store.close()


def test_upgrade_from_v2_minimizes_legacy_tombstones_and_keeps_live_history(tmp_path):
    controller, _ = make_controller(tmp_path)
    live = controller.create_history_snippet("Keep", "Unchanged synthetic content")
    store = controller.history_store
    conn = store._conn
    conn.execute("UPDATE schema_meta SET value='2' WHERE key='schema_version'")
    conn.executemany(
        """INSERT INTO items (
            item_id, content_sha256, content_type, availability, sync_state, created_at_ms,
            updated_at_ms, byte_length, origin_device_id, meta_clock, deleted, payload_enc
        ) VALUES (?, 'old-digest', 'plain_text', 'available', ?, 10, 99, 17, 'old-origin', 5, 1, ?)""",
        [("legacy-shared", "local_only", b""), ("legacy-private", "private", b"")],
    )
    conn.commit()
    store.close()

    reopened, _ = make_controller(tmp_path)
    upgraded = reopened.history_store
    try:
        assert upgraded.verify_integrity() == (True, "ok")
        assert reopened.extract_history_plain_text(live.item_id) == "Unchanged synthetic content"
        assert upgraded.deletion_version("legacy-shared") == (5, 99)
        assert upgraded.deletion_version("legacy-private") is None
        row = upgraded._conn.execute("SELECT * FROM items WHERE item_id='legacy-shared'").fetchone()
        assert (row["content_sha256"], row["origin_device_id"], row["byte_length"]) == ("", "", 0)
    finally:
        upgraded.close()


def test_capture_queue_bounds_followup_and_reports_dropped_items(tmp_path, monkeypatch):
    controller, _ = make_controller(tmp_path)
    manager = controller.history_manager
    held = threading.Event()
    working = threading.Event()

    def pause(*_args):
        working.set()
        assert held.wait(10)

    monkeypatch.setattr(manager, "_record_bundle_sync", pause)
    manager.start()
    try:
        rep = ClipboardRepresentation("text/plain", b"x" * (8 * 1024 * 1024))
        for _ in range(20):
            manager.record_bundle_async(representations=(rep,), origin_device_id="test", origin_device_name="test")
        assert working.wait(3)
        assert manager._capture_bytes == 64 * 1024 * 1024
        assert manager.dropped_capture_count == 12
    finally:
        held.set()
        manager.flush()
        manager.stop()
    assert manager._capture_bytes == 0


def test_privacy_log_preserves_bad_ciphertext_and_recovers(tmp_path):
    controller, _ = make_controller(tmp_path)
    log = controller.privacy_log
    log.log_path.write_bytes(b"old damaged ciphertext")
    recovered = PrivacyLogStore(data_dir=tmp_path, secret_store=controller.secret_store)
    assert recovered.list_events()[0].category == "recovery"
    recovered.record(category="test", summary="Synthetic event")
    assert next(tmp_path.glob("privacy_log.uclipenc.unreadable.*")).read_bytes() == b"old damaged ciphertext"
    reopened = PrivacyLogStore(data_dir=tmp_path, secret_store=controller.secret_store)
    assert [event.category for event in reopened.list_events()] == ["test", "recovery"]
