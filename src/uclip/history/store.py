"""Encrypted, content-addressed, SQLite-WAL persistent clipboard history store."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid
import sys
from typing import Iterable

from uclip.history.crypto_vault import (
    HistoryCryptoError,
    HistoryCryptoVault,
    load_or_create_history_master_key,
)
from uclip.history.models import (
    HistoryAvailability,
    HistoryBlobRef,
    HistoryCollection,
    HistoryContentType,
    HistoryEntry,
    HistorySearchQuery,
    HistoryStats,
    HistorySyncState,
)
from uclip.storage.secret_store import SecretStore

SCHEMA_VERSION = 3


_TOMBSTONE_FIELDS = """
    content_sha256='', content_type='', availability='', sync_state='',
    created_at_ms=0, byte_length=0, origin_device_id='', is_pinned=0,
    is_favorite=0, is_snippet=0, collection_id='', use_count=0,
    expires_at_ms=NULL, payload_enc=?
"""


class HistoryStoreError(RuntimeError):
    """Raised when persistent history initialization or I/O fails unrecoverably."""


class HistoryStore:
    """Thread-safe encrypted SQLite + CAS vault for local & optionally synced clipboard history."""

    def __init__(
        self,
        *,
        history_dir: Path,
        secret_store: SecretStore,
        encrypt_at_rest: bool = True,
        logger: logging.Logger | None = None,
    ) -> None:
        self.history_dir = Path(history_dir)
        self.db_path = self.history_dir / "history.db"
        self.blobs_dir = self.history_dir / "blobs"
        self.thumbs_dir = self.history_dir / "thumbs"
        self.history_dir.mkdir(parents=True, exist_ok=True)
        if (self.history_dir / "recovery-in-progress").exists():
            raise HistoryStoreError(f"History recovery was interrupted. Preserve and inspect {self.history_dir} before restarting.")

        self.logger = logger or logging.getLogger("uclip.history")
        self.encrypt_at_rest = encrypt_at_rest
        self._secret_store = secret_store
        master_key = load_or_create_history_master_key(secret_store)
        self.vault = HistoryCryptoVault(master_key)
        self._lock = threading.RLock()
        self.recovered_from_corruption = False

        self._conn = self._open_and_init_db()
        self.blobs_dir.mkdir(exist_ok=True)
        self.thumbs_dir.mkdir(exist_ok=True)
        self._cached_stats: HistoryStats | None = None
        self._restore_files: list[Path] | None = None
        self.cleanup_orphan_temp_files()

    @contextmanager
    def backup_restore_transaction(self):
        """Commit restored entries and collections together, or roll back the import."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            self._restore_files = []
            try:
                yield
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                for path in reversed(self._restore_files):
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        self.logger.warning("A restore staging file will be cleaned up on restart")
                raise
            finally:
                self._restore_files = None
                self._invalidate_stats_cache()

    def _invalidate_stats_cache(self) -> None:
        self._cached_stats = None

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-16384")
            conn.execute("PRAGMA mmap_size=67108864")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            return conn
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise

    def _open_and_init_db(self) -> sqlite3.Connection:
        conn = None
        try:
            conn = self._connect()
            chk = conn.execute("PRAGMA quick_check(1)").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise HistoryStoreError("History integrity check failed. Preserve the profile before recovery.")
        except sqlite3.DatabaseError as exc:
            if conn is not None:
                conn.close()
            code = getattr(exc, "sqlite_errorcode", 0) & 0xff
            if code not in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
                raise HistoryStoreError(
                    "History could not be opened. Check storage access and close other instances before retrying."
                ) from exc
            self._quarantine_corrupt_database()
            self.recovered_from_corruption = True
            conn = self._connect()
        except BaseException:
            if conn is not None:
                conn.close()
            raise
        try:
            # Migration failures are operational errors, even if SQLite reports corruption.
            self._apply_migrations(conn)
            return conn
        except sqlite3.DatabaseError as exc:
            conn.close()
            raise HistoryStoreError("History migration failed. Preserve the profile and retry after resolving the storage error.") from exc
        except BaseException:
            conn.close()
            raise

    def _quarantine_corrupt_database(self) -> None:
        # Preserve the CAS vault together with the database it belongs to.
        quarantine = self.history_dir / f"history.db.corrupt.{uuid.uuid4().hex}"
        marker = self.history_dir / "recovery-in-progress"
        moved: list[tuple[Path, Path]] = []
        try:
            marker.write_text(quarantine.name, encoding="utf-8")
            quarantine.mkdir()
            sources = [
                self.db_path.with_name(self.db_path.name + suffix)
                for suffix in ("-wal", "-shm", "")
            ]
            for source in (*sources, self.blobs_dir, self.thumbs_dir):
                if source.exists():
                    destination = quarantine / source.name
                    os.replace(source, destination)
                    moved.append((source, destination))
            marker.unlink()
        except OSError as exc:
            for source, destination in reversed(moved):
                try:
                    os.replace(destination, source)
                except OSError:
                    self.logger.error("History recovery requires manual restoration of preserved database files")
            raise HistoryStoreError(f"History files could not be quarantined safely. Inspect {quarantine} before retrying.") from exc

    def _apply_migrations(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        current_ver = int(row[0]) if row is not None else 0
        if current_ver > SCHEMA_VERSION:
            raise HistoryStoreError(
                f"Unsupported future history schema version {current_ver} (supported <= {SCHEMA_VERSION})"
            )
        if current_ver < 1:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS collections (
                    collection_id TEXT PRIMARY KEY,
                    updated_at_ms INTEGER NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    payload_enc BLOB NOT NULL
                );

                CREATE TABLE IF NOT EXISTS items (
                    item_rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_id TEXT UNIQUE NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    availability TEXT NOT NULL,
                    sync_state TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    byte_length INTEGER NOT NULL,
                    origin_device_id TEXT NOT NULL,
                    is_pinned INTEGER NOT NULL DEFAULT 0,
                    is_favorite INTEGER NOT NULL DEFAULT 0,
                    is_snippet INTEGER NOT NULL DEFAULT 0,
                    collection_id TEXT NOT NULL DEFAULT '',
                    use_count INTEGER NOT NULL DEFAULT 0,
                    expires_at_ms INTEGER,
                    meta_clock INTEGER NOT NULL DEFAULT 0,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    payload_enc BLOB NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_items_sha
                    ON items(deleted, content_sha256);
                CREATE INDEX IF NOT EXISTS idx_items_recent
                    ON items(deleted, is_pinned DESC, updated_at_ms DESC, item_rowid DESC);
                CREATE INDEX IF NOT EXISTS idx_items_type
                    ON items(deleted, content_type, updated_at_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_items_collection
                    ON items(deleted, collection_id, updated_at_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_items_origin
                    ON items(deleted, origin_device_id, updated_at_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_items_expires
                    ON items(deleted, expires_at_ms);

                CREATE TABLE IF NOT EXISTS blobs (
                    blob_sha256 TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    plain_bytes INTEGER NOT NULL,
                    enc_bytes INTEGER NOT NULL,
                    ref_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS item_tokens (
                    token_hmac INTEGER NOT NULL,
                    item_rowid INTEGER NOT NULL,
                    PRIMARY KEY (token_hmac, item_rowid)
                ) WITHOUT ROWID;

                CREATE INDEX IF NOT EXISTS idx_tokens_rowid
                    ON item_tokens(item_rowid);
                """
            )
        if current_ver < 2:
            conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_items_stats_cover
                    ON items(deleted, content_type, byte_length, is_pinned, is_favorite, is_snippet);
                """
            )
        if current_ver < 3:
            conn.execute("DELETE FROM items WHERE deleted=1 AND sync_state=?", (HistorySyncState.PRIVATE.value,))
            conn.execute(
                f"UPDATE items SET {_TOMBSTONE_FIELDS} WHERE deleted=1",
                (b"",),
            )
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            conn.execute(
                "INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('created_at_ms', ?)",
                (str(int(time.time() * 1000)),),
            )
            conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def verify_integrity(self) -> tuple[bool, str]:
        """Run SQLite quick integrity check and schema version validation."""
        with self._lock:
            try:
                chk = self._conn.execute("PRAGMA quick_check(1)").fetchone()
                if not chk or str(chk[0]).lower() != "ok":
                    return False, f"SQLite quick_check failed: {chk}"
                row = self._conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
                if row is None or int(row[0]) != SCHEMA_VERSION:
                    return False, "Missing or unexpected schema_version"
                return True, "ok"
            except sqlite3.DatabaseError as exc:
                return False, str(exc)

    def _blob_path(self, sha256_hex: str, *, kind: str) -> Path:
        root = self.thumbs_dir if kind == "thumb" else self.blobs_dir
        sub = root / sha256_hex[:2]
        if sys.platform == "win32" and len(str(sub)) >= 200 and not str(sub).startswith("\\\\?\\"):
            sub = Path("\\\\?\\" + str(sub.resolve()))
        sub.mkdir(parents=True, exist_ok=True)
        return sub / f"{sha256_hex}.uclipenc"

    def _write_cas_blob(self, conn: sqlite3.Connection, raw: bytes, *, kind: str) -> tuple[str, int]:
        sha = hashlib.sha256(raw).hexdigest()
        dest = self._blob_path(sha, kind=kind)
        row = conn.execute("SELECT enc_bytes, ref_count FROM blobs WHERE blob_sha256=?", (sha,)).fetchone()
        if dest.exists() and row is not None:
            conn.execute("UPDATE blobs SET ref_count = ref_count + 1 WHERE blob_sha256=?", (sha,))
            return sha, int(row["enc_bytes"])

        data_to_write = (
            self.vault.encrypt_blob(raw, sha256_hex=sha, kind=kind) if self.encrypt_at_rest else raw
        )
        tmp = dest.with_name(f".{sha[:12]}.{uuid.uuid4().hex[:6]}.tmp")
        if self._restore_files is not None:
            self._restore_files.append(tmp)
            if not dest.exists():
                self._restore_files.append(dest)
        tmp.write_bytes(data_to_write)
        os.replace(tmp, dest)
        enc_len = len(data_to_write)
        if row is None:
            conn.execute(
                "INSERT INTO blobs(blob_sha256, kind, plain_bytes, enc_bytes, ref_count) VALUES (?, ?, ?, ?, 1)",
                (sha, kind, len(raw), enc_len),
            )
        else:
            conn.execute(
                "UPDATE blobs SET enc_bytes=?, ref_count = ref_count + 1 WHERE blob_sha256=?",
                (enc_len, sha),
            )
        return sha, enc_len

    def _decrement_cas_ref(self, conn: sqlite3.Connection, sha256_hex: str, *, kind: str) -> None:
        if not sha256_hex:
            return
        conn.execute("UPDATE blobs SET ref_count = MAX(0, ref_count - 1) WHERE blob_sha256=?", (sha256_hex,))
        row = conn.execute("SELECT ref_count, kind FROM blobs WHERE blob_sha256=?", (sha256_hex,)).fetchone()
        if row is not None and int(row["ref_count"]) <= 0:
            conn.execute("DELETE FROM blobs WHERE blob_sha256=?", (sha256_hex,))
            p = self._blob_path(sha256_hex, kind=str(row["kind"] or kind))
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass

    def _read_cas_blob(self, sha256_hex: str, *, kind: str) -> bytes | None:
        p = self._blob_path(sha256_hex, kind=kind)
        if not p.exists():
            return None
        raw = p.read_bytes()
        if self.encrypt_at_rest:
            return self.vault.decrypt_blob(raw, sha256_hex=sha256_hex, kind=kind)
        return raw

    def _encode_payload(self, obj: dict[str, object], *, key_id: str) -> bytes:
        if self.encrypt_at_rest:
            return self.vault.encrypt_row_dict(obj, item_id=key_id)
        return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")

    def _decode_payload(self, raw_blob: bytes, *, key_id: str) -> dict[str, object]:
        if not raw_blob:
            return {}
        if self.encrypt_at_rest:
            return self.vault.decrypt_row_dict(raw_blob, item_id=key_id)
        return json.loads(raw_blob.decode("utf-8"))

    @staticmethod
    def _entry_to_payload_dict(entry: HistoryEntry) -> dict[str, object]:
        return {
            "origin_device_name": entry.origin_device_name,
            "source_app": entry.source_app,
            "custom_title": entry.custom_title,
            "preview_text": entry.preview_text,
            "domain": entry.domain,
            "format_ids": list(entry.format_ids),
            "blob_refs": [
                {
                    "format_id": b.format_id,
                    "blob_sha256": b.blob_sha256,
                    "byte_length": b.byte_length,
                    "encrypted_bytes": b.encrypted_bytes,
                }
                for b in entry.blob_refs
            ],
            "thumbnail_sha256": entry.thumbnail_sha256,
            "image_width": entry.image_width,
            "image_height": entry.image_height,
            "file_paths": list(entry.file_paths),
            "file_names": list(entry.file_names),
            "tags": list(entry.tags),
            "transfer_state": entry.transfer_state,
        }

    def _row_to_entry(
        self,
        row: sqlite3.Row,
        *,
        check_files: bool = True,
        path_exists_cache: dict[str, bool] | None = None,
    ) -> HistoryEntry:
        item_id = str(row["item_id"])
        meta = self._decode_payload(bytes(row["payload_enc"]), key_id=item_id)
        blob_refs = tuple(
            HistoryBlobRef(
                format_id=str(b["format_id"]),
                blob_sha256=str(b["blob_sha256"]),
                byte_length=int(b["byte_length"]),
                encrypted_bytes=int(b.get("encrypted_bytes", 0)),
            )
            for b in meta.get("blob_refs", ())
            if isinstance(b, dict)
        )
        ctype = HistoryContentType(str(row["content_type"]))
        avail = HistoryAvailability(str(row["availability"]))
        file_paths = tuple(str(x) for x in meta.get("file_paths", ()))
        if (
            check_files
            and avail == HistoryAvailability.AVAILABLE
            and ctype in (HistoryContentType.FILE, HistoryContentType.FILES, HistoryContentType.FOLDER)
        ):
            def _exists(p: str) -> bool:
                if path_exists_cache is None:
                    return os.path.exists(p)
                res = path_exists_cache.get(p)
                if res is None:
                    res = os.path.exists(p)
                    path_exists_cache[p] = res
                return res

            if not file_paths or not any(_exists(p) for p in file_paths):
                avail = HistoryAvailability.UNAVAILABLE_FILES

        return HistoryEntry(
            item_id=item_id,
            content_sha256=str(row["content_sha256"]),
            content_type=ctype,
            availability=avail,
            sync_state=HistorySyncState(str(row["sync_state"])),
            created_at_ms=int(row["created_at_ms"]),
            updated_at_ms=int(row["updated_at_ms"]),
            byte_length=int(row["byte_length"]),
            origin_device_id=str(row["origin_device_id"]),
            origin_device_name=str(meta.get("origin_device_name", "")),
            source_app=str(meta.get("source_app", "")),
            custom_title=str(meta.get("custom_title", "")),
            preview_text=str(meta.get("preview_text", "")),
            domain=str(meta.get("domain", "")),
            format_ids=tuple(str(x) for x in meta.get("format_ids", ())),
            blob_refs=blob_refs,
            thumbnail_sha256=str(meta.get("thumbnail_sha256", "")),
            image_width=int(meta.get("image_width", 0)),
            image_height=int(meta.get("image_height", 0)),
            file_paths=file_paths,
            file_names=tuple(str(x) for x in meta.get("file_names", ())),
            is_pinned=bool(row["is_pinned"]),
            is_favorite=bool(row["is_favorite"]),
            is_snippet=bool(row["is_snippet"]),
            tags=tuple(str(x) for x in meta.get("tags", ())),
            collection_id=str(row["collection_id"] or ""),
            use_count=int(row["use_count"]),
            transfer_state=str(meta.get("transfer_state", "")),
            expires_at_ms=int(row["expires_at_ms"]) if row["expires_at_ms"] is not None else None,
            meta_clock=int(row["meta_clock"]),
            deleted=bool(row["deleted"]),
        )

    def _replace_item_tokens(self, conn: sqlite3.Connection, rowid: int, entry: HistoryEntry) -> None:
        conn.execute("DELETE FROM item_tokens WHERE item_rowid=?", (rowid,))
        hashes = self.vault.index_hashes_for_text(
            preview_text=entry.preview_text,
            custom_title=entry.custom_title,
            domain=entry.domain,
            source_app=entry.source_app,
            file_names=entry.file_names,
            tags=entry.tags,
        )
        if hashes:
            conn.executemany(
                "INSERT OR IGNORE INTO item_tokens(token_hmac, item_rowid) VALUES (?, ?)",
                [(h, rowid) for h in hashes],
            )

    def add_item(
        self,
        entry: HistoryEntry,
        *,
        blobs_by_format: dict[str, bytes] | None = None,
        thumbnail_png: bytes | None = None,
        dedupe_mode: str = "promote",
    ) -> HistoryEntry:
        """Persist a history entry (deduplicating CAS blobs & handling dedupe policy)."""
        blobs_map = blobs_by_format or {}
        with self._lock:
            if dedupe_mode in ("promote", "skip"):
                existing = self._conn.execute(
                    "SELECT * FROM items WHERE deleted=0 AND content_sha256=? AND sync_state<>? "
                    "ORDER BY updated_at_ms DESC LIMIT 1",
                    (entry.content_sha256, HistorySyncState.PRIVATE.value),
                ).fetchone()
                if existing is not None:
                    cur = self._row_to_entry(existing, check_files=False)
                    if dedupe_mode == "skip":
                        return cur
                    # "promote": bump timestamp/order cleanly while preserving pin, favorite, tags, custom_title
                    new_ts = max(cur.updated_at_ms, entry.updated_at_ms)
                    cur.updated_at_ms = new_ts
                    if entry.source_app and not cur.source_app:
                        cur.source_app = entry.source_app
                    if entry.file_paths:
                        cur.file_paths = entry.file_paths
                        cur.availability = entry.availability
                    payload_enc = self._encode_payload(self._entry_to_payload_dict(cur), key_id=cur.item_id)
                    self._conn.execute(
                        "UPDATE items SET updated_at_ms=?, availability=?, payload_enc=? WHERE item_id=?",
                        (new_ts, cur.availability.value, payload_enc, cur.item_id),
                    )
                    self._replace_item_tokens(self._conn, int(existing["item_rowid"]), cur)
                    self._invalidate_stats_cache()
                    if self._restore_files is None:
                        self._conn.commit()
                    return cur

            stored_refs: list[HistoryBlobRef] = []
            for fmt_id, raw_bytes in blobs_map.items():
                sha, enc_len = self._write_cas_blob(self._conn, raw_bytes, kind="rep")
                stored_refs.append(
                    HistoryBlobRef(
                        format_id=fmt_id,
                        blob_sha256=sha,
                        byte_length=len(raw_bytes),
                        encrypted_bytes=enc_len,
                    )
                )

            thumb_sha = ""
            if thumbnail_png:
                thumb_sha, _ = self._write_cas_blob(self._conn, thumbnail_png, kind="thumb")

            stored = HistoryEntry(
                item_id=entry.item_id,
                content_sha256=entry.content_sha256,
                content_type=entry.content_type,
                availability=entry.availability,
                sync_state=entry.sync_state,
                created_at_ms=entry.created_at_ms,
                updated_at_ms=entry.updated_at_ms,
                byte_length=entry.byte_length,
                origin_device_id=entry.origin_device_id,
                origin_device_name=entry.origin_device_name,
                source_app=entry.source_app,
                custom_title=entry.custom_title,
                preview_text=entry.preview_text,
                domain=entry.domain,
                format_ids=entry.format_ids or tuple(blobs_map.keys()),
                blob_refs=tuple(stored_refs) if stored_refs else entry.blob_refs,
                thumbnail_sha256=thumb_sha or entry.thumbnail_sha256,
                image_width=entry.image_width,
                image_height=entry.image_height,
                file_paths=entry.file_paths,
                file_names=entry.file_names,
                is_pinned=entry.is_pinned,
                is_favorite=entry.is_favorite,
                is_snippet=entry.is_snippet,
                tags=entry.tags,
                collection_id=entry.collection_id,
                use_count=entry.use_count,
                transfer_state=entry.transfer_state,
                expires_at_ms=entry.expires_at_ms,
                meta_clock=entry.meta_clock,
                deleted=False,
            )
            payload_enc = self._encode_payload(self._entry_to_payload_dict(stored), key_id=stored.item_id)
            cur_sql = self._conn.execute(
                """
                INSERT INTO items(
                    item_id, content_sha256, content_type, availability, sync_state,
                    created_at_ms, updated_at_ms, byte_length, origin_device_id,
                    is_pinned, is_favorite, is_snippet, collection_id, use_count,
                    expires_at_ms, meta_clock, deleted, payload_enc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    stored.item_id,
                    stored.content_sha256,
                    stored.content_type.value,
                    stored.availability.value,
                    stored.sync_state.value,
                    stored.created_at_ms,
                    stored.updated_at_ms,
                    stored.byte_length,
                    stored.origin_device_id,
                    1 if stored.is_pinned else 0,
                    1 if stored.is_favorite else 0,
                    1 if stored.is_snippet else 0,
                    stored.collection_id,
                    stored.use_count,
                    stored.expires_at_ms,
                    stored.meta_clock,
                    payload_enc,
                ),
            )
            rowid = int(cur_sql.lastrowid)
            self._replace_item_tokens(self._conn, rowid, stored)
            self._invalidate_stats_cache()
            if self._restore_files is None:
                self._conn.commit()
            return stored

    def add_items_bulk(self, entries: Iterable[HistoryEntry]) -> int:
        """Fast single-transaction bulk insert (used by scalability benchmarks & batch imports)."""
        count = 0
        with self._lock:
            token_rows: list[tuple[int, int]] = []
            for e in entries:
                payload_enc = self._encode_payload(self._entry_to_payload_dict(e), key_id=e.item_id)
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO items(
                        item_id, content_sha256, content_type, availability, sync_state,
                        created_at_ms, updated_at_ms, byte_length, origin_device_id,
                        is_pinned, is_favorite, is_snippet, collection_id, use_count,
                        expires_at_ms, meta_clock, deleted, payload_enc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        e.item_id,
                        e.content_sha256,
                        e.content_type.value,
                        e.availability.value,
                        e.sync_state.value,
                        e.created_at_ms,
                        e.updated_at_ms,
                        e.byte_length,
                        e.origin_device_id,
                        1 if e.is_pinned else 0,
                        1 if e.is_favorite else 0,
                        1 if e.is_snippet else 0,
                        e.collection_id,
                        e.use_count,
                        e.expires_at_ms,
                        e.meta_clock,
                        payload_enc,
                    ),
                )
                if cur.lastrowid:
                    rid = int(cur.lastrowid)
                    for h in self.vault.index_hashes_for_text(
                        preview_text=e.preview_text,
                        custom_title=e.custom_title,
                        domain=e.domain,
                        source_app=e.source_app,
                        file_names=e.file_names,
                        tags=e.tags,
                        max_tokens=96,
                    ):
                        token_rows.append((h, rid))
                    count += 1
            if token_rows:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO item_tokens(token_hmac, item_rowid) VALUES (?, ?)",
                    token_rows,
                )
            self._invalidate_stats_cache()
            self._conn.commit()
        return count

    def get_entry(self, item_id: str) -> HistoryEntry | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE item_id=? AND deleted=0",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_entry(row, check_files=True)

    def read_thumbnail_bytes(self, thumbnail_sha256: str) -> bytes | None:
        if not thumbnail_sha256:
            return None
        with self._lock:
            return self._read_cas_blob(thumbnail_sha256, kind="thumb")

    def read_representation_bytes(self, item_id: str) -> dict[str, bytes]:
        """Decrypt all stored representations from the CAS vault for `item_id`."""
        with self._lock:
            entry = self.get_entry(item_id)
            if entry is None:
                return {}
            out: dict[str, bytes] = {}
            for ref in entry.blob_refs:
                data = self._read_cas_blob(ref.blob_sha256, kind="rep")
                if data is not None:
                    out[ref.format_id] = data
            return out

    def extract_plain_text(self, item_id: str) -> str:
        """Return plain text from stored representations (with HTML-tag strip fallback if needed)."""
        entry = self.get_entry(item_id)
        if entry is None:
            return ""
        reps = self.read_representation_bytes(item_id)
        if "text/plain" in reps:
            return reps["text/plain"].decode("utf-8", errors="replace")
        if "text/html" in reps:
            from uclip.clipboard.rich_text import html_fragment_to_plain_text

            return html_fragment_to_plain_text(reps["text/html"].decode("utf-8", errors="replace"))
        return entry.preview_text

    def search(self, query: HistorySearchQuery | None = None) -> list[HistoryEntry]:
        """Search and filter encrypted history items without decrypting non-matching rows."""
        q = query or HistorySearchQuery()
        with self._lock:
            where = ["i.deleted = 0"]
            params: list[object] = []

            if q.content_type:
                if q.content_type == "rich_group":
                    where.append("i.content_type IN ('rich_text', 'html')")
                elif q.content_type == "files_group":
                    where.append("i.content_type IN ('file', 'files', 'folder')")
                else:
                    where.append("i.content_type = ?")
                    params.append(q.content_type)
            if q.origin_device_id:
                where.append("i.origin_device_id = ?")
                params.append(q.origin_device_id)
            if q.collection_id:
                where.append("i.collection_id = ?")
                params.append(q.collection_id)
            if q.pinned_only:
                where.append("i.is_pinned = 1")
            if q.favorites_only:
                where.append("i.is_favorite = 1")
            if q.snippets_only:
                where.append("i.is_snippet = 1")
            if q.sync_state:
                where.append("i.sync_state = ?")
                params.append(q.sync_state)
            if q.created_after_ms is not None:
                where.append("i.created_at_ms >= ?")
                params.append(int(q.created_after_ms))
            if q.created_before_ms is not None:
                where.append("i.created_at_ms <= ?")
                params.append(int(q.created_before_ms))

            # Blinded token-index joins for text query, tag, and source_app
            req_hashes: list[int] = []
            if q.text.strip():
                req_hashes.extend(self.vault.query_hashes(q.text))
            if q.tag.strip():
                req_hashes.append(self.vault.hmac_term(f"tag:{q.tag.strip().lower()}"))
            if q.source_app.strip():
                req_hashes.append(self.vault.hmac_term(f"app:{q.source_app.strip().lower()}"))

            for h in req_hashes[:10]:
                where.append(
                    "EXISTS (SELECT 1 FROM item_tokens tk WHERE tk.item_rowid = i.item_rowid AND tk.token_hmac = ?)"
                )
                params.append(h)

            if q.sort_by == "oldest":
                order = "i.is_pinned DESC, i.created_at_ms ASC, i.item_rowid ASC"
            elif q.sort_by == "size":
                order = "i.is_pinned DESC, i.byte_length DESC, i.updated_at_ms DESC"
            elif q.sort_by == "most_used":
                order = "i.is_pinned DESC, i.use_count DESC, i.updated_at_ms DESC"
            else:
                order = "i.is_pinned DESC, i.updated_at_ms DESC, i.item_rowid DESC"

            # Over-fetch moderately if text verification / title sorting is needed post-decrypt
            sql_limit = max(1, min(1000, int(q.limit) * (3 if (q.text.strip() or q.sort_by == "title") else 1)))
            sql_offset = max(0, int(q.offset))

            sql = (
                f"SELECT i.* FROM items i WHERE {' AND '.join(where)} "
                f"ORDER BY {order} LIMIT ? OFFSET ?"
            )
            params.extend([sql_limit, sql_offset])
            rows = self._conn.execute(sql, tuple(params)).fetchall()

            needle = q.text.strip().lower()
            tag_needle = q.tag.strip().lower()
            app_needle = q.source_app.strip().lower()

            results: list[HistoryEntry] = []
            path_exists_cache: dict[str, bool] = {}
            for r in rows:
                try:
                    entry = self._row_to_entry(r, check_files=True, path_exists_cache=path_exists_cache)
                except HistoryCryptoError:
                    continue
                if tag_needle and all(t.lower() != tag_needle for t in entry.tags):
                    continue
                if app_needle and entry.source_app.lower() != app_needle:
                    continue
                if needle:
                    haystack = " ".join(
                        [
                            entry.custom_title,
                            entry.preview_text,
                            entry.domain,
                            entry.source_app,
                            entry.origin_device_name,
                            " ".join(entry.file_names),
                            " ".join(entry.tags),
                        ]
                    ).lower()
                    # Support multi-term queries cleanly
                    if not all(part in haystack for part in needle.split()):
                        continue
                results.append(entry)
                if len(results) >= q.limit and q.sort_by != "title":
                    break

            if q.sort_by == "title":
                results.sort(key=lambda e: (0 if e.is_pinned else 1, e.display_title().lower()))
                results = results[: q.limit]
            return results

    def update_metadata(
        self,
        item_id: str,
        *,
        custom_title: str | None = None,
        is_pinned: bool | None = None,
        is_favorite: bool | None = None,
        is_snippet: bool | None = None,
        tags: tuple[str, ...] | None = None,
        collection_id: str | None = None,
        bump_use_count: bool = False,
        bump_updated_at_ms: int | None = None,
        remote_meta_clock: int | None = None,
    ) -> HistoryEntry | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE item_id=? AND deleted=0",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            entry = self._row_to_entry(row, check_files=False)
            now_ms = int(time.time() * 1000)
            entry.updated_at_ms = bump_updated_at_ms if bump_updated_at_ms is not None else max(entry.updated_at_ms, now_ms)
            entry.meta_clock = remote_meta_clock if remote_meta_clock is not None else entry.meta_clock + 1
            if custom_title is not None:
                entry.custom_title = custom_title.strip()[:120]
            if is_pinned is not None:
                entry.is_pinned = bool(is_pinned)
            if is_favorite is not None:
                entry.is_favorite = bool(is_favorite)
            if is_snippet is not None:
                entry.is_snippet = bool(is_snippet)
            if tags is not None:
                clean_tags: list[str] = []
                for t in tags:
                    s = t.strip()[:32]
                    if s and s not in clean_tags:
                        clean_tags.append(s)
                entry.tags = tuple(clean_tags[:24])
            if collection_id is not None:
                entry.collection_id = collection_id
            if bump_use_count:
                entry.use_count += 1

            payload_enc = self._encode_payload(self._entry_to_payload_dict(entry), key_id=entry.item_id)
            self._conn.execute(
                """
                UPDATE items
                SET updated_at_ms=?, is_pinned=?, is_favorite=?, is_snippet=?,
                    collection_id=?, use_count=?, meta_clock=?, payload_enc=?
                WHERE item_id=?
                """,
                (
                    entry.updated_at_ms,
                    1 if entry.is_pinned else 0,
                    1 if entry.is_favorite else 0,
                    1 if entry.is_snippet else 0,
                    entry.collection_id,
                    entry.use_count,
                    entry.meta_clock,
                    payload_enc,
                    entry.item_id,
                ),
            )
            self._replace_item_tokens(self._conn, int(row["item_rowid"]), entry)
            self._invalidate_stats_cache()
            self._conn.commit()
            return entry

    def _purge_row_internal(self, row: sqlite3.Row, *, keep_tombstone: bool = True, version: tuple[int, int] | None = None) -> None:
        item_id = str(row["item_id"])
        rowid = int(row["item_rowid"])
        try:
            meta = self._decode_payload(bytes(row["payload_enc"]), key_id=item_id)
        except Exception:
            meta = {}
        for ref in meta.get("blob_refs", ()):
            if isinstance(ref, dict) and ref.get("blob_sha256"):
                self._decrement_cas_ref(self._conn, str(ref["blob_sha256"]), kind="rep")
        if meta.get("thumbnail_sha256"):
            self._decrement_cas_ref(self._conn, str(meta["thumbnail_sha256"]), kind="thumb")
        self._conn.execute("DELETE FROM item_tokens WHERE item_rowid=?", (rowid,))
        if keep_tombstone and row["sync_state"] != HistorySyncState.PRIVATE.value:
            version = version or (int(row["meta_clock"]) + 1, int(time.time() * 1000))
            self._conn.execute(
                f"UPDATE items SET deleted=1, meta_clock=?, updated_at_ms=?, {_TOMBSTONE_FIELDS} WHERE item_rowid=?",
                (*version, b"", rowid),
            )
        else:
            self._conn.execute("DELETE FROM items WHERE item_rowid=?", (rowid,))

    def deletion_version(self, item_id: str) -> tuple[int, int] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT meta_clock, updated_at_ms FROM items WHERE item_id=? AND deleted=1", (item_id,)
            ).fetchone()
            return (int(row[0]), int(row[1])) if row else None

    def delete_items(self, item_ids: Iterable[str], *, keep_tombstone: bool = True) -> int:
        ids = [str(x) for x in item_ids if x]
        if not ids:
            return 0
        removed = 0
        with self._lock:
            for iid in ids:
                row = self._conn.execute(
                    "SELECT * FROM items WHERE item_id=? AND deleted=0",
                    (iid,),
                ).fetchone()
                if row is not None:
                    self._purge_row_internal(row, keep_tombstone=keep_tombstone)
                    removed += 1
            if removed:
                self._invalidate_stats_cache()
                self._conn.commit()
        return removed

    def clear_category(self, content_type: str, *, keep_pinned: bool = True) -> int:
        """Delete entries in a category (`plain_text`, `rich_group`, `image`, `files_group`, `link`)."""
        with self._lock:
            where = ["deleted=0"]
            params: list[object] = []
            if content_type == "rich_group":
                where.append("content_type IN ('rich_text', 'html')")
            elif content_type == "files_group":
                where.append("content_type IN ('file', 'files', 'folder')")
            else:
                where.append("content_type = ?")
                params.append(content_type)
            if keep_pinned:
                where.append("is_pinned = 0 AND is_favorite = 0")
            rows = self._conn.execute(f"SELECT * FROM items WHERE {' AND '.join(where)}", tuple(params)).fetchall()
            for r in rows:
                self._purge_row_internal(r, keep_tombstone=True)
            self._invalidate_stats_cache()
            self._conn.commit()
            return len(rows)

    def clear_all(self, *, keep_pinned: bool = False) -> int:
        """Clear complete clipboard history (optionally preserving pinned/favorite items)."""
        with self._lock:
            where = "deleted=0" + (" AND is_pinned=0 AND is_favorite=0" if keep_pinned else "")
            rows = self._conn.execute(f"SELECT * FROM items WHERE {where}").fetchall()
            for r in rows:
                self._purge_row_internal(r, keep_tombstone=False)
            if not keep_pinned:
                self._conn.execute("DELETE FROM items")
                self._conn.execute("DELETE FROM item_tokens")
            self._invalidate_stats_cache()
            self._conn.commit()
            return len(rows)

    def create_collection(self, name: str, *, color_token: str = "accent") -> HistoryCollection:
        clean_name = name.strip()[:48] or "Untitled"
        cid = uuid.uuid4().hex[:16]
        now_ms = int(time.time() * 1000)
        payload = self._encode_payload({"name": clean_name, "color_token": color_token}, key_id=cid)
        with self._lock:
            self._conn.execute(
                "INSERT INTO collections(collection_id, updated_at_ms, deleted, payload_enc) VALUES (?, ?, 0, ?)",
                (cid, now_ms, payload),
            )
            self._invalidate_stats_cache()
            if self._restore_files is None:
                self._conn.commit()
        return HistoryCollection(
            collection_id=cid,
            name=clean_name,
            color_token=color_token,
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            item_count=0,
        )

    def list_collections(self) -> list[HistoryCollection]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*, COUNT(i.item_rowid) AS cnt
                FROM collections c
                LEFT JOIN items i ON i.collection_id = c.collection_id AND i.deleted = 0
                WHERE c.deleted = 0
                GROUP BY c.collection_id
                """
            ).fetchall()
            out: list[HistoryCollection] = []
            for r in rows:
                cid = str(r["collection_id"])
                try:
                    meta = self._decode_payload(bytes(r["payload_enc"]), key_id=cid)
                except HistoryCryptoError:
                    continue
                out.append(
                    HistoryCollection(
                        collection_id=cid,
                        name=str(meta.get("name", "Collection")),
                        color_token=str(meta.get("color_token", "accent")),
                        created_at_ms=int(r["updated_at_ms"]),
                        updated_at_ms=int(r["updated_at_ms"]),
                        item_count=int(r["cnt"]),
                    )
                )
            out.sort(key=lambda c: c.name.lower())
            return out

    def delete_collection(self, collection_id: str) -> bool:
        with self._lock:
            now_ms = int(time.time() * 1000)
            self._conn.execute(
                "UPDATE items SET collection_id='' WHERE collection_id=? AND deleted=0",
                (collection_id,),
            )
            cur = self._conn.execute(
                "UPDATE collections SET deleted=1, updated_at_ms=?, payload_enc=? WHERE collection_id=? AND deleted=0",
                (now_ms, b"", collection_id),
            )
            self._invalidate_stats_cache()
            self._conn.commit()
            return cur.rowcount > 0

    def enforce_retention(
        self,
        *,
        max_entries: int,
        max_storage_bytes: int,
        retention_days: int,
        retention_days_images: int,
        retention_days_files: int,
        expire_pinned: bool = False,
    ) -> int:
        """Apply age, max-entry, and CAS storage-quota retention rules without touching pinned/favorites unless configured."""
        removed = 0
        now_ms = int(time.time() * 1000)
        pin_guard = "" if expire_pinned else " AND is_pinned = 0 AND is_favorite = 0"
        with self._lock:
            # 1. Explicit per-item expiration timestamp or age limit per type
            self._conn.execute(
                f"SELECT item_rowid FROM items WHERE deleted=0 AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?{pin_guard}",
                (now_ms,),
            )
            expired_rows = self._conn.execute(
                f"SELECT * FROM items WHERE deleted=0 AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?{pin_guard}",
                (now_ms,),
            ).fetchall()
            for r in expired_rows:
                self._purge_row_internal(r, keep_tombstone=False)
                removed += 1

            age_rules = [
                ("1=1", retention_days),
                ("content_type = 'image'", retention_days_images),
                ("content_type IN ('file', 'files', 'folder')", retention_days_files),
            ]
            for cond, days in age_rules:
                if days > 0:
                    cutoff = now_ms - int(days) * 86_400_000
                    rows = self._conn.execute(
                        f"SELECT * FROM items WHERE deleted=0 AND ({cond}) AND updated_at_ms < ?{pin_guard}",
                        (cutoff,),
                    ).fetchall()
                    for r in rows:
                        self._purge_row_internal(r, keep_tombstone=False)
                        removed += 1

            # 2. Enforce max_entries cap (oldest unpinned/non-favorite entries pruned first)
            total_row = self._conn.execute("SELECT COUNT(*) FROM items WHERE deleted=0").fetchone()
            total = int(total_row[0]) if total_row else 0
            if total > max_entries:
                excess = total - max_entries
                victims = self._conn.execute(
                    f"SELECT * FROM items WHERE deleted=0{pin_guard} ORDER BY updated_at_ms ASC, item_rowid ASC LIMIT ?",
                    (excess,),
                ).fetchall()
                for r in victims:
                    self._purge_row_internal(r, keep_tombstone=False)
                    removed += 1

            # 3. Enforce max_storage_bytes CAS vault cap cleanly
            blob_sum_row = self._conn.execute("SELECT COALESCE(SUM(enc_bytes), 0) FROM blobs").fetchone()
            cur_blob_bytes = int(blob_sum_row[0]) if blob_sum_row else 0
            if cur_blob_bytes > max_storage_bytes:
                candidates = self._conn.execute(
                    f"SELECT * FROM items WHERE deleted=0{pin_guard} ORDER BY updated_at_ms ASC, item_rowid ASC LIMIT 500"
                ).fetchall()
                for r in candidates:
                    if cur_blob_bytes <= max_storage_bytes:
                        break
                    self._purge_row_internal(r, keep_tombstone=False)
                    removed += 1
                    blob_sum_row = self._conn.execute("SELECT COALESCE(SUM(enc_bytes), 0) FROM blobs").fetchone()
                    cur_blob_bytes = int(blob_sum_row[0]) if blob_sum_row else 0

            # Trim old tombstone rows > 7 days cleanly
            tomb_cutoff = now_ms - 7 * 86_400_000
            self._conn.execute("DELETE FROM items WHERE deleted=1 AND updated_at_ms < ?", (tomb_cutoff,))
            self._invalidate_stats_cache()
            self._conn.commit()
        return removed

    def cleanup_orphan_temp_files(self) -> int:
        """Sweep stray staging `.tmp` files and unreferenced CAS blobs left after crashes."""
        cleaned = 0
        with self._lock:
            known = {
                str(r[0])
                for r in self._conn.execute("SELECT blob_sha256 FROM blobs WHERE ref_count > 0").fetchall()
            }
            for root in (self.blobs_dir, self.thumbs_dir):
                if not root.exists():
                    continue
                for dirpath, _dirs, files in os.walk(root):
                    for fn in files:
                        fp = Path(dirpath) / fn
                        if fn.endswith(".tmp") or (fn.endswith(".uclipenc") and fn[:-9] not in known):
                            try:
                                fp.unlink()
                                cleaned += 1
                            except OSError:
                                pass
        return cleaned

    def stats(self) -> HistoryStats:
        with self._lock:
            if self._cached_stats is not None:
                return self._cached_stats
            agg = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(is_pinned), 0) AS pinned,
                    COALESCE(SUM(is_favorite), 0) AS favs,
                    COALESCE(SUM(is_snippet), 0) AS snippets
                FROM items WHERE deleted=0
                """
            ).fetchone()
            coll_row = self._conn.execute("SELECT COUNT(*) FROM collections WHERE deleted=0").fetchone()
            cat_rows = self._conn.execute(
                "SELECT content_type, COUNT(*) AS cnt, COALESCE(SUM(byte_length), 0) AS sz FROM items WHERE deleted=0 GROUP BY content_type"
            ).fetchall()
            blob_rows = self._conn.execute(
                "SELECT kind, COALESCE(SUM(enc_bytes), 0) AS b FROM blobs GROUP BY kind"
            ).fetchall()

            blob_bytes = 0
            thumb_bytes = 0
            for br in blob_rows:
                if br["kind"] == "thumb":
                    thumb_bytes += int(br["b"])
                else:
                    blob_bytes += int(br["b"])

            db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
            wal = Path(f"{self.db_path}-wal")
            if wal.exists():
                db_bytes += wal.stat().st_size

            computed = HistoryStats(
                total_items=int(agg["total"]),
                pinned_count=int(agg["pinned"]),
                favorite_count=int(agg["favs"]),
                snippet_count=int(agg["snippets"]),
                collection_count=int(coll_row[0]) if coll_row else 0,
                db_bytes=db_bytes,
                blob_bytes=blob_bytes,
                thumb_bytes=thumb_bytes,
                total_bytes=db_bytes + blob_bytes + thumb_bytes,
                category_counts={str(r["content_type"]): int(r["cnt"]) for r in cat_rows},
                category_bytes={str(r["content_type"]): int(r["sz"]) for r in cat_rows},
                encryption_enabled=self.encrypt_at_rest,
                encryption_level=(
                    f"chacha20_poly1305+{self._secret_store.protection_level}"
                    if self.encrypt_at_rest
                    else "plaintext"
                ),
            )
            self._cached_stats = computed
            return computed

    def upsert_remote_sync_item(
        self,
        sync_dict: dict[str, object],
        *,
        blobs_by_format: dict[str, bytes] | None = None,
        thumbnail_png: bytes | None = None,
    ) -> HistoryEntry | None:
        """Apply one explicitly synced remote history entry or metadata update with LWW convergence."""
        iid = str(sync_dict.get("item_id", "")).strip()
        if not iid or len(iid) > 64:
            return None
        deleted = bool(sync_dict.get("deleted", False))
        remote_upd = int(sync_dict.get("updated_at_ms", int(time.time() * 1000)))
        remote_meta_clock = int(sync_dict.get("meta_clock", 0))

        version = (remote_meta_clock, remote_upd)
        with self._lock:
            existing_row = self._conn.execute("SELECT * FROM items WHERE item_id=?", (iid,)).fetchone()
            if existing_row is not None:
                if existing_row["sync_state"] == HistorySyncState.PRIVATE.value:
                    return None
                local_version = (int(existing_row["meta_clock"]), int(existing_row["updated_at_ms"]))
                if version < local_version or (version == local_version and (not deleted or existing_row["deleted"])):
                    return None
                if deleted:
                    self._purge_row_internal(existing_row, version=version)
                    self._invalidate_stats_cache()
                    self._conn.commit()
                    return None
                if not existing_row["deleted"]:
                    return self.update_metadata(
                        iid,
                        custom_title=str(sync_dict.get("custom_title", "")),
                        is_pinned=bool(sync_dict.get("is_pinned", False)),
                        is_favorite=bool(sync_dict.get("is_favorite", False)),
                        is_snippet=bool(sync_dict.get("is_snippet", False)),
                        tags=tuple(str(x) for x in sync_dict.get("tags", ())),
                        collection_id=str(sync_dict.get("collection_id", "")),
                        bump_updated_at_ms=remote_upd,
                        remote_meta_clock=remote_meta_clock,
                    )
                # Metadata messages cannot recreate a deleted entry. A newer full
                # item can only recreate it if it includes its content identity.
                if not sync_dict.get("content_sha256"):
                    return None
                self._conn.execute("DELETE FROM items WHERE item_id=?", (iid,))
            elif deleted:
                self._conn.execute(
                    """INSERT INTO items(
                        item_id, content_sha256, content_type, availability, sync_state, created_at_ms,
                        updated_at_ms, byte_length, origin_device_id, meta_clock, deleted, payload_enc
                    ) VALUES (?, '', '', '', '', 0, ?, 0, '', ?, 1, ?)""",
                    (iid, remote_upd, remote_meta_clock, b""),
                )
                self._conn.commit()
                return None

            raw_ctype = str(sync_dict.get("content_type", "plain_text"))
            try:
                ctype = HistoryContentType(raw_ctype)
            except ValueError:
                ctype = HistoryContentType.PLAIN_TEXT
            has_blobs = bool(blobs_by_format)
            avail = (
                HistoryAvailability.AVAILABLE
                if has_blobs
                else HistoryAvailability.METADATA_ONLY
            )
            entry = HistoryEntry(
                item_id=iid,
                content_sha256=str(sync_dict.get("content_sha256", "")),
                content_type=ctype,
                availability=avail,
                sync_state=HistorySyncState.REMOTE,
                created_at_ms=int(sync_dict.get("created_at_ms", remote_upd)),
                updated_at_ms=remote_upd,
                byte_length=int(sync_dict.get("byte_length", 0)),
                origin_device_id=str(sync_dict.get("origin_device_id", "")),
                origin_device_name=str(sync_dict.get("origin_device_name", "")),
                source_app=str(sync_dict.get("source_app", "")),
                custom_title=str(sync_dict.get("custom_title", "")),
                preview_text=str(sync_dict.get("preview_text", "")),
                domain=str(sync_dict.get("domain", "")),
                format_ids=tuple(str(x) for x in sync_dict.get("format_ids", ())),
                image_width=int(sync_dict.get("image_width", 0)),
                image_height=int(sync_dict.get("image_height", 0)),
                file_names=tuple(str(x) for x in sync_dict.get("file_names", ())),
                is_pinned=bool(sync_dict.get("is_pinned", False)),
                is_favorite=bool(sync_dict.get("is_favorite", False)),
                is_snippet=bool(sync_dict.get("is_snippet", False)),
                tags=tuple(str(x) for x in sync_dict.get("tags", ())),
                collection_id=str(sync_dict.get("collection_id", "")),
                meta_clock=remote_meta_clock,
            )
            return self.add_item(
                entry,
                blobs_by_format=blobs_by_format,
                thumbnail_png=thumbnail_png,
                dedupe_mode="allow",
            )

    def purge_remote_items_from_peer(self, peer_device_id: str) -> int:
        """Delete remotely synced history records originated from a revoked/blocked peer."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM items WHERE deleted=0 AND sync_state='remote' AND origin_device_id=?",
                (peer_device_id,),
            ).fetchall()
            for r in rows:
                self._purge_row_internal(r, keep_tombstone=False)
            self._invalidate_stats_cache()
            self._conn.commit()
            return len(rows)
