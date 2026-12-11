"""Passphrase-encrypted portable Clipboard History backup & restore (`.uclipbak`).

Security design:
- Uses `Scrypt` (`n=2**14, r=8, p=1`, random 16-byte salt) to derive a 256-bit AEAD
  key from the user's explicit export passphrase (never reuses host DPAPI keys so
  backups can safely be restored after moving to a new Windows account/PC).
- Encrypts JSON payload with `ChaCha20-Poly1305`, random 12-byte nonce, `"UCB1"`
  version header, and explicit authenticated AAD (`uclip-history-backup-v1`).
- Fails closed on wrong passphrase, corruption, or oversized files (`> 256 MiB`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from uclip.history.crypto_vault import HistoryCryptoError
from uclip.history.models import (
    HistoryAvailability,
    HistoryContentType,
    HistoryEntry,
    HistorySyncState,
)
from uclip.history.store import HistoryStore

_BACKUP_MAGIC = b"UCB1"
_MAX_BACKUP_BYTES = 268_435_456  # 256 MiB
_HEADER_BYTES = 4 + 16 + 12
_MAX_BACKUP_ITEMS = 100_000


def _derive_backup_key(passphrase: str, salt: bytes) -> bytes:
    if not 8 <= len(passphrase) <= 1024:
        raise HistoryCryptoError("Backup passphrase must be between 8 and 1024 characters")
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def _verified_blob(raw: bytes | None, digest: str) -> bytes:
    if raw is None or hashlib.sha256(raw).hexdigest() != digest:
        raise HistoryCryptoError("History backup contains a missing or damaged representation or thumbnail")
    return raw


def _decode_verified_blob(blobs: dict[str, str], digest: str) -> bytes:
    return _verified_blob(base64.b64decode(blobs[digest], validate=True) if digest in blobs else None, digest)


def export_encrypted_history_backup(
    store: HistoryStore,
    dest_path: Path,
    passphrase: str,
    *,
    limit: int = _MAX_BACKUP_ITEMS,
) -> dict[str, int]:
    """Export history entries, CAS blobs, thumbnails, and collections into encrypted `.uclipbak`."""
    if not 1 <= limit <= _MAX_BACKUP_ITEMS:
        raise HistoryCryptoError("Invalid history export item limit")
    with store._lock:
        collections = store.list_collections()
        rows = store._conn.execute(
            "SELECT * FROM items WHERE deleted=0 ORDER BY updated_at_ms DESC LIMIT ?",
            (limit + 1,),
        ).fetchall()
        if len(rows) > limit:
            raise HistoryCryptoError("History exceeds the backup item limit")
        entries = [store._row_to_entry(r, check_files=False) for r in rows]

        rep_blobs_b64: dict[str, str] = {}
        thumb_blobs_b64: dict[str, str] = {}
        exported_items: list[dict[str, Any]] = []
        encoded_blobs_size = 0
        for e in entries:
            reps_order: list[dict[str, str]] = []
            for ref in e.blob_refs:
                if ref.blob_sha256 not in rep_blobs_b64:
                    raw = _verified_blob(store._read_cas_blob(ref.blob_sha256, kind="rep"), ref.blob_sha256)
                    rep_blobs_b64[ref.blob_sha256] = base64.b64encode(raw).decode("ascii")
                    encoded_blobs_size += len(rep_blobs_b64[ref.blob_sha256])
                reps_order.append({"format_id": ref.format_id, "blob_sha256": ref.blob_sha256})
            if e.thumbnail_sha256 and e.thumbnail_sha256 not in thumb_blobs_b64:
                raw_t = _verified_blob(store.read_thumbnail_bytes(e.thumbnail_sha256), e.thumbnail_sha256)
                thumb_blobs_b64[e.thumbnail_sha256] = base64.b64encode(raw_t).decode("ascii")
                encoded_blobs_size += len(thumb_blobs_b64[e.thumbnail_sha256])
            if encoded_blobs_size >= _MAX_BACKUP_BYTES:
                raise HistoryCryptoError("History exceeds the 256 MiB encrypted backup limit")
            exported_items.append(
                {
                    "item_id": e.item_id,
                    "content_sha256": e.content_sha256,
                    "content_type": e.content_type.value,
                    "availability": e.availability.value,
                    "sync_state": e.sync_state.value,
                    "created_at_ms": e.created_at_ms,
                    "updated_at_ms": e.updated_at_ms,
                    "byte_length": e.byte_length,
                    "origin_device_id": e.origin_device_id,
                    "origin_device_name": e.origin_device_name,
                    "source_app": e.source_app,
                    "custom_title": e.custom_title,
                    "preview_text": e.preview_text,
                    "domain": e.domain,
                    "format_ids": list(e.format_ids),
                    "reps": reps_order,
                    "thumbnail_sha256": e.thumbnail_sha256,
                    "image_width": e.image_width,
                    "image_height": e.image_height,
                    "file_paths": list(e.file_paths),
                    "file_names": list(e.file_names),
                    "is_pinned": e.is_pinned,
                    "is_favorite": e.is_favorite,
                    "is_snippet": e.is_snippet,
                    "tags": list(e.tags),
                    "collection_id": e.collection_id,
                    "use_count": e.use_count,
                    "expires_at_ms": e.expires_at_ms,
                    "meta_clock": e.meta_clock,
                    "transfer_state": e.transfer_state,
                }
            )

    doc = {
        "version": 1,
        "exported_at_ms": int(time.time() * 1000),
        "collections": [
            {"name": c.name, "color_token": c.color_token, "old_id": c.collection_id}
            for c in collections
        ],
        "items": exported_items,
        "rep_blobs_b64": rep_blobs_b64,
        "thumb_blobs_b64": thumb_blobs_b64,
    }
    raw_json = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_json) + _HEADER_BYTES + 16 > _MAX_BACKUP_BYTES:
        raise HistoryCryptoError("History exceeds the 256 MiB encrypted backup limit")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_backup_key(passphrase, salt)
    ct = ChaCha20Poly1305(key).encrypt(nonce, raw_json, b"uclip-history-backup-v1")

    out_path = Path(dest_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="uclip-backup-", suffix=".tmp", dir=out_path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(_BACKUP_MAGIC + salt + nonce)
            stream.write(ct)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, out_path)
    finally:
        tmp.unlink(missing_ok=True)
    return {
        "items": len(exported_items),
        "collections": len(collections),
        "bytes": out_path.stat().st_size,
    }


def restore_encrypted_history_backup(
    store: HistoryStore,
    backup_path: Path,
    passphrase: str,
) -> dict[str, int]:
    """Authenticate, decrypt, and import a `.uclipbak` backup cleanly into `store`."""
    p = Path(backup_path)
    if not p.exists():
        raise HistoryCryptoError("Backup file does not exist")
    with p.open("rb") as stream:
        blob = stream.read(_MAX_BACKUP_BYTES + 1)
    if not _HEADER_BYTES + 16 <= len(blob) <= _MAX_BACKUP_BYTES:
        raise HistoryCryptoError("Invalid or oversized encrypted backup file")
    if blob[:4] != _BACKUP_MAGIC:
        raise HistoryCryptoError("Unsupported backup format header")
    salt = blob[4:20]
    nonce = blob[20:32]
    ct = blob[32:]
    key = _derive_backup_key(passphrase, salt)
    try:
        plain = ChaCha20Poly1305(key).decrypt(nonce, ct, b"uclip-history-backup-v1")
        doc = json.loads(plain.decode("utf-8"))
    except InvalidTag:
        raise HistoryCryptoError("Incorrect passphrase or tampered history backup") from None
    except Exception as exc:
        raise HistoryCryptoError(f"Malformed history backup payload: {exc}") from exc

    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise HistoryCryptoError("Unsupported backup schema version")

    rep_map = doc.get("rep_blobs_b64") or {}
    thumb_map = doc.get("thumb_blobs_b64") or {}
    collections = doc.get("collections")
    items = doc.get("items")
    if (
        not isinstance(rep_map, dict) or not isinstance(thumb_map, dict)
        or not isinstance(collections, list) or not isinstance(items, list)
        or len(collections) > _MAX_BACKUP_ITEMS or len(items) > _MAX_BACKUP_ITEMS
        or any(not isinstance(value, dict) for value in (*collections, *items))
    ):
        raise HistoryCryptoError("Invalid history backup structure")

    try:
        with store.backup_restore_transaction():
            return _restore_items(store, collections, items, rep_map, thumb_map)
    except (TypeError, ValueError, KeyError, OverflowError) as exc:
        raise HistoryCryptoError("Invalid history backup content. No items were imported.") from exc


def _restore_items(
    store: HistoryStore,
    collections: list[dict[str, Any]],
    items: list[dict[str, Any]],
    rep_map: dict[str, str],
    thumb_map: dict[str, str],
) -> dict[str, int]:
    existing_colls = {c.name.lower(): c.collection_id for c in store.list_collections()}
    old_to_new_coll: dict[str, str] = {}
    for c in collections:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name", "Collection"))
        old_id = str(c.get("old_id", ""))
        if cname.lower() in existing_colls:
            if old_id:
                old_to_new_coll[old_id] = existing_colls[cname.lower()]
        else:
            created = store.create_collection(cname, color_token=str(c.get("color_token", "accent")))
            existing_colls[cname.lower()] = created.collection_id
            if old_id:
                old_to_new_coll[old_id] = created.collection_id

    restored = 0
    skipped = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        blobs_by_fmt: dict[str, bytes] = {}
        for ref in item.get("reps") or []:
            sha = str(ref["blob_sha256"])
            fmt = str(ref["format_id"])
            if not fmt or fmt in blobs_by_fmt:
                raise HistoryCryptoError("Invalid or duplicate clipboard format in backup")
            blobs_by_fmt[fmt] = _decode_verified_blob(rep_map, sha)
        thumb_sha = str(item.get("thumbnail_sha256", ""))
        thumb_bytes = _decode_verified_blob(thumb_map, thumb_sha) if thumb_sha else None
        ctype = HistoryContentType(item.get("content_type", "plain_text"))
        avail = HistoryAvailability(item.get("availability", "available"))
        sstate = HistorySyncState(item.get("sync_state", "local_only"))
        if not item.get("item_id") or len(str(item["item_id"])) > 64:
            raise HistoryCryptoError("Invalid history item identifier in backup")
        if ctype not in (HistoryContentType.FILE, HistoryContentType.FILES, HistoryContentType.FOLDER):
            if avail == HistoryAvailability.AVAILABLE and not blobs_by_fmt:
                if sstate != HistorySyncState.REMOTE:
                    raise HistoryCryptoError("A backup item marked available has no clipboard representations")
                # V0.9 marked some intentionally metadata-only remote rows as available.
                avail = HistoryAvailability.METADATA_ONLY

        entry = HistoryEntry(
            item_id=str(item.get("item_id", "")),
            content_sha256=str(item.get("content_sha256", "")),
            content_type=ctype,
            availability=avail,
            sync_state=sstate,
            created_at_ms=int(item.get("created_at_ms", int(time.time() * 1000))),
            updated_at_ms=int(item.get("updated_at_ms", int(time.time() * 1000))),
            byte_length=int(item.get("byte_length", 0)),
            origin_device_id=str(item.get("origin_device_id", "")),
            origin_device_name=str(item.get("origin_device_name", "")),
            source_app=str(item.get("source_app", "")),
            custom_title=str(item.get("custom_title", "")),
            preview_text=str(item.get("preview_text", "")),
            domain=str(item.get("domain", "")),
            format_ids=tuple(str(x) for x in (item.get("format_ids") or ())),
            file_paths=tuple(str(x) for x in (item.get("file_paths") or ())),
            file_names=tuple(str(x) for x in (item.get("file_names") or ())),
            is_pinned=bool(item.get("is_pinned", False)),
            is_favorite=bool(item.get("is_favorite", False)),
            is_snippet=bool(item.get("is_snippet", False)),
            tags=tuple(str(x) for x in (item.get("tags") or ())),
            collection_id=old_to_new_coll.get(str(item.get("collection_id", "")), ""),
            use_count=int(item.get("use_count", 0)),
            meta_clock=int(item.get("meta_clock", 0)),
            transfer_state=str(item.get("transfer_state", "")),
            expires_at_ms=int(item["expires_at_ms"]) if item.get("expires_at_ms") is not None else None,
        )
        with store._lock:
            exists = store._conn.execute("SELECT 1 FROM items WHERE item_id=?", (entry.item_id,)).fetchone()
        if exists is not None:
            skipped += 1
            continue
        store.add_item(entry, blobs_by_format=blobs_by_fmt, thumbnail_png=thumb_bytes, dedupe_mode="allow")
        restored += 1

    return {"restored": restored, "skipped_existing": skipped}
