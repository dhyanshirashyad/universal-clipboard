"""Authenticated at-rest encryption and blinded HMAC search tokenization for HistoryStore.

Design goals:
- A 256-bit master key (`history_master_key`) is generated with `os.urandom(32)` and
  sealed via Windows DPAPI (`SecretStore`), never written to SQLite or `settings.json`.
- Every metadata row (`payload_enc`) and every deduplicated CAS blob/thumbnail file
  uses `ChaCha20-Poly1305` with independent HKDF subkeys, random 96-bit nonces, and
  explicit AAD binding record ID / SHA-256 + domain label so ciphertext cannot be swapped
  between rows or corrupted undetected.
- Search terms (word tokens, prefixes, 3-char trigrams, domains, tags, filenames, source app)
  are hashed via `HMAC-SHA256(search_key, normalized_token)` into 63-bit signed integers
  inside a `WITHOUT ROWID` SQLite index: fast B-tree search with ZERO plaintext strings
  in `history.db`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from uclip.storage.secret_store import SecretStore

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_MASTER_KEY_SECRET_NAME = "history_master_key_v1"
_FORMAT_MAGIC = b"UCH1"


class HistoryCryptoError(RuntimeError):
    """Raised on key corruption, AAD mismatch, or tampered history ciphertext."""


def load_or_create_history_master_key(secret_store: SecretStore) -> bytes:
    """Load DPAPI-protected 32-byte history master key or generate it once."""
    existing = secret_store.load_secret(_MASTER_KEY_SECRET_NAME)
    if existing is not None:
        if len(existing) != 32:
            raise HistoryCryptoError("Stored history master key has invalid length (fail-closed)")
        return existing
    fresh = os.urandom(32)
    secret_store.save_secret(_MASTER_KEY_SECRET_NAME, fresh)
    return fresh


def _derive_subkey(master_key: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"uclip-history-v07-hkdf",
        info=info,
    ).derive(master_key)


class HistoryCryptoVault:
    """Per-instance AEAD encryptor and HMAC search tokenizer."""

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise HistoryCryptoError("History master key must be 32 bytes")
        self._row_key = _derive_subkey(master_key, b"row-metadata-aead-v1")
        self._blob_key = _derive_subkey(master_key, b"cas-blob-aead-v1")
        self._search_key = _derive_subkey(master_key, b"hmac-search-index-v1")
        self._row_aead = ChaCha20Poly1305(self._row_key)
        self._blob_aead = ChaCha20Poly1305(self._blob_key)

    def encrypt_row_dict(self, data: dict[str, Any], *, item_id: str) -> bytes:
        raw = json.dumps(data, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
        nonce = os.urandom(12)
        aad = f"uclip-hist-row:{item_id}".encode("utf-8")
        ct = self._row_aead.encrypt(nonce, raw, aad)
        return _FORMAT_MAGIC + nonce + ct

    def decrypt_row_dict(self, blob: bytes, *, item_id: str) -> dict[str, Any]:
        if not isinstance(blob, (bytes, bytearray)) or len(blob) < 4 + 12 + 16 or blob[:4] != _FORMAT_MAGIC:
            raise HistoryCryptoError("Malformed encrypted history row envelope")
        nonce = bytes(blob[4:16])
        ct = bytes(blob[16:])
        aad = f"uclip-hist-row:{item_id}".encode("utf-8")
        try:
            raw = self._row_aead.decrypt(nonce, ct, aad)
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise HistoryCryptoError(f"Failed authenticating/decrypting history row {item_id[:8]}") from exc
        if not isinstance(parsed, dict):
            raise HistoryCryptoError("Decrypted row payload is not an object")
        return parsed

    def encrypt_blob(self, raw: bytes, *, sha256_hex: str, kind: str) -> bytes:
        nonce = os.urandom(12)
        aad = f"uclip-hist-blob:{kind}:{sha256_hex}".encode("utf-8")
        ct = self._blob_aead.encrypt(nonce, raw, aad)
        return _FORMAT_MAGIC + nonce + ct

    def decrypt_blob(self, encrypted: bytes, *, sha256_hex: str, kind: str) -> bytes:
        if (
            not isinstance(encrypted, (bytes, bytearray))
            or len(encrypted) < 4 + 12 + 16
            or encrypted[:4] != _FORMAT_MAGIC
        ):
            raise HistoryCryptoError("Malformed encrypted CAS blob envelope")
        nonce = bytes(encrypted[4:16])
        ct = bytes(encrypted[16:])
        aad = f"uclip-hist-blob:{kind}:{sha256_hex}".encode("utf-8")
        try:
            plain = self._blob_aead.decrypt(nonce, ct, aad)
        except Exception as exc:
            raise HistoryCryptoError(f"Tampered or corrupted history blob {sha256_hex[:12]}") from exc
        if hashlib.sha256(plain).hexdigest() != sha256_hex and kind == "rep":
            raise HistoryCryptoError("Decrypted history CAS blob SHA-256 mismatch")
        return plain

    def hmac_term(self, term: str) -> int:
        """Hash one normalized token into a signed 63-bit SQLite integer via HMAC-SHA256."""
        digest = hmac.new(self._search_key, term.encode("utf-8"), hashlib.sha256).digest()
        val = int.from_bytes(digest[:8], "big") & 0x7FFFFFFFFFFFFFFF
        return val

    def index_hashes_for_text(
        self,
        *,
        preview_text: str = "",
        custom_title: str = "",
        domain: str = "",
        source_app: str = "",
        file_names: tuple[str, ...] = (),
        tags: tuple[str, ...] = (),
        max_tokens: int = 128,
    ) -> list[int]:
        """Extract normalized word, prefix, and 3-gram hashes for fast blinded search."""
        parts = [
            custom_title,
            domain,
            source_app,
            " ".join(file_names),
            " ".join(tags),
            preview_text[:1500],
        ]
        terms: list[str] = []
        seen: set[str] = set()

        def _add(t: str) -> None:
            if t and t not in seen and len(seen) < max_tokens:
                seen.add(t)
                terms.append(t)

        # Whole field tokens for exact facet matching (`app:`, `tag:`)
        if source_app:
            _add(f"app:{source_app.strip().lower()}")
        for tg in tags:
            clean_t = tg.strip().lower()
            if clean_t:
                _add(f"tag:{clean_t}")

        combined = " ".join(p.lower() for p in parts if p)
        words = _TOKEN_RE.findall(combined)
        # Pass 1: prioritize whole words and 2-char prefixes across the entire snippet
        for w in words:
            _add(f"w:{w}")
            if len(w) >= 2:
                _add(f"g2:{w[:2]}")
            if len(seen) >= max_tokens:
                break
        # Pass 2: add trigram anchors & inner 3-grams for partial/substring matching
        if len(seen) < max_tokens:
            for w in words:
                if 3 <= len(w) <= 40:
                    _add(f"g3:{w[:3]}")
                    if len(w) > 3:
                        _add(f"g3:{w[-3:]}")
                    for i in range(1, len(w) - 3):
                        _add(f"g3:{w[i : i + 3]}")
                        if len(seen) >= max_tokens:
                            break
                if len(seen) >= max_tokens:
                    break

        return [self.hmac_term(t) for t in terms]

    def query_hashes(self, query_text: str) -> list[int]:
        """Convert user search string into required blinded token HMACs (AND semantics)."""
        q = query_text.strip().lower()
        if not q:
            return []
        words = _TOKEN_RE.findall(q)
        if not words:
            return []
        out: list[int] = []
        for w in words[:8]:
            if len(w) >= 3:
                out.append(self.hmac_term(f"g3:{w[:3]}"))
                if len(w) > 3:
                    out.append(self.hmac_term(f"g3:{w[-3:]}"))
            elif len(w) == 2:
                out.append(self.hmac_term(f"g2:{w}"))
            else:
                out.append(self.hmac_term(f"w:{w}"))
        return out
