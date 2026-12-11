"""Encrypted, redacted user-facing Privacy & Security Activity Log.

Records auditable privacy/security events (pairing, revocation, trust expiry,
permission updates, privacy-rule blocks, private copy activations, auth lock/
unlock, key rotations, backups) while strictly prohibiting storage of raw
clipboard contents, credentials, filenames, or private keys.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from uclip.storage.secret_store import SecretStore

_LOG_KEY_SECRET = "privacy_log_key_v1"
_MAGIC = b"UCP1"


@dataclass(frozen=True, slots=True)
class PrivacyEvent:
    event_id: str
    timestamp_ms: int
    category: str
    severity: str  # "info" | "warning" | "security"
    summary: str
    device_id_short: str = ""
    source_app: str = ""


class PrivacyLogStore:
    """Thread-safe AEAD-encrypted ring-buffer Privacy & Security Activity Log."""

    def __init__(
        self,
        *,
        data_dir: Path,
        secret_store: SecretStore,
        max_events: int = 1000,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.log_path = self.data_dir / "privacy_log.uclipenc"
        self._secret_store = secret_store
        self.max_events = max(50, int(max_events))
        self._lock = threading.RLock()

        raw_key = secret_store.load_secret(_LOG_KEY_SECRET)
        if raw_key is None or len(raw_key) != 32:
            raw_key = os.urandom(32)
            secret_store.save_secret(_LOG_KEY_SECRET, raw_key)
        subkey = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"uclip-privacy-log-v09",
            info=b"aead",
        ).derive(raw_key)
        self._aead = ChaCha20Poly1305(subkey)
        self._events: list[PrivacyEvent] = []
        self._load()

    def _load(self) -> None:
        if not self.log_path.exists():
            return
        try:
            blob = self.log_path.read_bytes()
            if len(blob) < 4 + 12 + 16 or blob[:4] != _MAGIC:
                raise ValueError("Unrecognized privacy log header")
            plain = self._aead.decrypt(blob[4:16], blob[16:], b"uclip-privacy-log-v1")
            data = json.loads(plain.decode("utf-8"))
            if isinstance(data, list):
                loaded: list[PrivacyEvent] = []
                for item in data[-self.max_events :]:
                    if isinstance(item, dict) and item.get("summary"):
                        loaded.append(
                            PrivacyEvent(
                                event_id=str(item.get("event_id", uuid.uuid4().hex[:12])),
                                timestamp_ms=int(item.get("timestamp_ms", 0)),
                                category=str(item.get("category", "info")),
                                severity=str(item.get("severity", "info")),
                                summary=str(item.get("summary", ""))[:240],
                                device_id_short=str(item.get("device_id_short", ""))[:16],
                                source_app=str(item.get("source_app", ""))[:64],
                            )
                        )
                self._events = loaded
            else:
                raise ValueError("Unrecognized privacy log contents")
        except (ValueError, InvalidTag, TypeError, OSError):
            quarantine = self.log_path.with_name(f"{self.log_path.name}.unreadable.{uuid.uuid4().hex}")
            os.replace(self.log_path, quarantine)
            self.record(
                category="recovery",
                summary="The previous privacy activity log could not be read. The original was preserved.",
                severity="warning",
            )

    def _persist(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps([asdict(e) for e in self._events[-self.max_events :]], separators=(",", ":")).encode(
            "utf-8"
        )
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, payload, b"uclip-privacy-log-v1")
        tmp = self.log_path.with_suffix(".uclipenc.tmp")
        tmp.write_bytes(_MAGIC + nonce + ct)
        os.replace(tmp, self.log_path)

    def record(
        self,
        *,
        category: str,
        summary: str,
        severity: str = "info",
        device_id: str = "",
        source_app: str = "",
    ) -> PrivacyEvent:
        """Append one redacted privacy/security event cleanly (never logs raw secrets)."""
        safe_app = os.path.basename(source_app).strip()[:64] if source_app else ""
        ev = PrivacyEvent(
            event_id=uuid.uuid4().hex[:12],
            timestamp_ms=int(time.time() * 1000),
            category=str(category).strip()[:32],
            severity=severity if severity in ("info", "warning", "security") else "info",
            summary=str(summary).strip()[:240],
            device_id_short=str(device_id)[:12],
            source_app=safe_app,
        )
        with self._lock:
            self._events.append(ev)
            if len(self._events) > self.max_events:
                self._events = self._events[-self.max_events :]
            self._persist()
        return ev

    def list_events(self, *, category: str = "", limit: int = 200) -> list[PrivacyEvent]:
        with self._lock:
            items = reversed(self._events)
            if category:
                items = (e for e in items if e.category == category)
            out: list[PrivacyEvent] = []
            for e in items:
                out.append(e)
                if len(out) >= limit:
                    break
            return out

    def enforce_retention(self, retention_days: int) -> int:
        if retention_days <= 0:
            return 0
        cutoff = int(time.time() * 1000) - int(retention_days) * 86_400_000
        with self._lock:
            before = len(self._events)
            self._events = [e for e in self._events if e.timestamp_ms >= cutoff]
            removed = before - len(self._events)
            if removed > 0:
                self._persist()
            return removed

    def clear(self) -> int:
        with self._lock:
            n = len(self._events)
            self._events.clear()
            self._persist()
            return n

    def export_sanitized_json(self, limit: int = 500) -> str:
        events = self.list_events(limit=limit)
        return json.dumps(
            {
                "exported_at_ms": int(time.time() * 1000),
                "note": "Redacted privacy & security audit trail (zero clipboard plaintext).",
                "digest_sha256": hashlib.sha256(
                    json.dumps([asdict(e) for e in events], sort_keys=True).encode("utf-8")
                ).hexdigest(),
                "events": [asdict(e) for e in events],
            },
            indent=2,
        )
