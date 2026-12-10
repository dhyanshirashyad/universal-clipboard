"""Persistent registry of paired (authorized) peer devices.

Pairing binds a peer's Ed25519 identity, TLS X.509 certificate SHA-256
fingerprint, and a shared 32-byte `pair_root_secret`. All peer records are
stored through `SecretStore` (DPAPI-protected on Windows) so shared secrets
are not persisted in plaintext.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import os
import threading
import time

from uclip.storage.secret_store import SecretStore

_UNSET = object()


class TrustStoreError(RuntimeError):
    """Raised when the persisted trusted-peer store is corrupted or invalid."""


@dataclass(slots=True)
class BlockedPeer:
    """Persistently blocked device identity prohibited from connecting or pairing."""

    device_id: str
    device_name: str
    reason: str = "Blocked by user"
    blocked_at_iso: str = ""

    @property
    def short_id(self) -> str:
        return self.device_id[:12]


@dataclass(slots=True)
class PairedPeer:
    """Authorized remote device record."""

    device_id: str
    device_name: str
    ed25519_public_b64: str
    cert_fingerprint_sha256: str
    pair_root_secret_b64: str
    paired_at_iso: str
    allow_send: bool = True
    allow_receive: bool = True
    suspended: bool = False
    allow_text: bool = True
    allow_rich: bool = True
    allow_images: bool = True
    allow_files: bool = True
    allow_folders: bool = True
    require_approval_for_incoming: bool = False
    trust_expires_at_ms: int | None = None
    excluded_apps: tuple[str, ...] = ()
    key_epoch: int = 1
    last_rotated_iso: str = ""
    last_host: str | None = None
    last_port: int | None = None
    is_simulated: bool = False
    platform_family: str = "unknown"

    @property
    def short_id(self) -> str:
        return self.device_id[:12]

    def is_trust_expired(self, now_ms: int | None = None) -> bool:
        if self.trust_expires_at_ms is None:
            return False
        cur = int(time.time() * 1000) if now_ms is None else now_ms
        return cur >= self.trust_expires_at_ms

    def seconds_until_expiry(self, now_ms: int | None = None) -> int | None:
        if self.trust_expires_at_ms is None:
            return None
        cur = int(time.time() * 1000) if now_ms is None else now_ms
        return max(0, (self.trust_expires_at_ms - cur) // 1000)

    def allows_category(self, category: str) -> bool:
        cat = category.lower()
        if cat == "text":
            return self.allow_text
        if cat in ("rich", "html", "rtf"):
            return self.allow_rich
        if cat == "image":
            return self.allow_images
        if cat == "folder":
            return self.allow_folders
        if cat in ("file", "files"):
            return self.allow_files
        return True

    def is_app_excluded(self, source_app: str) -> bool:
        if not self.excluded_apps:
            return False
        if not source_app:
            return True
        needle = os.path.basename(source_app).strip().lower()
        return any(os.path.basename(ex).strip().lower() == needle for ex in self.excluded_apps if ex.strip())

    def trust_mode_label(self, now_ms: int | None = None) -> str:
        if self.is_trust_expired(now_ms):
            return "Expired"
        if self.suspended:
            return "Suspended"
        if self.allow_send and self.allow_receive:
            return "Bidirectional"
        if self.allow_send and not self.allow_receive:
            return "Send-Only"
        if self.allow_receive and not self.allow_send:
            return "Receive-Only"
        return "Blocked/Disabled"

    def pair_root_secret_bytes(self) -> bytes:
        return base64.b64decode(self.pair_root_secret_b64.encode("ascii"))

    def ed25519_public_bytes(self) -> bytes:
        return base64.b64decode(self.ed25519_public_b64.encode("ascii"))

    @classmethod
    def create(
        cls,
        *,
        device_id: str,
        device_name: str,
        ed25519_public_bytes: bytes,
        cert_fingerprint_sha256: str,
        pair_root_secret: bytes,
        last_host: str | None = None,
        last_port: int | None = None,
        is_simulated: bool = False,
        platform_family: str = "unknown",
    ) -> "PairedPeer":
        return cls(
            device_id=device_id,
            device_name=device_name,
            ed25519_public_b64=base64.b64encode(ed25519_public_bytes).decode("ascii"),
            cert_fingerprint_sha256=cert_fingerprint_sha256.lower(),
            pair_root_secret_b64=base64.b64encode(pair_root_secret).decode("ascii"),
            paired_at_iso=datetime.now(timezone.utc).isoformat(),
            allow_send=True,
            allow_receive=True,
            last_host=last_host,
            last_port=last_port,
            is_simulated=is_simulated,
            platform_family=platform_family,
        )


class TrustedPeerStore:
    """Thread-safe CRUD store for paired peers backed by `SecretStore`."""

    _SECRET_NAME = "trusted_peers"

    def __init__(self, secret_store: SecretStore) -> None:
        self._store = secret_store
        self._lock = threading.RLock()
        self._peers: dict[str, PairedPeer] = {}
        self._blocked: dict[str, BlockedPeer] = {}
        self._load()

    def _load(self) -> None:
        raw = self._store.load_secret(self._SECRET_NAME)
        if raw is None:
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise TrustStoreError(f"Trusted peer store contains malformed JSON: {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("peers"), list):
            raise TrustStoreError("Trusted peer store schema is invalid")

        for item in payload["peers"]:
            try:
                norm_item = dict(item)
                if "excluded_apps" in norm_item and isinstance(norm_item["excluded_apps"], list):
                    norm_item["excluded_apps"] = tuple(
                        str(x).strip() for x in norm_item["excluded_apps"] if str(x).strip()
                    )
                norm_item.setdefault("allow_folders", norm_item.get("allow_files", True))
                peer = PairedPeer(**norm_item)
                raw_pub = peer.ed25519_public_bytes()
                raw_secret = peer.pair_root_secret_bytes()
            except Exception as exc:
                raise TrustStoreError(f"Malformed peer entry in trusted store: {exc}") from exc
            if len(raw_pub) != 32 or len(raw_secret) != 32:
                raise TrustStoreError("Corrupted cryptographic material in trusted peer entry")
            if hashlib.sha256(raw_pub).hexdigest() != peer.device_id:
                raise TrustStoreError("Trusted peer device_id does not match Ed25519 public key")
            self._peers[peer.device_id] = peer

        raw_blocked = payload.get("blocked", [])
        if isinstance(raw_blocked, list):
            for bitem in raw_blocked:
                if not isinstance(bitem, dict):
                    raise TrustStoreError("Malformed blocked peer entry in trusted store")
                try:
                    bp = BlockedPeer(**bitem)
                except Exception as exc:
                    raise TrustStoreError(f"Invalid blocked peer entry: {exc}") from exc
                if bp.device_id:
                    self._blocked[bp.device_id] = bp

    def _save(self) -> None:
        serialized = json.dumps(
            {
                "version": 3,
                "peers": [asdict(p) for p in self._peers.values()],
                "blocked": [asdict(b) for b in self._blocked.values()],
            },
            sort_keys=True,
        ).encode("utf-8")
        self._store.save_secret(self._SECRET_NAME, serialized)

    def list_peers(self) -> list[PairedPeer]:
        with self._lock:
            return [replace(p) for p in self._peers.values()]

    def get(self, device_id: str) -> PairedPeer | None:
        with self._lock:
            peer = self._peers.get(device_id)
            return replace(peer) if peer is not None else None

    def is_trusted_cert(self, device_id: str, cert_fingerprint_sha256: str) -> bool:
        with self._lock:
            peer = self._peers.get(device_id)
            if peer is None:
                return False
            return peer.cert_fingerprint_sha256 == cert_fingerprint_sha256.lower()

    def upsert(self, peer: PairedPeer, *, allow_identity_change: bool = False) -> bool:
        """Persist a newly verified peer, refusing blocked identities and silent key replacement.

        Returns True if an existing trusted record was refreshed with matching
        cryptographic identity, or False if this was a brand-new peer.
        """
        with self._lock:
            if peer.device_id in self._blocked:
                raise TrustStoreError(
                    f"Peer {peer.short_id} is blocked; unblock it before pairing or connecting"
                )
            raw_pub = peer.ed25519_public_bytes()
            raw_secret = peer.pair_root_secret_bytes()
            if len(raw_pub) != 32 or len(raw_secret) != 32 or hashlib.sha256(raw_pub).hexdigest() != peer.device_id:
                raise TrustStoreError("Refusing to store peer whose device_id does not match Ed25519 key")
            existing = self._peers.get(peer.device_id)
            record = replace(peer)
            refreshed = existing is not None
            if existing is not None:
                same_identity = (
                    existing.cert_fingerprint_sha256.lower() == record.cert_fingerprint_sha256.lower()
                    and existing.ed25519_public_b64 == record.ed25519_public_b64
                )
                if not same_identity and not allow_identity_change:
                    raise TrustStoreError(
                        f"Refusing silent replacement of trusted certificate/key for peer {peer.short_id}"
                    )
                # Preserve explicit user restrictions when re-pairing the same physical device.
                record.allow_send = existing.allow_send
                record.allow_receive = existing.allow_receive
                record.suspended = existing.suspended
                record.allow_text = existing.allow_text
                record.allow_rich = existing.allow_rich
                record.allow_images = existing.allow_images
                record.allow_files = existing.allow_files
                record.allow_folders = existing.allow_folders
                record.require_approval_for_incoming = existing.require_approval_for_incoming
                record.excluded_apps = existing.excluded_apps
                record.key_epoch = existing.key_epoch
                if record.trust_expires_at_ms is None and existing.trust_expires_at_ms is not None:
                    record.trust_expires_at_ms = existing.trust_expires_at_ms
            if isinstance(record.excluded_apps, list):
                record.excluded_apps = tuple(str(x).strip() for x in record.excluded_apps if str(x).strip())
            self._peers[peer.device_id] = record
            self._save()
            return refreshed

    def update_endpoint(self, device_id: str, host: str, port: int) -> None:
        with self._lock:
            peer = self._peers.get(device_id)
            if peer is None:
                return
            if peer.last_host == host and peer.last_port == port:
                return
            peer.last_host = host
            peer.last_port = port
            self._save()

    def set_permissions(
        self,
        device_id: str,
        *,
        allow_send: bool | None = None,
        allow_receive: bool | None = None,
        suspended: bool | None = None,
        allow_text: bool | None = None,
        allow_rich: bool | None = None,
        allow_images: bool | None = None,
        allow_files: bool | None = None,
        allow_folders: bool | None = None,
        require_approval_for_incoming: bool | None = None,
        trust_expires_at_ms: Any = _UNSET,
        excluded_apps: tuple[str, ...] | None = None,
    ) -> bool:
        with self._lock:
            peer = self._peers.get(device_id)
            if peer is None:
                return False
            if allow_send is not None:
                peer.allow_send = bool(allow_send)
            if allow_receive is not None:
                peer.allow_receive = bool(allow_receive)
            if suspended is not None:
                peer.suspended = bool(suspended)
            if allow_text is not None:
                peer.allow_text = bool(allow_text)
            if allow_rich is not None:
                peer.allow_rich = bool(allow_rich)
            if allow_images is not None:
                peer.allow_images = bool(allow_images)
            if allow_files is not None:
                peer.allow_files = bool(allow_files)
            if allow_folders is not None:
                peer.allow_folders = bool(allow_folders)
            if require_approval_for_incoming is not None:
                peer.require_approval_for_incoming = bool(require_approval_for_incoming)
            if trust_expires_at_ms is not _UNSET:
                peer.trust_expires_at_ms = (
                    int(trust_expires_at_ms) if trust_expires_at_ms is not None else None
                )
            if excluded_apps is not None:
                peer.excluded_apps = tuple(str(x).strip() for x in excluded_apps if str(x).strip())[:64]
            self._save()
            return True

    def rotate_peer_secret(self, device_id: str, new_secret: bytes) -> PairedPeer | None:
        if len(new_secret) != 32:
            raise TrustStoreError("Rotated peer secret must be exactly 32 bytes")
        with self._lock:
            peer = self._peers.get(device_id)
            if peer is None:
                return None
            peer.pair_root_secret_b64 = base64.b64encode(new_secret).decode("ascii")
            peer.key_epoch += 1
            peer.last_rotated_iso = datetime.now(timezone.utc).isoformat()
            self._save()
            return replace(peer)

    def expired_device_ids(self, now_ms: int | None = None) -> list[str]:
        with self._lock:
            cur = int(time.time() * 1000) if now_ms is None else now_ms
            return [did for did, p in self._peers.items() if p.is_trust_expired(cur)]

    def is_blocked(self, device_id: str) -> bool:
        with self._lock:
            return device_id in self._blocked

    def list_blocked(self) -> list[BlockedPeer]:
        with self._lock:
            return [BlockedPeer(**asdict(b)) for b in self._blocked.values()]

    def block(self, device_id: str, *, device_name: str = "", reason: str = "Blocked by user") -> BlockedPeer:
        """Revoke any trusted credentials for `device_id` and record it on the persistent blocklist."""
        with self._lock:
            existing = self._peers.pop(device_id, None)
            name = device_name or (existing.device_name if existing is not None else device_id[:12])
            record = BlockedPeer(
                device_id=device_id,
                device_name=name,
                reason=reason[:160],
                blocked_at_iso=datetime.now(timezone.utc).isoformat(),
            )
            self._blocked[device_id] = record
            self._save()
            return BlockedPeer(**asdict(record))

    def unblock(self, device_id: str) -> bool:
        """Remove `device_id` from the blocklist (explicit re-pairing is still required to trust)."""
        with self._lock:
            removed = self._blocked.pop(device_id, None)
            if removed is None:
                return False
            self._save()
            return True

    def revoke(self, device_id: str) -> bool:
        with self._lock:
            removed = self._peers.pop(device_id, None)
            if removed is None:
                return False
            self._save()
            return True
