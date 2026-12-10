"""Persistent registry of paired (authorized) peer devices.

Pairing binds a peer's Ed25519 identity, TLS X.509 certificate SHA-256
fingerprint, and a shared 32-byte `pair_root_secret`. All peer records are
stored through `SecretStore` (DPAPI-protected on Windows) so shared secrets
are not persisted in plaintext.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import threading

from uclip.storage.secret_store import SecretStore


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
    last_host: str | None = None
    last_port: int | None = None
    is_simulated: bool = False
    platform_family: str = "unknown"

    @property
    def short_id(self) -> str:
        return self.device_id[:12]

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
        self._load()

    def _load(self) -> None:
        raw = self._store.load_secret(self._SECRET_NAME)
        if not raw:
            return
        payload = json.loads(raw.decode("utf-8"))
        for item in payload.get("peers", []):
            peer = PairedPeer(**item)
            self._peers[peer.device_id] = peer

    def _save(self) -> None:
        serialized = json.dumps(
            {"version": 1, "peers": [asdict(p) for p in self._peers.values()]},
            sort_keys=True,
        ).encode("utf-8")
        self._store.save_secret(self._SECRET_NAME, serialized)

    def list_peers(self) -> list[PairedPeer]:
        with self._lock:
            return [PairedPeer(**asdict(p)) for p in self._peers.values()]

    def get(self, device_id: str) -> PairedPeer | None:
        with self._lock:
            peer = self._peers.get(device_id)
            return PairedPeer(**asdict(peer)) if peer is not None else None

    def is_trusted_cert(self, device_id: str, cert_fingerprint_sha256: str) -> bool:
        with self._lock:
            peer = self._peers.get(device_id)
            if peer is None:
                return False
            return peer.cert_fingerprint_sha256 == cert_fingerprint_sha256.lower()

    def upsert(self, peer: PairedPeer) -> None:
        with self._lock:
            self._peers[peer.device_id] = PairedPeer(**asdict(peer))
            self._save()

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
    ) -> bool:
        with self._lock:
            peer = self._peers.get(device_id)
            if peer is None:
                return False
            if allow_send is not None:
                peer.allow_send = allow_send
            if allow_receive is not None:
                peer.allow_receive = allow_receive
            self._save()
            return True

    def revoke(self, device_id: str) -> bool:
        with self._lock:
            removed = self._peers.pop(device_id, None)
            if removed is None:
                return False
            self._save()
            return True
