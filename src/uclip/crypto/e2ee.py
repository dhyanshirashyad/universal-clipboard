"""End-to-end AEAD encryption and replay-protected session cipher.

Design grounded in Research Part II.5 [S2, S3] and Part IV [P31]:
- Even over TLS 1.3, clipboard payloads are independently protected with an
  application-layer AEAD cipher (`ChaCha20Poly1305`) using keys derived from the
  paired peers' `pair_root_secret` combined with per-session ephemeral `X25519`
  key agreement via `HKDF-SHA256`.
- Directional subkeys (`low->high` vs `high->low` ordered by device_id) prevent
  two-time pad / nonce reuse if both peers send concurrently.
- Each 96-bit AEAD nonce combines a 4-byte random session prefix and a strictly
  monotonic 64-bit counter (`counter = 1, 2, ...`).
- Associated Authenticated Data (AAD) binds the envelope's protocol metadata so
  intermediaries or attackers cannot alter event IDs, clocks, or recipients.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
import struct
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from uclip import PROTOCOL_VERSION

_BIN_HDR = struct.Struct(">BBQQIqI12sB")
_BIN_MAGIC = 0x02


class CipherError(RuntimeError):
    """Raised on encryption, decryption, or authentication tag failure."""


class ReplayError(CipherError):
    """Raised when a session counter or nonce fails monotonic replay checks."""


@dataclass(frozen=True, slots=True)
class EncryptedEnvelope:
    """Wire representation of one AEAD-encrypted clipboard event or receipt."""

    protocol_version: int
    msg_type: str
    event_id: str
    origin_device_id: str
    target_device_id: str
    lamport_clock: int
    origin_seq: int
    created_at_ms: int
    ttl_seconds: int
    session_id: str
    msg_counter: int
    nonce_b64: str
    ciphertext_b64: str

    def aad_bytes(self) -> bytes:
        """Canonical JSON bytes authenticated (but not encrypted) by AEAD."""
        # Pre-sorted key insertion order matches `sort_keys=True` identically without sort overhead.
        aad_obj = {
            "created_at_ms": self.created_at_ms,
            "event_id": self.event_id,
            "lamport_clock": self.lamport_clock,
            "msg_counter": self.msg_counter,
            "msg_type": self.msg_type,
            "origin_device_id": self.origin_device_id,
            "origin_seq": self.origin_seq,
            "protocol_version": self.protocol_version,
            "session_id": self.session_id,
            "target_device_id": self.target_device_id,
            "ttl_seconds": self.ttl_seconds,
        }
        return json.dumps(aad_obj, separators=(",", ":")).encode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "msg_type": self.msg_type,
            "event_id": self.event_id,
            "origin_device_id": self.origin_device_id,
            "target_device_id": self.target_device_id,
            "lamport_clock": self.lamport_clock,
            "origin_seq": self.origin_seq,
            "created_at_ms": self.created_at_ms,
            "ttl_seconds": self.ttl_seconds,
            "session_id": self.session_id,
            "msg_counter": self.msg_counter,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EncryptedEnvelope":
        required_int = ("protocol_version", "lamport_clock", "origin_seq", "created_at_ms", "ttl_seconds", "msg_counter")
        required_str = ("msg_type", "event_id", "origin_device_id", "target_device_id", "session_id", "nonce_b64", "ciphertext_b64")
        for field_name in required_int:
            val = data.get(field_name)
            if not isinstance(val, int) or isinstance(val, bool):
                raise CipherError(f"Invalid integer field in envelope: {field_name}")
        for field_name in required_str:
            val = data.get(field_name)
            if not isinstance(val, str) or not val:
                raise CipherError(f"Invalid string field in envelope: {field_name}")
        if data["protocol_version"] != PROTOCOL_VERSION:
            raise CipherError(f"Unsupported protocol_version: {data['protocol_version']}")
        if data["ttl_seconds"] <= 0 or data["ttl_seconds"] > 86400:
            raise CipherError(f"Invalid ttl_seconds: {data['ttl_seconds']}")
        if data["msg_counter"] <= 0:
            raise CipherError("msg_counter must be positive")
        return cls(
            protocol_version=data["protocol_version"],
            msg_type=data["msg_type"],
            event_id=data["event_id"],
            origin_device_id=data["origin_device_id"],
            target_device_id=data["target_device_id"],
            lamport_clock=data["lamport_clock"],
            origin_seq=data["origin_seq"],
            created_at_ms=data["created_at_ms"],
            ttl_seconds=data["ttl_seconds"],
            session_id=data["session_id"],
            msg_counter=data["msg_counter"],
            nonce_b64=data["nonce_b64"],
            ciphertext_b64=data["ciphertext_b64"],
        )


def _derive_session_directional_keys(
    *,
    pair_root_secret: bytes,
    ephemeral_shared: bytes,
    session_salt: bytes,
    local_device_id: str,
    peer_device_id: str,
) -> tuple[bytes, bytes]:
    """Derive distinct (send_key, recv_key) using HKDF-SHA256."""
    if len(pair_root_secret) != 32 or len(ephemeral_shared) != 32:
        raise CipherError("Key agreement inputs must be 32 bytes")
    if local_device_id == peer_device_id:
        raise CipherError("local_device_id and peer_device_id must differ")

    low_id, high_id = sorted([local_device_id, peer_device_id])
    info = f"uclip-v1-session:{low_id}:{high_id}".encode("ascii")
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=session_salt,
        info=info,
    ).derive(pair_root_secret + ephemeral_shared)

    key_low_to_high = material[:32]
    key_high_to_low = material[32:64]
    if local_device_id == low_id:
        return key_low_to_high, key_high_to_low
    return key_high_to_low, key_low_to_high


class SessionCipher:
    """Directional ChaCha20-Poly1305 session cipher with monotonic replay protection."""

    def __init__(
        self,
        *,
        local_device_id: str,
        peer_device_id: str,
        session_id: str,
        pair_root_secret: bytes,
        ephemeral_shared: bytes,
        session_salt: bytes,
    ) -> None:
        self.local_device_id = local_device_id
        self.peer_device_id = peer_device_id
        self.session_id = session_id

        send_key, recv_key = _derive_session_directional_keys(
            pair_root_secret=pair_root_secret,
            ephemeral_shared=ephemeral_shared,
            session_salt=session_salt,
            local_device_id=local_device_id,
            peer_device_id=peer_device_id,
        )
        self._send_aead = ChaCha20Poly1305(send_key)
        self._recv_aead = ChaCha20Poly1305(recv_key)
        self._nonce_prefix = os.urandom(4)
        self._send_counter = 0
        self._highest_recv_counter = 0
        self._bin_send_suffix = (
            f"|{local_device_id}|{peer_device_id}|{session_id}".encode("ascii")
        )
        self._bin_recv_suffix = (
            f"|{peer_device_id}|{local_device_id}|{session_id}".encode("ascii")
        )

    @staticmethod
    def compute_session_salt(nonce_a: bytes, nonce_b: bytes) -> bytes:
        low, high = sorted([nonce_a, nonce_b])
        return hashlib.sha256(low + high).digest()

    def encrypt_json(
        self,
        *,
        msg_type: str,
        event_id: str,
        origin_device_id: str,
        lamport_clock: int,
        origin_seq: int,
        created_at_ms: int,
        ttl_seconds: int,
        payload: dict[str, Any],
    ) -> EncryptedEnvelope:
        """Encrypt `payload` dict into an authenticated `EncryptedEnvelope`."""
        self._send_counter += 1
        counter = self._send_counter
        nonce = self._nonce_prefix + counter.to_bytes(8, "big")

        envelope_stub = EncryptedEnvelope(
            protocol_version=PROTOCOL_VERSION,
            msg_type=msg_type,
            event_id=event_id,
            origin_device_id=origin_device_id,
            target_device_id=self.peer_device_id,
            lamport_clock=lamport_clock,
            origin_seq=origin_seq,
            created_at_ms=created_at_ms,
            ttl_seconds=ttl_seconds,
            session_id=self.session_id,
            msg_counter=counter,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64="",
        )
        plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ciphertext = self._send_aead.encrypt(nonce, plaintext, envelope_stub.aad_bytes())
        return EncryptedEnvelope(
            protocol_version=envelope_stub.protocol_version,
            msg_type=envelope_stub.msg_type,
            event_id=envelope_stub.event_id,
            origin_device_id=envelope_stub.origin_device_id,
            target_device_id=envelope_stub.target_device_id,
            lamport_clock=envelope_stub.lamport_clock,
            origin_seq=envelope_stub.origin_seq,
            created_at_ms=envelope_stub.created_at_ms,
            ttl_seconds=envelope_stub.ttl_seconds,
            session_id=envelope_stub.session_id,
            msg_counter=envelope_stub.msg_counter,
            nonce_b64=envelope_stub.nonce_b64,
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )

    def decrypt_json(self, envelope: EncryptedEnvelope) -> dict[str, Any]:
        """Verify AAD, session binding, replay counter, and decrypt `envelope`."""
        if envelope.session_id != self.session_id:
            raise CipherError("Session ID mismatch on encrypted envelope")
        if envelope.target_device_id != self.local_device_id:
            raise CipherError("Envelope target_device_id does not match this device")
        if envelope.msg_counter <= self._highest_recv_counter:
            raise ReplayError(
                f"Replay/out-of-order counter {envelope.msg_counter} <= {self._highest_recv_counter}"
            )
        try:
            nonce = base64.b64decode(envelope.nonce_b64.encode("ascii"), validate=True)
            ciphertext = base64.b64decode(envelope.ciphertext_b64.encode("ascii"), validate=True)
        except Exception:
            raise CipherError("Malformed base64 in encrypted envelope") from None

        if len(nonce) != 12:
            raise CipherError("Invalid AEAD nonce length")
        if int.from_bytes(nonce[4:12], "big") != envelope.msg_counter:
            raise CipherError("Nonce counter suffix does not match msg_counter")

        try:
            plaintext = bytearray(self._recv_aead.decrypt(nonce, ciphertext, envelope.aad_bytes()))
        except InvalidTag:
            raise CipherError("AEAD authentication tag verification failed") from None

        self._highest_recv_counter = envelope.msg_counter
        try:
            decoded = json.loads(bytes(plaintext).decode("utf-8"))
        except Exception:
            raise CipherError("Decrypted payload is not valid UTF-8 JSON") from None
        finally:
            for idx in range(len(plaintext)):
                plaintext[idx] = 0
        if not isinstance(decoded, dict):
            raise CipherError("Decrypted payload must be a JSON object")
        return decoded

    def encrypt_binary(
        self,
        *,
        type_code: int,
        event_id: str,
        lamport_clock: int,
        origin_seq: int,
        created_at_ms: int,
        ttl_seconds: int,
        raw_plaintext: bytes | bytearray | memoryview,
    ) -> bytes:
        """Encrypt raw payload bytes into a zero-base64 binary AEAD frame."""
        eid_bytes = event_id.encode("utf-8")
        if len(eid_bytes) > 128:
            raise CipherError("event_id exceeds binary header limit")
        self._send_counter += 1
        counter = self._send_counter
        nonce = self._nonce_prefix + counter.to_bytes(8, "big")
        hdr = _BIN_HDR.pack(
            _BIN_MAGIC,
            type_code & 0xFF,
            counter,
            max(0, int(lamport_clock)),
            max(0, int(origin_seq)) & 0xFFFFFFFF,
            int(created_at_ms),
            max(1, int(ttl_seconds)) & 0xFFFFFFFF,
            nonce,
            len(eid_bytes),
        )
        aad = hdr + eid_bytes + self._bin_send_suffix
        ct = self._send_aead.encrypt(nonce, raw_plaintext, aad)
        return hdr + eid_bytes + ct

    def decrypt_binary(
        self,
        raw_frame: bytes,
        *,
        expected_type_code: int | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        """Authenticate & decrypt a zero-base64 binary AEAD frame cleanly."""
        if len(raw_frame) < _BIN_HDR.size + 16:
            raise CipherError("Truncated binary AEAD frame")
        magic, type_code, counter, lamport, origin_seq, created_ms, ttl_s, nonce, eid_len = _BIN_HDR.unpack_from(
            raw_frame, 0
        )
        if magic != _BIN_MAGIC:
            raise CipherError("Invalid binary AEAD frame magic")
        if expected_type_code is not None and type_code != expected_type_code:
            raise CipherError(f"Binary frame type_code mismatch: {type_code}")
        hdr_end = _BIN_HDR.size + eid_len
        if len(raw_frame) < hdr_end + 16 or eid_len == 0 or eid_len > 128:
            raise CipherError("Invalid binary frame event_id length")
        if ttl_s <= 0 or ttl_s > 86400:
            raise CipherError(f"Invalid ttl_seconds in binary frame: {ttl_s}")
        if counter <= self._highest_recv_counter:
            raise ReplayError(f"Replay/out-of-order counter {counter} <= {self._highest_recv_counter}")
        if int.from_bytes(nonce[4:12], "big") != counter:
            raise CipherError("Nonce counter suffix does not match binary msg_counter")

        eid_bytes = raw_frame[_BIN_HDR.size : hdr_end]
        aad = raw_frame[:hdr_end] + self._bin_recv_suffix
        ct = raw_frame[hdr_end:]
        try:
            plain = self._recv_aead.decrypt(nonce, ct, aad)
        except InvalidTag:
            raise CipherError("AEAD authentication tag verification failed") from None

        self._highest_recv_counter = counter
        try:
            event_id = eid_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CipherError("Malformed UTF-8 event_id in binary frame") from exc
        meta = {
            "type_code": type_code,
            "event_id": event_id,
            "lamport_clock": lamport,
            "origin_seq": origin_seq,
            "created_at_ms": created_ms,
            "ttl_seconds": ttl_s,
            "msg_counter": counter,
        }
        return plain, meta
