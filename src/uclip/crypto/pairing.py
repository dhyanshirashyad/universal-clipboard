"""Authenticated device pairing ceremony (Resurrecting Duckling + X25519 + PIN HMAC).

Security goals (Research Part II.5 [S2, S3, S8]):
1. A pairing token (6-digit one-time PIN) is valid only for `pairing_ttl_seconds`
   and auto-locks after `pairing_max_attempts` failed verifications.
2. Both peers run the pairing exchange over TLS 1.3 and cryptographically bind
   the actual TLS peer certificate SHA-256 fingerprints (`getpeercert(binary_form=True)`)
   plus ephemeral X25519 public keys and Ed25519 signatures into a canonical transcript.
3. Because HMAC verification uses `HKDF(x25519_shared, info="uclip-v1-pair-auth:" + pin)`,
   an active TLS MITM cannot validate the PIN without knowing it, and cannot
   offline-brute-force the 6-digit PIN from eavesdropping alone.
4. Successful pairing yields a `PairedPeer` storing the peer's `device_id`,
   `cert_fingerprint_sha256`, `ed25519_public_bytes`, and `pair_root_secret`,
   plus a 6-digit Short Authentication String (SAS) for optional human audit.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from uclip.crypto.identity import DeviceIdentity, extract_ed25519_pub_from_cert_der
from uclip.storage.trust_store import PairedPeer


class PairingError(RuntimeError):
    """Raised when pairing fails due to bad PIN, expiry, lockout, or MITM check."""


def build_pairing_uri(
    *,
    host: str,
    port: int,
    pin: str,
    short_id: str,
    cert_fp_prefix: str = "",
) -> str:
    """Build a compact verified QR / URI pairing token (`uclip-pair://v1?...`)."""
    params = {
        "h": str(host).strip(),
        "p": str(int(port)),
        "pin": str(pin).strip(),
        "id": str(short_id).strip()[:16],
    }
    if cert_fp_prefix.strip():
        params["fp"] = cert_fp_prefix.strip()[:16].lower()
    return f"uclip-pair://v1?{urlencode(params)}"


def build_text_companion_invitation(*, host: str, port: int, pin: str, fingerprint: str) -> str:
    """Encode the full TLS certificate pin for an out-of-band companion invitation."""
    encoded_pin = base64.urlsafe_b64encode(bytes.fromhex(fingerprint)).rstrip(b"=").decode("ascii")
    return f"uclip-pair://v2?{urlencode({'h': host, 'p': port, 'pin': pin, 'fp': encoded_pin})}"


def parse_pairing_uri(raw_uri: str) -> dict[str, Any]:
    """Validate and parse an imported `uclip-pair://v1?...` QR/URI string."""
    text = str(raw_uri or "").strip()
    if len(text) > 512:
        raise PairingError("Pairing URI is too long")
    try:
        parsed = urlparse(text)
        qs = parse_qs(parsed.query, strict_parsing=True, max_num_fields=5)
    except ValueError as exc:
        raise PairingError("Malformed pairing URI") from exc
    if (
        parsed.scheme.lower() != "uclip-pair" or parsed.netloc.lower() != "v1"
        or parsed.path or parsed.fragment or parsed.params
    ):
        raise PairingError("Unsupported pairing URI scheme/version")
    if set(qs) != {"h", "p", "pin", "id", "fp"} or any(len(entries) != 1 for entries in qs.values()):
        raise PairingError("Pairing URI requires one endpoint, PIN, device ID, and certificate fingerprint")
    host = (qs.get("h") or [""])[0].strip()
    port_s = (qs.get("p") or [""])[0].strip()
    pin = (qs.get("pin") or [""])[0].strip()
    dev_id = (qs.get("id") or [""])[0].strip()
    fp = (qs.get("fp") or [""])[0].strip().lower()
    if not host or len(host) > 128 or not re.fullmatch(r"[A-Za-z0-9.:%_-]+", host):
        raise PairingError("Invalid host in pairing URI")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise PairingError("Invalid port in pairing URI") from exc
    if not (1 <= port <= 65535):
        raise PairingError("Out-of-range port in pairing URI")
    if not re.fullmatch(r"[0-9]{4,12}", pin):
        raise PairingError("Invalid PIN in pairing URI")
    if not re.fullmatch(r"[0-9a-f]{12}", dev_id) or not re.fullmatch(r"[0-9a-f]{16}", fp):
        raise PairingError("Invalid device ID or certificate fingerprint in pairing URI")
    return {"host": host, "port": port, "pin": pin, "short_id": dev_id, "cert_fp_prefix": fp}


@dataclass(slots=True)
class PairingChallenge:
    """Active one-time pairing invitation held by the responder device."""

    pin: str
    created_monotonic: float
    expires_monotonic: float
    remaining_attempts: int
    consumed: bool = False

    def is_active(self, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        return not self.consumed and self.remaining_attempts > 0 and t <= self.expires_monotonic

    def seconds_remaining(self, now: float | None = None) -> int:
        t = time.monotonic() if now is None else now
        return max(0, int(self.expires_monotonic - t))


@dataclass(frozen=True, slots=True)
class PairingTranscript:
    """Derived cryptographic outputs from a completed pairing transcript."""

    transcript_hash: bytes
    auth_key: bytes
    pair_root_secret: bytes
    sas_code: str

    def initiator_proof(self) -> bytes:
        return hmac.new(self.auth_key, b"initiator:" + self.transcript_hash, hashlib.sha256).digest()

    def responder_proof(self) -> bytes:
        return hmac.new(self.auth_key, b"responder:" + self.transcript_hash, hashlib.sha256).digest()


def _sign_hello_payload(
    *,
    role: str,
    self_device_id: str,
    peer_device_id: str,
    self_cert_fp: str,
    peer_cert_fp: str,
    self_x25519_pub: bytes,
    self_nonce: bytes,
) -> bytes:
    parts = [
        b"uclip-v1-pair-hello",
        role.encode("ascii"),
        self_device_id.encode("ascii"),
        peer_device_id.encode("ascii"),
        self_cert_fp.lower().encode("ascii"),
        peer_cert_fp.lower().encode("ascii"),
        self_x25519_pub,
        self_nonce,
    ]
    return b"|".join(parts)


def compute_pairing_transcript(
    *,
    pin: str,
    device_a_id: str,
    device_b_id: str,
    cert_fp_a: str,
    cert_fp_b: str,
    x25519_pub_a: bytes,
    x25519_pub_b: bytes,
    nonce_a: bytes,
    nonce_b: bytes,
    x25519_shared: bytes,
) -> PairingTranscript:
    """Compute canonical symmetric transcript, PIN-bound auth key, root secret, and SAS."""
    # Canonical ordering by device_id ensures both peers compute identical bytes.
    if device_a_id <= device_b_id:
        ordered = [
            device_a_id.encode("ascii"),
            device_b_id.encode("ascii"),
            cert_fp_a.lower().encode("ascii"),
            cert_fp_b.lower().encode("ascii"),
            x25519_pub_a,
            x25519_pub_b,
            nonce_a,
            nonce_b,
        ]
    else:
        ordered = [
            device_b_id.encode("ascii"),
            device_a_id.encode("ascii"),
            cert_fp_b.lower().encode("ascii"),
            cert_fp_a.lower().encode("ascii"),
            x25519_pub_b,
            x25519_pub_a,
            nonce_b,
            nonce_a,
        ]
    transcript_hash = hashlib.sha256(b"|".join(ordered)).digest()

    auth_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=b"uclip-v1-pair-auth:" + pin.strip().encode("utf-8"),
    ).derive(x25519_shared)

    pair_root_secret = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=b"uclip-v1-pair-root",
    ).derive(x25519_shared)

    sas_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=4,
        salt=transcript_hash,
        info=b"uclip-v1-sas",
    ).derive(x25519_shared)
    sas_int = int.from_bytes(sas_bytes, "big") % 1_000_000
    sas_code = f"{sas_int:06d}"

    return PairingTranscript(
        transcript_hash=transcript_hash,
        auth_key=auth_key,
        pair_root_secret=pair_root_secret,
        sas_code=sas_code,
    )


class PairingManager:
    """Coordinates responder PIN challenges and cryptographic pairing verification."""

    def __init__(
        self,
        identity: DeviceIdentity,
        device_name: str,
        *,
        ttl_seconds: int = 120,
        max_attempts: int = 3,
    ) -> None:
        self._identity = identity
        self._device_name = device_name
        self._ttl_seconds = ttl_seconds
        self._max_attempts = max_attempts
        self._lock = threading.Lock()
        self._active_challenge: PairingChallenge | None = None
        self._generation: int = 0
        self._last_completed_sas_by_peer: dict[str, tuple[str, str]] = {}

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def replace_identity(self, identity: DeviceIdentity) -> None:
        with self._lock:
            self._identity = identity
            self._active_challenge = None
            self._generation += 1
            self._last_completed_sas_by_peer.clear()

    def start_challenge(self, custom_pin: str | None = None) -> PairingChallenge:
        """Create a fresh one-time 6-digit pairing challenge."""
        pin = custom_pin if custom_pin is not None else f"{secrets.randbelow(1_000_000):06d}"
        if not pin or len(pin) < 4:
            raise ValueError("Pairing PIN must be at least 4 characters")
        now = time.monotonic()
        challenge = PairingChallenge(
            pin=pin,
            created_monotonic=now,
            expires_monotonic=now + self._ttl_seconds,
            remaining_attempts=self._max_attempts,
            consumed=False,
        )
        with self._lock:
            self._active_challenge = challenge
            self._generation += 1
            self._last_completed_sas_by_peer.clear()
        return challenge

    def last_sas_info(self, peer_device_id: str) -> tuple[str, str] | None:
        """Return `(sas_code, cert_fingerprint_prefix)` for recently completed pairing."""
        with self._lock:
            return self._last_completed_sas_by_peer.get(peer_device_id)

    def cancel_challenge(self) -> None:
        with self._lock:
            if self._active_challenge is not None:
                self._active_challenge.consumed = True
            self._active_challenge = None
            self._generation += 1

    def active_challenge(self) -> PairingChallenge | None:
        with self._lock:
            if self._active_challenge is None:
                return None
            if not self._active_challenge.is_active():
                self._active_challenge = None
                return None
            return self._active_challenge

    def create_ephemeral_keypair(self) -> tuple[X25519PrivateKey, bytes, bytes]:
        priv = X25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        nonce = secrets.token_bytes(16)
        return priv, pub_bytes, nonce

    def build_hello_message(
        self,
        *,
        role: str,
        peer_device_id: str,
        peer_cert_fp: str,
        x25519_pub: bytes,
        nonce: bytes,
    ) -> dict[str, str]:
        sig_payload = _sign_hello_payload(
            role=role,
            self_device_id=self._identity.device_id,
            peer_device_id=peer_device_id,
            self_cert_fp=self._identity.cert_fingerprint_sha256,
            peer_cert_fp=peer_cert_fp,
            self_x25519_pub=x25519_pub,
            self_nonce=nonce,
        )
        signature = self._identity.sign(sig_payload)
        return {
            "device_id": self._identity.device_id,
            "device_name": self._device_name,
            "cert_fp": self._identity.cert_fingerprint_sha256,
            "x25519_pub_b64": base64.b64encode(x25519_pub).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "signature_b64": base64.b64encode(signature).decode("ascii"),
        }

    def verify_peer_hello(
        self,
        *,
        peer_role: str,
        hello: dict[str, str],
        peer_cert_der: bytes,
    ) -> tuple[str, str, bytes, str, bytes, bytes]:
        """Validate peer hello against actual TLS peer certificate DER."""
        peer_id, peer_ed25519_pub, actual_cert_fp = extract_ed25519_pub_from_cert_der(peer_cert_der)
        if hello.get("device_id") != peer_id:
            raise PairingError("Peer hello device_id does not match TLS certificate identity")
        if str(hello.get("cert_fp", "")).lower() != actual_cert_fp.lower():
            raise PairingError("Peer hello cert_fp does not match TLS certificate fingerprint")

        try:
            peer_x25519_pub = base64.b64decode(hello["x25519_pub_b64"].encode("ascii"), validate=True)
            peer_nonce = base64.b64decode(hello["nonce_b64"].encode("ascii"), validate=True)
            signature = base64.b64decode(hello["signature_b64"].encode("ascii"), validate=True)
        except Exception as exc:
            raise PairingError("Malformed base64 fields in peer hello") from exc

        if len(peer_x25519_pub) != 32 or len(peer_nonce) != 16:
            raise PairingError("Invalid X25519 key or nonce length in peer hello")

        sig_payload = _sign_hello_payload(
            role=peer_role,
            self_device_id=peer_id,
            peer_device_id=self._identity.device_id,
            self_cert_fp=actual_cert_fp,
            peer_cert_fp=self._identity.cert_fingerprint_sha256,
            self_x25519_pub=peer_x25519_pub,
            self_nonce=peer_nonce,
        )
        if not DeviceIdentity.verify_signature(peer_ed25519_pub, signature, sig_payload):
            raise PairingError("Invalid Ed25519 signature in peer pairing hello")

        peer_name = str(hello.get("device_name") or peer_id[:12])[:64]
        return peer_id, peer_name, peer_ed25519_pub, actual_cert_fp, peer_x25519_pub, peer_nonce

    def complete_responder_verification(
        self,
        *,
        self_x25519_priv: X25519PrivateKey,
        self_x25519_pub: bytes,
        self_nonce: bytes,
        peer_id: str,
        peer_name: str,
        peer_ed25519_pub: bytes,
        peer_cert_fp: str,
        peer_x25519_pub: bytes,
        peer_nonce: bytes,
        initiator_proof_b64: str,
        peer_host: str | None = None,
        peer_port: int | None = None,
        peer_is_simulated: bool = False,
        peer_platform_family: str = "unknown",
    ) -> tuple[PairedPeer, PairingTranscript]:
        """Verify initiator's PIN-bound HMAC against the active pairing challenge."""
        try:
            initiator_proof = base64.b64decode(initiator_proof_b64.encode("ascii"), validate=True)
        except Exception as exc:
            raise PairingError("Malformed initiator proof") from exc

        with self._lock:
            challenge = self._active_challenge
            if challenge is None or not challenge.is_active():
                self._active_challenge = None
                raise PairingError("No active pairing session on this device (start pairing first)")

            x25519_shared = self_x25519_priv.exchange(
                X25519PublicKey.from_public_bytes(peer_x25519_pub)
            )
            transcript = compute_pairing_transcript(
                pin=challenge.pin,
                device_a_id=peer_id,
                device_b_id=self._identity.device_id,
                cert_fp_a=peer_cert_fp,
                cert_fp_b=self._identity.cert_fingerprint_sha256,
                x25519_pub_a=peer_x25519_pub,
                x25519_pub_b=self_x25519_pub,
                nonce_a=peer_nonce,
                nonce_b=self_nonce,
                x25519_shared=x25519_shared,
            )

            expected = transcript.initiator_proof()
            if not hmac.compare_digest(initiator_proof, expected):
                challenge.remaining_attempts -= 1
                remaining = challenge.remaining_attempts
                if remaining <= 0:
                    self._active_challenge = None
                    raise PairingError("Invalid pairing PIN; pairing locked out after maximum attempts")
                raise PairingError(f"Invalid pairing PIN ({remaining} attempt(s) remaining)")

            # Single-use challenge consumed immediately on success.
            challenge.consumed = True
            self._active_challenge = None
            self._last_completed_sas_by_peer[peer_id] = (
                transcript.sas_code,
                peer_cert_fp.lower()[:16],
            )

        paired = PairedPeer.create(
            device_id=peer_id,
            device_name=peer_name,
            ed25519_public_bytes=peer_ed25519_pub,
            cert_fingerprint_sha256=peer_cert_fp,
            pair_root_secret=transcript.pair_root_secret,
            last_host=peer_host,
            last_port=peer_port,
            is_simulated=peer_is_simulated,
            platform_family=peer_platform_family,
        )
        return paired, transcript

    def build_initiator_transcript(
        self,
        *,
        pin: str,
        self_x25519_priv: X25519PrivateKey,
        self_x25519_pub: bytes,
        self_nonce: bytes,
        peer_id: str,
        peer_cert_fp: str,
        peer_x25519_pub: bytes,
        peer_nonce: bytes,
    ) -> PairingTranscript:
        x25519_shared = self_x25519_priv.exchange(
            X25519PublicKey.from_public_bytes(peer_x25519_pub)
        )
        return compute_pairing_transcript(
            pin=pin,
            device_a_id=self._identity.device_id,
            device_b_id=peer_id,
            cert_fp_a=self._identity.cert_fingerprint_sha256,
            cert_fp_b=peer_cert_fp,
            x25519_pub_a=self_x25519_pub,
            x25519_pub_b=peer_x25519_pub,
            nonce_a=self_nonce,
            nonce_b=peer_nonce,
            x25519_shared=x25519_shared,
        )
