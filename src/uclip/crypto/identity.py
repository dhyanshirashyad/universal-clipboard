"""Device cryptographic identity (Ed25519 + pinned self-signed X.509 certificate).

Design grounded in Research Part II.5 [S1, S10] and Syncthing Device IDs [P27]:
- Each device owns a long-term Ed25519 keypair stored via `SecretStore`
  (protected with Windows DPAPI when running on Windows).
- `device_id` is the 64-character lowercase SHA-256 hex digest of the raw 32-byte
  Ed25519 public key, decoupling device identity from mutable IP addresses.
- A self-signed X.509 certificate signed by that Ed25519 key is used for
  TLS 1.3 transport, and peers authenticate each other by pinning both the
  Ed25519 public key and the X.509 certificate's SHA-256 DER fingerprint.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import os
from pathlib import Path
import secrets
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import NameOID

from uclip.storage.secret_store import SecretStore


class IdentityError(RuntimeError):
    """Raised when persistent identity keys/certificates are missing or corrupted."""


def compute_device_id(public_key: Ed25519PublicKey) -> str:
    """Derive stable device_id = SHA-256(raw 32-byte Ed25519 public key)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def extract_ed25519_pub_from_cert_der(cert_der: bytes) -> tuple[str, bytes, str]:
    """Parse peer DER certificate and return `(device_id, ed25519_pub_raw, cert_fp_sha256)`.

    Verifies that the certificate carries an Ed25519 public key, is validly
    self-signed by that key, and that its Subject CommonName matches the derived
    SHA-256 device_id.
    """
    cert = x509.load_der_x509_certificate(cert_der)
    pub = cert.public_key()
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Peer certificate does not use an Ed25519 public key")

    # Verify self-signature (proves holder of Ed25519 private key issued cert).
    pub.verify(cert.signature, cert.tbs_certificate_bytes)

    now = datetime.now(timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        raise ValueError("Peer certificate is expired or not yet valid")

    raw_pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    derived_id = hashlib.sha256(raw_pub).hexdigest()
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn_attrs or cn_attrs[0].value != derived_id:
        raise ValueError("Peer certificate CommonName does not match Ed25519 device_id")

    cert_fp = hashlib.sha256(cert_der).hexdigest()
    return derived_id, raw_pub, cert_fp


class DeviceIdentity:
    """Long-term cryptographic identity of this Universal Clipboard instance."""

    _KEY_SECRET_NAME = "device_ed25519_pkcs8"
    _CERT_FILE_NAME = "device_cert.pem"
    _BUNDLED_IDENTITY_PREFIX = b"UCLIP-ID2\n"

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        certificate: x509.Certificate,
        cert_pem_path: Path,
    ) -> None:
        self._private_key = private_key
        self._public_key = private_key.public_key()
        self._certificate = certificate
        self._cert_pem_path = cert_pem_path

        self.ed25519_public_bytes: bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.device_id: str = hashlib.sha256(self.ed25519_public_bytes).hexdigest()
        self.short_id: str = self.device_id[:12]
        self.cert_der: bytes = certificate.public_bytes(serialization.Encoding.DER)
        self.cert_fingerprint_sha256: str = hashlib.sha256(self.cert_der).hexdigest()
        self.not_valid_after_iso: str = certificate.not_valid_after_utc.isoformat()

    def days_until_expiry(self) -> int:
        delta = self._certificate.not_valid_after_utc - datetime.now(timezone.utc)
        return max(0, int(delta.total_seconds() // 86400))

    @classmethod
    def rotate_identity(cls, data_dir: Path, secret_store: SecretStore) -> "DeviceIdentity":
        """Explicitly rotate long-term Ed25519 keypair + X.509 cert (invalidates prior trust)."""
        data_dir = Path(data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        cert_path = data_dir / cls._CERT_FILE_NAME
        private_key = Ed25519PrivateKey.generate()
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert = cls._build_self_signed_cert(private_key)
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        secret_store.save_secret(cls._KEY_SECRET_NAME, cls._BUNDLED_IDENTITY_PREFIX + key_pem + cert_pem)
        cls._write_certificate_cache(cert_path, cert_pem)
        return cls(private_key, cert, cert_path)

    @staticmethod
    def _write_certificate_cache(path: Path, cert_pem: bytes) -> None:
        tmp = path.with_suffix(".pem.tmp")
        try:
            tmp.write_bytes(cert_pem)
            os.replace(tmp, path)
        except OSError:
            # The protected record and in-memory certificate are authoritative after rotation.
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    @classmethod
    def load_or_create(cls, data_dir: Path, secret_store: SecretStore) -> "DeviceIdentity":
        """Load existing identity from `secret_store` or generate one cleanly.

        Security invariant (Section 7): Never silently regenerate a brand-new
        private identity when existing certificates, trusted-peer records, or a
        corrupted DPAPI key file already exist — fail closed instead.
        """
        data_dir = Path(data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        cert_path = data_dir / cls._CERT_FILE_NAME
        trusted_peers_dpapi = data_dir / "secrets" / "trusted_peers.dpapi"
        trusted_peers_posix = data_dir / "secrets" / "trusted_peers.secret"

        raw_key_pem = secret_store.load_secret(cls._KEY_SECRET_NAME)
        if raw_key_pem is not None:
            bundled_cert: bytes | None = None
            if raw_key_pem.startswith(cls._BUNDLED_IDENTITY_PREFIX):
                bundle = raw_key_pem[len(cls._BUNDLED_IDENTITY_PREFIX):]
                boundary = bundle.find(b"-----BEGIN CERTIFICATE-----")
                if boundary <= 0:
                    raise IdentityError("Protected device identity is missing its bundled certificate")
                raw_key_pem, bundled_cert = bundle[:boundary], bundle[boundary:]
            try:
                loaded_key = serialization.load_pem_private_key(raw_key_pem, password=None)
            except Exception as exc:
                raise IdentityError(f"Stored device private key could not be parsed: {exc}") from exc
            if not isinstance(loaded_key, Ed25519PrivateKey):
                raise IdentityError("Stored device private key is not Ed25519")

            expected_id = compute_device_id(loaded_key.public_key())
            expected_pub = loaded_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            if bundled_cert is not None:
                try:
                    cert = x509.load_pem_x509_certificate(bundled_cert)
                    cert_pub = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    if cert_pub != expected_pub:
                        raise ValueError("Protected certificate has a different key")
                    cert.verify_directly_issued_by(cert)
                except Exception as exc:
                    raise IdentityError("Protected device certificate is invalid") from exc
                if datetime.now(timezone.utc) >= cert.not_valid_after_utc:
                    cert = cls._build_self_signed_cert(loaded_key)
                    bundled_cert = cert.public_bytes(serialization.Encoding.PEM)
                    secret_store.save_secret(cls._KEY_SECRET_NAME, cls._BUNDLED_IDENTITY_PREFIX + raw_key_pem + bundled_cert)
                cls._write_certificate_cache(cert_path, bundled_cert)
                return cls(loaded_key, cert, cert_path)

            if cert_path.exists():
                try:
                    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
                    derived_id, raw_pub, _ = extract_ed25519_pub_from_cert_der(
                        cert.public_bytes(serialization.Encoding.DER)
                    )
                except Exception as exc:
                    # Only re-issue cert from the SAME private key if the cert expired,
                    # not if the cert belongs to a completely mismatched public key.
                    if "expired" in str(exc).lower():
                        cert = cls._build_self_signed_cert(loaded_key)
                        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                        return cls(loaded_key, cert, cert_path)
                    raise IdentityError(f"Existing device certificate is invalid/corrupted: {exc}") from exc

                if raw_pub != expected_pub or derived_id != expected_id:
                    raise IdentityError(
                        "Device certificate does not match stored private key; refusing silent identity reset"
                    )
                return cls(loaded_key, cert, cert_path)

            # Private key exists cleanly while public cert was deleted: reconstruct cert
            # deterministically from the SAME key so device_id never silently changes.
            cert = cls._build_self_signed_cert(loaded_key)
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            return cls(loaded_key, cert, cert_path)

        # Fail closed if peer trust records or a certificate exist without the private key.
        if cert_path.exists() or trusted_peers_dpapi.exists() or trusted_peers_posix.exists():
            raise IdentityError(
                "Private identity key is missing while existing certificate or trusted peers exist; "
                "refusing to silently regenerate identity"
            )

        # Fresh installation: generate independent Ed25519 keypair and X.509 certificate.
        private_key = Ed25519PrivateKey.generate()
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert = cls._build_self_signed_cert(private_key)
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)

        secret_store.save_secret(cls._KEY_SECRET_NAME, key_pem)
        cert_path.write_bytes(cert_pem)
        return cls(private_key, cert, cert_path)

    @staticmethod
    def _build_self_signed_cert(private_key: Ed25519PrivateKey) -> x509.Certificate:
        device_id = compute_device_id(private_key.public_key())
        now = datetime.now(timezone.utc)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, device_id),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UniversalClipboard-v0.2"),
            ]
        )
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName(f"{device_id[:32]}.uclip.local"),
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(private_key=private_key, algorithm=None)
        )

    def sign(self, message: bytes) -> bytes:
        """Sign `message` with the device's long-term Ed25519 key."""
        return self._private_key.sign(message)

    @staticmethod
    def verify_signature(public_bytes: bytes, signature: bytes, message: bytes) -> bool:
        """Verify an Ed25519 signature given raw 32-byte peer public key."""
        try:
            pub = Ed25519PublicKey.from_public_bytes(public_bytes)
            pub.verify(signature, message)
            return True
        except Exception:
            return False

    def create_tls_context(self, *, is_server: bool) -> ssl.SSLContext:
        """Create a TLS 1.3 SSLContext loading this device's cert & DPAPI-protected key.

        Because Python's `ssl.SSLContext.load_cert_chain` reads key material from
        a filesystem path, we materialize a temporary key file only for the brief
        duration of `load_cert_chain` and overwrite/delete it immediately after
        OpenSSL loads the key into memory.
        """
        purpose = ssl.Purpose.CLIENT_AUTH if is_server else ssl.Purpose.SERVER_AUTH
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if is_server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        if hasattr(ssl, "OP_NO_COMPRESSION"):
            ctx.options |= ssl.OP_NO_COMPRESSION

        # We use TLS 1.3 for transport secrecy and verify peer identity explicitly
        # via pinned Ed25519 X.509 SHA-256 fingerprints (`tls-server-end-point`
        # channel binding + Ed25519 mutual authentication) rather than a public CA.
        # Setting CERT_NONE avoids OpenSSL aborting on self-signed peer certs
        # before our pinned-fingerprint check runs.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _ = purpose

        ephemeral_pw = secrets.token_hex(32).encode("ascii")
        key_pem = bytearray(
            self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(ephemeral_pw),
            )
        )
        tmp_path: str | None = None
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix="uclip-key-",
                suffix=".pem",
                dir=str(self._cert_pem_path.parent),
            )
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as f:
                f.write(key_pem)
                f.write(self._certificate.public_bytes(serialization.Encoding.PEM))
                f.flush()
            ctx.load_cert_chain(certfile=tmp_path, password=ephemeral_pw)
        finally:
            # Best-effort scrub & removal of ephemeral key material (RAM + temp file).
            key_len = len(key_pem)
            for idx in range(key_len):
                key_pem[idx] = 0
            if tmp_path and os.path.exists(tmp_path):
                try:
                    with open(tmp_path, "wb") as wipe:
                        wipe.write(b"\x00" * key_len)
                        wipe.flush()
                except OSError:
                    pass
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        return ctx
