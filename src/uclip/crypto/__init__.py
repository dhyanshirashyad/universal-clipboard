"""Cryptographic identity, pairing, and end-to-end AEAD encryption modules."""

from uclip.crypto.e2ee import (
    CipherError,
    EncryptedEnvelope,
    ReplayError,
    SessionCipher,
)
from uclip.crypto.identity import DeviceIdentity, IdentityError, extract_ed25519_pub_from_cert_der
from uclip.crypto.local_auth import LocalAuthManager
from uclip.crypto.pairing import (
    PairingChallenge,
    PairingError,
    PairingManager,
    PairingTranscript,
    build_pairing_uri,
    build_text_companion_invitation,
    parse_pairing_uri,
)
from uclip.crypto.qr_encoder import encode_qr_matrix

__all__ = [
    "CipherError",
    "DeviceIdentity",
    "EncryptedEnvelope",
    "IdentityError",
    "LocalAuthManager",
    "PairingChallenge",
    "PairingError",
    "PairingManager",
    "PairingTranscript",
    "ReplayError",
    "SessionCipher",
    "build_pairing_uri",
    "build_text_companion_invitation",
    "encode_qr_matrix",
    "extract_ed25519_pub_from_cert_der",
    "parse_pairing_uri",
]
