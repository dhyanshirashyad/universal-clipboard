"""Cryptographic identity, pairing, and end-to-end AEAD encryption modules."""

from uclip.crypto.e2ee import (
    CipherError,
    EncryptedEnvelope,
    ReplayError,
    SessionCipher,
)
from uclip.crypto.identity import DeviceIdentity, IdentityError, extract_ed25519_pub_from_cert_der
from uclip.crypto.pairing import (
    PairingChallenge,
    PairingError,
    PairingManager,
    PairingTranscript,
)

__all__ = [
    "CipherError",
    "DeviceIdentity",
    "EncryptedEnvelope",
    "IdentityError",
    "PairingChallenge",
    "PairingError",
    "PairingManager",
    "PairingTranscript",
    "ReplayError",
    "SessionCipher",
    "extract_ed25519_pub_from_cert_der",
]
