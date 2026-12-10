"""Storage abstractions for device keys and trusted peer state."""

from uclip.storage.privacy_log import PrivacyEvent, PrivacyLogStore
from uclip.storage.secret_store import (
    PosixFileSecretStore,
    SecretStore,
    SecretStoreError,
    WindowsDpapiSecretStore,
    create_secret_store,
)
from uclip.storage.settings_store import SettingsStore
from uclip.storage.trust_store import BlockedPeer, PairedPeer, TrustStoreError, TrustedPeerStore

__all__ = [
    "BlockedPeer",
    "PairedPeer",
    "PosixFileSecretStore",
    "PrivacyEvent",
    "PrivacyLogStore",
    "SecretStore",
    "SecretStoreError",
    "SettingsStore",
    "TrustStoreError",
    "TrustedPeerStore",
    "WindowsDpapiSecretStore",
    "create_secret_store",
]
