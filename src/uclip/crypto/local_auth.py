"""Local authentication using Windows Hello or a DPAPI-protected passcode verifier."""

from __future__ import annotations

import hmac
import json
import os
import threading
import time
from typing import Callable

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from uclip.crypto.windows_hello import verify_user
from uclip.storage.secret_store import SecretStore

_PASSCODE_SECRET = "privacy_lock_passcode_v1"


def _scrypt_hash(passcode: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(passcode.encode("utf-8"))


class LocalAuthManager:
    """Manages app-level privacy lock state, Scrypt passcode fallback, and Windows Hello checks."""

    def __init__(
        self,
        secret_store: SecretStore,
        *,
        windows_hello_verifier: Callable[[int, str], tuple[bool, str]] | None = None,
    ) -> None:
        self._store = secret_store
        self._windows_hello_verifier = windows_hello_verifier
        self._unlocked = True
        self._state_lock = threading.Lock()
        self._generation = 0
        self._passcode_retry_after = 0.0

    def is_passcode_configured(self) -> bool:
        return self._store.load_secret(_PASSCODE_SECRET) is not None

    def set_passcode(self, passcode: str) -> None:
        clean = str(passcode)
        if len(clean) < 4 or len(clean) > 128:
            raise ValueError("Passcode must be between 4 and 128 characters")
        salt = os.urandom(16)
        digest = _scrypt_hash(clean, salt)
        record = json.dumps({"v": 1, "salt_hex": salt.hex(), "hash_hex": digest.hex()}).encode("utf-8")
        self._store.save_secret(_PASSCODE_SECRET, record)

    def clear_passcode(self) -> None:
        self._store.delete_secret(_PASSCODE_SECRET)

    def verify_passcode(self, passcode: str) -> bool:
        if not 4 <= len(passcode) <= 128:
            return False
        raw = self._store.load_secret(_PASSCODE_SECRET)
        if raw is None:
            return False
        try:
            rec = json.loads(raw.decode("utf-8"))
            salt = bytes.fromhex(str(rec["salt_hex"]))
            expected = bytes.fromhex(str(rec["hash_hex"]))
            got = _scrypt_hash(str(passcode), salt)
            return hmac.compare_digest(expected, got)
        except Exception:
            return False

    def verify_windows_hello(self, *, parent_hwnd: int = 0, reason: str = "") -> tuple[bool, str]:
        if self._windows_hello_verifier is not None:
            return self._windows_hello_verifier(parent_hwnd, reason)
        msg = reason or "Authenticate to unlock protected clipboard history and security settings."
        return verify_user(parent_hwnd, msg)

    @property
    def is_unlocked(self) -> bool:
        return self._unlocked

    def lock(self) -> None:
        self.force_unlock_state(False)

    def force_unlock_state(self, unlocked: bool) -> None:
        with self._state_lock:
            self._generation += 1
            self._unlocked = bool(unlocked)

    def unlock(
        self,
        *,
        method: str = "windows_hello_or_passcode",
        passcode: str | None = None,
        parent_hwnd: int = 0,
        reason: str = "",
    ) -> tuple[bool, str]:
        with self._state_lock:
            generation = self._generation
            if passcode is not None:
                now = time.monotonic()
                if now < self._passcode_retry_after:
                    return False, "passcode_retry_later"
                self._passcode_retry_after = now + 1
        if passcode is not None:
            verified = self.verify_passcode(passcode)
            detail = "passcode_verified" if verified else "invalid_passcode"
        elif method == "passcode":
            detail = "passcode_required" if self.is_passcode_configured() else "passcode_not_configured"
            return False, detail
        else:
            verified, detail = self.verify_windows_hello(parent_hwnd=parent_hwnd, reason=reason)

        if verified:
            with self._state_lock:
                if generation != self._generation:
                    return False, "privacy_lock_changed"
                self._unlocked = True
            return True, detail
        if passcode is None and self.is_passcode_configured():
            return False, f"{detail}|passcode_fallback_available"
        return False, detail
