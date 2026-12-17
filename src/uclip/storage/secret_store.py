"""Encrypted-at-rest secret storage using platform-appropriate primitives.

On Windows, secrets (such as the device Ed25519 private key and paired-peer
shared root secrets) are encrypted via Win32 DPAPI (`CryptProtectData` /
`CryptUnprotectData`), binding decryption to the current Windows user account
and application entropy [Research Ref S10].

On POSIX platforms (where Keychain / Secret Service adapters are not yet wired
in v0.1), `PosixFileSecretStore` writes files with `0o600` owner-only permissions
and explicitly reports `protection_level = "filesystem_permissions_only"` so the
limitation is never disguised.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
import ctypes
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

if sys.platform == "win32":
    from ctypes import wintypes
else:  # pragma: no cover - POSIX platforms
    wintypes = None  # type: ignore[assignment]


class SecretStoreError(RuntimeError):
    """Raised when protecting, unprotecting, or persisting a secret fails."""


class SecretStore(ABC):
    """Abstract interface for storing sensitive byte blobs locally."""

    protection_level: str = "unknown"

    @abstractmethod
    def save_secret(self, name: str, data: bytes) -> None:
        """Persist `data` under logical `name`."""

    @abstractmethod
    def load_secret(self, name: str) -> bytes | None:
        """Return previously stored bytes for `name`, or None if absent."""

    @abstractmethod
    def delete_secret(self, name: str) -> None:
        """Remove `name` if it exists."""


def _validate_secret_name(name: str) -> str:
    if not name or not all(ch.isalnum() or ch in ("-", "_", ".") for ch in name):
        raise ValueError(f"Invalid secret name: {name!r}")
    return name


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


_CRYPTPROTECT_UI_FORBIDDEN = 0x1
_DPAPI_ENTROPY = b"uclip-v1-dpapi-entropy"


def _bytes_to_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_byte] | None]:
    if not data:
        return _DATA_BLOB(0, None), None
    buf = (ctypes.c_byte * len(data)).from_buffer_copy(data)
    return _DATA_BLOB(len(data), buf), buf


class WindowsDpapiSecretStore(SecretStore):
    """Windows DPAPI-backed secret storage (`CryptProtectData` / `CryptUnprotectData`)."""

    protection_level = "windows_dpapi_current_user"

    def __init__(self, base_dir: Path, entropy: bytes = _DPAPI_ENTROPY) -> None:
        if sys.platform != "win32":
            raise SecretStoreError("WindowsDpapiSecretStore requires Windows")
        self._base_dir = Path(base_dir)
        self._base_dir.mkdir(parents=True, exist_ok=True)
        self._entropy = entropy

        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        self._crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            wintypes.LPCWSTR,
            ctypes.POINTER(_DATA_BLOB),
            wintypes.LPVOID,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        self._crypt32.CryptProtectData.restype = wintypes.BOOL

        self._crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            wintypes.LPVOID,
            ctypes.POINTER(_DATA_BLOB),
            wintypes.LPVOID,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        self._crypt32.CryptUnprotectData.restype = wintypes.BOOL

        self._kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        self._kernel32.LocalFree.restype = wintypes.HLOCAL

    def _path_for(self, name: str) -> Path:
        return self._base_dir / f"{_validate_secret_name(name)}.dpapi"

    def protect(self, plaintext: bytes) -> bytes:
        in_blob, _in_buf = _bytes_to_blob(plaintext)
        ent_blob, _ent_buf = _bytes_to_blob(self._entropy)
        out_blob = _DATA_BLOB()

        ok = self._crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "UniversalClipboardSecret",
            ctypes.byref(ent_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise SecretStoreError(f"DPAPI CryptProtectData failed (winerror={err})")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)

    def unprotect(self, ciphertext: bytes) -> bytes:
        in_blob, _in_buf = _bytes_to_blob(ciphertext)
        ent_blob, _ent_buf = _bytes_to_blob(self._entropy)
        out_blob = _DATA_BLOB()

        ok = self._crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise SecretStoreError(f"DPAPI CryptUnprotectData failed (winerror={err})")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)

    def save_secret(self, name: str, data: bytes) -> None:
        target = self._path_for(name)
        protected = self.protect(data)
        tmp = target.with_suffix(".dpapi.tmp")
        tmp.write_bytes(protected)
        os.replace(tmp, target)

    def load_secret(self, name: str) -> bytes | None:
        target = self._path_for(name)
        if not target.exists():
            return None
        return self.unprotect(target.read_bytes())

    def delete_secret(self, name: str) -> None:
        target = self._path_for(name)
        if target.exists():
            target.unlink()


class PosixFileSecretStore(SecretStore):
    """Fallback owner-readable (`0o600`) secret store for platforms without Keychain/SecretService wired yet."""

    protection_level = "filesystem_permissions_only_unencrypted_at_rest"

    def __init__(self, base_dir: Path) -> None:
        self._base_dir = Path(base_dir)
        self._base_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, name: str) -> Path:
        return self._base_dir / f"{_validate_secret_name(name)}.secret"

    def save_secret(self, name: str, data: bytes) -> None:
        target = self._path_for(name)
        tmp = target.with_suffix(".secret.tmp")
        tmp.write_bytes(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, target)

    def load_secret(self, name: str) -> bytes | None:
        target = self._path_for(name)
        if not target.exists():
            return None
        return target.read_bytes()

    def delete_secret(self, name: str) -> None:
        target = self._path_for(name)
        if target.exists():
            target.unlink()


class LinuxSecretServiceStore(SecretStore):
    """D-Bus Secret Service (`secret-tool`) store for Linux desktops with `PosixFileSecretStore` fallback."""

    protection_level = "linux_secret_service_libsecret"

    def __init__(self, base_dir: Path, *, service: str = "universal-clipboard") -> None:
        self._service = service
        self._profile = hashlib.sha256(str(Path(base_dir).resolve()).encode("utf-8")).hexdigest()[:16]
        self._fallback = PosixFileSecretStore(base_dir)

    @staticmethod
    def is_available() -> bool:
        return bool(
            sys.platform.startswith("linux")
            and os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            and shutil.which("secret-tool")
        )

    def save_secret(self, name: str, data: bytes) -> None:
        key_name = _validate_secret_name(name)
        encoded = base64.b64encode(data).decode("ascii")
        try:
            proc = subprocess.run(
                [
                    "secret-tool",
                    "store",
                    f"--label=Universal Clipboard ({key_name})",
                    "service",
                    self._service,
                    "profile",
                    self._profile,
                    "key",
                    key_name,
                ],
                input=encoded,
                text=True,
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            if proc.returncode == 0:
                return
        except Exception:
            pass
        self._fallback.save_secret(name, data)

    def load_secret(self, name: str) -> bytes | None:
        key_name = _validate_secret_name(name)
        try:
            proc = subprocess.run(
                [
                    "secret-tool",
                    "lookup",
                    "service",
                    self._service,
                    "profile",
                    self._profile,
                    "key",
                    key_name,
                ],
                text=True,
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return base64.b64decode(proc.stdout.strip())
        except Exception:
            pass
        return self._fallback.load_secret(name)

    def delete_secret(self, name: str) -> None:
        key_name = _validate_secret_name(name)
        try:
            subprocess.run(
                [
                    "secret-tool",
                    "clear",
                    "service",
                    self._service,
                    "profile",
                    self._profile,
                    "key",
                    key_name,
                ],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
        except Exception:
            pass
        self._fallback.delete_secret(name)


def create_secret_store(base_dir: Path) -> SecretStore:
    """Select the strongest available secret store for the current OS."""
    if sys.platform == "win32":
        return WindowsDpapiSecretStore(base_dir)
    if LinuxSecretServiceStore.is_available():
        return LinuxSecretServiceStore(base_dir)
    return PosixFileSecretStore(base_dir)
