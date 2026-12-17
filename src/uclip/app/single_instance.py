"""Per-user single-instance enforcement using Windows Named Mutexes and safe HWND focus.

Design notes (Section 4):
- Uses `kernel32.CreateMutexW` scoped inside the current Windows user's session
  namespace (`Local\\UniversalClipboard_<profile_hash>`), keeping different Windows
  users cleanly isolated while guaranteeing OS reclamation if a process crashes.
- Stores non-secret `(pid, hwnd)` metadata inside `data_dir/.instance_window.json`
  solely so a second launch can ask Windows (`ShowWindow` + `SetForegroundWindow`)
  to bring the existing GUI window to focus—without opening any unauthenticated
  local command socket or IPC listener.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys

if sys.platform == "win32":
    from ctypes import wintypes
else:  # pragma: no cover - POSIX platforms
    wintypes = None  # type: ignore[assignment]
    try:
        import fcntl
    except ImportError:
        fcntl = None  # type: ignore[assignment]


_ERROR_ALREADY_EXISTS = 183
_SW_RESTORE = 9


class SingleInstanceGuard:
    """Native Windows named-mutex guard with crash-safe cleanup and window activation."""

    def __init__(self, data_dir: Path, *, enabled: bool = True) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.enabled = enabled
        self._is_win32 = sys.platform == "win32"
        self._state_path = self.data_dir / ".instance_window.json"
        self._lock_path = self.data_dir / ".uclip.lock"
        self._mutex_handle: object | None = None
        self._posix_lock_fd: int | None = None
        self.acquired: bool = False

        if self.enabled and self._is_win32:
            self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self._u32 = ctypes.WinDLL("user32", use_last_error=True)
            self._configure_sigs()

    def _configure_sigs(self) -> None:
        self._k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        self._k32.CreateMutexW.restype = wintypes.HANDLE
        self._k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._k32.CloseHandle.restype = wintypes.BOOL
        self._u32.IsWindow.argtypes = [wintypes.HWND]
        self._u32.IsWindow.restype = wintypes.BOOL
        self._u32.IsIconic.argtypes = [wintypes.HWND]
        self._u32.IsIconic.restype = wintypes.BOOL
        self._u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        self._u32.ShowWindow.restype = wintypes.BOOL
        self._u32.SetForegroundWindow.argtypes = [wintypes.HWND]
        self._u32.SetForegroundWindow.restype = wintypes.BOOL
        self._u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        self._u32.GetWindowThreadProcessId.restype = wintypes.DWORD
        self._u32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        self._u32.RegisterWindowMessageW.restype = wintypes.UINT
        self._u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        self._u32.PostMessageW.restype = wintypes.BOOL

    def mutex_name(self) -> str:
        digest = hashlib.sha256(str(self.data_dir).lower().encode("utf-8")).hexdigest()[:24]
        return f"Local\\UniversalClipboard_{digest}"

    def try_acquire(self) -> bool:
        """Attempt to become the active instance for this profile. Returns False if another owns it."""
        if not self.enabled:
            self.acquired = True
            return True
        if not self._is_win32:
            if self._posix_lock_fd is not None:
                return self.acquired
            if fcntl is None:
                self.acquired = True
                return True
            self.data_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                self.acquired = False
                return False
            self._posix_lock_fd = fd
            self.acquired = True
            return True
        if self._mutex_handle is not None:
            return self.acquired

        handle = self._k32.CreateMutexW(None, False, self.mutex_name())
        if not handle:
            # Fail open to acquired=False only if OS rejected creation; raise clearly on unexpected error.
            err = ctypes.get_last_error()
            raise OSError(f"CreateMutexW failed (winerror={err})")
        last_err = ctypes.get_last_error()
        if last_err == _ERROR_ALREADY_EXISTS:
            self._k32.CloseHandle(handle)
            self._mutex_handle = None
            self.acquired = False
            return False

        self._mutex_handle = handle
        self.acquired = True
        return True

    def record_window_hwnd(self, hwnd: int, *, tray_hwnd: int = 0) -> None:
        """Persist non-secret `(pid, hwnd, tray_hwnd)` so duplicate launches can focus/unhide."""
        if not self.acquired or not self.enabled:
            return
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps({"pid": os.getpid(), "hwnd": int(hwnd), "tray_hwnd": int(tray_hwnd)}),
                encoding="utf-8",
            )
            os.replace(tmp, self._state_path)
        except OSError:
            pass

    def activate_existing_window(self) -> bool:
        """Ask Windows (or hidden tray window) to restore and focus the primary instance's GUI."""
        if not self.enabled or not self._is_win32 or not self._state_path.exists():
            return False
        try:
            from uclip.app.tray_icon import show_window_message_name

            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            target_pid = int(data.get("pid", 0))
            hwnd_val = int(data.get("hwnd", 0))
            tray_hwnd_val = int(data.get("tray_hwnd", 0))
            if target_pid <= 0:
                return False

            # First try notifying hidden tray window so withdrawn Tk roots deiconify safely.
            if tray_hwnd_val > 0:
                tray_hwnd = wintypes.HWND(tray_hwnd_val)
                if self._u32.IsWindow(tray_hwnd):
                    tray_pid = wintypes.DWORD(0)
                    self._u32.GetWindowThreadProcessId(tray_hwnd, ctypes.byref(tray_pid))
                    if int(tray_pid.value) == target_pid:
                        msg_id = self._u32.RegisterWindowMessageW(show_window_message_name(self.data_dir))
                        if msg_id and self._u32.PostMessageW(tray_hwnd, msg_id, 0, 0):
                            return True

            if hwnd_val <= 0:
                return False
            hwnd = wintypes.HWND(hwnd_val)
            if not self._u32.IsWindow(hwnd):
                return False
            owner_pid = wintypes.DWORD(0)
            self._u32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner_pid))
            if int(owner_pid.value) != target_pid:
                return False
            if self._u32.IsIconic(hwnd):
                self._u32.ShowWindow(hwnd, _SW_RESTORE)
            self._u32.SetForegroundWindow(hwnd)
            return True
        except Exception:
            return False

    def release(self) -> None:
        if self._state_path.exists() and self.acquired:
            try:
                data = json.loads(self._state_path.read_text(encoding="utf-8"))
                if int(data.get("pid", 0)) == os.getpid():
                    self._state_path.unlink(missing_ok=True)
            except Exception:
                pass
        if self._mutex_handle is not None:
            try:
                self._k32.CloseHandle(self._mutex_handle)
            except Exception:
                pass
            self._mutex_handle = None
        if self._posix_lock_fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._posix_lock_fd, fcntl.LOCK_UN)
                os.close(self._posix_lock_fd)
            except Exception:
                pass
            self._posix_lock_fd = None
        self.acquired = False
