"""Native Windows Win32 clipboard adapter implemented via `ctypes`.

Grounded in Research Part II.1, Part III (Windows), and Microsoft Learn [W1, W2, W3]:
- Creates an invisible message-only window (`HWND_MESSAGE`) on a dedicated Win32
  message-pump thread and subscribes via `AddClipboardFormatListener` to receive
  `WM_CLIPBOARDUPDATE` (`0x031D`) events with zero polling overhead.
- Uses `GetClipboardSequenceNumber()` as the OS clipboard generation marker.
- Handles Win32 `OpenClipboard` contention (`ERROR_ACCESS_DENIED`) with bounded
  short retries rather than blocking or failing immediately.
- Honors Windows clipboard privacy / exclusion formats:
  - `ExcludeClipboardContentFromMonitorProcessing`
  - `CanUploadToCloudClipboard` (DWORD == 0)
  - `CanIncludeInClipboardHistory` (DWORD == 0)
  (and defensively checks `CanUploadClipboardDataToCloud`).
- Encodes/decodes `CF_UNICODETEXT` (UTF-16LE NUL-terminated), preserving emoji,
  combining characters, CJK, and line endings.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys
import threading
import time
import uuid

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardChangeCallback,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardWriteResult,
)

# Win32 constants
_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_CLIPBOARDUPDATE = 0x031D
_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002
_HWND_MESSAGE = wintypes.HWND(-3)

_WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t,
    wintypes.HWND,
    wintypes.UINT,
    wintypes.WPARAM,
    wintypes.LPARAM,
)


class _WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("style", wintypes.UINT),
        ("lpfnWndProc", _WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HICON),
    ]


class _MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM),
        ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD),
        ("pt", wintypes.POINT),
    ]


class WindowsClipboardAdapter(ClipboardAdapter):
    """Win32 `AddClipboardFormatListener` + `CF_UNICODETEXT` clipboard adapter."""

    def __init__(
        self,
        *,
        respect_os_privacy_formats: bool = True,
        open_retries: int = 6,
        open_retry_delay_s: float = 0.015,
    ) -> None:
        if sys.platform != "win32":
            raise RuntimeError("WindowsClipboardAdapter requires Windows (win32)")

        self._respect_privacy = respect_os_privacy_formats
        self._open_retries = open_retries
        self._open_retry_delay_s = open_retry_delay_s

        self._user32 = ctypes.WinDLL("user32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_win32_signatures()

        # Register Windows Clipboard History / Cloud Clipboard exclusion formats.
        self._cf_exclude_monitor = self._user32.RegisterClipboardFormatW(
            "ExcludeClipboardContentFromMonitorProcessing"
        )
        self._cf_can_include_history = self._user32.RegisterClipboardFormatW(
            "CanIncludeInClipboardHistory"
        )
        self._cf_can_upload_cloud = self._user32.RegisterClipboardFormatW(
            "CanUploadToCloudClipboard"
        )
        self._cf_can_upload_cloud_alt = self._user32.RegisterClipboardFormatW(
            "CanUploadClipboardDataToCloud"
        )

        self._io_lock = threading.Lock()
        self._on_change: ClipboardChangeCallback | None = None
        self._thread: threading.Thread | None = None
        self._ready_event = threading.Event()
        self._startup_error: Exception | None = None
        self._hwnd: wintypes.HWND | None = None
        self._class_name = f"UClipMsgWindow_{uuid.uuid4().hex}"
        self._wndproc_ref: _WNDPROC | None = None
        self._running = False

    def _configure_win32_signatures(self) -> None:
        u32 = self._user32
        k32 = self._kernel32

        u32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u32.DefWindowProcW.restype = ctypes.c_ssize_t

        u32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
        u32.RegisterClassExW.restype = wintypes.ATOM

        u32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        u32.UnregisterClassW.restype = wintypes.BOOL

        u32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            wintypes.HINSTANCE,
            wintypes.LPVOID,
        ]
        u32.CreateWindowExW.restype = wintypes.HWND

        u32.DestroyWindow.argtypes = [wintypes.HWND]
        u32.DestroyWindow.restype = wintypes.BOOL

        u32.GetMessageW.argtypes = [ctypes.POINTER(_MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        u32.GetMessageW.restype = ctypes.c_int

        u32.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
        u32.TranslateMessage.restype = wintypes.BOOL

        u32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
        u32.DispatchMessageW.restype = ctypes.c_ssize_t

        u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u32.PostMessageW.restype = wintypes.BOOL

        u32.PostQuitMessage.argtypes = [ctypes.c_int]
        u32.PostQuitMessage.restype = None

        u32.AddClipboardFormatListener.argtypes = [wintypes.HWND]
        u32.AddClipboardFormatListener.restype = wintypes.BOOL

        u32.RemoveClipboardFormatListener.argtypes = [wintypes.HWND]
        u32.RemoveClipboardFormatListener.restype = wintypes.BOOL

        u32.GetClipboardSequenceNumber.argtypes = []
        u32.GetClipboardSequenceNumber.restype = wintypes.DWORD

        u32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        u32.RegisterClipboardFormatW.restype = wintypes.UINT

        u32.OpenClipboard.argtypes = [wintypes.HWND]
        u32.OpenClipboard.restype = wintypes.BOOL

        u32.CloseClipboard.argtypes = []
        u32.CloseClipboard.restype = wintypes.BOOL

        u32.EmptyClipboard.argtypes = []
        u32.EmptyClipboard.restype = wintypes.BOOL

        u32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
        u32.IsClipboardFormatAvailable.restype = wintypes.BOOL

        u32.EnumClipboardFormats.argtypes = [wintypes.UINT]
        u32.EnumClipboardFormats.restype = wintypes.UINT

        u32.GetClipboardData.argtypes = [wintypes.UINT]
        u32.GetClipboardData.restype = wintypes.HANDLE

        u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        u32.SetClipboardData.restype = wintypes.HANDLE

        k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        k32.GetModuleHandleW.restype = wintypes.HINSTANCE

        k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        k32.GlobalAlloc.restype = wintypes.HGLOBAL

        k32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        k32.GlobalFree.restype = wintypes.HGLOBAL

        k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        k32.GlobalLock.restype = wintypes.LPVOID

        k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        k32.GlobalUnlock.restype = wintypes.BOOL

        k32.GlobalSize.argtypes = [wintypes.HGLOBAL]
        k32.GlobalSize.restype = ctypes.c_size_t

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            backend_name="windows_win32",
            platform_family="windows",
            change_detection="event_listener",
            supports_privacy_markers=True,
            verified_in_current_env=True,
            notes="Native Win32 HWND_MESSAGE + AddClipboardFormatListener + CF_UNICODETEXT",
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        if self._running:
            return
        self._on_change = on_change
        self._ready_event.clear()
        self._startup_error = None
        self._running = True
        self._thread = threading.Thread(
            target=self._message_loop_thread,
            name="uclip-win32-clipboard",
            daemon=True,
        )
        self._thread.start()
        self._ready_event.wait(timeout=5.0)
        if self._startup_error is not None:
            self._running = False
            raise self._startup_error
        if self._hwnd is None:
            self._running = False
            raise RuntimeError("Timed out starting Win32 clipboard message-only window")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        hwnd = self._hwnd
        if hwnd:
            self._user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None
        self._hwnd = None

    def is_listener_alive(self) -> bool:
        """Check whether the message-pump thread and Win32 listener HWND remain alive."""
        return bool(
            self._running
            and self._thread is not None
            and self._thread.is_alive()
            and self._hwnd is not None
        )

    def ensure_listener_alive(self) -> bool:
        """Restart the Win32 clipboard listener if the thread/HWND died across sleep or desktop switch."""
        if self._on_change is None:
            return False
        if self.is_listener_alive():
            return True
        cb = self._on_change
        self.stop()
        self.start(cb)
        return self.is_listener_alive()

    def _wnd_proc(self, hwnd: wintypes.HWND, msg: int, wparam: int, lparam: int) -> int:
        if msg == _WM_CLIPBOARDUPDATE:
            seq = int(self._user32.GetClipboardSequenceNumber())
            cb = self._on_change
            if cb is not None and self._running:
                try:
                    cb(seq)
                except Exception:
                    pass
            return 0
        if msg == _WM_CLOSE:
            self._user32.RemoveClipboardFormatListener(hwnd)
            self._user32.DestroyWindow(hwnd)
            return 0
        if msg == _WM_DESTROY:
            self._user32.PostQuitMessage(0)
            return 0
        return int(self._user32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _message_loop_thread(self) -> None:
        hinst = self._kernel32.GetModuleHandleW(None)
        self._wndproc_ref = _WNDPROC(self._wnd_proc)

        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = self._class_name

        atom = self._user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            self._startup_error = OSError(f"RegisterClassExW failed: winerror={ctypes.get_last_error()}")
            self._ready_event.set()
            return

        hwnd = self._user32.CreateWindowExW(
            0,
            self._class_name,
            "UClipListener",
            0,
            0,
            0,
            0,
            0,
            _HWND_MESSAGE,
            None,
            hinst,
            None,
        )
        if not hwnd:
            self._startup_error = OSError(f"CreateWindowExW failed: winerror={ctypes.get_last_error()}")
            self._user32.UnregisterClassW(self._class_name, hinst)
            self._ready_event.set()
            return

        if not self._user32.AddClipboardFormatListener(hwnd):
            err = ctypes.get_last_error()
            self._user32.DestroyWindow(hwnd)
            self._user32.UnregisterClassW(self._class_name, hinst)
            self._startup_error = OSError(f"AddClipboardFormatListener failed: winerror={err}")
            self._ready_event.set()
            return

        self._hwnd = hwnd
        self._ready_event.set()

        msg = _MSG()
        while self._user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self._user32.TranslateMessage(ctypes.byref(msg))
            self._user32.DispatchMessageW(ctypes.byref(msg))

        self._user32.UnregisterClassW(self._class_name, hinst)

    def get_sequence_number(self) -> int:
        return int(self._user32.GetClipboardSequenceNumber())

    def _open_clipboard_with_retry(self, owner_hwnd: wintypes.HWND | None = None) -> tuple[bool, int]:
        last_err = 0
        for attempt in range(self._open_retries):
            if self._user32.OpenClipboard(owner_hwnd):
                return True, 0
            last_err = ctypes.get_last_error()
            if attempt + 1 < self._open_retries:
                time.sleep(self._open_retry_delay_s)
        return False, last_err

    def _create_ephemeral_owner_hwnd(self) -> wintypes.HWND | None:
        hinst = self._kernel32.GetModuleHandleW(None)
        return self._user32.CreateWindowExW(
            0,
            "STATIC",
            "UClipWriteOwner",
            0,
            0,
            0,
            0,
            0,
            _HWND_MESSAGE,
            None,
            hinst,
            None,
        )

    def _read_dword_format(self, fmt: int) -> int | None:
        if not fmt or not self._user32.IsClipboardFormatAvailable(fmt):
            return None
        handle = self._user32.GetClipboardData(fmt)
        if not handle:
            return None
        size = int(self._kernel32.GlobalSize(handle))
        if size < 4:
            return None
        ptr = self._kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            raw = ctypes.string_at(ptr, 4)
            return int.from_bytes(raw, "little", signed=False)
        finally:
            self._kernel32.GlobalUnlock(handle)

    def set_respect_privacy_formats(self, enabled: bool) -> None:
        self._respect_privacy = bool(enabled)

    def _is_sensitive_excluded(self) -> str | None:
        if not self._respect_privacy:
            return None
        if self._cf_exclude_monitor and self._user32.IsClipboardFormatAvailable(self._cf_exclude_monitor):
            return "ExcludeClipboardContentFromMonitorProcessing present"
        for fmt, label in (
            (self._cf_can_upload_cloud, "CanUploadToCloudClipboard=0"),
            (self._cf_can_upload_cloud_alt, "CanUploadClipboardDataToCloud=0"),
            (self._cf_can_include_history, "CanIncludeInClipboardHistory=0"),
        ):
            val = self._read_dword_format(fmt)
            if val is not None and val == 0:
                return label
        return None

    def read_text(self) -> ClipboardReadResult:
        with self._io_lock:
            seq = self.get_sequence_number()
            opened, open_err = self._open_clipboard_with_retry()
            if not opened:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.BUSY_LOCKED,
                    sequence_number=seq,
                    detail=f"OpenClipboard busy after retries (winerror={open_err})",
                )
            try:
                excluded_reason = self._is_sensitive_excluded()
                if excluded_reason is not None:
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                        sequence_number=seq,
                        detail=excluded_reason,
                    )

                if not self._user32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
                    first_fmt = self._user32.EnumClipboardFormats(0)
                    if first_fmt == 0:
                        return ClipboardReadResult(
                            status=ClipboardReadStatus.EMPTY,
                            sequence_number=seq,
                            detail="Clipboard has no formats",
                        )
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                        sequence_number=seq,
                        detail=f"CF_UNICODETEXT absent (first format={first_fmt})",
                    )

                handle = self._user32.GetClipboardData(_CF_UNICODETEXT)
                if not handle:
                    err = ctypes.get_last_error()
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.ERROR,
                        sequence_number=seq,
                        detail=f"GetClipboardData failed (winerror={err})",
                    )

                byte_len = int(self._kernel32.GlobalSize(handle))
                ptr = self._kernel32.GlobalLock(handle)
                if not ptr:
                    err = ctypes.get_last_error()
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.ERROR,
                        sequence_number=seq,
                        detail=f"GlobalLock failed (winerror={err})",
                    )
                try:
                    raw = ctypes.string_at(ptr, byte_len)
                finally:
                    self._kernel32.GlobalUnlock(handle)

                # Decode UTF-16LE up to the first NUL code unit (Win32 string contract).
                if len(raw) % 2 == 1:
                    raw = raw[:-1]
                decoded = raw.decode("utf-16-le", errors="replace")
                nul_idx = decoded.find("\x00")
                if nul_idx != -1:
                    decoded = decoded[:nul_idx]
                return ClipboardReadResult(
                    status=ClipboardReadStatus.OK,
                    sequence_number=seq,
                    text=decoded,
                )
            finally:
                self._user32.CloseClipboard()

    def write_text(self, text: str) -> ClipboardWriteResult:
        with self._io_lock:
            # Strip embedded NUL because Win32 CF_UNICODETEXT is NUL-terminated.
            safe_text = text.replace("\x00", "")
            utf16_bytes = safe_text.encode("utf-16-le") + b"\x00\x00"

            # Microsoft Learn [W2]: SetClipboardData fails with ERROR_ACCESS_DENIED
            # if OpenClipboard(NULL) was called before EmptyClipboard(). Always pass
            # a valid non-NULL owner HWND when writing.
            ephemeral_hwnd: wintypes.HWND | None = None
            owner_hwnd = self._hwnd
            if not owner_hwnd:
                ephemeral_hwnd = self._create_ephemeral_owner_hwnd()
                owner_hwnd = ephemeral_hwnd

            if not owner_hwnd:
                return ClipboardWriteResult(
                    success=False,
                    sequence_number=self.get_sequence_number(),
                    detail=f"Failed to obtain owner HWND (winerror={ctypes.get_last_error()})",
                )

            try:
                opened, open_err = self._open_clipboard_with_retry(owner_hwnd)
                if not opened:
                    return ClipboardWriteResult(
                        success=False,
                        sequence_number=self.get_sequence_number(),
                        detail=f"OpenClipboard busy after retries during write (winerror={open_err})",
                    )

                hmem: wintypes.HGLOBAL | None = None
                ownership_transferred = False
                try:
                    if not self._user32.EmptyClipboard():
                        return ClipboardWriteResult(
                            success=False,
                            sequence_number=self.get_sequence_number(),
                            detail=f"EmptyClipboard failed (winerror={ctypes.get_last_error()})",
                        )

                    hmem = self._kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(utf16_bytes))
                    if not hmem:
                        return ClipboardWriteResult(
                            success=False,
                            sequence_number=self.get_sequence_number(),
                            detail=f"GlobalAlloc failed (winerror={ctypes.get_last_error()})",
                        )

                    ptr = self._kernel32.GlobalLock(hmem)
                    if not ptr:
                        return ClipboardWriteResult(
                            success=False,
                            sequence_number=self.get_sequence_number(),
                            detail=f"GlobalLock failed (winerror={ctypes.get_last_error()})",
                        )
                    try:
                        ctypes.memmove(ptr, utf16_bytes, len(utf16_bytes))
                    finally:
                        self._kernel32.GlobalUnlock(hmem)

                    if not self._user32.SetClipboardData(_CF_UNICODETEXT, hmem):
                        return ClipboardWriteResult(
                            success=False,
                            sequence_number=self.get_sequence_number(),
                            detail=f"SetClipboardData failed (winerror={ctypes.get_last_error()})",
                        )
                    ownership_transferred = True
                finally:
                    if hmem and not ownership_transferred:
                        self._kernel32.GlobalFree(hmem)
                    self._user32.CloseClipboard()
                if ownership_transferred:
                    seq_after = self.get_sequence_number()
                    return ClipboardWriteResult(success=True, sequence_number=seq_after)
                return ClipboardWriteResult(
                    success=False,
                    sequence_number=self.get_sequence_number(),
                    detail="Clipboard write failed before completion",
                )
            finally:
                if ephemeral_hwnd:
                    self._user32.DestroyWindow(ephemeral_hwnd)
