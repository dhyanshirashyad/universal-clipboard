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
    ClipboardBundleReadResult,
    ClipboardChangeCallback,
    ClipboardFileSelection,
    ClipboardFormatKind,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardRepresentation,
    ClipboardWriteResult,
)
from uclip.clipboard.image_codec import ImageCodecError, dib_to_png, inspect_png, png_to_win32_dibs
from uclip.clipboard.rich_text import RichTextFormatError, normalize_cf_html, validate_rtf
from uclip.clipboard.win_files import (
    DROPEFFECT_COPY,
    DropFilesError,
    build_cf_hdrop,
    build_preferred_drop_effect,
    compute_file_selection_sha256,
    parse_cf_hdrop,
    parse_preferred_drop_effect,
)

# Win32 constants
_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_CLIPBOARDUPDATE = 0x031D
_CF_TEXT = 1
_CF_BITMAP = 2
_CF_DIB = 8
_CF_UNICODETEXT = 13
_CF_HDROP = 15
_CF_DIBV5 = 17
_GMEM_MOVEABLE = 0x0002
_HWND_MESSAGE = wintypes.HWND(-3)

_STD_FORMAT_NAMES: dict[int, str] = {
    _CF_TEXT: "CF_TEXT",
    _CF_BITMAP: "CF_BITMAP",
    _CF_DIB: "CF_DIB",
    _CF_UNICODETEXT: "CF_UNICODETEXT",
    _CF_HDROP: "CF_HDROP",
    _CF_DIBV5: "CF_DIBV5",
}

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
        open_retries: int = 8,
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

        # Register rich-text, lossless image (V0.3), & file drop effect formats (V0.4).
        self._cf_html = self._user32.RegisterClipboardFormatW("HTML Format")
        self._cf_rtf = self._user32.RegisterClipboardFormatW("Rich Text Format")
        self._cf_png = self._user32.RegisterClipboardFormatW("PNG")
        self._cf_preferred_drop_effect = self._user32.RegisterClipboardFormatW("Preferred DropEffect")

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

        u32.CountClipboardFormats.argtypes = []
        u32.CountClipboardFormats.restype = ctypes.c_int

        u32.GetClipboardFormatNameW.argtypes = [wintypes.UINT, wintypes.LPWSTR, ctypes.c_int]
        u32.GetClipboardFormatNameW.restype = ctypes.c_int

        u32.GetClipboardData.argtypes = [wintypes.UINT]
        u32.GetClipboardData.restype = wintypes.HANDLE

        u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        u32.SetClipboardData.restype = wintypes.HANDLE

        u32.GetClipboardOwner.argtypes = []
        u32.GetClipboardOwner.restype = wintypes.HWND

        u32.GetForegroundWindow.argtypes = []
        u32.GetForegroundWindow.restype = wintypes.HWND

        u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        u32.GetWindowThreadProcessId.restype = wintypes.DWORD

        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE

        k32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL

        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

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
            notes="Native Win32 HWND_MESSAGE + AddClipboardFormatListener (Text, HTML, RTF, PNG/DIBV5/DIB, CF_HDROP)",
            supported_formats=(
                ClipboardFormatKind.PLAIN_TEXT.value,
                ClipboardFormatKind.HTML.value,
                ClipboardFormatKind.RTF.value,
                ClipboardFormatKind.IMAGE_PNG.value,
                ClipboardFormatKind.FILE_DROP.value,
            ),
            supports_files=True,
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

    def _read_raw_format(self, fmt: int, max_bytes: int) -> bytes | None:
        if not fmt or not self._user32.IsClipboardFormatAvailable(fmt):
            return None
        handle = self._user32.GetClipboardData(fmt)
        if not handle:
            return None
        byte_len = int(self._kernel32.GlobalSize(handle))
        if byte_len <= 0 or byte_len > max_bytes:
            return None
        ptr = self._kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.string_at(ptr, byte_len)
        finally:
            self._kernel32.GlobalUnlock(handle)

    def _enumerate_format_names(self) -> tuple[tuple[str, ...], int]:
        names: list[str] = []
        ctypes.set_last_error(0)
        fmt = self._user32.EnumClipboardFormats(0)
        first_err = ctypes.get_last_error() if fmt == 0 else 0
        buf = ctypes.create_unicode_buffer(128)
        while fmt != 0 and len(names) < 64:
            if fmt in _STD_FORMAT_NAMES:
                names.append(_STD_FORMAT_NAMES[fmt])
            else:
                n = self._user32.GetClipboardFormatNameW(fmt, buf, 128)
                names.append(buf.value if n > 0 else f"Format({fmt})")
            fmt = self._user32.EnumClipboardFormats(fmt)
        return tuple(names), first_err

    def _has_any_known_format(self) -> bool:
        for fmt in (
            _CF_UNICODETEXT,
            _CF_HDROP,
            _CF_DIB,
            _CF_DIBV5,
            self._cf_html,
            self._cf_rtf,
            self._cf_png,
        ):
            if fmt and self._user32.IsClipboardFormatAvailable(fmt):
                return True
        return False

    def read_bundle(
        self,
        *,
        max_payload_bytes: int = 16_777_216,
        retry_transient_empty: bool = True,
    ) -> ClipboardBundleReadResult:
        """Capture plain text, CF_HTML, RTF, and lossless PNG/DIB representations cleanly.

        Handles the Windows 10/11 `EmptyClipboard()` -> `SetClipboardData()` transition
        where `WM_CLIPBOARDUPDATE` can arrive milliseconds before formats become visible
        to `EnumClipboardFormats(0)` (including transient `ERROR_CLIPBOARD_NOT_OPEN=1418`).
        """
        max_empty_attempts = 4 if retry_transient_empty else 1
        with self._io_lock:
            for empty_attempt in range(max_empty_attempts):
                seq = self.get_sequence_number()
                opened, open_err = self._open_clipboard_with_retry()
                if not opened:
                    return ClipboardBundleReadResult(
                        status=ClipboardReadStatus.BUSY_LOCKED,
                        sequence_number=seq,
                        detail=f"OpenClipboard busy after retries (winerror={open_err})",
                    )
                should_retry_empty = False
                try:
                    excluded_reason = self._is_sensitive_excluded()
                    if excluded_reason is not None:
                        return ClipboardBundleReadResult(
                            status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                            sequence_number=seq,
                            detail=excluded_reason,
                        )

                    avail_names, enum_err = self._enumerate_format_names()
                    if not avail_names:
                        fmt_count = int(self._user32.CountClipboardFormats())
                        has_known = self._has_any_known_format()
                        if empty_attempt + 1 < max_empty_attempts and (
                            enum_err == 1418
                            or fmt_count > 0
                            or has_known
                            or empty_attempt < 2
                        ):
                            should_retry_empty = True
                        else:
                            return ClipboardBundleReadResult(
                                status=ClipboardReadStatus.EMPTY,
                                sequence_number=seq,
                                detail="Clipboard has no formats",
                            )
                    else:
                        reps: list[ClipboardRepresentation] = []

                        # 1. Plain Unicode Text
                        raw_txt = self._read_raw_format(_CF_UNICODETEXT, max_payload_bytes * 2)
                        if raw_txt is not None:
                            if len(raw_txt) % 2 == 1:
                                raw_txt = raw_txt[:-1]
                            decoded = raw_txt.decode("utf-16-le", errors="replace")
                            nul_idx = decoded.find("\x00")
                            if nul_idx != -1:
                                decoded = decoded[:nul_idx]
                            reps.append(
                                ClipboardRepresentation(
                                    format_id=ClipboardFormatKind.PLAIN_TEXT.value,
                                    data=decoded.encode("utf-8"),
                                )
                            )

                        # 2. HTML Format
                        raw_html = self._read_raw_format(self._cf_html, max_payload_bytes)
                        if raw_html is not None:
                            try:
                                norm_html = normalize_cf_html(raw_html, max_bytes=max_payload_bytes)
                                reps.append(
                                    ClipboardRepresentation(
                                        format_id=ClipboardFormatKind.HTML.value,
                                        data=norm_html,
                                    )
                                )
                            except RichTextFormatError:
                                pass

                        # 3. Rich Text Format (RTF)
                        raw_rtf = self._read_raw_format(self._cf_rtf, max_payload_bytes)
                        if raw_rtf is not None:
                            try:
                                clean_rtf = validate_rtf(raw_rtf, max_bytes=max_payload_bytes)
                                reps.append(
                                    ClipboardRepresentation(
                                        format_id=ClipboardFormatKind.RTF.value,
                                        data=clean_rtf,
                                    )
                                )
                            except RichTextFormatError:
                                pass

                        # 4. Lossless Image: prefer verbatim PNG when published, else CF_DIBV5 -> CF_DIB -> PNG
                        png_bytes: bytes | None = self._read_raw_format(self._cf_png, max_payload_bytes)
                        if png_bytes is None:
                            raw_dib = self._read_raw_format(_CF_DIBV5, max_payload_bytes * 4)
                            if raw_dib is None:
                                raw_dib = self._read_raw_format(_CF_DIB, max_payload_bytes * 4)
                            if raw_dib is not None:
                                try:
                                    png_bytes = dib_to_png(raw_dib)
                                except ImageCodecError:
                                    png_bytes = None
                        if png_bytes is not None:
                            try:
                                pinfo = inspect_png(png_bytes, max_bytes=max_payload_bytes)
                                reps.append(
                                    ClipboardRepresentation(
                                        format_id=ClipboardFormatKind.IMAGE_PNG.value,
                                        data=png_bytes,
                                        width=pinfo.width,
                                        height=pinfo.height,
                                        has_alpha=pinfo.has_alpha,
                                    )
                                )
                            except ImageCodecError:
                                pass

                        if not reps:
                            return ClipboardBundleReadResult(
                                status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                                sequence_number=seq,
                                available_format_names=avail_names,
                                detail=f"No syncable formats found (available={','.join(avail_names[:6])})",
                            )

                        return ClipboardBundleReadResult(
                            status=ClipboardReadStatus.OK,
                            sequence_number=seq,
                            representations=tuple(reps),
                            available_format_names=avail_names,
                        )
                finally:
                    self._user32.CloseClipboard()
                if should_retry_empty:
                    time.sleep(0.015 * (empty_attempt + 1))

            return ClipboardBundleReadResult(
                status=ClipboardReadStatus.EMPTY,
                sequence_number=self.get_sequence_number(),
                detail="Clipboard has no formats",
            )

    def _alloc_and_set_clipboard_data(self, fmt: int, payload: bytes) -> str | None:
        hmem = self._kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(payload))
        if not hmem:
            return f"GlobalAlloc failed for format {fmt} (winerror={ctypes.get_last_error()})"
        ptr = self._kernel32.GlobalLock(hmem)
        if not ptr:
            self._kernel32.GlobalFree(hmem)
            return f"GlobalLock failed for format {fmt} (winerror={ctypes.get_last_error()})"
        try:
            ctypes.memmove(ptr, payload, len(payload))
        finally:
            self._kernel32.GlobalUnlock(hmem)
        if not self._user32.SetClipboardData(fmt, hmem):
            err = ctypes.get_last_error()
            self._kernel32.GlobalFree(hmem)
            return f"SetClipboardData({fmt}) failed (winerror={err})"
        return None

    def write_bundle(self, representations: tuple[ClipboardRepresentation, ...]) -> ClipboardWriteResult:
        """Reconstruct multiple Win32 native clipboard formats atomically in one snapshot."""
        if not representations:
            return ClipboardWriteResult(
                success=False,
                sequence_number=self.get_sequence_number(),
                detail="No representations supplied to write_bundle",
            )

        prepared: list[tuple[int, bytes]] = []
        for rep in representations:
            if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                safe_text = rep.data.decode("utf-8", errors="replace").replace("\x00", "")
                prepared.append((_CF_UNICODETEXT, safe_text.encode("utf-16-le") + b"\x00\x00"))
            elif rep.format_id == ClipboardFormatKind.HTML.value and self._cf_html:
                try:
                    safe_html = normalize_cf_html(rep.data, max_bytes=32_000_000)
                    prepared.append((self._cf_html, safe_html + b"\x00"))
                except RichTextFormatError:
                    pass
            elif rep.format_id == ClipboardFormatKind.RTF.value and self._cf_rtf:
                try:
                    safe_rtf = validate_rtf(rep.data, max_bytes=32_000_000)
                    prepared.append((self._cf_rtf, safe_rtf + b"\x00"))
                except RichTextFormatError:
                    pass
            elif rep.format_id == ClipboardFormatKind.IMAGE_PNG.value:
                if self._cf_png:
                    prepared.append((self._cf_png, rep.data))
                try:
                    _info, dibv5, dib = png_to_win32_dibs(rep.data)
                    prepared.append((_CF_DIBV5, dibv5))
                    prepared.append((_CF_DIB, dib))
                except ImageCodecError:
                    if not self._cf_png:
                        return ClipboardWriteResult(
                            success=False,
                            sequence_number=self.get_sequence_number(),
                            detail="Invalid PNG image data during write_bundle",
                        )

        if not prepared:
            return ClipboardWriteResult(
                success=False,
                sequence_number=self.get_sequence_number(),
                detail="No valid representations remained after sanitization",
            )

        return self._write_raw_formats(prepared)

    def _write_raw_formats(self, prepared: list[tuple[int, bytes]]) -> ClipboardWriteResult:
        """Atomically publish prepared native Win32 `(format_id, bytes)` entries inside EmptyClipboard()."""
        with self._io_lock:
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
                written_any = False
                last_err = ""
                try:
                    if not self._user32.EmptyClipboard():
                        return ClipboardWriteResult(
                            success=False,
                            sequence_number=self.get_sequence_number(),
                            detail=f"EmptyClipboard failed (winerror={ctypes.get_last_error()})",
                        )
                    for fmt, blob in prepared:
                        err = self._alloc_and_set_clipboard_data(fmt, blob)
                        if err is not None:
                            last_err = err
                        else:
                            written_any = True
                finally:
                    self._user32.CloseClipboard()
                if written_any:
                    return ClipboardWriteResult(success=True, sequence_number=self.get_sequence_number())
                return ClipboardWriteResult(
                    success=False,
                    sequence_number=self.get_sequence_number(),
                    detail=last_err or "Failed to write any clipboard format",
                )
            finally:
                if ephemeral_hwnd:
                    self._user32.DestroyWindow(ephemeral_hwnd)

    def read_file_selection(self, *, retry_transient_empty: bool = True) -> ClipboardFileSelection:
        """Read `CF_HDROP` path list and `Preferred DropEffect` from the Windows clipboard."""
        max_empty_attempts = 4 if retry_transient_empty else 1
        with self._io_lock:
            for empty_attempt in range(max_empty_attempts):
                seq = self.get_sequence_number()
                opened, open_err = self._open_clipboard_with_retry()
                if not opened:
                    return ClipboardFileSelection(
                        status=ClipboardReadStatus.BUSY_LOCKED,
                        sequence_number=seq,
                        detail=f"OpenClipboard busy after retries (winerror={open_err})",
                    )
                should_retry_empty = False
                try:
                    excluded_reason = self._is_sensitive_excluded()
                    if excluded_reason is not None:
                        return ClipboardFileSelection(
                            status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                            sequence_number=seq,
                            detail=excluded_reason,
                        )
                    if not self._user32.IsClipboardFormatAvailable(_CF_HDROP):
                        avail_names, enum_err = self._enumerate_format_names()
                        if not avail_names and empty_attempt + 1 < max_empty_attempts and (enum_err == 1418 or empty_attempt < 2):
                            should_retry_empty = True
                        elif not avail_names:
                            return ClipboardFileSelection(
                                status=ClipboardReadStatus.EMPTY,
                                sequence_number=seq,
                                detail="Clipboard has no formats",
                            )
                        else:
                            return ClipboardFileSelection(
                                status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                                sequence_number=seq,
                                detail="CF_HDROP absent",
                            )
                    else:
                        raw_hdrop = self._read_raw_format(_CF_HDROP, 16 * 1024 * 1024)
                        if raw_hdrop is None:
                            return ClipboardFileSelection(
                                status=ClipboardReadStatus.ERROR,
                                sequence_number=seq,
                                detail="Failed to read CF_HDROP handle",
                            )
                        try:
                            paths = parse_cf_hdrop(raw_hdrop)
                        except DropFilesError as exc:
                            return ClipboardFileSelection(
                                status=ClipboardReadStatus.ERROR,
                                sequence_number=seq,
                                detail=str(exc),
                            )
                        if not paths:
                            return ClipboardFileSelection(
                                status=ClipboardReadStatus.EMPTY,
                                sequence_number=seq,
                                detail="CF_HDROP contained no paths",
                            )
                        effect_raw = self._read_raw_format(self._cf_preferred_drop_effect, 16) if self._cf_preferred_drop_effect else None
                        effect = parse_preferred_drop_effect(effect_raw)
                        return ClipboardFileSelection(
                            status=ClipboardReadStatus.OK,
                            sequence_number=seq,
                            paths=paths,
                            preferred_drop_effect=effect,
                            selection_sha256=compute_file_selection_sha256(paths),
                        )
                finally:
                    self._user32.CloseClipboard()
                if should_retry_empty:
                    time.sleep(0.015 * (empty_attempt + 1))

            return ClipboardFileSelection(
                status=ClipboardReadStatus.EMPTY,
                sequence_number=self.get_sequence_number(),
                detail="Clipboard has no formats",
            )

    def write_file_selection(self, paths: tuple[str, ...]) -> ClipboardWriteResult:
        """Publish `CF_HDROP` + `DROPEFFECT_COPY` (1) atomically onto Windows clipboard."""
        try:
            hdrop_bytes = build_cf_hdrop(paths)
        except DropFilesError as exc:
            return ClipboardWriteResult(
                success=False,
                sequence_number=self.get_sequence_number(),
                detail=str(exc),
            )
        prepared: list[tuple[int, bytes]] = [(_CF_HDROP, hdrop_bytes)]
        if self._cf_preferred_drop_effect:
            prepared.append((self._cf_preferred_drop_effect, build_preferred_drop_effect(DROPEFFECT_COPY)))
        return self._write_raw_formats(prepared)

    def read_text(self) -> ClipboardReadResult:
        with self._io_lock:
            for attempt in range(4):
                seq = self.get_sequence_number()
                opened, open_err = self._open_clipboard_with_retry()
                if not opened:
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.BUSY_LOCKED,
                        sequence_number=seq,
                        detail=f"OpenClipboard busy after retries (winerror={open_err})",
                    )
                should_retry = False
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
                            err = ctypes.get_last_error()
                            if attempt < 3 and (err == 1418 or attempt < 1):
                                should_retry = True
                            else:
                                return ClipboardReadResult(
                                    status=ClipboardReadStatus.EMPTY,
                                    sequence_number=seq,
                                    detail="Clipboard has no formats",
                                )
                        else:
                            return ClipboardReadResult(
                                status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                                sequence_number=seq,
                                detail=f"CF_UNICODETEXT absent (first format={first_fmt})",
                            )
                    else:
                        handle = self._user32.GetClipboardData(_CF_UNICODETEXT)
                        if not handle:
                            err = ctypes.get_last_error()
                            if err == 1418 and attempt < 3:
                                should_retry = True
                            else:
                                return ClipboardReadResult(
                                    status=ClipboardReadStatus.ERROR,
                                    sequence_number=seq,
                                    detail=f"GetClipboardData failed (winerror={err})",
                                )
                        else:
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
                if should_retry:
                    time.sleep(0.015 * (attempt + 1))

            return ClipboardReadResult(
                status=ClipboardReadStatus.EMPTY,
                sequence_number=self.get_sequence_number(),
                detail="Clipboard has no formats",
            )

    def write_text(self, text: str) -> ClipboardWriteResult:
        return self.write_bundle(
            (ClipboardRepresentation(format_id=ClipboardFormatKind.PLAIN_TEXT.value, data=text.encode("utf-8")),)
        )

    def write_private_text(self, text: str) -> ClipboardWriteResult:
        zero = bytes(4)
        markers = (
            self._cf_exclude_monitor,
            self._cf_can_include_history,
            self._cf_can_upload_cloud,
        )
        prepared = [(fmt, zero) for fmt in markers if fmt]
        prepared.append((_CF_UNICODETEXT, (text + "\0").encode("utf-16-le")))
        return self._write_raw_formats(prepared)

    def get_source_app_name(self, *, verified_only: bool = False) -> str | None:
        """Safely inspect owning/foreground Win32 executable basename (never window title)."""
        try:
            hwnd = self._user32.GetClipboardOwner()
            if not hwnd and not verified_only:
                hwnd = self._user32.GetForegroundWindow()
            if not hwnd:
                return None
            pid = wintypes.DWORD(0)
            self._user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not pid.value:
                return None
            # PROCESS_QUERY_LIMITED_INFORMATION = 0x1000 (works without elevated privileges)
            hproc = self._kernel32.OpenProcess(0x1000, False, pid.value)
            if not hproc:
                return None
            try:
                buf = ctypes.create_unicode_buffer(512)
                sz = wintypes.DWORD(512)
                if not self._kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(sz)):
                    return None
                raw_path = buf.value
                if not raw_path:
                    return None
                import os as _os

                return _os.path.basename(raw_path) or None
            finally:
                self._kernel32.CloseHandle(hproc)
        except Exception:
            return None
