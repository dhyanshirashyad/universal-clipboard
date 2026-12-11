"""Windows power-management, lock-screen, and session shutdown event monitor.

Uses a lightweight hidden top-level Win32 message-pump window (NOT `HWND_MESSAGE`,
which does not receive `WM_POWERBROADCAST` or `WTSRegisterSessionNotification`
session events per Microsoft Learn) and queries `GetSystemPowerStatus` on power
transitions without altering sleep policies or requiring admin rights.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import sys
import threading
from typing import Callable
import uuid


_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_QUERYENDSESSION = 0x0011
_WM_ENDSESSION = 0x0016
_WM_POWERBROADCAST = 0x0218
_WM_WTSSESSION_CHANGE = 0x02B1

_PBT_APMSUSPEND = 0x0004
_PBT_APMRESUMESUSPEND = 0x0007
_PBT_APMPOWERSTATUSCHANGE = 0x000A
_PBT_APMRESUMEAUTOMATIC = 0x0012

_WTS_SESSION_LOCK = 0x7
_WTS_SESSION_UNLOCK = 0x8
_NOTIFY_FOR_THIS_SESSION = 0

_WS_EX_TOOLWINDOW = 0x00000080

# The monitor is inert outside Windows. Keep its declarations importable
# so the controller and virtual clipboard can exercise the common transport.
_WNDPROC = (
    ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    if sys.platform == "win32"
    else ctypes.c_void_p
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


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_byte),
        ("BatteryFlag", ctypes.c_byte),
        ("BatteryLifePercent", ctypes.c_byte),
        ("SystemStatusFlag", ctypes.c_byte),  # 1 = Battery Saver active
        ("BatteryLifeTime", wintypes.DWORD),
        ("BatteryFullLifeTime", wintypes.DWORD),
    ]


@dataclass(frozen=True, slots=True)
class PowerSnapshot:
    suspended: bool
    screen_locked: bool
    battery_saver: bool


class WindowsPowerMonitor:
    """Listens cleanly for Windows sleep/wake, lock/unlock, battery saver, and logoff/shutdown."""

    def __init__(
        self,
        *,
        on_suspend: Callable[[], None] | None = None,
        on_resume: Callable[[], None] | None = None,
        on_session_lock_changed: Callable[[bool], None] | None = None,
        on_power_status_changed: Callable[[bool], None] | None = None,
        on_system_shutdown: Callable[[], None] | None = None,
    ) -> None:
        self._on_suspend = on_suspend
        self._on_resume = on_resume
        self._on_lock_changed = on_session_lock_changed
        self._on_power_status_changed = on_power_status_changed
        self._on_system_shutdown = on_system_shutdown

        self._suspended = False
        self._screen_locked = False
        self._battery_saver = False
        self._running = False
        self._hwnd: wintypes.HWND | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._class_name = f"UClipPowerWnd_{uuid.uuid4().hex}"
        self._wndproc_ref: _WNDPROC | None = None

        if sys.platform == "win32":
            self._u32 = ctypes.WinDLL("user32", use_last_error=True)
            self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            try:
                self._wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
            except OSError:
                self._wts = None
            self._configure_sigs()
            self._battery_saver = self._query_battery_saver()

    def _configure_sigs(self) -> None:
        self._u32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        self._u32.DefWindowProcW.restype = ctypes.c_ssize_t
        self._u32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
        self._u32.RegisterClassExW.restype = wintypes.ATOM
        self._u32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        self._u32.UnregisterClassW.restype = wintypes.BOOL
        self._u32.CreateWindowExW.argtypes = [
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
        self._u32.CreateWindowExW.restype = wintypes.HWND
        self._u32.DestroyWindow.argtypes = [wintypes.HWND]
        self._u32.DestroyWindow.restype = wintypes.BOOL
        self._u32.GetMessageW.argtypes = [ctypes.POINTER(_MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        self._u32.GetMessageW.restype = ctypes.c_int
        self._u32.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
        self._u32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
        self._u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        self._u32.PostQuitMessage.argtypes = [ctypes.c_int]
        self._k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        self._k32.GetModuleHandleW.restype = wintypes.HINSTANCE
        self._k32.GetSystemPowerStatus.argtypes = [ctypes.POINTER(_SYSTEM_POWER_STATUS)]
        self._k32.GetSystemPowerStatus.restype = wintypes.BOOL
        if self._wts is not None:
            self._wts.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
            self._wts.WTSRegisterSessionNotification.restype = wintypes.BOOL
            self._wts.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]
            self._wts.WTSUnRegisterSessionNotification.restype = wintypes.BOOL

    def _query_battery_saver(self) -> bool:
        if sys.platform != "win32":
            return False
        sps = _SYSTEM_POWER_STATUS()
        if self._k32.GetSystemPowerStatus(ctypes.byref(sps)):
            return bool(sps.SystemStatusFlag & 0x1)
        return False

    def snapshot(self) -> PowerSnapshot:
        return PowerSnapshot(
            suspended=self._suspended,
            screen_locked=self._screen_locked,
            battery_saver=self._battery_saver,
        )

    def start(self) -> None:
        if sys.platform != "win32" or self._running:
            return
        self._running = True
        self._ready.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="uclip-win32-power",
            daemon=True,
        )
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            try:
                self._u32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._hwnd = None

    def handle_power_event_code(self, wparam: int) -> None:
        """Testable pure state handler for Windows `WM_POWERBROADCAST` events."""
        if wparam == _PBT_APMSUSPEND:
            self._suspended = True
            if self._on_suspend is not None:
                self._on_suspend()
        elif wparam in (_PBT_APMRESUMEAUTOMATIC, _PBT_APMRESUMESUSPEND):
            self._suspended = False
            self._battery_saver = self._query_battery_saver()
            if self._on_resume is not None:
                self._on_resume()
        elif wparam == _PBT_APMPOWERSTATUSCHANGE:
            self._battery_saver = self._query_battery_saver()
            if self._on_power_status_changed is not None:
                self._on_power_status_changed(self._battery_saver)

    def handle_session_event_code(self, wparam: int) -> None:
        """Testable pure state handler for Windows `WM_WTSSESSION_CHANGE` events."""
        if wparam == _WTS_SESSION_LOCK:
            self._screen_locked = True
            if self._on_lock_changed is not None:
                self._on_lock_changed(True)
        elif wparam == _WTS_SESSION_UNLOCK:
            self._screen_locked = False
            if self._on_lock_changed is not None:
                self._on_lock_changed(False)

    def _wnd_proc(self, hwnd: wintypes.HWND, msg: int, wparam: int, lparam: int) -> int:
        if msg == _WM_POWERBROADCAST:
            try:
                self.handle_power_event_code(int(wparam))
            except Exception:
                pass
            return 1
        if msg == _WM_WTSSESSION_CHANGE:
            try:
                self.handle_session_event_code(int(wparam))
            except Exception:
                pass
            return 0
        if msg == _WM_QUERYENDSESSION:
            return 1
        if msg == _WM_ENDSESSION and wparam:
            if self._on_system_shutdown is not None:
                try:
                    self._on_system_shutdown()
                except Exception:
                    pass
            return 0
        if msg == _WM_CLOSE:
            if self._wts is not None:
                try:
                    self._wts.WTSUnRegisterSessionNotification(hwnd)
                except Exception:
                    pass
            self._u32.DestroyWindow(hwnd)
            return 0
        if msg == _WM_DESTROY:
            self._u32.PostQuitMessage(0)
            return 0
        return int(self._u32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _loop(self) -> None:
        hinst = self._k32.GetModuleHandleW(None)
        self._wndproc_ref = _WNDPROC(self._wnd_proc)
        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = self._class_name

        if not self._u32.RegisterClassExW(ctypes.byref(wc)):
            self._ready.set()
            return

        hwnd = self._u32.CreateWindowExW(
            _WS_EX_TOOLWINDOW,
            self._class_name,
            "UClipPowerMonitor",
            0,
            0,
            0,
            0,
            0,
            None,
            None,
            hinst,
            None,
        )
        if not hwnd:
            self._u32.UnregisterClassW(self._class_name, hinst)
            self._ready.set()
            return

        if self._wts is not None:
            self._wts.WTSRegisterSessionNotification(hwnd, _NOTIFY_FOR_THIS_SESSION)

        self._hwnd = hwnd
        self._ready.set()

        msg = _MSG()
        while self._u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self._u32.TranslateMessage(ctypes.byref(msg))
            self._u32.DispatchMessageW(ctypes.byref(msg))

        self._u32.UnregisterClassW(self._class_name, hinst)
