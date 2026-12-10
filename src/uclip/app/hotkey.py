"""Win32 global hotkey listener & optional safe foreground focus/paste helpers."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys
import threading
import time
from typing import Callable

_WM_HOTKEY = 0x0312
_WM_CLOSE = 0x0010
_WM_DESTROY = 0x0002
_MOD_ALT = 0x0001
_MOD_CONTROL = 0x0002
_MOD_SHIFT = 0x0004
_MOD_NOREPEAT = 0x4000
_HWND_MESSAGE = wintypes.HWND(-3)

_SPECIAL_VKS: dict[str, int] = {
    "SPACE": 0x20,
    "RETURN": 0x0D,
    "ENTER": 0x0D,
    "TAB": 0x09,
    "INSERT": 0x2D,
    "INS": 0x2D,
    "HOME": 0x24,
    "END": 0x23,
    "PAGEUP": 0x21,
    "PGUP": 0x21,
    "PAGEDOWN": 0x22,
    "PGDN": 0x22,
    "BACKTICK": 0xC0,
    "`": 0xC0,
}


def parse_hotkey_chord(chord: str) -> tuple[int, int] | None:
    """Parse safe non-Win modifier chord such as `'Ctrl+Alt+V'` into `(modifiers, vk)`.

    Refuses bare keys without modifiers or reserved `Win` chords to avoid overriding
    native Windows shortcuts (`Win+V`) unexpectedly.
    """
    parts = [p.strip().upper() for p in chord.split("+") if p.strip()]
    if len(parts) < 2:
        return None
    mods = _MOD_NOREPEAT
    key_tok = ""
    for tok in parts:
        if tok in ("CTRL", "CONTROL"):
            mods |= _MOD_CONTROL
        elif tok == "ALT":
            mods |= _MOD_ALT
        elif tok == "SHIFT":
            mods |= _MOD_SHIFT
        elif tok in ("WIN", "SUPER", "META"):
            return None  # Explicitly never hijack native Win+ shortcuts silently
        else:
            if key_tok:
                return None
            key_tok = tok
    if not key_tok or (mods & (_MOD_CONTROL | _MOD_ALT | _MOD_SHIFT)) == 0:
        return None
    if len(key_tok) == 1 and ("A" <= key_tok <= "Z" or "0" <= key_tok <= "9"):
        return mods, ord(key_tok)
    if key_tok.startswith("F") and key_tok[1:].isdigit():
        fn = int(key_tok[1:])
        if 1 <= fn <= 24:
            return mods, 0x70 + fn - 1
    if key_tok in _SPECIAL_VKS:
        return mods, _SPECIAL_VKS[key_tok]
    return None


def capture_foreground_hwnd() -> int:
    if sys.platform != "win32":
        return 0
    try:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.GetForegroundWindow.restype = wintypes.HWND
        return int(u32.GetForegroundWindow() or 0)
    except Exception:
        return 0


def restore_foreground_hwnd(hwnd: int) -> bool:
    if sys.platform != "win32" or not hwnd:
        return False
    try:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.IsWindow.argtypes = [wintypes.HWND]
        u32.IsWindow.restype = wintypes.BOOL
        u32.SetForegroundWindow.argtypes = [wintypes.HWND]
        u32.SetForegroundWindow.restype = wintypes.BOOL
        if u32.IsWindow(wintypes.HWND(hwnd)):
            return bool(u32.SetForegroundWindow(wintypes.HWND(hwnd)))
        return False
    except Exception:
        return False


def send_explicit_ctrl_v_to_foreground(target_hwnd: int = 0) -> bool:
    """Only invoked when user explicitly authorizes `history_direct_paste` in Settings."""
    if sys.platform != "win32":
        return False
    try:
        if target_hwnd:
            restore_foreground_hwnd(target_hwnd)
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        _VK_CONTROL = 0x11
        _VK_V = 0x56
        _KEYEVENTF_KEYUP = 0x0002
        u32.keybd_event.argtypes = [ctypes.c_ubyte, ctypes.c_ubyte, wintypes.DWORD, ctypes.c_void_p]
        time.sleep(0.05)
        u32.keybd_event(_VK_CONTROL, 0, 0, 0)
        u32.keybd_event(_VK_V, 0, 0, 0)
        u32.keybd_event(_VK_V, 0, _KEYEVENTF_KEYUP, 0)
        u32.keybd_event(_VK_CONTROL, 0, _KEYEVENTF_KEYUP, 0)
        return True
    except Exception:
        return False


class Win32HotkeyListener:
    """Background Win32 `RegisterHotKey` listener on an invisible message-only window."""

    _HOTKEY_ID = 0x7501

    def __init__(self, chord: str, on_triggered: Callable[[int], None]) -> None:
        self.chord = chord
        self._on_triggered = on_triggered
        self._thread: threading.Thread | None = None
        self._hwnd: int = 0
        self._ready = threading.Event()
        self.registered = False
        self._wndproc_ref = None

    def start(self) -> bool:
        if sys.platform != "win32":
            return False
        parsed = parse_hotkey_chord(self.chord)
        if parsed is None:
            return False
        if self._thread is not None and self._thread.is_alive():
            return self.registered
        mods, vk = parsed
        self._ready.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            args=(mods, vk),
            name="uclip-win32-hotkey",
            daemon=True,
        )
        self._thread.start()
        self._ready.wait(timeout=2.0)
        return self.registered

    def stop(self) -> None:
        hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            try:
                u32 = ctypes.WinDLL("user32", use_last_error=True)
                u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
                u32.PostMessageW.restype = wintypes.BOOL
                u32.PostMessageW(wintypes.HWND(hwnd), _WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._hwnd = 0
        self.registered = False

    def _run_loop(self, mods: int, vk: int) -> None:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)

        _WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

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
                ("lPrivate", wintypes.DWORD),
            ]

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
        u32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
        u32.PostQuitMessage.argtypes = [ctypes.c_int]
        u32.RegisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT]
        u32.RegisterHotKey.restype = wintypes.BOOL
        u32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
        u32.UnregisterHotKey.restype = wintypes.BOOL
        k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        k32.GetModuleHandleW.restype = wintypes.HINSTANCE

        def _proc(hwnd, msg, wp, lp):
            if msg == _WM_HOTKEY and wp == self._HOTKEY_ID:
                try:
                    prev_hwnd = capture_foreground_hwnd()
                    self._on_triggered(prev_hwnd)
                except Exception:
                    pass
                return 0
            if msg == _WM_CLOSE:
                u32.DestroyWindow(hwnd)
                return 0
            if msg == _WM_DESTROY:
                u32.PostQuitMessage(0)
                return 0
            return u32.DefWindowProcW(hwnd, msg, wp, lp)

        self._wndproc_ref = _WNDPROC(_proc)
        hinst = k32.GetModuleHandleW(None)
        cls_name = f"UClipHotkey_{id(self)}"
        wc = _WNDCLASSEXW(
            cbSize=ctypes.sizeof(_WNDCLASSEXW),
            style=0,
            lpfnWndProc=self._wndproc_ref,
            hInstance=hinst,
            lpszClassName=cls_name,
        )
        u32.RegisterClassExW(ctypes.byref(wc))
        hwnd = u32.CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 0, 0, _HWND_MESSAGE, None, hinst, None)
        if not hwnd:
            u32.UnregisterClassW(cls_name, hinst)
            self._ready.set()
            return
        self._hwnd = int(hwnd)
        self.registered = bool(u32.RegisterHotKey(hwnd, self._HOTKEY_ID, mods, vk))
        self._ready.set()
        if not self.registered:
            u32.DestroyWindow(hwnd)
            u32.UnregisterClassW(cls_name, hinst)
            return

        msg = _MSG()
        while u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))

        u32.UnregisterHotKey(hwnd, self._HOTKEY_ID)
        u32.UnregisterClassW(cls_name, hinst)
