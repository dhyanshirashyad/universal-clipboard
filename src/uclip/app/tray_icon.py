"""Native Windows System Tray (Notification Area) icon, menu, and toast notifications.

Implemented directly via Win32 `shell32.Shell_NotifyIconW`, `user32` popup menus,
and in-memory PNG-backed `CreateIconFromResourceEx` handles so zero external
GUI/tray packages or temporary icon files are needed.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
from pathlib import Path
import queue
import struct
import sys
import threading
from typing import Callable, TYPE_CHECKING
import uuid
import zlib

from uclip.network import PeerConnectionState

if TYPE_CHECKING:
    from uclip.app.controller import AppStatusSnapshot


_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_LBUTTONUP = 0x0202
_WM_LBUTTONDBLCLK = 0x0203
_WM_RBUTTONUP = 0x0205
_WM_CONTEXTMENU = 0x007B
_WM_USER = 0x0400
_WM_TRAY_CALLBACK = _WM_USER + 20
_WM_TRAY_UPDATE = _WM_USER + 21
_WM_TRAY_NOTIFY = _WM_USER + 22

_WS_EX_TOOLWINDOW = 0x00000080

_NIM_ADD = 0x00000000
_NIM_MODIFY = 0x00000001
_NIM_DELETE = 0x00000002
_NIM_SETVERSION = 0x00000004
_NOTIFYICON_VERSION = 3

_NIF_MESSAGE = 0x00000001
_NIF_ICON = 0x00000002
_NIF_TIP = 0x00000004
_NIF_INFO = 0x00000010

_NIIF_INFO = 0x00000001
_NIIF_WARNING = 0x00000002
_NIIF_ERROR = 0x00000003
_NIIF_NOSOUND = 0x00000010

_MF_STRING = 0x00000000
_MF_GRAYED = 0x00000001
_MF_POPUP = 0x00000010
_MF_SEPARATOR = 0x00000800
_TPM_RIGHTBUTTON = 0x0002
_TPM_RETURNCMD = 0x0100

_CMD_OPEN = 1001
_CMD_TOGGLE_PAUSE = 1002
_CMD_SETTINGS = 1003
_CMD_EXIT = 1004
_CMD_QUICK_HISTORY = 1005
_CMD_PRIVATE_MODE = 1006
_CMD_PRIVATE_NEXT = 1007
_CMD_TOGGLE_LOCK = 1008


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


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _TIMEOUT_OR_VERSION(ctypes.Union):
    _fields_ = [
        ("uTimeout", wintypes.UINT),
        ("uVersion", wintypes.UINT),
    ]


class _NOTIFYICONDATAW(ctypes.Structure):
    _anonymous_ = ("_tv",)
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("_tv", _TIMEOUT_OR_VERSION),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", _GUID),
        ("hBalloonIcon", wintypes.HICON),
    ]


@dataclass(frozen=True, slots=True)
class TrayStatusModel:
    """Testable immutable representation of the tray icon & context menu state."""

    visual_state: str  # "connected" | "ready" | "paused" | "error"
    tooltip: str
    status_label: str
    toggle_label: str
    devices_header: str
    device_lines: tuple[str, ...]
    sync_enabled: bool
    private_mode_active: bool = False
    private_next_copy_armed: bool = False
    privacy_locked: bool = False
    lock_enabled: bool = False
    private_label: str = "Enable Private Copy Mode"
    private_next_label: str = "Make Next Copy Private"
    lock_label: str = "Lock Privacy Mode"


def show_window_message_name(data_dir: Path) -> str:
    """Return the per-profile registered Win32 window-activation message name."""
    digest = hashlib.sha256(str(Path(data_dir).resolve()).lower().encode("utf-8")).hexdigest()[:24]
    return f"UniversalClipboard_ShowWindow_{digest}"


def _format_peer_state_text(state: PeerConnectionState | None, connected: bool) -> str:
    if connected or state == PeerConnectionState.CONNECTED:
        return "Connected (E2EE)"
    if state == PeerConnectionState.AUTH_FAILED:
        return "Authentication Failed"
    if state == PeerConnectionState.TEMPORARILY_DISCONNECTED:
        return "Disconnected (Temporary)"
    if state == PeerConnectionState.SYNC_PAUSED:
        return "Sync Paused"
    if state == PeerConnectionState.AUTHENTICATING:
        return "Authenticating..."
    if state == PeerConnectionState.CONNECTING:
        return "Connecting..."
    if state == PeerConnectionState.RECONNECTING:
        return "Reconnecting..."
    if state == PeerConnectionState.DISCOVERING:
        return "Discovering..."
    if state == PeerConnectionState.PEER_UNAVAILABLE:
        return "Unavailable"
    if state == PeerConnectionState.TRUST_REVOKED:
        return "Revoked"
    return "Offline"


def build_tray_status_model(snap: AppStatusSnapshot) -> TrayStatusModel:
    """Map an `AppStatusSnapshot` cleanly into tray icon visuals, tooltip, and menu labels."""
    session_ids = {s.device_id for s in snap.active_sessions}
    connected_count = len(session_ids)
    paired_count = len(snap.paired_peers)

    has_auth_error = any(
        snap.peer_states.get(p.device_id) is not None
        and snap.peer_states[p.device_id].state == PeerConnectionState.AUTH_FAILED
        for p in snap.paired_peers
    )

    if snap.privacy_locked:
        visual_state = "paused"
        status_label = "Privacy Locked"
        tooltip = f"Universal Clipboard — Privacy Locked ({snap.device_name})"
        toggle_label = "Resume Synchronization" if not snap.sync_enabled else "Pause Synchronization"
    elif snap.private_mode_active:
        visual_state = "paused"
        status_label = "Private Copy Mode Active (Local Only)"
        tooltip = f"Universal Clipboard — Private Copy Mode ({snap.device_name})"
        toggle_label = "Resume Synchronization" if not snap.sync_enabled else "Pause Synchronization"
    elif snap.private_next_copy_armed:
        visual_state = "connected" if connected_count > 0 else "ready"
        status_label = f"Next Copy Private Armed ({connected_count}/{paired_count} online)"
        tooltip = f"Universal Clipboard — Next Copy Private ({snap.device_name})"
        toggle_label = "Pause Synchronization"
    elif not snap.sync_enabled:
        visual_state = "paused"
        status_label = "Synchronization Paused"
        tooltip = f"Universal Clipboard — Paused ({snap.device_name})"
        toggle_label = "Resume Synchronization"
    elif snap.system_suspended:
        visual_state = "paused"
        status_label = "System Sleeping (Paused)"
        tooltip = f"Universal Clipboard — Sleeping ({snap.device_name})"
        toggle_label = "Pause Synchronization"
    elif snap.screen_locked:
        visual_state = "paused"
        status_label = "Paused (Screen Locked)"
        tooltip = f"Universal Clipboard — Screen Locked ({snap.device_name})"
        toggle_label = "Pause Synchronization"
    elif has_auth_error:
        visual_state = "error"
        status_label = "Attention: Device Auth Failed"
        tooltip = f"Universal Clipboard — Auth Failed ({snap.device_name})"
        toggle_label = "Pause Synchronization"
    elif connected_count > 0:
        visual_state = "connected"
        status_label = f"Connected ({connected_count}/{paired_count} device(s) · E2EE)"
        tooltip = f"Universal Clipboard — Connected ({connected_count} device(s))"
        toggle_label = "Pause Synchronization"
    else:
        visual_state = "ready"
        if paired_count == 0:
            status_label = "Ready · No paired devices yet"
            tooltip = "Universal Clipboard — Ready (No paired devices)"
        else:
            status_label = f"Waiting for peer (0/{paired_count} online)"
            tooltip = f"Universal Clipboard — Disconnected (0/{paired_count} online)"
        toggle_label = "Pause Synchronization"

    device_lines: list[str] = []
    for peer in snap.paired_peers:
        sim_tag = " [Sim]" if peer.is_simulated else ""
        st_obj = snap.peer_states.get(peer.device_id)
        st_text = _format_peer_state_text(st_obj.state if st_obj else None, peer.device_id in session_ids)
        device_lines.append(f"{peer.device_name}{sim_tag} — {st_text}")

    devices_header = f"Connected Devices ({connected_count}/{paired_count})"
    private_label = "Exit Private Copy Mode" if snap.private_mode_active else "Enable Private Copy Mode"
    private_next_label = (
        "Cancel Next Copy Private" if snap.private_next_copy_armed else "Make Next Copy Private"
    )
    lock_label = "Unlock Privacy Mode..." if snap.privacy_locked else "Lock Privacy Mode"
    return TrayStatusModel(
        visual_state=visual_state,
        tooltip=tooltip[:127],
        status_label=status_label,
        toggle_label=toggle_label,
        devices_header=devices_header,
        device_lines=tuple(device_lines),
        sync_enabled=snap.sync_enabled,
        private_mode_active=snap.private_mode_active,
        private_next_copy_armed=snap.private_next_copy_armed,
        privacy_locked=snap.privacy_locked,
        lock_enabled=snap.lock_enabled,
        private_label=private_label,
        private_next_label=private_next_label,
        lock_label=lock_label,
    )


def _encode_png(width: int, height: int, rgba: bytearray) -> bytes:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _blend_pixel(buf: bytearray, size: int, x: int, y: int, r: int, g: int, b: int, a: int) -> None:
    if x < 0 or y < 0 or x >= size or y >= size or a <= 0:
        return
    idx = (y * size + x) * 4
    if a == 255 or buf[idx + 3] == 0:
        buf[idx : idx + 4] = bytes((r, g, b, a))
        return
    af = a / 255.0
    ab = buf[idx + 3] / 255.0
    out_a = af + ab * (1.0 - af)
    if out_a <= 0:
        return
    buf[idx] = int((r * af + buf[idx] * ab * (1.0 - af)) / out_a)
    buf[idx + 1] = int((g * af + buf[idx + 1] * ab * (1.0 - af)) / out_a)
    buf[idx + 2] = int((b * af + buf[idx + 2] * ab * (1.0 - af)) / out_a)
    buf[idx + 3] = int(out_a * 255)


def _fill_rounded_rect(
    buf: bytearray,
    size: int,
    x0: float,
    y0: float,
    x1: float,
    y1: float,
    radius: float,
    color: tuple[int, int, int, int],
) -> None:
    r, g, b, a = color
    for y in range(max(0, int(y0) - 1), min(size, int(y1) + 2)):
        for x in range(max(0, int(x0) - 1), min(size, int(x1) + 2)):
            px, py = x + 0.5, y + 0.5
            cx = max(x0 + radius, min(px, x1 - radius))
            cy = max(y0 + radius, min(py, y1 - radius))
            if (x0 + radius <= px <= x1 - radius) and (y0 <= py <= y1):
                inside = True
            elif (y0 + radius <= py <= y1 - radius) and (x0 <= px <= x1):
                inside = True
            else:
                inside = ((px - cx) ** 2 + (py - cy) ** 2) <= (radius**2)
            if inside:
                _blend_pixel(buf, size, x, y, r, g, b, a)


def render_tray_icon_png(size: int, visual_state: str) -> bytes:
    """Render an in-memory PNG icon matching the V0.5 cobalt-teal emblem and live sync state."""
    buf = bytearray(size * size * 4)
    s = size / 64.0
    if visual_state == "paused":
        tile_color = (71, 85, 105, 255)
    elif visual_state == "error":
        tile_color = (153, 27, 27, 255)
    else:
        tile_color = (29, 78, 216, 255)
    _fill_rounded_rect(buf, size, 4 * s, 4 * s, 60 * s, 60 * s, 14 * s, tile_color)
    if visual_state not in ("paused", "error"):
        # Diagonal teal accent sheen on lower-right tile quadrant
        _fill_rounded_rect(buf, size, 26 * s, 26 * s, 60 * s, 60 * s, 14 * s, (15, 118, 110, 175))
    # Back clipboard twin hint + front crisp white sheet
    _fill_rounded_rect(buf, size, 24 * s, 12 * s, 48 * s, 43 * s, 5 * s, (153, 246, 228, 195))
    _fill_rounded_rect(buf, size, 15 * s, 19 * s, 41 * s, 52 * s, 5 * s, (255, 255, 255, 255))
    _fill_rounded_rect(buf, size, 22 * s, 15 * s, 34 * s, 22 * s, 3 * s, (15, 23, 42, 255))
    _fill_rounded_rect(buf, size, 20 * s, 28 * s, 36 * s, 31 * s, 1.5 * s, (37, 99, 235, 255))
    _fill_rounded_rect(buf, size, 20 * s, 35 * s, 33 * s, 38 * s, 1.5 * s, (100, 116, 139, 255))

    # Crisp bottom-right status badge with dark slate collar
    _fill_rounded_rect(buf, size, 36 * s, 36 * s, 58 * s, 58 * s, 11 * s, (15, 23, 42, 255))
    badge_colors = {
        "connected": (20, 184, 166, 255),  # Vibrant Teal-Green (Active Sync)
        "ready": (100, 116, 139, 255),     # Slate (Standby / Waiting)
        "paused": (245, 158, 11, 255),     # Amber (Paused)
        "error": (239, 68, 68, 255),       # Coral Red (Alert / Error)
    }
    _fill_rounded_rect(
        buf,
        size,
        39 * s,
        39 * s,
        55 * s,
        55 * s,
        8 * s,
        badge_colors.get(visual_state, (100, 116, 139, 255)),
    )
    return _encode_png(size, size, buf)


class WindowsSystemTray:
    """Win32 Notification Area icon, dynamic popup menu, and native balloon/toast notifications."""

    def __init__(
        self,
        initial_model: TrayStatusModel,
        *,
        data_dir: Path,
        on_open: Callable[[], None],
        on_toggle_pause: Callable[[], None],
        on_open_settings: Callable[[], None],
        on_exit: Callable[[], None],
        on_quick_history: Callable[[], None] | None = None,
        on_toggle_private_mode: Callable[[], None] | None = None,
        on_arm_private_next: Callable[[], None] | None = None,
        on_toggle_lock: Callable[[], None] | None = None,
    ) -> None:
        self._model = initial_model
        self._data_dir = Path(data_dir)
        self._on_open = on_open
        self._on_toggle_pause = on_toggle_pause
        self._on_open_settings = on_open_settings
        self._on_exit = on_exit
        self._on_quick_history = on_quick_history
        self._on_toggle_private_mode = on_toggle_private_mode
        self._on_arm_private_next = on_arm_private_next
        self._on_toggle_lock = on_toggle_lock

        self._lock = threading.Lock()
        self._notify_queue: queue.SimpleQueue[tuple[str, str, str]] = queue.SimpleQueue()
        self._running = False
        self._hwnd: wintypes.HWND | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._class_name = f"UClipTrayWnd_{uuid.uuid4().hex}"
        self._wndproc_ref: _WNDPROC | None = None
        self._icons: dict[str, wintypes.HICON] = {}
        self._icon_added = False
        self._wm_taskbar_created = 0
        self._wm_show_window = 0

        if sys.platform == "win32":
            self._u32 = ctypes.WinDLL("user32", use_last_error=True)
            self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self._s32 = ctypes.WinDLL("shell32", use_last_error=True)
            self._configure_sigs()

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
        self._u32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        self._u32.RegisterWindowMessageW.restype = wintypes.UINT
        self._u32.CreateIconFromResourceEx.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        self._u32.CreateIconFromResourceEx.restype = wintypes.HICON
        self._u32.DestroyIcon.argtypes = [wintypes.HICON]
        self._u32.DestroyIcon.restype = wintypes.BOOL
        self._u32.CreatePopupMenu.argtypes = []
        self._u32.CreatePopupMenu.restype = wintypes.HMENU
        self._u32.DestroyMenu.argtypes = [wintypes.HMENU]
        self._u32.DestroyMenu.restype = wintypes.BOOL
        self._u32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.WPARAM, wintypes.LPCWSTR]
        self._u32.AppendMenuW.restype = wintypes.BOOL
        self._u32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
        self._u32.SetMenuDefaultItem.restype = wintypes.BOOL
        self._u32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        self._u32.GetCursorPos.restype = wintypes.BOOL
        self._u32.SetForegroundWindow.argtypes = [wintypes.HWND]
        self._u32.SetForegroundWindow.restype = wintypes.BOOL
        self._u32.TrackPopupMenuEx.argtypes = [
            wintypes.HMENU,
            wintypes.UINT,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.LPVOID,
        ]
        self._u32.TrackPopupMenuEx.restype = ctypes.c_int
        self._k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        self._k32.GetModuleHandleW.restype = wintypes.HINSTANCE
        self._s32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
        self._s32.Shell_NotifyIconW.restype = wintypes.BOOL

    @property
    def hwnd(self) -> int:
        return int(self._hwnd) if self._hwnd else 0

    def start(self, timeout: float = 3.0) -> int:
        if sys.platform != "win32" or self._running:
            return 0
        self._running = True
        self._ready.clear()
        self._thread = threading.Thread(target=self._loop, name="uclip-tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=timeout)
        return self.hwnd

    def stop(self) -> None:
        self._running = False
        hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            self._u32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None
        self._hwnd = None

    def update(self, model: TrayStatusModel) -> None:
        with self._lock:
            if model == self._model:
                return
            self._model = model
        hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            self._u32.PostMessageW(hwnd, _WM_TRAY_UPDATE, 0, 0)

    def show_notification(self, title: str, message: str, *, level: str = "info") -> None:
        if sys.platform != "win32" or not self._running:
            return
        self._notify_queue.put((title[:63], message[:255], level))
        hwnd = self._hwnd
        if hwnd:
            self._u32.PostMessageW(hwnd, _WM_TRAY_NOTIFY, 0, 0)

    def _build_icons(self) -> None:
        for state in ("connected", "ready", "paused", "error"):
            png = render_tray_icon_png(32, state)
            buf = ctypes.create_string_buffer(png)
            hicon = self._u32.CreateIconFromResourceEx(buf, len(png), True, 0x00030000, 32, 32, 0)
            if hicon:
                self._icons[state] = hicon

    def _destroy_icons(self) -> None:
        for hicon in self._icons.values():
            try:
                self._u32.DestroyIcon(hicon)
            except Exception:
                pass
        self._icons.clear()

    def _make_nid(self, hwnd: wintypes.HWND) -> _NOTIFYICONDATAW:
        with self._lock:
            model = self._model
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
        nid.uCallbackMessage = _WM_TRAY_CALLBACK
        nid.hIcon = self._icons.get(model.visual_state) or next(iter(self._icons.values()), None)
        nid.szTip = model.tooltip[:127]
        return nid

    def _add_or_refresh_icon(self, hwnd: wintypes.HWND, *, re_add: bool = False) -> None:
        nid = self._make_nid(hwnd)
        if re_add or not self._icon_added:
            ok = self._s32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid))
            if ok:
                self._icon_added = True
                nid.uVersion = _NOTIFYICON_VERSION
                self._s32.Shell_NotifyIconW(_NIM_SETVERSION, ctypes.byref(nid))
        else:
            if not self._s32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid)):
                # Fallback re-add if taskbar lost our icon handle.
                if self._s32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)):
                    self._icon_added = True

    def _flush_notifications(self, hwnd: wintypes.HWND) -> None:
        while not self._notify_queue.empty():
            try:
                title, msg, level = self._notify_queue.get_nowait()
            except queue.Empty:
                break
            nid = self._make_nid(hwnd)
            nid.uFlags = _NIF_INFO
            nid.szInfoTitle = title[:63]
            nid.szInfo = msg[:255]
            nid.uTimeout = 4000
            flag_map = {
                "info": _NIIF_INFO,
                "warning": _NIIF_WARNING,
                "error": _NIIF_ERROR,
            }
            nid.dwInfoFlags = flag_map.get(level, _NIIF_INFO) | _NIIF_NOSOUND
            self._s32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))

    def _show_context_menu(self, hwnd: wintypes.HWND) -> None:
        with self._lock:
            model = self._model

        hmenu = self._u32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_OPEN, "Open Universal Clipboard")
            self._u32.SetMenuDefaultItem(hmenu, 0, True)
            if self._on_quick_history is not None:
                self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_QUICK_HISTORY, "Quick Clipboard History...")
            self._u32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
            self._u32.AppendMenuW(hmenu, _MF_STRING | _MF_GRAYED, 0, f"Status: {model.status_label}")

            sub = self._u32.CreatePopupMenu()
            if sub:
                if not model.device_lines:
                    self._u32.AppendMenuW(sub, _MF_STRING | _MF_GRAYED, 0, "No paired devices")
                else:
                    for line in model.device_lines:
                        self._u32.AppendMenuW(sub, _MF_STRING | _MF_GRAYED, 0, line)
                self._u32.AppendMenuW(hmenu, _MF_POPUP, int(sub), model.devices_header)

            self._u32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
            self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_TOGGLE_PAUSE, model.toggle_label)
            if self._on_toggle_private_mode is not None:
                self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_PRIVATE_MODE, model.private_label)
            if self._on_arm_private_next is not None and not model.private_mode_active:
                self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_PRIVATE_NEXT, model.private_next_label)
            if self._on_toggle_lock is not None and model.lock_enabled:
                self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_TOGGLE_LOCK, model.lock_label)
            self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_SETTINGS, "Settings...")
            self._u32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
            self._u32.AppendMenuW(hmenu, _MF_STRING, _CMD_EXIT, "Exit Universal Clipboard")

            pt = wintypes.POINT()
            self._u32.GetCursorPos(ctypes.byref(pt))
            self._u32.SetForegroundWindow(hwnd)
            cmd = self._u32.TrackPopupMenuEx(hmenu, _TPM_RIGHTBUTTON | _TPM_RETURNCMD, pt.x, pt.y, hwnd, None)
            self._u32.PostMessageW(hwnd, 0, 0, 0)

            if cmd == _CMD_OPEN:
                self._on_open()
            elif cmd == _CMD_QUICK_HISTORY and self._on_quick_history is not None:
                self._on_quick_history()
            elif cmd == _CMD_TOGGLE_PAUSE:
                self._on_toggle_pause()
            elif cmd == _CMD_PRIVATE_MODE and self._on_toggle_private_mode is not None:
                self._on_toggle_private_mode()
            elif cmd == _CMD_PRIVATE_NEXT and self._on_arm_private_next is not None:
                self._on_arm_private_next()
            elif cmd == _CMD_TOGGLE_LOCK and self._on_toggle_lock is not None:
                self._on_toggle_lock()
            elif cmd == _CMD_SETTINGS:
                self._on_open_settings()
            elif cmd == _CMD_EXIT:
                self._on_exit()
        finally:
            self._u32.DestroyMenu(hmenu)

    def _wnd_proc(self, hwnd: wintypes.HWND, msg: int, wparam: int, lparam: int) -> int:
        if msg == self._wm_taskbar_created and self._wm_taskbar_created != 0:
            self._add_or_refresh_icon(hwnd, re_add=True)
            return 0
        if msg == self._wm_show_window and self._wm_show_window != 0:
            self._on_open()
            return 0
        if msg == _WM_TRAY_UPDATE:
            self._add_or_refresh_icon(hwnd)
            return 0
        if msg == _WM_TRAY_NOTIFY:
            self._flush_notifications(hwnd)
            return 0
        if msg == _WM_TRAY_CALLBACK:
            event_code = int(lparam) & 0xFFFF
            if event_code == _WM_LBUTTONDBLCLK:
                self._on_open()
            elif event_code in (_WM_RBUTTONUP, _WM_CONTEXTMENU):
                self._show_context_menu(hwnd)
            elif event_code == _WM_LBUTTONUP:
                pass
            return 0
        if msg == _WM_CLOSE:
            if self._icon_added:
                nid = self._make_nid(hwnd)
                self._s32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
                self._icon_added = False
            self._u32.DestroyWindow(hwnd)
            return 0
        if msg == _WM_DESTROY:
            self._destroy_icons()
            self._u32.PostQuitMessage(0)
            return 0
        return int(self._u32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _loop(self) -> None:
        hinst = self._k32.GetModuleHandleW(None)
        self._wm_taskbar_created = int(self._u32.RegisterWindowMessageW("TaskbarCreated"))
        self._wm_show_window = int(self._u32.RegisterWindowMessageW(show_window_message_name(self._data_dir)))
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
            "UClipTray",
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

        self._hwnd = hwnd
        self._build_icons()
        self._add_or_refresh_icon(hwnd, re_add=True)
        self._ready.set()

        msg = _MSG()
        while self._u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self._u32.TranslateMessage(ctypes.byref(msg))
            self._u32.DispatchMessageW(ctypes.byref(msg))

        self._u32.UnregisterClassW(self._class_name, hinst)
