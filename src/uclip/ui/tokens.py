"""Centralized Design System tokens, theme compiler, and native Windows DWM/accessibility probes."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from enum import Enum
import sys
from typing import Literal

if sys.platform == "win32":
    import winreg


class ThemeMode(str, Enum):
    LIGHT = "light"
    DARK = "dark"
    SYSTEM = "system"


@dataclass(frozen=True, slots=True)
class ColorTokens:
    name: Literal["light", "dark"]
    canvas_bg: str
    sidebar_bg: str
    card_bg: str
    card_alt_bg: str
    hover_bg: str
    pressed_bg: str
    input_bg: str
    border: str
    border_strong: str
    focus_ring: str

    text_primary: str
    text_secondary: str
    text_muted: str

    accent: str
    accent_hover: str
    accent_pressed: str
    accent_soft_bg: str
    accent_soft_fg: str
    accent_fg: str

    brand_teal: str
    brand_teal_soft: str

    success: str
    success_bg: str
    success_border: str

    warning: str
    warning_bg: str
    warning_border: str

    danger: str
    danger_hover: str
    danger_bg: str
    danger_border: str

    sim_bg: str
    sim_fg: str

    shadow_rgba: str
    toast_bg: str
    toast_fg: str


LIGHT_COLORS = ColorTokens(
    name="light",
    canvas_bg="#F3F5F8",
    sidebar_bg="#EAEFF5",
    card_bg="#FFFFFF",
    card_alt_bg="#F8FAFC",
    hover_bg="#E2E8F0",
    pressed_bg="#CBD5E1",
    input_bg="#FFFFFF",
    border="#DCE2EC",
    border_strong="#BAC4D4",
    focus_ring="#2563EB",
    text_primary="#0F172A",
    text_secondary="#334155",
    text_muted="#5B677A",
    accent="#2563EB",
    accent_hover="#1D4ED8",
    accent_pressed="#1E40AF",
    accent_soft_bg="#DBEAFE",
    accent_soft_fg="#1E40AF",
    accent_fg="#FFFFFF",
    brand_teal="#0F766E",
    brand_teal_soft="#CCFBF1",
    success="#15803D",
    success_bg="#DCFCE7",
    success_border="#86EFAC",
    warning="#B45309",
    warning_bg="#FEF3C7",
    warning_border="#FCD34D",
    danger="#B91C1C",
    danger_hover="#991B1B",
    danger_bg="#FEE2E2",
    danger_border="#FCA5A5",
    sim_bg="#EDE9FE",
    sim_fg="#5B21B6",
    shadow_rgba="rgba(15, 23, 42, 16)",
    toast_bg="#0F172A",
    toast_fg="#F8FAFC",
)

DARK_COLORS = ColorTokens(
    name="dark",
    canvas_bg="#0E1218",
    sidebar_bg="#141922",
    card_bg="#19202B",
    card_alt_bg="#1F2735",
    hover_bg="#263042",
    pressed_bg="#313D52",
    input_bg="#121720",
    border="#283244",
    border_strong="#3B4962",
    focus_ring="#60A5FA",
    text_primary="#F1F5F9",
    text_secondary="#CBD5E1",
    text_muted="#8A99B0",
    accent="#2563EB",
    accent_hover="#1D4ED8",
    accent_pressed="#1E40AF",
    accent_soft_bg="#1E3A5F",
    accent_soft_fg="#93C5FD",
    accent_fg="#FFFFFF",
    brand_teal="#14B8A6",
    brand_teal_soft="#134E4A",
    success="#22C55E",
    success_bg="#143324",
    success_border="#166534",
    warning="#F59E0B",
    warning_bg="#3A280D",
    warning_border="#92400E",
    danger="#F87171",
    danger_hover="#DC2626",
    danger_bg="#3B181C",
    danger_border="#991B1B",
    sim_bg="#2E2151",
    sim_fg="#C4B5FD",
    shadow_rgba="rgba(0, 0, 0, 90)",
    toast_bg="#E2E8F0",
    toast_fg="#0F172A",
)


@dataclass(frozen=True, slots=True)
class TypographyTokens:
    ui_family: str = "Segoe UI Variable, Segoe UI, Arial, sans-serif"
    mono_family: str = "Cascadia Mono, Consolas, Courier New, monospace"
    display_px: int = 20
    heading_px: int = 15
    subheading_px: int = 13
    body_px: int = 13
    small_px: int = 11
    caption_px: int = 10
    pin_px: int = 26


@dataclass(frozen=True, slots=True)
class SpacingTokens:
    xxs: int = 2
    xs: int = 4
    sm: int = 8
    md: int = 12
    lg: int = 16
    xl: int = 24
    xxl: int = 32


@dataclass(frozen=True, slots=True)
class RadiusTokens:
    sm: int = 6
    md: int = 10
    lg: int = 12
    pill: int = 999


@dataclass(frozen=True, slots=True)
class MotionTokens:
    reduced_motion: bool = False
    fast_ms: int = 120
    normal_ms: int = 190
    toast_ms: int = 3800

    def effective_ms(self, duration_ms: int) -> int:
        return 0 if self.reduced_motion else duration_ms


def detect_windows_dark_mode() -> bool:
    """Return True if Windows AppsUseLightTheme is set to 0 (Dark Mode)."""
    if sys.platform != "win32":
        return False
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return int(val) == 0
    except OSError:
        return False


def is_reduced_motion_enabled() -> bool:
    """Respect Windows 'Show animations in Windows' accessibility preference."""
    if sys.platform != "win32":
        return False
    try:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        anim_on = ctypes.c_int(1)
        # SPI_GETCLIENTAREAANIMATION = 0x1042
        if u32.SystemParametersInfoW(0x1042, 0, ctypes.byref(anim_on), 0):
            return anim_on.value == 0
    except Exception:
        pass
    return False


def apply_dwm_window_theme(hwnd: int, *, dark: bool) -> None:
    """Enable native Windows 11/10 dark titlebar & rounded window corners cleanly."""
    if sys.platform != "win32" or hwnd <= 0:
        return
    try:
        dwm = ctypes.WinDLL("dwmapi", use_last_error=True)
        val = ctypes.c_int(1 if dark else 0)
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 20H1+ & Win11)
        dwm.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), 20, ctypes.byref(val), ctypes.sizeof(val))
        # DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2 (Win11)
        corner = ctypes.c_int(2)
        dwm.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), 33, ctypes.byref(corner), ctypes.sizeof(corner))
    except Exception:
        pass


class DesignSystem:
    """Resolves theme mode (`light` / `dark` / `system`) and builds cohesive QSS."""

    def __init__(self, mode: str | ThemeMode = ThemeMode.SYSTEM) -> None:
        self.mode = ThemeMode(mode) if mode in ("light", "dark", "system") else ThemeMode.SYSTEM
        self.typography = TypographyTokens()
        self.spacing = SpacingTokens()
        self.radius = RadiusTokens()
        self.motion = MotionTokens(reduced_motion=is_reduced_motion_enabled())

    @property
    def effective_dark(self) -> bool:
        if self.mode == ThemeMode.DARK:
            return True
        if self.mode == ThemeMode.LIGHT:
            return False
        return detect_windows_dark_mode()

    @property
    def reduced_motion(self) -> bool:
        return self.motion.reduced_motion

    @property
    def colors(self) -> ColorTokens:
        return DARK_COLORS if self.effective_dark else LIGHT_COLORS

    def compile_stylesheet(self) -> str:
        c = self.colors
        t = self.typography
        r = self.radius
        return f"""
        QMainWindow, QDialog {{
            background-color: {c.canvas_bg};
            color: {c.text_primary};
            font-family: "{t.ui_family}";
            font-size: {t.body_px}px;
        }}
        QWidget#SidebarRail {{
            background-color: {c.sidebar_bg};
            border-right: 1px solid {c.border};
        }}
        QWidget#ContentCanvas {{
            background-color: {c.canvas_bg};
        }}
        QFrame#SurfaceCard {{
            background-color: {c.card_bg};
            border: 1px solid {c.border};
            border-radius: {r.lg}px;
        }}
        QFrame#SubCard {{
            background-color: {c.card_alt_bg};
            border: 1px solid {c.border};
            border-radius: {r.md}px;
        }}
        QFrame#AlertBanner {{
            background-color: {c.warning_bg};
            border: 1px solid {c.warning_border};
            border-radius: {r.md}px;
        }}
        QFrame#DangerBanner {{
            background-color: {c.danger_bg};
            border: 1px solid {c.danger_border};
            border-radius: {r.md}px;
        }}
        QFrame#SuccessBanner {{
            background-color: {c.success_bg};
            border: 1px solid {c.success_border};
            border-radius: {r.md}px;
        }}
        QLabel {{
            color: {c.text_primary};
            background: transparent;
        }}
        QLabel[role="muted"] {{
            color: {c.text_muted};
            font-size: {t.small_px}px;
        }}
        QLabel[role="secondary"] {{
            color: {c.text_secondary};
        }}
        QLabel[role="heading"] {{
            font-size: {t.heading_px}px;
            font-weight: 700;
            color: {c.text_primary};
        }}
        QLabel[role="title"] {{
            font-size: {t.display_px}px;
            font-weight: 700;
            color: {c.text_primary};
        }}
        QLabel[role="mono"] {{
            font-family: "{t.mono_family}";
            font-size: {t.small_px}px;
        }}
        QScrollArea {{
            background: transparent;
            border: none;
        }}
        QScrollArea > QWidget > QWidget {{
            background: transparent;
        }}
        QScrollBar:vertical {{
            background: transparent;
            width: 8px;
            margin: 2px;
        }}
        QScrollBar::handle:vertical {{
            background: {c.border_strong};
            border-radius: 4px;
            min-height: 28px;
        }}
        QScrollBar::handle:vertical:hover {{
            background: {c.text_muted};
        }}
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
            height: 0px;
        }}
        QLineEdit, QSpinBox, QComboBox {{
            background-color: {c.input_bg};
            color: {c.text_primary};
            border: 1px solid {c.border_strong};
            border-radius: {r.sm}px;
            padding: 6px 10px;
            min-height: 20px;
            selection-background-color: {c.accent};
            selection-color: {c.accent_fg};
        }}
        QLineEdit:focus, QSpinBox:focus, QComboBox:focus {{
            border: 2px solid {c.focus_ring};
            padding: 5px 9px;
        }}
        QPlainTextEdit, QListWidget, QTableWidget {{
            background-color: {c.input_bg};
            color: {c.text_primary};
            border: 1px solid {c.border};
            border-radius: {r.md}px;
            font-family: "{t.mono_family}";
            font-size: {t.small_px}px;
            padding: 6px;
        }}
        QPlainTextEdit:focus, QListWidget:focus, QTableWidget:focus {{
            border: 2px solid {c.focus_ring};
        }}
        QToolTip {{
            background-color: {c.toast_bg};
            color: {c.toast_fg};
            border: 1px solid {c.border_strong};
            border-radius: {r.sm}px;
            padding: 5px 8px;
            font-size: {t.small_px}px;
        }}
        QPushButton {{
            border-radius: {r.sm}px;
            padding: 6px 14px;
            font-weight: 600;
            outline: none;
        }}
        QPushButton:focus {{
            border: 2px solid {c.focus_ring};
        }}
        QPushButton[variant="primary"] {{
            background-color: {c.accent};
            color: {c.accent_fg};
            border: 1px solid {c.accent};
        }}
        QPushButton[variant="primary"]:hover {{
            background-color: {c.accent_hover};
        }}
        QPushButton[variant="primary"]:pressed {{
            background-color: {c.accent_pressed};
        }}
        QPushButton[variant="primary"]:disabled {{
            background-color: {c.border_strong};
            border-color: {c.border_strong};
            color: {c.text_muted};
        }}
        QPushButton[variant="secondary"] {{
            background-color: {c.card_alt_bg};
            color: {c.text_primary};
            border: 1px solid {c.border_strong};
        }}
        QPushButton[variant="secondary"]:hover {{
            background-color: {c.hover_bg};
        }}
        QPushButton[variant="secondary"]:pressed {{
            background-color: {c.pressed_bg};
        }}
        QPushButton[variant="ghost"] {{
            background-color: transparent;
            color: {c.text_secondary};
            border: 1px solid transparent;
        }}
        QPushButton[variant="ghost"]:hover {{
            background-color: {c.hover_bg};
            color: {c.text_primary};
        }}
        QPushButton[variant="danger"] {{
            background-color: {c.danger_bg};
            color: {c.danger};
            border: 1px solid {c.danger_border};
        }}
        QPushButton[variant="danger"]:hover {{
            background-color: {c.danger};
            color: #FFFFFF;
        }}
        """
