"""Light and dark visual themes and typography tokens for Universal Clipboard."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
import tkinter as tk
from tkinter import ttk


@dataclass(frozen=True, slots=True)
class ThemePalette:
    name: str
    bg: str
    card_bg: str
    card_alt_bg: str
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    accent_fg: str
    success: str
    success_bg: str
    warning: str
    warning_bg: str
    danger: str
    danger_bg: str
    btn_bg: str
    btn_hover: str
    input_bg: str
    sim_badge_bg: str
    sim_badge_fg: str


LIGHT_THEME = ThemePalette(
    name="light",
    bg="#F3F5F8",
    card_bg="#FFFFFF",
    card_alt_bg="#F8FAFC",
    border="#DDE2EA",
    text="#0F172A",
    muted="#5B6475",
    accent="#2563EB",
    accent_hover="#1D4ED8",
    accent_fg="#FFFFFF",
    success="#15803D",
    success_bg="#DCFCE7",
    warning="#B45309",
    warning_bg="#FEF3C7",
    danger="#B91C1C",
    danger_bg="#FEE2E2",
    btn_bg="#E8ECF2",
    btn_hover="#DCE2EC",
    input_bg="#FFFFFF",
    sim_badge_bg="#EDE9FE",
    sim_badge_fg="#5B21B6",
)

DARK_THEME = ThemePalette(
    name="dark",
    bg="#11141B",
    card_bg="#1A1F2B",
    card_alt_bg="#212836",
    border="#2C3548",
    text="#F1F5F9",
    muted="#94A3B8",
    accent="#3B82F6",
    accent_hover="#2563EB",
    accent_fg="#FFFFFF",
    success="#22C55E",
    success_bg="#143324",
    warning="#F59E0B",
    warning_bg="#3A280D",
    danger="#F87171",
    danger_bg="#3B181C",
    btn_bg="#273042",
    btn_hover="#323D54",
    input_bg="#131722",
    sim_badge_bg="#2E2151",
    sim_badge_fg="#C4B5FD",
)

FONT_TITLE = ("Segoe UI", 13, "bold")
FONT_HEADING = ("Segoe UI", 10, "bold")
FONT_BODY = ("Segoe UI", 10)
FONT_BODY_BOLD = ("Segoe UI", 10, "bold")
FONT_SMALL = ("Segoe UI", 9)
FONT_MONO = ("Consolas", 9)
FONT_PIN = ("Consolas", 22, "bold")


def apply_ttk_theme(root: tk.Misc, palette: ThemePalette) -> None:
    """Configure ttk styles consistently for either Light or Dark mode."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(".", background=palette.bg, foreground=palette.text, font=FONT_BODY)
    style.configure("TFrame", background=palette.bg)
    style.configure("Card.TFrame", background=palette.card_bg)
    style.configure("TLabel", background=palette.bg, foreground=palette.text, font=FONT_BODY)
    style.configure("Card.TLabel", background=palette.card_bg, foreground=palette.text, font=FONT_BODY)
    style.configure("Muted.TLabel", background=palette.card_bg, foreground=palette.muted, font=FONT_SMALL)
    style.configure(
        "TNotebook",
        background=palette.bg,
        borderwidth=0,
    )
    style.configure(
        "TNotebook.Tab",
        background=palette.btn_bg,
        foreground=palette.text,
        padding=(12, 6),
        font=FONT_SMALL,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", palette.card_bg)],
        foreground=[("selected", palette.accent)],
    )
    style.configure(
        "TCheckbutton",
        background=palette.card_bg,
        foreground=palette.text,
        font=FONT_BODY,
    )
    style.map(
        "TCheckbutton",
        background=[("active", palette.card_bg)],
    )
    style.configure(
        "TEntry",
        fieldbackground=palette.input_bg,
        foreground=palette.text,
        bordercolor=palette.border,
        insertcolor=palette.text,
    )


def make_flat_button(
    parent: tk.Misc,
    *,
    text: str,
    command,
    palette: ThemePalette,
    primary: bool = False,
    danger: bool = False,
    font=FONT_BODY_BOLD,
    padx: int = 12,
    pady: int = 6,
) -> tk.Button:
    """Create a clean flat button styled with the active palette."""
    if primary:
        bg, fg, abg = palette.accent, palette.accent_fg, palette.accent_hover
    elif danger:
        bg, fg, abg = palette.danger_bg, palette.danger, palette.danger_bg
    else:
        bg, fg, abg = palette.btn_bg, palette.text, palette.btn_hover

    return tk.Button(
        parent,
        text=text,
        command=command,
        font=font,
        bg=bg,
        fg=fg,
        activebackground=abg,
        activeforeground=fg,
        relief=tk.FLAT,
        bd=0,
        padx=padx,
        pady=pady,
        cursor="hand2",
        highlightthickness=0,
    )


def find_app_icon_path() -> Path | None:
    """Locate `uclip.ico` in bundled PyInstaller `_MEIPASS` or source repository."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "uclip.ico")
        candidates.append(Path(meipass) / "packaging" / "assets" / "uclip.ico")
    here = Path(__file__).resolve()
    # Repository layout: src/uclip/app/theme.py -> repo/packaging/assets/uclip.ico
    candidates.append(here.parents[3] / "packaging" / "assets" / "uclip.ico")
    candidates.append(here.parent / "uclip.ico")
    for p in candidates:
        if p.exists():
            return p
    return None


def apply_window_icon(win: tk.Wm) -> None:
    """Apply the Windows `.ico` icon cleanly if available (never raises if absent)."""
    if sys.platform != "win32":
        return
    ico = find_app_icon_path()
    if ico is None:
        return
    try:
        win.iconbitmap(default=str(ico))
    except Exception:
        pass
