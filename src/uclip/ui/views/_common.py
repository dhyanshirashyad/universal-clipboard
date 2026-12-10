"""Shared layout helpers for PySide6 views."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QLabel, QLayout, QScrollArea, QVBoxLayout, QWidget

from uclip.ui.tokens import ColorTokens


def tone_palette(colors: ColorTokens, tone: str) -> tuple[str, str, str, str]:
    """Return (fg, bg, border, default_icon) for a semantic tone."""
    if tone == "success":
        return colors.success, colors.success_bg, colors.success_border, "check"
    if tone == "warning":
        return colors.warning, colors.warning_bg, colors.warning_border, "alert"
    if tone == "danger":
        return colors.danger, colors.danger_bg, colors.danger_border, "shield_alert"
    if tone == "accent":
        return colors.accent_soft_fg, colors.accent_soft_bg, colors.border_strong, "shield_check"
    return colors.text_secondary, colors.card_alt_bg, colors.border, "info"


def make_scroll_page(parent: QWidget | None = None) -> tuple[QScrollArea, QWidget, QVBoxLayout]:
    """Create a responsive vertically-scrollable view wrapper without horizontal clipping."""
    scroll = QScrollArea(parent)
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

    content = QWidget()
    content.setObjectName("ContentCanvas")
    layout = QVBoxLayout(content)
    layout.setContentsMargins(24, 20, 24, 24)
    layout.setSpacing(16)
    layout.setAlignment(Qt.AlignmentFlag.AlignTop)

    scroll.setWidget(content)
    return scroll, content, layout


def clear_layout(layout: QLayout) -> None:
    """Safely detach and delete child widgets/sub-layouts to prevent memory buildup."""
    while layout.count():
        item = layout.takeAt(0)
        if item is None:
            continue
        widget = item.widget()
        if widget is not None:
            widget.hide()
            widget.deleteLater()
        else:
            child_layout = item.layout()
            if child_layout is not None:
                clear_layout(child_layout)


def make_badge_label(text: str, *, fg: str, bg: str, border: str | None = None) -> QLabel:
    lbl = QLabel(text)
    b = border or bg
    lbl.setStyleSheet(
        f"color: {fg}; background-color: {bg}; border: 1px solid {b}; "
        f"border-radius: 6px; padding: 2px 8px; font-size: 11px; font-weight: 600;"
    )
    return lbl
