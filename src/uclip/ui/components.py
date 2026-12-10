"""Reusable, accessible Design System UI primitives for Universal Clipboard."""

from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QVariantAnimation,
    Property,
    Signal,
)
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QAbstractButton,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from uclip.ui.icons import render_svg_icon, render_svg_pixmap
from uclip.ui.tokens import ColorTokens, DesignSystem


class SurfaceCard(QFrame):
    """Elevated rounded surface card using centralized border & padding tokens."""

    def __init__(self, *, elevated: bool = True, padding: tuple[int, int, int, int] = (16, 14, 16, 14), parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("SurfaceCard" if elevated else "SubCard")
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.body_layout = QVBoxLayout(self)
        self.body_layout.setContentsMargins(*padding)
        self.body_layout.setSpacing(10)


class SectionHeader(QWidget):
    """Consistent section heading with optional right-aligned action strip."""

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)
        self.lbl_title = QLabel(title)
        self.lbl_title.setProperty("role", "heading")
        text_col.addWidget(self.lbl_title)
        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setProperty("role", "muted")
        self.lbl_sub.setWordWrap(True)
        if not subtitle:
            self.lbl_sub.hide()
        text_col.addWidget(self.lbl_sub)

        row.addLayout(text_col, 1)
        self.actions_layout = QHBoxLayout()
        self.actions_layout.setContentsMargins(0, 0, 0, 0)
        self.actions_layout.setSpacing(8)
        row.addLayout(self.actions_layout)


class StatusPill(QFrame):
    """High-contrast icon + text status chip (never communicates state by color alone)."""

    def __init__(self, text: str = "", *, icon_name: str = "info", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StatusPill")
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(9, 4, 10, 4)
        lay.setSpacing(5)

        self._lbl_icon = QLabel()
        self._lbl_icon.setFixedSize(13, 13)
        self._lbl_icon.setStyleSheet("border: none; background: transparent;")
        lay.addWidget(self._lbl_icon)

        self._lbl_text = QLabel(text)
        self._lbl_text.setStyleSheet("font-size: 11px; font-weight: 600; border: none; background: transparent;")
        lay.addWidget(self._lbl_text)
        self._icon_name = icon_name

    def update_pill(self, text: str, *, fg: str, bg: str, border: str | None = None, icon_name: str | None = None) -> None:
        if icon_name is not None:
            self._icon_name = icon_name
        self._lbl_text.setText(text)
        self._lbl_text.setStyleSheet(f"color: {fg}; font-size: 11px; font-weight: 600; border: none; background: transparent;")
        self._lbl_icon.setPixmap(render_svg_pixmap(self._icon_name, color=fg, size=13))
        b_col = border or bg
        self.setStyleSheet(
            f"StatusPill#StatusPill {{ background-color: {bg}; border: 1px solid {b_col}; border-radius: 11px; }}"
        )
        self.setAccessibleName(text)


class ActionButton(QPushButton):
    """Tokenized button with consistent variants (`primary`, `secondary`, `ghost`, `danger`)."""

    def __init__(
        self,
        text: str,
        *,
        variant: str = "secondary",
        icon_name: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(text.replace("&", "&&"), parent)
        self.setProperty("variant", variant)
        self._icon_name = icon_name
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setMinimumHeight(32)
        if text:
            self.setAccessibleName(text)

    def setText(self, text: str) -> None:  # noqa: N802
        super().setText(text.replace("&", "&&"))
        if text:
            self.setAccessibleName(text)

    def text(self) -> str:
        return super().text().replace("&&", "&")

    def refresh_icon(self, colors: ColorTokens) -> None:
        if not self._icon_name:
            return
        variant = self.property("variant")
        if variant == "primary":
            col = colors.accent_fg
        elif variant == "danger":
            col = colors.danger
        elif variant == "ghost":
            col = colors.text_secondary
        else:
            col = colors.text_primary
        self.setIcon(render_svg_icon(self._icon_name, color=col, size=15))
        self.setIconSize(QSize(15, 15))


class ToggleSwitch(QAbstractButton):
    """Smooth animated pill switch honoring reduced-motion settings & full keyboard navigation."""

    def __init__(self, checked: bool = False, *, colors: ColorTokens | None = None, reduced_motion: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self.setFixedSize(44, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._colors = colors
        self._reduced_motion = reduced_motion
        self._thumb_pos = 1.0 if checked else 0.0
        self._anim = QVariantAnimation(self)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_val)
        self.toggled.connect(self._animate_to)

    def set_theme(self, colors: ColorTokens, *, reduced_motion: bool) -> None:
        self._colors = colors
        self._reduced_motion = reduced_motion
        self.update()

    def _on_anim_val(self, val: object) -> None:
        self._thumb_pos = float(val)  # type: ignore[arg-type]
        self.update()

    def _animate_to(self, checked: bool) -> None:
        target = 1.0 if checked else 0.0
        if self._reduced_motion:
            self._anim.stop()
            self._thumb_pos = target
            self.update()
            return
        self._anim.stop()
        self._anim.setDuration(135)
        self._anim.setStartValue(self._thumb_pos)
        self._anim.setEndValue(target)
        self._anim.start()

    def hitButton(self, pos) -> bool:
        return self.rect().contains(pos)

    def paintEvent(self, _event) -> None:
        from uclip.ui.tokens import LIGHT_COLORS

        c = self._colors or LIGHT_COLORS
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w, h = self.width(), self.height()
        track_rect = QRectF(2, 2, w - 4, h - 4)
        radius = track_rect.height() / 2.0

        if not self.isEnabled():
            bg = QColor(c.border)
        elif self.isChecked():
            bg = QColor(c.accent_hover if self.underMouse() else c.accent)
        else:
            bg = QColor(c.hover_bg if self.underMouse() else c.border_strong)

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(bg)
        p.drawRoundedRect(track_rect, radius, radius)

        if self.hasFocus():
            pen = QPen(QColor(c.focus_ring), 2.0)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), (h - 2) / 2.0, (h - 2) / 2.0)

        knob_d = h - 10
        x_min = 5.0
        x_max = w - 5.0 - knob_d
        knob_x = x_min + (x_max - x_min) * self._thumb_pos
        knob_rect = QRectF(knob_x, 5.0, knob_d, knob_d)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(knob_rect)
        p.end()


class SidebarNavButton(QAbstractButton):
    """Left-rail navigation item with active pill indicator, SVG icon, label & count badge."""

    def __init__(self, label: str, icon_name: str, *, shortcut_hint: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self._label = label
        self._icon_name = icon_name
        self._badge_count = 0
        self._colors: ColorTokens | None = None
        self.setFixedHeight(38)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(label)
        if shortcut_hint:
            self.setToolTip(f"{label} ({shortcut_hint})")

    def set_badge(self, count: int) -> None:
        if count != self._badge_count:
            self._badge_count = max(0, int(count))
            self.update()

    def set_theme(self, colors: ColorTokens) -> None:
        self._colors = colors
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(196, 38)

    def paintEvent(self, _event) -> None:
        from uclip.ui.tokens import LIGHT_COLORS

        c = self._colors or LIGHT_COLORS
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(0, 0, self.width(), self.height())

        if self.isChecked():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(c.card_bg))
            p.drawRoundedRect(rect.adjusted(2, 1, -2, -1), 8, 8)
            # Crisp 3px accent indicator bar on left
            p.setBrush(QColor(c.accent))
            p.drawRoundedRect(QRectF(4, 9, 3, self.height() - 18), 1.5, 1.5)
        elif self.underMouse():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(c.hover_bg))
            p.drawRoundedRect(rect.adjusted(2, 1, -2, -1), 8, 8)

        if self.hasFocus():
            p.setPen(QPen(QColor(c.focus_ring), 1.5))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(rect.adjusted(2, 1, -2, -1), 8, 8)

        fg = c.accent if self.isChecked() else c.text_secondary
        pm = render_svg_pixmap(self._icon_name, color=fg, size=16)
        p.drawPixmap(16, int((self.height() - 16) / 2), pm)

        font = self.font()
        font.setPointSize(10)
        font.setWeight(font.Weight.DemiBold if self.isChecked() else font.Weight.Medium)
        p.setFont(font)
        p.setPen(QColor(c.text_primary if self.isChecked() else c.text_secondary))
        text_rect = QRectF(42, 0, self.width() - (78 if self._badge_count else 50), self.height())
        p.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._label)

        if self._badge_count > 0:
            txt = str(self._badge_count) if self._badge_count < 100 else "99+"
            bw = max(20, 12 + len(txt) * 6)
            brect = QRectF(self.width() - bw - 10, (self.height() - 18) / 2, bw, 18)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(c.accent if self.isChecked() else c.accent_soft_bg))
            p.drawRoundedRect(brect, 9, 9)
            bfont = self.font()
            bfont.setPointSize(8)
            bfont.setWeight(bfont.Weight.Bold)
            p.setFont(bfont)
            p.setPen(QColor(c.accent_fg if self.isChecked() else c.accent_soft_fg))
            p.drawText(brect, Qt.AlignmentFlag.AlignCenter, txt)
        p.end()


class AnimatedProgressBar(QWidget):
    """Smooth anti-aliased progress bar avoiding platform chunk jitter."""

    def __init__(self, *, colors: ColorTokens | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(8)
        self._value = 0.0
        self._target = 0.0
        self._colors = colors
        self._bar_color_role = "accent"

    def set_progress(self, fraction: float, *, role: str = "accent") -> None:
        clamped = min(1.0, max(0.0, float(fraction)))
        self._value = clamped
        self._bar_color_role = role
        self.update()

    def set_theme(self, colors: ColorTokens) -> None:
        self._colors = colors
        self.update()

    def paintEvent(self, _event) -> None:
        from uclip.ui.tokens import LIGHT_COLORS

        c = self._colors or LIGHT_COLORS
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(0, 0, self.width(), self.height())
        r = rect.height() / 2.0

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(c.border))
        p.drawRoundedRect(rect, r, r)

        if self._value > 0.0:
            fill_w = max(rect.height(), rect.width() * self._value)
            fill_rect = QRectF(0, 0, min(rect.width(), fill_w), rect.height())
            col = c.success if self._bar_color_role == "success" else (c.danger if self._bar_color_role == "danger" else c.accent)
            p.setBrush(QColor(col))
            p.drawRoundedRect(fill_rect, r, r)
        p.end()


class EmptyStatePanel(QFrame):
    """Intentional empty-state component with vector emblem, headline, and calm guidance."""

    def __init__(self, icon_name: str, title: str, hint: str, *, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("SubCard")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 28, 24, 28)
        lay.setSpacing(8)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._icon_name = icon_name
        self.lbl_icon = QLabel()
        self.lbl_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.lbl_icon)

        self.lbl_title = QLabel(title)
        self.lbl_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_title.setStyleSheet("font-size: 13px; font-weight: 700;")
        lay.addWidget(self.lbl_title)

        self.lbl_hint = QLabel(hint)
        self.lbl_hint.setProperty("role", "muted")
        self.lbl_hint.setWordWrap(True)
        self.lbl_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_hint.setMaximumWidth(420)
        lay.addWidget(self.lbl_hint)

        self.actions_row = QHBoxLayout()
        self.actions_row.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addLayout(self.actions_row)

    def refresh_theme(self, colors: ColorTokens) -> None:
        self.lbl_icon.setPixmap(render_svg_pixmap(self._icon_name, color=colors.text_muted, size=28))


class ErrorBanner(QFrame):
    """Consistent recoverable error / warning banner with clear icon and optional action."""

    def __init__(self, *, danger: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("DangerBanner" if danger else "AlertBanner")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(10)

        self._danger = danger
        self.lbl_icon = QLabel()
        self.lbl_icon.setFixedSize(16, 16)
        lay.addWidget(self.lbl_icon)

        self.lbl_msg = QLabel("")
        self.lbl_msg.setWordWrap(True)
        lay.addWidget(self.lbl_msg, 1)

        self.actions_layout = QHBoxLayout()
        lay.addLayout(self.actions_layout)

    def set_message(self, text: str, colors: ColorTokens) -> None:
        fg = colors.danger if self._danger else colors.warning
        icon = "shield_alert" if self._danger else "alert"
        self.lbl_icon.setPixmap(render_svg_pixmap(icon, color=fg, size=16))
        self.lbl_msg.setText(text)
        self.lbl_msg.setStyleSheet(f"color: {fg}; font-size: 12px; font-weight: 600;")


class ToastManager(QFrame):
    """Floating non-blocking notification pill anchored inside the main window."""

    def __init__(self, parent: QWidget, ds: DesignSystem) -> None:
        super().__init__(parent)
        self._ds = ds
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.hide()

        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 9, 10, 9)
        lay.setSpacing(8)

        self._lbl_icon = QLabel()
        self._lbl_icon.setFixedSize(15, 15)
        lay.addWidget(self._lbl_icon)

        self._lbl_text = QLabel()
        self._lbl_text.setWordWrap(True)
        self._lbl_text.setMaximumWidth(320)
        lay.addWidget(self._lbl_text, 1)

        btn_x = QPushButton("×")
        btn_x.setFixedSize(20, 20)
        btn_x.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_x.setFlat(True)
        btn_x.setAccessibleName("Dismiss notification")
        btn_x.clicked.connect(self.hide)
        lay.addWidget(btn_x)
        self._btn_x = btn_x

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def show_toast(self, message: str, *, level: str = "info") -> None:
        c = self._ds.colors
        icon = "check" if level == "success" else ("shield_alert" if level == "error" else "info")
        icon_col = c.success if level == "success" else (c.danger if level == "error" else c.accent)
        self.setStyleSheet(
            f"QFrame {{ background-color: {c.toast_bg}; border: 1px solid {c.border_strong}; border-radius: 10px; }}"
        )
        self._lbl_icon.setPixmap(render_svg_pixmap(icon, color=icon_col, size=15))
        self._lbl_text.setText(message)
        self._lbl_text.setStyleSheet(f"color: {c.toast_fg}; font-size: 12px; font-weight: 600; background: transparent;")
        self._btn_x.setStyleSheet(f"color: {c.toast_fg}; border: none; background: transparent; font-weight: 700;")
        self.adjustSize()
        self.reposition()
        self.show()
        self.raise_()
        self._timer.start(self._ds.motion.toast_ms)

    def reposition(self) -> None:
        pw = self.parentWidget()
        if pw is None:
            return
        self.adjustSize()
        x = max(16, pw.width() - self.width() - 20)
        y = max(16, pw.height() - self.height() - 18)
        self.move(x, y)
