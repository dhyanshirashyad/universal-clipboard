"""Desktop GUI entry wrapper preserving public API while running the V0.5 PySide6 frontend."""

from __future__ import annotations

import os
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from uclip.app.controller import ApplicationController
from uclip.app.single_instance import SingleInstanceGuard
from uclip.ui.main_window import UniversalClipboardWindow


def _ensure_qt_application() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    if hasattr(QApplication, "setHighDpiScaleFactorRoundingPolicy"):
        QApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
    # Windows-friendly crisp font rendering without altering OS accessibility
    if "QT_FONT_DPI" not in os.environ and sys.platform == "win32":
        pass
    app = QApplication(["universal-clipboard"])
    app.setApplicationName("Universal Clipboard")
    app.setOrganizationName("UniversalClipboard")
    app.setQuitOnLastWindowClosed(False)
    return app


class UniversalClipboardGUI:
    """Thin public facade owning QApplication + UniversalClipboardWindow for CLI and tests."""

    def __init__(
        self,
        controller: ApplicationController,
        *,
        initial_theme: str = "system",
        single_instance_guard: SingleInstanceGuard | None = None,
        start_hidden: bool = False,
        enable_tray: bool = True,
    ) -> None:
        self.app = _ensure_qt_application()
        self.app.setQuitOnLastWindowClosed(False)
        self.window = UniversalClipboardWindow(
            controller,
            initial_theme=initial_theme,
            single_instance_guard=single_instance_guard,
            start_hidden=start_hidden,
            enable_tray=enable_tray,
        )
        if not start_hidden:
            self.window.show()

    @property
    def controller(self) -> ApplicationController:
        return self.window.controller

    @property
    def _tray(self):
        return self.window._tray  # noqa: SLF001

    @property
    def _single_instance_guard(self):
        return self.window._single_instance_guard  # noqa: SLF001

    def refresh(self) -> None:
        self.window.refresh()
        self.app.processEvents()

    def set_theme(self, theme_name: str) -> None:
        self.window.set_theme(theme_name)
        self.app.processEvents()

    def toggle_theme(self) -> None:
        self.window.toggle_theme()
        self.app.processEvents()

    def navigate_to(self, section: str) -> None:
        self.window.navigate_to(section, animate=False)
        self.app.processEvents()

    def hide_to_tray(self) -> None:
        self.window.hide_to_tray()
        self.app.processEvents()

    def show_from_tray(self) -> None:
        self.window.show_from_tray()
        self.app.processEvents()

    def _on_window_close_requested(self) -> None:
        self.window.close()
        self.app.processEvents()

    def open_add_device(self):
        return self.window.open_add_device()

    def open_network_help(self):
        return self.window.open_network_help()

    def open_settings(self) -> None:
        self.window.open_settings()
        self.app.processEvents()

    def open_developer_mode(self):
        return self.window.open_developer_mode()

    def exit_application(self) -> None:
        self.window.exit_application()
        self.app.processEvents()

    def run(self) -> None:
        self.controller.start_in_background_thread()
        self.window._init_tray()  # noqa: SLF001
        self.window._register_native_hwnd()  # noqa: SLF001
        self.refresh()
        if self.window._start_hidden and self.window._tray is not None:  # noqa: SLF001
            self.window.hide()
        self.app.exec()

    def mainloop(self) -> None:
        self.run()
