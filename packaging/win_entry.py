"""PyInstaller GUI entrypoint for Universal Clipboard on Windows."""

from __future__ import annotations

import ctypes
import multiprocessing
import sys


def _enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.WinDLL("shcore").SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.WinDLL("user32").SetProcessDPIAware()
        except Exception:
            pass


def main() -> int:
    multiprocessing.freeze_support()
    _enable_dpi_awareness()
    from uclip.app.cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
