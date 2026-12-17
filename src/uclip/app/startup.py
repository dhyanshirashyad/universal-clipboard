"""User-scoped Windows sign-in autostart management via HKCU Run (non-admin)."""

from __future__ import annotations

import os
from pathlib import Path
import sys

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


DEFAULT_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEFAULT_VALUE_NAME = "UniversalClipboard"


class StartupError(RuntimeError):
    """Raised when querying or modifying the per-user startup entry fails."""


def resolve_startup_python_executable(exe_path: Path | None = None) -> Path:
    """Prefer windowless `pythonw.exe` in dev environments when available."""
    base = exe_path or Path(sys.executable)
    if base.name.lower() == "python.exe":
        sibling = base.with_name("pythonw.exe")
        if sibling.exists():
            return sibling
    return base


def build_startup_command(
    *,
    is_frozen: bool | None = None,
    executable: Path | None = None,
    data_dir: Path | None = None,
) -> str:
    """Build the clean `--background` command registered under per-user Windows Run."""
    frozen = getattr(sys, "frozen", False) if is_frozen is None else is_frozen
    if frozen:
        exe = (executable or Path(sys.executable)).resolve()
        cmd = f'"{exe}" gui --background'
    else:
        py_exe = resolve_startup_python_executable(executable).resolve()
        cmd = f'"{py_exe}" -m uclip gui --background'
    if data_dir is not None:
        cmd += f' --data-dir "{Path(data_dir).resolve()}"'
    return cmd


class WindowsStartupManager:
    """Manages optional standard-user auto-launch via `HKCU\\...\\Run`."""

    def __init__(
        self,
        *,
        subkey: str = DEFAULT_RUN_SUBKEY,
        value_name: str = DEFAULT_VALUE_NAME,
        custom_data_dir: Path | None = None,
    ) -> None:
        self.subkey = subkey
        self.value_name = value_name
        self.custom_data_dir = custom_data_dir

    def command_line(self) -> str:
        return build_startup_command(data_dir=self.custom_data_dir)

    def get_registered_command(self) -> str | None:
        if sys.platform != "win32" or winreg is None:
            return None
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.subkey, 0, winreg.KEY_READ) as key:
                value, _reg_type = winreg.QueryValueEx(key, self.value_name)
                return str(value)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StartupError(f"Failed to query startup registry entry: {exc}") from exc

    def is_enabled(self) -> bool:
        return self.get_registered_command() is not None

    def enable(self) -> str:
        if sys.platform != "win32" or winreg is None:
            raise StartupError("Automatic Windows startup is only supported on win32")
        cmd = self.command_line()
        try:
            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER,
                self.subkey,
                0,
                winreg.KEY_SET_VALUE | winreg.KEY_READ,
            ) as key:
                winreg.SetValueEx(key, self.value_name, 0, winreg.REG_SZ, cmd)
            return cmd
        except OSError as exc:
            raise StartupError(f"Failed to enable Windows startup entry: {exc}") from exc

    def disable(self) -> bool:
        if sys.platform != "win32" or winreg is None:
            return False
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                self.subkey,
                0,
                winreg.KEY_SET_VALUE | winreg.KEY_READ,
            ) as key:
                winreg.DeleteValue(key, self.value_name)
                return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise StartupError(f"Failed to remove Windows startup entry: {exc}") from exc

    def set_enabled(self, enabled: bool) -> bool:
        if enabled:
            self.enable()
            return True
        self.disable()
        return False


class LinuxStartupManager:
    """Manages optional standard-user Linux autostart via XDG Autostart or systemd --user."""

    def __init__(
        self,
        *,
        xdg_config_home: Path | None = None,
        custom_data_dir: Path | None = None,
        headless: bool = True,
    ) -> None:
        config_root = xdg_config_home or Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        self.autostart_file = Path(config_root) / "autostart" / "universal-clipboard.desktop"
        self.systemd_unit_file = Path(config_root) / "systemd" / "user" / "universal-clipboard.service"
        self.custom_data_dir = custom_data_dir
        self.headless = headless

    def exec_command(self) -> str:
        py_exe = Path(sys.executable).resolve()
        subcmd = "daemon --headless" if self.headless else "gui --background"
        cmd = f'"{py_exe}" -m uclip {subcmd}'
        if self.custom_data_dir is not None:
            cmd += f' --data-dir "{Path(self.custom_data_dir).resolve()}"'
        return cmd

    def render_desktop_entry(self) -> str:
        return (
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Universal Clipboard\n"
            "Comment=Encrypted cross-platform clipboard synchronization\n"
            f"Exec={self.exec_command()}\n"
            "Terminal=false\n"
            "X-GNOME-Autostart-enabled=true\n"
        )

    def render_systemd_unit(self) -> str:
        return (
            "[Unit]\n"
            "Description=Universal Clipboard Background Agent\n"
            "After=graphical-session.target network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"ExecStart={self.exec_command()}\n"
            "Restart=on-failure\n"
            "RestartSec=5\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )

    def is_enabled(self) -> bool:
        return self.autostart_file.exists() or self.systemd_unit_file.exists()

    def enable_xdg_autostart(self) -> Path:
        self.autostart_file.parent.mkdir(parents=True, exist_ok=True)
        self.autostart_file.write_text(self.render_desktop_entry(), encoding="utf-8")
        return self.autostart_file

    def enable_systemd_user(self) -> Path:
        self.systemd_unit_file.parent.mkdir(parents=True, exist_ok=True)
        self.systemd_unit_file.write_text(self.render_systemd_unit(), encoding="utf-8")
        return self.systemd_unit_file

    def disable(self) -> bool:
        removed = False
        for path in (self.autostart_file, self.systemd_unit_file):
            if path.exists():
                path.unlink()
                removed = True
        return removed
