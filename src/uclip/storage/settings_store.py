"""Persistent non-secret user preferences store (`settings.json`).

Stores UI theme and sync preference toggles (never keys, pairing secrets,
trusted peer secrets, or clipboard contents).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


SETTINGS_KEYS: tuple[str, ...] = (
    "sync_enabled",
    "send_enabled",
    "receive_enabled",
    "auto_apply_remote",
    "respect_os_privacy_formats",
    "sensitive_pattern_filter",
    "redact_clipboard_in_logs",
    "pause_on_screen_lock",
    "hide_to_tray_on_close",
    "start_on_boot",
    "notifications_enabled",
    "file_sync_enabled",
    "auto_accept_files",
    "max_file_transfer_bytes",
    "theme",
)


class SettingsStore:
    """Loads and atomically saves non-secret preferences inside `data_dir`."""

    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "settings.json"

    def load(self) -> dict[str, Any]:
        # Clean up any interrupted crash-leftover staging file without harming saved settings.
        tmp = self.path.with_suffix(".json.tmp")
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict[str, Any] = {}
        for key in SETTINGS_KEYS:
            if key not in raw:
                continue
            val = raw[key]
            if key == "theme":
                if val in ("light", "dark", "system"):
                    out[key] = val
            elif key == "max_file_transfer_bytes":
                if isinstance(val, int) and not isinstance(val, bool) and val >= 1_048_576:
                    out[key] = val
            elif isinstance(val, bool):
                out[key] = val
        return out

    def save(self, values: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existing = self.load()
        for key in SETTINGS_KEYS:
            if key in values:
                existing[key] = values[key]
        existing["version"] = 1
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(existing, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)
