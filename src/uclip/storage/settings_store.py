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
    "history_enabled",
    "history_paused",
    "history_sync_enabled",
    "history_encrypt_at_rest",
    "history_max_entries",
    "history_max_storage_bytes",
    "history_retention_days",
    "history_retention_days_images",
    "history_retention_days_files",
    "history_expire_pinned",
    "history_dedupe_mode",
    "history_excluded_apps",
    "history_excluded_types",
    "history_hotkey_enabled",
    "history_hotkey",
    "history_direct_paste",
    "sensitive_content_action",
    "sync_excluded_apps",
    "sync_app_allowlist",
    "file_excluded_apps",
    "file_app_allowlist",
    "strict_attribution_mode",
    "private_mode_duration_minutes",
    "private_copy_record_history",
    "private_copy_hotkey",
    "privacy_log_enabled",
    "privacy_log_retention_days",
    "lock_enabled",
    "lock_method",
    "lock_protects_history",
    "lock_protects_devices_settings",
    "lock_suspends_sync",
)


class SettingsRecoveryError(RuntimeError):
    """Saved preferences could not be verified. Sharing must not start."""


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
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            if not self.recovery_path.exists():
                return {}
            raise self._recovery_error() from exc
        except (OSError, ValueError) as exc:
            raise self._recovery_error() from exc
        if not isinstance(raw, dict) or raw.get("version", 2) not in (1, 2):
            raise self._recovery_error()
        if not any(key in raw for key in SETTINGS_KEYS) and self.recovery_path.exists():
            raise self._recovery_error()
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
            elif key == "history_max_entries":
                if isinstance(val, int) and not isinstance(val, bool) and 10 <= val <= 100_000:
                    out[key] = val
            elif key == "history_max_storage_bytes":
                if isinstance(val, int) and not isinstance(val, bool) and val >= 1_048_576:
                    out[key] = val
            elif key in ("history_retention_days", "history_retention_days_images", "history_retention_days_files"):
                if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                    out[key] = val
            elif key == "history_dedupe_mode":
                if val in ("promote", "skip", "allow"):
                    out[key] = val
            elif key == "sensitive_content_action":
                if val in ("block", "require_approval", "warn_only"):
                    out[key] = val
            elif key == "lock_method":
                if val in ("windows_hello_or_passcode", "passcode"):
                    out[key] = val
            elif key in ("private_mode_duration_minutes", "privacy_log_retention_days"):
                if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 3650:
                    out[key] = val
            elif key in (
                "history_excluded_apps", "history_excluded_types", "sync_excluded_apps", "sync_app_allowlist",
                "file_excluded_apps", "file_app_allowlist",
            ):
                if isinstance(val, list) and all(isinstance(x, str) for x in val):
                    out[key] = tuple(x.strip() for x in val if isinstance(x, str) and x.strip())[:128]
            elif key in ("history_hotkey", "private_copy_hotkey"):
                if isinstance(val, str) and len(val.strip()) <= 40:
                    out[key] = val.strip()
            elif isinstance(val, bool):
                out[key] = val
            if key != "theme" and key not in out:
                raise self._recovery_error()
        return out

    @property
    def recovery_path(self) -> Path:
        return self.path.with_suffix(".last-good.json")

    def _recovery_error(self) -> SettingsRecoveryError:
        return SettingsRecoveryError(
            f"Sharing was stopped because saved settings could not be read. "
            f"Restore {self.path} from a verified copy and restart. "
            f"Review {self.recovery_path} before using it, as it may be older."
        )

    def save(self, values: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existing = self.load()
        for key in SETTINGS_KEYS:
            if key in values:
                val = values[key]
                existing[key] = list(val) if isinstance(val, tuple) else val
        existing["version"] = 2
        tmp = self.path.with_suffix(".json.tmp")
        serialized = json.dumps(existing, indent=2, sort_keys=True)
        tmp.write_text(serialized, encoding="utf-8")
        os.replace(tmp, self.path)
        backup_tmp = self.recovery_path.with_suffix(".json.tmp")
        backup_tmp.write_text(serialized, encoding="utf-8")
        os.replace(backup_tmp, self.recovery_path)
