"""Configuration schema and defaults for the Universal Clipboard v0.1 prototype."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import socket


@dataclass(slots=True)
class AppConfig:
    """Runtime configuration for one Universal Clipboard application instance.

    Keeping all runtime limits, timeouts, and security switches in one explicit
    dataclass makes experiments and reproducible testing straightforward.
    """

    device_name: str = ""
    data_dir: Path = Path(".uclip-data/default")
    listen_host: str = "0.0.0.0"
    listen_port: int = 0
    clipboard_backend: str = "auto"  # auto | windows | linux | macos | virtual
    enable_mdns: bool = True

    # Protocol and payload bounds (prevents memory exhaustion / oversized sync)
    max_text_bytes: int = 1_048_576  # 1 MiB UTF-8 plain text cap for v0.1
    max_frame_bytes: int = 2_097_152  # 2 MiB outer TLS frame limit

    # Ephemeral lifetime & clock bounds
    default_ttl_seconds: int = 120
    clock_skew_allowance_seconds: int = 60

    # Sync & conflict behavior
    sync_enabled: bool = True
    send_enabled: bool = True
    receive_enabled: bool = True
    auto_apply_remote: bool = True
    local_copy_guard_seconds: float = 3.0
    duplicate_debounce_seconds: float = 1.5
    dedup_cache_size: int = 1000
    inbox_max_items: int = 25

    # Privacy & safety defaults
    respect_os_privacy_formats: bool = True
    sensitive_pattern_filter: bool = True
    redact_clipboard_in_logs: bool = True

    # Transport & reliability
    connect_timeout_seconds: float = 5.0
    heartbeat_interval_seconds: float = 10.0
    heartbeat_timeout_seconds: float = 25.0
    reconnect_initial_delay_seconds: float = 1.0
    reconnect_max_delay_seconds: float = 15.0
    pairing_ttl_seconds: int = 120
    pairing_max_attempts: int = 3

    def __post_init__(self) -> None:
        if not self.device_name:
            self.device_name = socket.gethostname() or "uclip-device"
        self.data_dir = Path(self.data_dir)
        if self.max_text_bytes <= 0 or self.max_text_bytes > self.max_frame_bytes:
            raise ValueError("max_text_bytes must be positive and <= max_frame_bytes")
        if self.default_ttl_seconds < 5:
            raise ValueError("default_ttl_seconds must be at least 5 seconds")
        if self.pairing_max_attempts < 1:
            raise ValueError("pairing_max_attempts must be at least 1")
