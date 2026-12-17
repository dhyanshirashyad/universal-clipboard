"""Configuration schema and defaults for the Universal Clipboard prototype."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import socket
import sys


DEFAULT_LISTEN_PORT = 47831


def default_data_dir(profile_name: str = "") -> Path:
    """Return an appropriate per-user data directory.

    When running as a frozen Windows executable (PyInstaller) — or whenever a
    standalone Windows user launches without an explicit `--data-dir` — state
    MUST live under `%LOCALAPPDATA%\\UniversalClipboard` rather than next to the
    `.exe` (which could be read-only like `Program Files` or a portable USB key).
    """
    safe_profile = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in profile_name).strip("_")
    if getattr(sys, "frozen", False):
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) / "UniversalClipboard" if local_app_data else (Path.home() / "UniversalClipboardData")
        return base / (safe_profile or "default")
    return Path(".uclip-data") / (safe_profile or "default")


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
    enable_ws_bridge: bool = False
    listen_ws_port: int = 47832
    ws_listen_host: str = "127.0.0.1"
    ws_allowed_origins: tuple[str, ...] = ()
    clipboard_backend: str = "auto"  # auto | windows | linux | macos | virtual
    enable_mdns: bool = True

    # Protocol and payload bounds (prevents memory exhaustion / oversized sync)
    max_text_bytes: int = 2_097_152  # 2 MiB plain-text cap
    max_clipboard_payload_bytes: int = 16_777_216  # 16 MiB total raw representations cap (V0.3 rich text & images)
    max_frame_bytes: int = 2_097_152  # 2 MiB outer TLS frame limit for single authenticated frames
    chunk_size_bytes: int = 262_144  # 256 KiB slice size when chunking large images/rich payloads
    max_pending_reassembly_bytes: int = 33_554_432  # 32 MiB incomplete chunk staging cap per session
    enable_compression: bool = True  # Lossless zlib compression on text/HTML/RTF representations
    # V0.4 Dedicated streaming file & folder transfer limits
    file_sync_enabled: bool = True
    auto_accept_files: bool = True
    max_file_transfer_bytes: int = 536_870_912  # 512 MiB default cap per transfer
    max_auto_accept_file_bytes: int = 536_870_912
    max_files_per_transfer: int = 10_000
    max_staging_storage_bytes: int = 1_073_741_824  # 1 GiB completed staging cap
    file_chunk_bytes: int = 262_144  # 256 KiB streaming file chunk
    file_disk_reserve_bytes: int = 67_108_864  # 64 MiB free headroom required
    max_handshake_frame_bytes: int = 16_384  # 16 KiB strict ceiling before authentication
    max_concurrent_inbound_connections: int = 32
    auth_failure_limit_per_ip: int = 12
    auth_failure_window_seconds: float = 30.0
    auth_block_duration_seconds: float = 30.0

    # Ephemeral lifetime & clock bounds
    default_ttl_seconds: int = 120
    clock_skew_allowance_seconds: int = 120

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
    sensitive_content_action: str = "block"  # block | require_approval | warn_only
    redact_clipboard_in_logs: bool = True
    pause_on_screen_lock: bool = True
    sync_excluded_apps: tuple[str, ...] = (
        "keepassxc.exe",
        "keepass.exe",
        "1password.exe",
        "bitwarden.exe",
        "lastpass.exe",
        "enpass.exe",
        "dashlane.exe",
    )
    sync_app_allowlist: tuple[str, ...] = ()
    file_excluded_apps: tuple[str, ...] = ()
    file_app_allowlist: tuple[str, ...] = ()
    strict_attribution_mode: bool = False
    private_mode_duration_minutes: int = 15
    private_copy_record_history: bool = False
    private_copy_hotkey: str = "Ctrl+Alt+X"
    privacy_log_enabled: bool = True
    privacy_log_retention_days: int = 30
    lock_enabled: bool = False
    lock_method: str = "windows_hello_or_passcode"  # windows_hello_or_passcode | passcode
    lock_protects_history: bool = True
    lock_protects_devices_settings: bool = True
    lock_suspends_sync: bool = False

    # Background & notification behavior (V0.2.3)
    hide_to_tray_on_close: bool = True
    start_on_boot: bool = False
    notifications_enabled: bool = True

    # V0.6 Multi-device scalability & health bounds
    max_paired_peers: int = 32
    max_discovered_peers: int = 128
    max_file_transfer_history: int = 200
    degraded_rtt_ms: float = 250.0
    degraded_queue_threshold: int = 16

    # V0.7 Advanced clipboard history & content management
    history_enabled: bool = True
    history_paused: bool = False
    history_sync_enabled: bool = False  # Off by default; explicit opt-in & incremental only
    history_encrypt_at_rest: bool = True
    history_max_entries: int = 5_000
    history_max_storage_bytes: int = 268_435_456  # 256 MiB encrypted CAS/thumbnail cap
    history_retention_days: int = 30
    history_retention_days_images: int = 14
    history_retention_days_files: int = 14
    history_expire_pinned: bool = False
    history_dedupe_mode: str = "promote"  # promote | skip | allow
    history_max_item_bytes: int = 16_777_216
    history_excluded_apps: tuple[str, ...] = (
        "keepassxc.exe",
        "keepass.exe",
        "1password.exe",
        "bitwarden.exe",
        "lastpass.exe",
        "enpass.exe",
        "dashlane.exe",
    )
    history_excluded_types: tuple[str, ...] = ()
    history_hotkey_enabled: bool = True
    history_hotkey: str = "Ctrl+Alt+V"
    history_direct_paste: bool = False

    # Transport & reliability
    connect_timeout_seconds: float = 5.0
    heartbeat_interval_seconds: float = 5.0
    heartbeat_timeout_seconds: float = 12.0
    max_outbound_queue_age_seconds: float = 3.0
    reconnect_initial_delay_seconds: float = 1.0
    reconnect_max_delay_seconds: float = 20.0
    pairing_ttl_seconds: int = 120
    pairing_max_attempts: int = 3

    # V0.17 Optional remote connectivity (strictly opt-in; local LAN requires none of these)
    remote_enabled: bool = False
    remote_allow_direct: bool = True
    remote_allow_relay: bool = False
    remote_relay_host: str = ""
    remote_relay_port: int = 0
    remote_relay_token: str = ""
    remote_peer_endpoints: dict[str, tuple[str, int]] = field(default_factory=dict)
    remote_max_ttl_seconds: int = 60

    def __post_init__(self) -> None:
        if not self.device_name:
            self.device_name = socket.gethostname() or "uclip-device"
        self.data_dir = Path(self.data_dir)
        if self.max_text_bytes <= 0 or self.max_text_bytes > self.max_clipboard_payload_bytes:
            raise ValueError("max_text_bytes must be positive and <= max_clipboard_payload_bytes")
        if self.chunk_size_bytes < 1024:
            raise ValueError("chunk_size_bytes must be at least 1024 bytes")
        if self.default_ttl_seconds < 5:
            raise ValueError("default_ttl_seconds must be at least 5 seconds")
        if self.pairing_max_attempts < 1:
            raise ValueError("pairing_max_attempts must be at least 1")
        if self.file_chunk_bytes < 4096 or self.file_chunk_bytes > 524_288:
            raise ValueError("file_chunk_bytes must be between 4096 and 524288")
        if self.max_file_transfer_bytes <= 0 or self.max_files_per_transfer <= 0:
            raise ValueError("file transfer limits must be positive")
        if self.max_paired_peers < 1 or self.max_discovered_peers < 1 or self.max_file_transfer_history < 10:
            raise ValueError("multi-device fleet limits must be positive")
        if self.history_max_entries < 10 or self.history_max_storage_bytes < 1_048_576:
            raise ValueError("history limits must be valid positive values")
        if self.history_dedupe_mode not in ("promote", "skip", "allow"):
            raise ValueError("history_dedupe_mode must be promote, skip, or allow")
        if self.sensitive_content_action not in ("block", "require_approval", "warn_only"):
            raise ValueError("sensitive_content_action must be block, require_approval, or warn_only")
        if self.lock_method not in ("windows_hello_or_passcode", "passcode"):
            raise ValueError("lock_method must be windows_hello_or_passcode or passcode")
        if self.remote_relay_port < 0 or self.remote_relay_port > 65535:
            raise ValueError("remote_relay_port must be between 0 and 65535")
        if self.remote_max_ttl_seconds < 5:
            raise ValueError("remote_max_ttl_seconds must be at least 5 seconds")
