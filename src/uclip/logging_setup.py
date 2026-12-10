"""Privacy-aware structured logging and pipeline trace buffering.

By default, clipboard plaintext is NEVER written to logs or trace buffers
(consistent with OWASP Logging Cheat Sheet guidance and Section 7 security rules).
Instead, diagnostic messages record byte length, character count, and a short
SHA-256 prefix so operators can correlate events without exposing secrets.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import logging
import threading
from typing import Callable


def summarize_text_redacted(text: str, *, redact: bool = True) -> str:
    """Return a log-safe summary of clipboard text.

    When redact=True (the default), only length and SHA-256 prefix are returned.
    When redact=False (explicit debugging opt-in only), includes a bounded preview
    with control characters escaped.
    """
    raw = text.encode("utf-8", errors="replace")
    digest_prefix = hashlib.sha256(raw).hexdigest()[:12]
    if redact:
        return f"<redacted chars={len(text)} bytes={len(raw)} sha256={digest_prefix}>"
    preview = repr(text[:48])
    suffix = "..." if len(text) > 48 else ""
    return f"<debug-preview chars={len(text)} bytes={len(raw)} sha256={digest_prefix} text={preview}{suffix}>"


def summarize_event_redacted(
    *,
    format_ids: tuple[str, ...],
    total_bytes: int,
    sha256_hex: str,
    summary_label: str = "",
    redact: bool = True,
) -> str:
    """Summarize multi-format clipboard payload for logs without ever writing payload contents."""
    fmts = ",".join(format_ids) if format_ids else "none"
    label = f" label={summary_label!r}" if summary_label else ""
    mode = "redacted" if redact else "meta-only"
    return f"<{mode} formats=[{fmts}]{label} bytes={total_bytes} sha256={sha256_hex[:12]}>"


@dataclass(frozen=True, slots=True)
class TraceEntry:
    """Single human-readable trace event shown in the UI/CLI diagnostics panel."""

    timestamp_iso: str
    level: str
    stage: str
    message: str


class TraceRingBuffer(logging.Handler):
    """Thread-safe in-memory ring buffer for UI/CLI trace inspection."""

    def __init__(self, capacity: int = 300) -> None:
        super().__init__()
        self._entries: deque[TraceEntry] = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self._listeners: list[Callable[[TraceEntry], None]] = []

    def add_listener(self, callback: Callable[[TraceEntry], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    def emit(self, record: logging.LogRecord) -> None:
        stage = getattr(record, "stage", record.name.split(".")[-1])
        entry = TraceEntry(
            timestamp_iso=datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3] + "Z",
            level=record.levelname,
            stage=str(stage),
            message=record.getMessage(),
        )
        listeners: list[Callable[[TraceEntry], None]]
        with self._lock:
            self._entries.append(entry)
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(entry)
            except Exception:
                # Diagnostic listeners must never break application logging.
                pass

    def snapshot(self) -> list[TraceEntry]:
        with self._lock:
            return list(self._entries)


def configure_logging(
    logger_name: str = "uclip",
    level: int = logging.INFO,
    log_file: str | None = None,
) -> tuple[logging.Logger, TraceRingBuffer]:
    """Configure an isolated logger and attach a TraceRingBuffer."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(level)
    logger.propagate = False

    # Clear existing handlers if reconfigured in tests or multi-instance setups.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)

    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file is not None:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    trace_buffer = TraceRingBuffer()
    logger.addHandler(trace_buffer)
    return logger, trace_buffer
