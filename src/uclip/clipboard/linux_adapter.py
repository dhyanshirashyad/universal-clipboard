"""Secondary desktop adapter prototype for Linux (X11 and Wayland).

IMPORTANT STATUS NOTE:
This module was designed from Research Part III (Linux X11/Wayland) and has NOT
been executed or verified on a physical Linux system in this Windows-only v0.1
development environment.

Behavior summary from Research Part III [L1, L2, L3, L5, L7]:
- Wayland sessions: attempts `wl-paste` / `wl-copy` (which require the compositor
  to advertise `ext-data-control-v1` or `wlr-data-control-unstable-v1`, e.g., KWin 6.7+,
  Sway, niri; GNOME Mutter without data-control restricts unfocused access).
- X11 sessions: attempts `xclip` or `xsel` on `CLIPBOARD`.
- Uses content-hash polling because CLI tools do not subscribe to XFixes events.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import threading

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardChangeCallback,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardWriteResult,
)


class LinuxClipboardAdapter(ClipboardAdapter):
    """Best-effort prototype adapter for Linux X11 / Wayland sessions (untested on Linux)."""

    def __init__(self, poll_interval_s: float = 0.5) -> None:
        self._poll_interval_s = poll_interval_s
        self._session_kind, self._read_cmd, self._write_cmd = self._detect_tools()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._on_change: ClipboardChangeCallback | None = None
        self._seq = 0
        self._last_digest: str | None = None
        self._lock = threading.Lock()

    @staticmethod
    def _detect_tools() -> tuple[str, list[str] | None, list[str] | None]:
        wayland = bool(os.environ.get("WAYLAND_DISPLAY"))
        x11 = bool(os.environ.get("DISPLAY"))
        if wayland and shutil.which("wl-paste") and shutil.which("wl-copy"):
            return "wayland_wl_clipboard", ["wl-paste", "--no-newline"], ["wl-copy"]
        if x11 and shutil.which("xclip"):
            return "x11_xclip", ["xclip", "-selection", "clipboard", "-o"], ["xclip", "-selection", "clipboard", "-i"]
        if x11 and shutil.which("xsel"):
            return "x11_xsel", ["xsel", "--clipboard", "--output"], ["xsel", "--clipboard", "--input"]
        return "unavailable", None, None

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            backend_name=f"linux_{self._session_kind}",
            platform_family="linux",
            change_detection="polling",
            supports_privacy_markers=False,
            verified_in_current_env=False,
            notes=(
                "Prototype skeleton (NOT verified on physical Linux in v0.1). "
                "Wayland background access depends on compositor data-control support."
            ),
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        self._on_change = on_change
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._poll_loop,
            name="uclip-linux-poll",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self._poll_interval_s):
            res = self.read_text()
            if res.ok and res.text is not None:
                digest = hashlib.sha256(res.text.encode("utf-8")).hexdigest()
                changed = False
                with self._lock:
                    if digest != self._last_digest:
                        self._last_digest = digest
                        self._seq += 1
                        seq = self._seq
                        changed = True
                if changed and self._on_change is not None:
                    self._on_change(seq)

    def get_sequence_number(self) -> int:
        with self._lock:
            return self._seq

    def read_text(self) -> ClipboardReadResult:
        if self._read_cmd is None:
            return ClipboardReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail="No Linux clipboard tool detected (wl-paste/xclip/xsel)",
            )
        try:
            proc = subprocess.run(self._read_cmd, capture_output=True, timeout=2.0, check=False)
            if proc.returncode != 0:
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                if "empty" in stderr.lower() or "nothing" in stderr.lower():
                    return ClipboardReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=stderr)
                return ClipboardReadResult(ClipboardReadStatus.UNSUPPORTED_FORMAT, self.get_sequence_number(), detail=stderr)
            text = proc.stdout.decode("utf-8", errors="replace")
            return ClipboardReadResult(ClipboardReadStatus.OK, self.get_sequence_number(), text=text)
        except Exception as exc:
            return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail=str(exc))

    def write_text(self, text: str) -> ClipboardWriteResult:
        if self._write_cmd is None:
            return ClipboardWriteResult(False, self.get_sequence_number(), "No Linux clipboard write tool available")
        try:
            proc = subprocess.run(
                self._write_cmd,
                input=text.encode("utf-8"),
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode != 0:
                return ClipboardWriteResult(
                    False,
                    self.get_sequence_number(),
                    proc.stderr.decode("utf-8", errors="replace").strip(),
                )
            with self._lock:
                self._last_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                self._seq += 1
                seq = self._seq
            return ClipboardWriteResult(True, seq)
        except Exception as exc:
            return ClipboardWriteResult(False, self.get_sequence_number(), str(exc))
