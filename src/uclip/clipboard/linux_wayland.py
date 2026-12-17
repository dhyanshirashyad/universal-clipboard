"""Native Wayland clipboard backend supporting ext-data-control-v1 / wlr-data-control."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import threading
import time

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardChangeCallback,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardWriteResult,
)

_SENSITIVE_WAYLAND_TYPES = frozenset({"x-kde-passwordmanagerhint"})


class WaylandClipboardBackend(ClipboardAdapter):
    """Wayland backend using event-driven `wl-paste --watch` where the compositor supports data-control."""

    def __init__(
        self,
        *,
        respect_os_privacy_formats: bool = True,
    ) -> None:
        self._respect_privacy = respect_os_privacy_formats
        self._compositor = self._detect_compositor()
        self._has_wl_clipboard = bool(shutil.which("wl-paste") and shutil.which("wl-copy"))
        self._supports_data_control, self._probe_detail = self._probe_data_control()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._watch_proc: subprocess.Popen[bytes] | None = None
        self._on_change: ClipboardChangeCallback | None = None
        self._seq = 0
        self._last_digest: str | None = None
        self._own_write_digest: str | None = None
        self._own_write_until: float = 0.0
        self._lock = threading.Lock()

    @staticmethod
    def _detect_compositor() -> str:
        if os.environ.get("SWAYSOCK"):
            return "sway"
        if os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
            return "hyprland"
        desktop = os.environ.get("XDG_CURRENT_DESKTOP", "").lower()
        if "kde" in desktop or "plasma" in desktop:
            return "kde_plasma"
        if "gnome" in desktop:
            return "gnome_mutter"
        return desktop or "unknown"

    def _probe_data_control(self) -> tuple[bool, str]:
        if not os.environ.get("WAYLAND_DISPLAY"):
            return False, "WAYLAND_DISPLAY is not set"
        if not self._has_wl_clipboard:
            return False, "wl-paste/wl-copy not found in PATH"
        try:
            proc = subprocess.run(
                ["wl-paste", "--list-types"],
                capture_output=True,
                timeout=1.5,
                check=False,
            )
            stderr = proc.stderr.decode("utf-8", errors="replace").strip().lower()
            if "doesn't support the data-control protocol" in stderr or "not supported" in stderr:
                return False, "Compositor does not expose ext-data-control-v1 or wlr-data-control"
            return True, "Data-control protocol available"
        except Exception as exc:
            return False, str(exc)

    @property
    def supports_background_sync(self) -> bool:
        return self._supports_data_control

    def capabilities(self) -> AdapterCapabilities:
        if self._supports_data_control:
            return AdapterCapabilities(
                backend_name=f"linux_wayland_{self._compositor}",
                platform_family="linux",
                change_detection="wayland_data_control_watch",
                supports_privacy_markers=True,
                verified_in_current_env=False,
                notes=f"Wayland {self._compositor} with data-control (Level 4 automatic background sync).",
            )
        return AdapterCapabilities(
            backend_name=f"linux_wayland_{self._compositor}_restricted",
            platform_family="linux",
            change_detection="restricted",
            supports_privacy_markers=False,
            verified_in_current_env=False,
            notes=(
                f"Wayland {self._compositor} lacks ext-data-control-v1/wlr-data-control ({self._probe_detail}). "
                "Background clipboard capture is unavailable (Level 1 focused window only)."
            ),
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        self._on_change = on_change
        if not self._supports_data_control:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._watch_loop, name="uclip-linux-wayland", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        proc = self._watch_proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self._watch_proc = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def _watch_loop(self) -> None:
        # `wl-paste --watch` blocks on the Wayland socket and runs `printf '\n'` on each selection change.
        while not self._stop_event.is_set():
            try:
                proc = subprocess.Popen(
                    ["wl-paste", "--watch", "printf", "changed\\n"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                self._watch_proc = proc
                assert proc.stdout is not None
                for _line in proc.stdout:
                    if self._stop_event.is_set():
                        break
                    self._emit_if_changed()
                proc.wait(timeout=1.0)
            except Exception:
                pass
            if not self._stop_event.is_set():
                self._stop_event.wait(0.5)

    def _emit_if_changed(self) -> None:
        res = self.read_text()
        if res.ok and res.text is not None:
            digest = hashlib.sha256(res.text.encode("utf-8")).hexdigest()
            changed = False
            with self._lock:
                if self._own_write_digest == digest and time.monotonic() < self._own_write_until:
                    self._last_digest = digest
                    return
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

    def _is_sensitive_types(self) -> bool:
        if not self._respect_privacy or not self._has_wl_clipboard:
            return False
        try:
            proc = subprocess.run(["wl-paste", "--list-types"], capture_output=True, timeout=1.0, check=False)
            if proc.returncode != 0:
                return False
            types = {line.strip().lower() for line in proc.stdout.decode("utf-8", errors="replace").splitlines()}
            return not types.isdisjoint(_SENSITIVE_WAYLAND_TYPES)
        except Exception:
            return False

    def read_text(self) -> ClipboardReadResult:
        if not self._supports_data_control:
            return ClipboardReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail=self._probe_detail,
            )
        if self._is_sensitive_types():
            return ClipboardReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail="Skipped sensitive Wayland clipboard item (password manager hint)",
            )
        try:
            proc = subprocess.run(
                ["wl-paste", "--no-newline"],
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode != 0:
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                if "nothing is copied" in stderr.lower() or "empty" in stderr.lower():
                    return ClipboardReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=stderr)
                return ClipboardReadResult(ClipboardReadStatus.UNSUPPORTED_FORMAT, self.get_sequence_number(), detail=stderr)
            text = proc.stdout.decode("utf-8", errors="replace")
            return ClipboardReadResult(ClipboardReadStatus.OK, self.get_sequence_number(), text=text)
        except Exception as exc:
            return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail=str(exc))

    def write_text(self, text: str) -> ClipboardWriteResult:
        if not self._supports_data_control:
            return ClipboardWriteResult(False, self.get_sequence_number(), self._probe_detail)
        try:
            proc = subprocess.run(
                ["wl-copy"],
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
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            with self._lock:
                self._last_digest = digest
                self._own_write_digest = digest
                self._own_write_until = time.monotonic() + 2.5
                self._seq += 1
                seq = self._seq
            return ClipboardWriteResult(True, seq)
        except Exception as exc:
            return ClipboardWriteResult(False, self.get_sequence_number(), str(exc))
