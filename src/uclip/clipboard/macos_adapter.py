"""Secondary desktop adapter prototype for macOS (AppKit NSPasteboard / pbcopy fallback).

IMPORTANT STATUS NOTE:
This module was designed from Research Part III (macOS) [M1, M2, M5] and KDE
Connect's 500ms changeCount polling pattern [P2]. It has NOT been executed or
verified on macOS hardware in this Windows-only v0.1 development environment.
"""

from __future__ import annotations

import hashlib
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


class MacOSClipboardAdapter(ClipboardAdapter):
    """Best-effort macOS adapter using PyObjC AppKit if installed, else pbpaste/pbcopy (untested)."""

    def __init__(self, poll_interval_s: float = 0.5) -> None:
        self._poll_interval_s = poll_interval_s
        self._appkit = self._try_import_appkit()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._on_change: ClipboardChangeCallback | None = None
        self._last_change_count: int | None = None
        self._last_digest: str | None = None
        self._seq = 0
        self._lock = threading.Lock()

    @staticmethod
    def _try_import_appkit():
        try:
            import AppKit  # type: ignore[import-not-found]
            return AppKit
        except Exception:
            return None

    def capabilities(self) -> AdapterCapabilities:
        mode = "appkit_nspasteboard" if self._appkit is not None else "pbcopy_pbpaste"
        return AdapterCapabilities(
            backend_name=f"macos_{mode}",
            platform_family="macos",
            change_detection="polling",
            supports_privacy_markers=False,
            verified_in_current_env=False,
            notes=(
                "Prototype skeleton (NOT verified on physical macOS in v0.1). "
                "Requires macOS privacy behavior validation on target release."
            ),
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        self._on_change = on_change
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._poll_loop,
            name="uclip-macos-poll",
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
            if self._appkit is not None:
                pb = self._appkit.NSPasteboard.generalPasteboard()
                count = int(pb.changeCount())
                changed = False
                with self._lock:
                    if count != self._last_change_count:
                        self._last_change_count = count
                        self._seq = count
                        changed = True
                if changed and self._on_change is not None:
                    self._on_change(count)
            else:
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
        if self._appkit is not None:
            return int(self._appkit.NSPasteboard.generalPasteboard().changeCount())
        with self._lock:
            return self._seq

    def read_text(self) -> ClipboardReadResult:
        if self._appkit is not None:
            try:
                pb = self._appkit.NSPasteboard.generalPasteboard()
                count = int(pb.changeCount())
                text = pb.stringForType_(self._appkit.NSPasteboardTypeString)
                if text is None:
                    return ClipboardReadResult(ClipboardReadStatus.EMPTY, count, detail="No NSPasteboardTypeString")
                return ClipboardReadResult(ClipboardReadStatus.OK, count, text=str(text))
            except Exception as exc:
                return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail=str(exc))

        if not shutil.which("pbpaste"):
            return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail="pbpaste not found")
        try:
            proc = subprocess.run(["pbpaste"], capture_output=True, timeout=2.0, check=False)
            if proc.returncode != 0:
                return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail="pbpaste failed")
            text = proc.stdout.decode("utf-8", errors="replace")
            return ClipboardReadResult(ClipboardReadStatus.OK, self.get_sequence_number(), text=text)
        except Exception as exc:
            return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail=str(exc))

    def write_text(self, text: str) -> ClipboardWriteResult:
        if self._appkit is not None:
            try:
                pb = self._appkit.NSPasteboard.generalPasteboard()
                pb.clearContents()
                ok = bool(pb.setString_forType_(text, self._appkit.NSPasteboardTypeString))
                count = int(pb.changeCount())
                return ClipboardWriteResult(ok, count)
            except Exception as exc:
                return ClipboardWriteResult(False, self.get_sequence_number(), detail=str(exc))

        if not shutil.which("pbcopy"):
            return ClipboardWriteResult(False, self.get_sequence_number(), detail="pbcopy not found")
        try:
            proc = subprocess.run(["pbcopy"], input=text.encode("utf-8"), capture_output=True, timeout=2.0, check=False)
            if proc.returncode != 0:
                return ClipboardWriteResult(False, self.get_sequence_number(), detail="pbcopy failed")
            with self._lock:
                self._last_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                self._seq += 1
                seq = self._seq
            return ClipboardWriteResult(True, seq)
        except Exception as exc:
            return ClipboardWriteResult(False, self.get_sequence_number(), detail=str(exc))
