"""Linux clipboard adapter selecting native Wayland or X11 backend."""

from __future__ import annotations

import os

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardBundleReadResult,
    ClipboardChangeCallback,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardRepresentation,
    ClipboardWriteResult,
)
from uclip.clipboard.linux_wayland import WaylandClipboardBackend
from uclip.clipboard.linux_x11 import X11ClipboardBackend


class LinuxClipboardAdapter(ClipboardAdapter):
    """Selects Wayland (`ext-data-control-v1`/`wlr-data-control`) or X11 (`XFixes`/`xclip`/`xsel`)."""

    def __init__(
        self,
        poll_interval_s: float = 0.5,
        *,
        respect_os_privacy_formats: bool = True,
    ) -> None:
        self._backend: ClipboardAdapter | None
        if os.environ.get("WAYLAND_DISPLAY"):
            self._backend = WaylandClipboardBackend(
                respect_os_privacy_formats=respect_os_privacy_formats,
            )
        elif os.environ.get("DISPLAY"):
            self._backend = X11ClipboardBackend(
                poll_interval_s=poll_interval_s,
                respect_os_privacy_formats=respect_os_privacy_formats,
            )
        else:
            self._backend = None

    @property
    def active_backend(self) -> ClipboardAdapter | None:
        return self._backend

    def capabilities(self) -> AdapterCapabilities:
        if self._backend is not None:
            return self._backend.capabilities()
        return AdapterCapabilities(
            backend_name="linux_unavailable",
            platform_family="linux",
            change_detection="none",
            supports_privacy_markers=False,
            verified_in_current_env=False,
            notes="Neither WAYLAND_DISPLAY nor DISPLAY is set in the current environment.",
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        if self._backend is not None:
            self._backend.start(on_change)

    def stop(self) -> None:
        if self._backend is not None:
            self._backend.stop()

    def get_sequence_number(self) -> int:
        if self._backend is not None:
            return self._backend.get_sequence_number()
        return 0

    def read_text(self) -> ClipboardReadResult:
        if self._backend is not None:
            return self._backend.read_text()
        return ClipboardReadResult(
            status=ClipboardReadStatus.ERROR,
            sequence_number=0,
            detail="No Linux graphical session (WAYLAND_DISPLAY/DISPLAY) detected.",
        )

    def write_text(self, text: str) -> ClipboardWriteResult:
        if self._backend is not None:
            return self._backend.write_text(text)
        return ClipboardWriteResult(
            success=False,
            sequence_number=0,
            detail="No Linux graphical session (WAYLAND_DISPLAY/DISPLAY) detected.",
        )

    def read_bundle(self) -> ClipboardBundleReadResult:
        if self._backend is not None:
            return self._backend.read_bundle()
        return ClipboardBundleReadResult(
            status=ClipboardReadStatus.ERROR,
            sequence_number=0,
            detail="No Linux graphical session (WAYLAND_DISPLAY/DISPLAY) detected.",
        )

    def write_bundle(self, representations: tuple[ClipboardRepresentation, ...]) -> ClipboardWriteResult:
        if self._backend is not None:
            return self._backend.write_bundle(representations)
        return ClipboardWriteResult(
            success=False,
            sequence_number=0,
            detail="No Linux graphical session (WAYLAND_DISPLAY/DISPLAY) detected.",
        )
