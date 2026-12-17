"""Clipboard adapter factory and exports."""

from __future__ import annotations

import sys

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardBundleReadResult,
    ClipboardChangeCallback,
    ClipboardFileSelection,
    ClipboardFormatKind,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardRepresentation,
    ClipboardWriteResult,
    compute_bundle_sha256,
)
from uclip.clipboard.linux_adapter import LinuxClipboardAdapter
from uclip.clipboard.macos_adapter import MacOSClipboardAdapter
from uclip.clipboard.virtual import VirtualClipboardAdapter


def create_clipboard_adapter(
    backend: str = "auto",
    *,
    respect_os_privacy_formats: bool = True,
    virtual_label: str = "virtual",
) -> ClipboardAdapter:
    """Instantiate the requested platform or virtual clipboard adapter."""
    mode = backend.lower().strip()
    if mode == "auto":
        if sys.platform == "win32":
            mode = "windows"
        elif sys.platform == "darwin":
            mode = "macos"
        else:
            mode = "linux"

    if mode == "windows":
        from uclip.clipboard.windows_win32 import WindowsClipboardAdapter

        return WindowsClipboardAdapter(respect_os_privacy_formats=respect_os_privacy_formats)
    if mode == "macos":
        return MacOSClipboardAdapter()
    if mode == "linux":
        return LinuxClipboardAdapter(respect_os_privacy_formats=respect_os_privacy_formats)
    if mode == "virtual":
        return VirtualClipboardAdapter(label=virtual_label)
    raise ValueError(f"Unsupported clipboard backend: {backend!r}")


__all__ = [
    "AdapterCapabilities",
    "ClipboardAdapter",
    "ClipboardReadResult",
    "ClipboardReadStatus",
    "ClipboardWriteResult",
    "LinuxClipboardAdapter",
    "MacOSClipboardAdapter",
    "VirtualClipboardAdapter",
    "create_clipboard_adapter",
]
