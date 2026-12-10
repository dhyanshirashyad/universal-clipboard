"""Isolated in-memory clipboard adapter for single-PC multi-instance demos and testing.

Also supports deterministic fault injection (simulated clipboard lock contention
and OS-level sensitive-exclusion markers) so unit/integration tests can verify
all Three Gates without touching the user's real OS clipboard.
"""

from __future__ import annotations

import threading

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
)
from uclip.clipboard.win_files import DROPEFFECT_COPY, compute_file_selection_sha256


class VirtualClipboardAdapter(ClipboardAdapter):
    """Thread-safe isolated clipboard simulating an independent device clipboard."""

    def __init__(self, label: str = "virtual") -> None:
        self._label = label
        self._lock = threading.Lock()
        self._seq = 0
        self._text: str | None = None
        self._representations: tuple[ClipboardRepresentation, ...] = ()
        self._file_paths: tuple[str, ...] = ()
        self._file_effect: int = DROPEFFECT_COPY
        self._sensitive_excluded = False
        self._unsupported_only = False
        self._busy_failures_remaining = 0
        self._on_change: ClipboardChangeCallback | None = None
        self._running = False
        self._source_app: str | None = None

    def set_source_app(self, app_name: str | None) -> None:
        """Set simulated foreground source executable name for exclusion/history testing."""
        with self._lock:
            self._source_app = app_name.strip() if app_name else None

    def get_source_app_name(self, *, verified_only: bool = False) -> str | None:
        with self._lock:
            return self._source_app

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            backend_name=f"virtual({self._label})",
            platform_family="virtual",
            change_detection="in_memory",
            supports_privacy_markers=True,
            verified_in_current_env=True,
            notes="Isolated in-memory multi-format clipboard (Text, HTML, RTF, PNG, CF_HDROP simulation)",
            supported_formats=(
                ClipboardFormatKind.PLAIN_TEXT.value,
                ClipboardFormatKind.HTML.value,
                ClipboardFormatKind.RTF.value,
                ClipboardFormatKind.IMAGE_PNG.value,
                ClipboardFormatKind.FILE_DROP.value,
            ),
            supports_files=True,
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        with self._lock:
            self._on_change = on_change
            self._running = True

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._on_change = None

    def get_sequence_number(self) -> int:
        with self._lock:
            return self._seq

    def inject_busy_once(self, count: int = 1) -> None:
        """Simulate OS clipboard contention (`OpenClipboard` busy) for testing."""
        with self._lock:
            self._busy_failures_remaining = max(0, count)

    def set_non_text_item(self) -> int:
        """Simulate copying an unsupported format (e.g., proprietary OLE blob)."""
        with self._lock:
            self._seq += 1
            self._text = None
            self._representations = ()
            self._file_paths = ()
            self._unsupported_only = True
            self._sensitive_excluded = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return seq

    def set_local_files(
        self,
        paths: tuple[str, ...] | list[str],
        *,
        preferred_drop_effect: int = DROPEFFECT_COPY,
        sensitive_excluded: bool = False,
        source_app: str | None = None,
    ) -> int:
        """Simulate a user pressing Ctrl+C (or Ctrl+X) on files/folders in Explorer."""
        clean = tuple(str(p) for p in paths if str(p))
        with self._lock:
            if source_app is not None:
                self._source_app = source_app
            self._seq += 1
            self._text = None
            self._representations = ()
            self._file_paths = clean
            self._file_effect = preferred_drop_effect
            self._sensitive_excluded = sensitive_excluded
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return seq

    def set_local_text(
        self,
        text: str,
        *,
        sensitive_excluded: bool = False,
        source_app: str | None = None,
    ) -> int:
        """Simulate a user pressing Ctrl+C on plain text inside this isolated peer."""
        rep = ClipboardRepresentation(format_id=ClipboardFormatKind.PLAIN_TEXT.value, data=text.encode("utf-8"))
        with self._lock:
            if source_app is not None:
                self._source_app = source_app
            self._seq += 1
            self._text = text
            self._representations = (rep,)
            self._file_paths = ()
            self._sensitive_excluded = sensitive_excluded
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return seq

    def set_local_bundle(
        self,
        representations: tuple[ClipboardRepresentation, ...],
        *,
        sensitive_excluded: bool = False,
        source_app: str | None = None,
    ) -> int:
        """Simulate copying a rich multi-format or image item inside this isolated peer."""
        plain: str | None = None
        for rep in representations:
            if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                plain = rep.data.decode("utf-8", errors="replace")
                break
        with self._lock:
            if source_app is not None:
                self._source_app = source_app
            self._seq += 1
            self._text = plain
            self._representations = tuple(representations)
            self._file_paths = ()
            self._sensitive_excluded = sensitive_excluded
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return seq

    def read_text(self) -> ClipboardReadResult:
        with self._lock:
            seq = self._seq
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardReadResult(
                    status=ClipboardReadStatus.BUSY_LOCKED,
                    sequence_number=seq,
                    detail="Simulated clipboard contention",
                )
            if self._sensitive_excluded:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                    sequence_number=seq,
                    detail="Simulated OS sensitive marker",
                )
            if self._unsupported_only:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                    sequence_number=seq,
                    detail="Simulated unsupported clipboard format",
                )
            if not self._representations and self._text is None:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.EMPTY,
                    sequence_number=seq,
                    detail="Virtual clipboard is empty",
                )
            if self._text is None:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                    sequence_number=seq,
                    detail="Virtual clipboard contains non-text image format only",
                )
            return ClipboardReadResult(
                status=ClipboardReadStatus.OK,
                sequence_number=seq,
                text=self._text,
            )

    def read_bundle(self) -> ClipboardBundleReadResult:
        with self._lock:
            seq = self._seq
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.BUSY_LOCKED,
                    sequence_number=seq,
                    detail="Simulated clipboard contention",
                )
            if self._sensitive_excluded:
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                    sequence_number=seq,
                    detail="Simulated OS sensitive marker",
                )
            if self._unsupported_only:
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                    sequence_number=seq,
                    available_format_names=("SimulatedProprietaryFormat",),
                    detail="Simulated unsupported clipboard format",
                )
            if self._file_paths and not self._representations:
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.UNSUPPORTED_FORMAT,
                    sequence_number=seq,
                    available_format_names=("CF_HDROP",),
                    detail="Clipboard holds file paths (CF_HDROP)",
                )
            if not self._representations:
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.EMPTY,
                    sequence_number=seq,
                    detail="Virtual clipboard is empty",
                )
            return ClipboardBundleReadResult(
                status=ClipboardReadStatus.OK,
                sequence_number=seq,
                representations=self._representations,
                available_format_names=tuple(r.format_id for r in self._representations),
            )

    def write_text(self, text: str) -> ClipboardWriteResult:
        return self.write_bundle(
            (ClipboardRepresentation(format_id=ClipboardFormatKind.PLAIN_TEXT.value, data=text.encode("utf-8")),)
        )

    def write_bundle(self, representations: tuple[ClipboardRepresentation, ...]) -> ClipboardWriteResult:
        plain: str | None = None
        for rep in representations:
            if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                plain = rep.data.decode("utf-8", errors="replace")
                break
        with self._lock:
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardWriteResult(
                    success=False,
                    sequence_number=self._seq,
                    detail="Simulated busy clipboard during write",
                )
            self._seq += 1
            self._text = plain
            self._representations = tuple(representations)
            self._file_paths = ()
            self._sensitive_excluded = False
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return ClipboardWriteResult(success=True, sequence_number=seq)

    def read_file_selection(self) -> ClipboardFileSelection:
        with self._lock:
            seq = self._seq
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardFileSelection(
                    status=ClipboardReadStatus.BUSY_LOCKED,
                    sequence_number=seq,
                    detail="Simulated clipboard contention",
                )
            if self._sensitive_excluded:
                return ClipboardFileSelection(
                    status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                    sequence_number=seq,
                    detail="Simulated OS sensitive marker",
                )
            if not self._file_paths:
                return ClipboardFileSelection(
                    status=ClipboardReadStatus.EMPTY if not self._representations else ClipboardReadStatus.UNSUPPORTED_FORMAT,
                    sequence_number=seq,
                    detail="No file paths in virtual clipboard",
                )
            return ClipboardFileSelection(
                status=ClipboardReadStatus.OK,
                sequence_number=seq,
                paths=self._file_paths,
                preferred_drop_effect=self._file_effect,
                selection_sha256=compute_file_selection_sha256(self._file_paths),
            )

    def write_file_selection(self, paths: tuple[str, ...]) -> ClipboardWriteResult:
        clean = tuple(str(p) for p in paths if str(p))
        if not clean:
            return ClipboardWriteResult(
                success=False,
                sequence_number=self.get_sequence_number(),
                detail="No file paths supplied",
            )
        with self._lock:
            if self._busy_failures_remaining > 0:
                self._busy_failures_remaining -= 1
                return ClipboardWriteResult(
                    success=False,
                    sequence_number=self._seq,
                    detail="Simulated busy clipboard during file write",
                )
            self._seq += 1
            self._text = None
            self._representations = ()
            self._file_paths = clean
            self._file_effect = DROPEFFECT_COPY
            self._sensitive_excluded = False
            self._unsupported_only = False
            seq = self._seq
            cb = self._on_change if self._running else None
        if cb is not None:
            cb(seq)
        return ClipboardWriteResult(success=True, sequence_number=seq)
