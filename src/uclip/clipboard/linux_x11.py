"""Native X11 clipboard backend using XFixes selection events with xclip/xsel fallback."""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
import shutil
import subprocess
import threading
import time

from uclip.clipboard.base import (
    AdapterCapabilities,
    ClipboardAdapter,
    ClipboardBundleReadResult,
    ClipboardChangeCallback,
    ClipboardFormatKind,
    ClipboardReadResult,
    ClipboardReadStatus,
    ClipboardRepresentation,
    ClipboardWriteResult,
    compute_bundle_sha256,
)
from uclip.clipboard.image_codec import ImageCodecError, inspect_png
from uclip.clipboard.rich_text import sanitize_html_fragment

_SENSITIVE_X11_TARGETS = frozenset({
    "x-kde-passwordmanagerhint",
    "application/x-kde-passwordmanagerhint",
    "org.nspasteboard.concealedtype",
    "org.nspasteboard.transienttype",
})


class _XFixesSelectionNotifyEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("subtype", ctypes.c_int),
        ("owner", ctypes.c_ulong),
        ("selection", ctypes.c_ulong),
        ("timestamp", ctypes.c_ulong),
        ("selection_timestamp", ctypes.c_ulong),
    ]


class _XEvent(ctypes.Union):
    _fields_ = [
        ("type", ctypes.c_int),
        ("xfixes_selection", _XFixesSelectionNotifyEvent),
        ("pad", ctypes.c_long * 24),
    ]


class X11ClipboardBackend(ClipboardAdapter):
    """X11 clipboard backend preferring XFixes selection notifications over polling."""

    def __init__(
        self,
        *,
        poll_interval_s: float = 0.5,
        respect_os_privacy_formats: bool = True,
    ) -> None:
        self._poll_interval_s = poll_interval_s
        self._respect_privacy = respect_os_privacy_formats
        self._tool_name, self._read_cmd, self._write_cmd, self._targets_cmd = self._detect_x11_tools()
        self._xfixes_available = self._probe_xfixes()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._on_change: ClipboardChangeCallback | None = None
        self._seq = 0
        self._last_digest: str | None = None
        self._own_write_digest: str | None = None
        self._own_write_until: float = 0.0
        self._lock = threading.Lock()

    @staticmethod
    def _detect_x11_tools() -> tuple[str, list[str] | None, list[str] | None, list[str] | None]:
        if not os.environ.get("DISPLAY"):
            return "unavailable", None, None, None
        if shutil.which("xclip"):
            return (
                "xclip",
                ["xclip", "-selection", "clipboard", "-o"],
                ["xclip", "-selection", "clipboard", "-i"],
                ["xclip", "-selection", "clipboard", "-t", "TARGETS", "-o"],
            )
        if shutil.which("xsel"):
            return (
                "xsel",
                ["xsel", "--clipboard", "--output"],
                ["xsel", "--clipboard", "--input"],
                None,
            )
        return "unavailable", None, None, None

    @staticmethod
    def _probe_xfixes() -> bool:
        if not os.environ.get("DISPLAY"):
            return False
        x11_path = ctypes.util.find_library("X11")
        xfixes_path = ctypes.util.find_library("Xfixes")
        return bool(x11_path and xfixes_path)

    def capabilities(self) -> AdapterCapabilities:
        detection = "xfixes_event" if self._xfixes_available else "polling"
        supported = (
            (
                ClipboardFormatKind.PLAIN_TEXT.value,
                ClipboardFormatKind.HTML.value,
                ClipboardFormatKind.IMAGE_PNG.value,
            )
            if self._tool_name == "xclip"
            else (ClipboardFormatKind.PLAIN_TEXT.value,)
        )
        return AdapterCapabilities(
            backend_name=f"linux_x11_{self._tool_name}",
            platform_family="linux",
            change_detection=detection,
            supports_privacy_markers=self._targets_cmd is not None,
            verified_in_current_env=False,
            supported_formats=supported,
            notes=(
                "X11 CLIPBOARD backend (Level 4 automatic background sync). "
                + ("Using XFixes selection events." if self._xfixes_available else "Using CLI polling fallback.")
            ),
        )

    def start(self, on_change: ClipboardChangeCallback) -> None:
        self._on_change = on_change
        self._stop_event.clear()
        target = self._xfixes_loop if self._xfixes_available else self._poll_loop
        self._thread = threading.Thread(target=target, name="uclip-linux-x11", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def _xfixes_loop(self) -> None:
        try:
            libx11 = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
            libxfixes = ctypes.CDLL(ctypes.util.find_library("Xfixes") or "libXfixes.so.3")
            libx11.XOpenDisplay.restype = ctypes.c_void_p
            libx11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
            libx11.XDefaultRootWindow.restype = ctypes.c_ulong
            libx11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            libx11.XInternAtom.restype = ctypes.c_ulong
            libx11.XFlush.argtypes = [ctypes.c_void_p]
            libx11.XFlush.restype = ctypes.c_int
            libxfixes.XFixesQueryExtension.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
            libxfixes.XFixesSelectSelectionInput.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
            libx11.XPending.argtypes = [ctypes.c_void_p]
            libx11.XPending.restype = ctypes.c_int
            libx11.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.POINTER(_XEvent)]
            libx11.XCloseDisplay.argtypes = [ctypes.c_void_p]

            display = libx11.XOpenDisplay(None)
            if not display:
                self._poll_loop()
                return
            try:
                event_base = ctypes.c_int(0)
                error_base = ctypes.c_int(0)
                if not libxfixes.XFixesQueryExtension(display, ctypes.byref(event_base), ctypes.byref(error_base)):
                    self._poll_loop()
                    return
                root = libx11.XDefaultRootWindow(display)
                clipboard_atom = libx11.XInternAtom(display, b"CLIPBOARD", 0)
                # XFixesSetSelectionOwnerNotifyMask = 1 << 0
                libxfixes.XFixesSelectSelectionInput(display, root, clipboard_atom, 1)
                libx11.XFlush(display)
                ev = _XEvent()
                while not self._stop_event.is_set():
                    if libx11.XPending(display) > 0:
                        libx11.XNextEvent(display, ctypes.byref(ev))
                        if ev.type == event_base.value:
                            self._emit_if_changed()
                    else:
                        self._stop_event.wait(0.1)
            finally:
                libx11.XCloseDisplay(display)
        except Exception:
            self._poll_loop()

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self._poll_interval_s):
            self._emit_if_changed()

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

    def _enumerate_targets(self) -> tuple[bool, bool, frozenset[str], str]:
        if self._targets_cmd is None:
            return True, False, frozenset(), ""
        try:
            proc = subprocess.run(self._targets_cmd, capture_output=True, timeout=1.5, check=False)
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0:
                low = stderr.lower()
                if "empty" in low or "target targets not available" in low or "nothing" in low:
                    return True, True, frozenset(), stderr
                return False, False, frozenset(), stderr or f"xclip TARGETS exited {proc.returncode}"
            targets = frozenset(
                line.strip().lower()
                for line in proc.stdout.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            )
            return True, len(targets) == 0, targets, ""
        except Exception as exc:
            return False, False, frozenset(), str(exc)

    def read_text(self) -> ClipboardReadResult:
        if self._read_cmd is None:
            return ClipboardReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail="No X11 clipboard tool detected (xclip/xsel)",
            )
        pre_targets: frozenset[str] | None = None
        if self._respect_privacy and self._targets_cmd is not None:
            ok, is_empty, targets, detail = self._enumerate_targets()
            if not ok:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.ERROR,
                    sequence_number=self.get_sequence_number(),
                    detail=f"Fail-closed: X11 TARGETS enumeration failed ({detail})",
                )
            if is_empty:
                return ClipboardReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=detail)
            if not targets.isdisjoint(_SENSITIVE_X11_TARGETS):
                return ClipboardReadResult(
                    status=ClipboardReadStatus.ERROR,
                    sequence_number=self.get_sequence_number(),
                    detail="Skipped sensitive X11 clipboard target (password manager hint)",
                )
            pre_targets = targets
        try:
            proc = subprocess.run(self._read_cmd, capture_output=True, timeout=2.0, check=False)
            if proc.returncode != 0:
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                if "empty" in stderr.lower() or "target string not available" in stderr.lower():
                    return ClipboardReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=stderr)
                return ClipboardReadResult(ClipboardReadStatus.UNSUPPORTED_FORMAT, self.get_sequence_number(), detail=stderr)
            text = proc.stdout.decode("utf-8", errors="replace")
            if self._respect_privacy and pre_targets is not None:
                ok_post, _empty_post, post_targets, detail_post = self._enumerate_targets()
                if not ok_post or not post_targets.isdisjoint(_SENSITIVE_X11_TARGETS) or post_targets != pre_targets:
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.ERROR,
                        sequence_number=self.get_sequence_number(),
                        detail=f"Fail-closed: X11 clipboard TARGETS changed or failed re-check ({detail_post})",
                    )
            return ClipboardReadResult(ClipboardReadStatus.OK, self.get_sequence_number(), text=text)
        except Exception as exc:
            return ClipboardReadResult(ClipboardReadStatus.ERROR, self.get_sequence_number(), detail=str(exc))

    def write_text(self, text: str) -> ClipboardWriteResult:
        if self._write_cmd is None:
            return ClipboardWriteResult(False, self.get_sequence_number(), "No X11 clipboard write tool available")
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

    def _read_x11_target(self, target_mime: str) -> bytes | None:
        if self._tool_name != "xclip":
            return None
        try:
            proc = subprocess.run(
                ["xclip", "-selection", "clipboard", "-o", "-t", target_mime],
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            return proc.stdout if proc.returncode == 0 and proc.stdout else None
        except Exception:
            return None

    def read_bundle(self) -> ClipboardBundleReadResult:
        if self._read_cmd is None:
            return ClipboardBundleReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail="No X11 clipboard tool detected (xclip/xsel)",
            )
        if self._respect_privacy and self._targets_cmd is not None:
            ok, is_empty, targets, detail = self._enumerate_targets()
            if not ok:
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.ERROR,
                    sequence_number=self.get_sequence_number(),
                    detail=f"Fail-closed: X11 TARGETS enumeration failed ({detail})",
                )
            if is_empty:
                return ClipboardBundleReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=detail)
            if not targets.isdisjoint(_SENSITIVE_X11_TARGETS):
                return ClipboardBundleReadResult(
                    status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                    sequence_number=self.get_sequence_number(),
                    detail="Skipped sensitive X11 clipboard item",
                )
        else:
            targets = frozenset()

        reps: list[ClipboardRepresentation] = []
        if "image/png" in targets:
            png_bytes = self._read_x11_target("image/png")
            if png_bytes:
                try:
                    info = inspect_png(png_bytes)
                    reps.append(
                        ClipboardRepresentation(
                            format_id=ClipboardFormatKind.IMAGE_PNG.value,
                            data=png_bytes,
                            width=info.width,
                            height=info.height,
                            has_alpha=info.has_alpha,
                        )
                    )
                except ImageCodecError:
                    pass
        if "text/html" in targets:
            html_bytes = self._read_x11_target("text/html")
            if html_bytes:
                cleaned = sanitize_html_fragment(html_bytes.decode("utf-8", errors="replace")).encode("utf-8")
                reps.append(ClipboardRepresentation(format_id=ClipboardFormatKind.HTML.value, data=cleaned))

        text_res = self.read_text()
        if text_res.ok and text_res.text is not None:
            reps.append(
                ClipboardRepresentation(
                    format_id=ClipboardFormatKind.PLAIN_TEXT.value,
                    data=text_res.text.encode("utf-8"),
                )
            )
        elif not reps:
            return ClipboardBundleReadResult(
                status=text_res.status,
                sequence_number=text_res.sequence_number,
                detail=text_res.detail,
            )
        return ClipboardBundleReadResult(
            status=ClipboardReadStatus.OK,
            sequence_number=self.get_sequence_number(),
            representations=tuple(reps),
            available_format_names=tuple(sorted(targets)),
        )

    def write_bundle(self, representations: tuple[ClipboardRepresentation, ...]) -> ClipboardWriteResult:
        if not representations:
            return ClipboardWriteResult(False, self.get_sequence_number(), "No representations provided")
        by_fmt = {r.format_id: r for r in representations}
        wrote_any = False
        if ClipboardFormatKind.IMAGE_PNG.value in by_fmt and self._tool_name == "xclip":
            png_rep = by_fmt[ClipboardFormatKind.IMAGE_PNG.value]
            inspect_png(png_rep.data)
            proc = subprocess.run(
                ["xclip", "-selection", "clipboard", "-i", "-t", "image/png"],
                input=png_rep.data,
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            wrote_any = proc.returncode == 0
        elif ClipboardFormatKind.HTML.value in by_fmt and self._tool_name == "xclip":
            cleaned = sanitize_html_fragment(by_fmt[ClipboardFormatKind.HTML.value].data.decode("utf-8", errors="replace"))
            proc = subprocess.run(
                ["xclip", "-selection", "clipboard", "-i", "-t", "text/html"],
                input=cleaned.encode("utf-8"),
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            wrote_any = proc.returncode == 0
        elif ClipboardFormatKind.PLAIN_TEXT.value in by_fmt:
            res = self.write_text(by_fmt[ClipboardFormatKind.PLAIN_TEXT.value].data.decode("utf-8", errors="replace"))
            return res

        if not wrote_any:
            return ClipboardWriteResult(False, self.get_sequence_number(), "Failed to write X11 bundle")
        digest = compute_bundle_sha256(representations)
        with self._lock:
            self._last_digest = digest
            self._own_write_digest = digest
            self._own_write_until = time.monotonic() + 2.5
            self._seq += 1
            seq = self._seq
        return ClipboardWriteResult(True, seq)
