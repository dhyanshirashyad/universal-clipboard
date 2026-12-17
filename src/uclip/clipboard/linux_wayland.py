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

_SENSITIVE_WAYLAND_TYPES = frozenset({
    "x-kde-passwordmanagerhint",
    "application/x-kde-passwordmanagerhint",
    "org.nspasteboard.concealedtype",
    "org.nspasteboard.transienttype",
})
_DATA_CONTROL_GLOBALS = ("ext_data_control_manager_v1", "zwlr_data_control_manager_v1")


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

        # Prefer checking advertised Wayland registry globals when wayland-info is available.
        info_tool = shutil.which("wayland-info") or shutil.which("weston-info")
        if info_tool:
            try:
                info_proc = subprocess.run([info_tool], capture_output=True, timeout=2.0, check=False)
                if info_proc.returncode == 0:
                    output = info_proc.stdout.decode("utf-8", errors="replace")
                    if any(proto in output for proto in _DATA_CONTROL_GLOBALS):
                        return True, "Advertised Wayland data-control protocol verified"
                    return False, "Compositor registry does not advertise ext-data-control-v1 or zwlr_data_control_manager_v1"
            except Exception as exc:
                return False, f"Wayland protocol inspection failed: {exc}"

        if self._compositor == "gnome_mutter":
            return False, "GNOME Mutter does not advertise ext-data-control-v1 or wlr-data-control"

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
            if proc.returncode != 0 and "nothing is copied" not in stderr and "empty" not in stderr:
                return False, f"wl-paste --list-types probe failed ({stderr or proc.returncode})"
            if self._compositor in ("kde_plasma", "sway", "hyprland"):
                return True, f"Data-control protocol available ({self._compositor})"
            return False, f"Unverified Wayland compositor ({self._compositor}) without wayland-info global confirmation"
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
                supported_formats=(
                    ClipboardFormatKind.PLAIN_TEXT.value,
                    ClipboardFormatKind.HTML.value,
                    ClipboardFormatKind.IMAGE_PNG.value,
                ),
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

    def _enumerate_types(self) -> tuple[bool, bool, frozenset[str], str]:
        if not self._has_wl_clipboard:
            return False, False, frozenset(), "wl-paste/wl-copy unavailable"
        try:
            proc = subprocess.run(["wl-paste", "--list-types"], capture_output=True, timeout=1.5, check=False)
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            if proc.returncode != 0:
                low = stderr.lower()
                if "nothing is copied" in low or "empty" in low:
                    return True, True, frozenset(), stderr
                return False, False, frozenset(), stderr or f"wl-paste --list-types exited {proc.returncode}"
            types = frozenset(
                line.strip().lower()
                for line in proc.stdout.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            )
            return True, len(types) == 0, types, ""
        except Exception as exc:
            return False, False, frozenset(), str(exc)

    def read_text(self) -> ClipboardReadResult:
        if not self._supports_data_control:
            return ClipboardReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail=self._probe_detail,
            )
        pre_types: frozenset[str] | None = None
        if self._respect_privacy:
            ok, is_empty, types, detail = self._enumerate_types()
            if not ok:
                return ClipboardReadResult(
                    status=ClipboardReadStatus.ERROR,
                    sequence_number=self.get_sequence_number(),
                    detail=f"Fail-closed: Wayland type enumeration failed ({detail})",
                )
            if is_empty:
                return ClipboardReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=detail)
            if not types.isdisjoint(_SENSITIVE_WAYLAND_TYPES):
                return ClipboardReadResult(
                    status=ClipboardReadStatus.ERROR,
                    sequence_number=self.get_sequence_number(),
                    detail="Skipped sensitive Wayland clipboard item (password manager hint)",
                )
            pre_types = types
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
            if self._respect_privacy and pre_types is not None:
                ok_post, _empty_post, post_types, detail_post = self._enumerate_types()
                if not ok_post or not post_types.isdisjoint(_SENSITIVE_WAYLAND_TYPES) or post_types != pre_types:
                    return ClipboardReadResult(
                        status=ClipboardReadStatus.ERROR,
                        sequence_number=self.get_sequence_number(),
                        detail=f"Fail-closed: Wayland clipboard types changed or failed re-check ({detail_post})",
                    )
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

    def _read_wayland_type(self, mime: str) -> bytes | None:
        try:
            proc = subprocess.run(
                ["wl-paste", "--no-newline", "-t", mime],
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            return proc.stdout if proc.returncode == 0 and proc.stdout else None
        except Exception:
            return None

    def read_bundle(self) -> ClipboardBundleReadResult:
        if not self._supports_data_control:
            return ClipboardBundleReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail=self._probe_detail,
            )
        ok, is_empty, types, detail = self._enumerate_types()
        if not ok:
            return ClipboardBundleReadResult(
                status=ClipboardReadStatus.ERROR,
                sequence_number=self.get_sequence_number(),
                detail=f"Fail-closed: Wayland type enumeration failed ({detail})",
            )
        if is_empty:
            return ClipboardBundleReadResult(ClipboardReadStatus.EMPTY, self.get_sequence_number(), detail=detail)
        if self._respect_privacy and not types.isdisjoint(_SENSITIVE_WAYLAND_TYPES):
            return ClipboardBundleReadResult(
                status=ClipboardReadStatus.SENSITIVE_EXCLUDED,
                sequence_number=self.get_sequence_number(),
                detail="Skipped sensitive Wayland clipboard item",
            )

        reps: list[ClipboardRepresentation] = []
        if "image/png" in types:
            png_bytes = self._read_wayland_type("image/png")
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
        if "text/html" in types:
            html_bytes = self._read_wayland_type("text/html")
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
            available_format_names=tuple(sorted(types)),
        )

    def write_bundle(self, representations: tuple[ClipboardRepresentation, ...]) -> ClipboardWriteResult:
        if not self._supports_data_control:
            return ClipboardWriteResult(False, self.get_sequence_number(), self._probe_detail)
        if not representations:
            return ClipboardWriteResult(False, self.get_sequence_number(), "No representations provided")
        by_fmt = {r.format_id: r for r in representations}
        wrote_any = False
        if ClipboardFormatKind.IMAGE_PNG.value in by_fmt:
            png_rep = by_fmt[ClipboardFormatKind.IMAGE_PNG.value]
            inspect_png(png_rep.data)
            proc = subprocess.run(
                ["wl-copy", "-t", "image/png"],
                input=png_rep.data,
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            wrote_any = proc.returncode == 0
        elif ClipboardFormatKind.HTML.value in by_fmt:
            cleaned = sanitize_html_fragment(by_fmt[ClipboardFormatKind.HTML.value].data.decode("utf-8", errors="replace"))
            proc = subprocess.run(
                ["wl-copy", "-t", "text/html"],
                input=cleaned.encode("utf-8"),
                capture_output=True,
                timeout=2.0,
                check=False,
            )
            wrote_any = proc.returncode == 0
        elif ClipboardFormatKind.PLAIN_TEXT.value in by_fmt:
            return self.write_text(by_fmt[ClipboardFormatKind.PLAIN_TEXT.value].data.decode("utf-8", errors="replace"))

        if not wrote_any:
            return ClipboardWriteResult(False, self.get_sequence_number(), "Failed to write Wayland bundle")
        digest = compute_bundle_sha256(representations)
        with self._lock:
            self._last_digest = digest
            self._own_write_digest = digest
            self._own_write_until = time.monotonic() + 2.5
            self._seq += 1
            seq = self._seq
        return ClipboardWriteResult(True, seq)
