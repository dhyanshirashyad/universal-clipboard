"""Capture verified V0.7 interface screenshots (History Light/Dark, Quick History, Settings)."""

from __future__ import annotations

from pathlib import Path
import shutil
import sys
import tempfile

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.clipboard import ClipboardFormatKind, ClipboardRepresentation, VirtualClipboardAdapter
from uclip.clipboard.image_codec import _encode_png_from_scanlines
from uclip.clipboard.rich_text import build_cf_html
from uclip.config import AppConfig


def _gradient_rgba_png(w: int = 240, h: int = 140) -> bytes:
    rgba = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            rgba[i] = int(30 + (x / w) * 180)
            rgba[i + 1] = int(90 + (y / h) * 120)
            rgba[i + 2] = 225
            rgba[i + 3] = 255
    return _encode_png_from_scanlines(w, h, 6, w * 4, bytes(rgba))


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="uclip_v07_shots_"))

    try:
        cb = VirtualClipboardAdapter("DesktopStudio")
        cfg = AppConfig(
            device_name="DesktopStudio",
            data_dir=tmp_dir,
            clipboard_backend="virtual",
            enable_mdns=False,
            history_enabled=True,
            history_sync_enabled=False,
        )
        ctrl = ApplicationController(cfg, clipboard_adapter=cb, load_persisted_settings=False)
        ctrl.start_in_background_thread()

        col = ctrl.create_history_collection("Engineering Specs")
        snip = ctrl.create_history_snippet(
            "Release Checklist",
            "Verify TLS fingerprint, SHA-256 checksums, and empty-key audit before tagging release.",
            tags=("release", "security"),
            collection_id=col.collection_id,
            pinned=True,
        )

        # Populate representative mixed content entries cleanly
        ctrl.history_manager.record_bundle_async(
            representations=(
                ClipboardRepresentation(
                    ClipboardFormatKind.HTML.value,
                    build_cf_html("<h3>Architecture Notes</h3><p>Encrypted <b>ChaCha20-Poly1305</b> vault with blinded HMAC search.</p>"),
                ),
                ClipboardRepresentation(
                    ClipboardFormatKind.PLAIN_TEXT.value,
                    b"Architecture Notes: Encrypted ChaCha20-Poly1305 vault with blinded HMAC search.",
                ),
            ),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="DesktopStudio",
            source_app="Code.exe",
        )
        ctrl.history_manager.record_bundle_async(
            representations=(
                ClipboardRepresentation(
                    ClipboardFormatKind.PLAIN_TEXT.value,
                    b"https://github.com/dhyanshirashyad/universal-clipboard",
                ),
            ),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="DesktopStudio",
            source_app="msedge.exe",
        )
        ctrl.history_manager.record_bundle_async(
            representations=(
                ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, _gradient_rgba_png(240, 140)),
            ),
            origin_device_id=ctrl.identity.device_id,
            origin_device_name="DesktopStudio",
            source_app="SnippingTool.exe",
        )
        ctrl.history_manager.flush()

        # Tag one link entry cleanly
        entries = ctrl.search_history()
        for e in entries:
            if e.content_type.value == "link":
                ctrl.update_history_metadata(e.item_id, is_favorite=True, tags=("repo", "links"))

        gui = UniversalClipboardGUI(ctrl, initial_theme="light", enable_tray=False)
        win = gui.window
        win.resize(1120, 740)
        win.show()
        win.navigate_to("history", animate=False)
        win.refresh()
        gui.app.processEvents()

        # 1. History Light (image selected so thumbnail preview renders visibly)
        for row_idx in range(win.history_view.list_model.rowCount()):
            vm = win.history_view.list_model.item_at(row_idx)
            if vm and vm.has_thumbnail:
                win.history_view.list_view.setCurrentIndex(win.history_view.list_model.index(row_idx, 0))
                break
        gui.app.processEvents()
        win.grab().save(str(out_dir / "14_v070_history_light.png"))

        # 2. History Dark (snippet selected)
        win.set_theme("dark")
        for row_idx in range(win.history_view.list_model.rowCount()):
            vm = win.history_view.list_model.item_at(row_idx)
            if vm and vm.item_id == snip.item_id:
                win.history_view.list_view.setCurrentIndex(win.history_view.list_model.index(row_idx, 0))
                break
        gui.app.processEvents()
        win.grab().save(str(out_dir / "15_v070_history_dark.png"))

        # 3. Quick Clipboard History Floating Dialog (Dark)
        qd = win.open_quick_history(prev_hwnd=0)
        gui.app.processEvents()
        qd.grab().save(str(out_dir / "16_v070_quick_history_dark.png"))
        qd.hide()

        # 4. Settings View showing V0.7 History & Retention card (Light)
        win.set_theme("light")
        win.navigate_to("settings", animate=False)
        gui.app.processEvents()
        sb = win.settings_view._scroll.verticalScrollBar()
        sb.setValue(int(sb.maximum() * 0.72))
        gui.app.processEvents()
        win.grab().save(str(out_dir / "17_v070_settings_history_light.png"))

        gui.exit_application()
        ctrl.stop_background_thread()
        print("Saved V0.7 screenshots cleanly to", out_dir)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
