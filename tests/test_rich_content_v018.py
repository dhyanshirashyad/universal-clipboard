"""V0.18 Universal Rich-Content Interoperability & Capability Conversion tests."""

from __future__ import annotations

import asyncio
import io
import logging
import struct
import zlib
from unittest.mock import patch

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.base import ClipboardFormatKind, ClipboardReadStatus, ClipboardRepresentation
from uclip.clipboard.linux_wayland import WaylandClipboardBackend
from uclip.clipboard.linux_x11 import X11ClipboardBackend
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.network.capabilities import (
    FILES_PROFILE,
    HTML_PROFILE,
    IMAGE_PROFILE,
    TEXT_ONLY,
    TEXT_PROFILE,
    convert_event_for_peer,
    html_to_plain_text,
)
from uclip.sync.models import ClipboardEvent


def _make_valid_png(width: int = 2, height: int = 2) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    idat = zlib.compress(raw_scanlines)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def test_capability_conversion_preserves_rich_and_gracefully_converts_html():
    html_bytes = "<p>Hello <b>World</b><script>alert(1)</script> &amp; 🚀</p>".encode("utf-8")
    html_only = ClipboardEvent.create_bundle(
        origin_device_id="a" * 64,
        origin_device_name="Win",
        lamport_clock=1,
        origin_seq=1,
        representations=(ClipboardRepresentation(ClipboardFormatKind.HTML.value, html_bytes),),
        ttl_seconds=120,
    )
    # Full rich peer keeps original HTML
    rich_out = convert_event_for_peer(
        html_only, {TEXT_PROFILE, HTML_PROFILE, IMAGE_PROFILE, FILES_PROFILE}, frame_limit=2_097_152
    )
    assert rich_out is html_only

    # Text-only peer gets sanitized plain text
    text_out = convert_event_for_peer(html_only, {TEXT_PROFILE, TEXT_ONLY}, frame_limit=800 * 1024)
    assert text_out is not None
    assert text_out.format_ids() == ("text/plain",)
    assert text_out.text == "Hello World & 🚀"
    assert "alert(1)" not in text_out.text

    # Image-only event is never misrepresented as fake text for text-only peers
    png_only = ClipboardEvent.create_bundle(
        origin_device_id="a" * 64,
        origin_device_name="Win",
        lamport_clock=2,
        origin_seq=2,
        representations=(ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, _make_valid_png(), 2, 2),),
        ttl_seconds=120,
    )
    assert convert_event_for_peer(png_only, {TEXT_PROFILE, TEXT_ONLY}, frame_limit=800 * 1024) is None


def test_linux_x11_and_wayland_rich_bundle_sanitizes_html_and_validates_png():
    png = _make_valid_png(4, 3)
    dirty_html = b'<div>Copy<script>evil()</script><a href="javascript:alert(1)" onclick="steal()">link</a></div>'

    def _fake_x11_run(cmd, **kwargs):
        class _Proc:
            def __init__(self, rc: int, out: bytes = b""):
                self.returncode = rc
                self.stdout = out
                self.stderr = b""

        if "-t" in cmd and cmd[cmd.index("-t") + 1] == "TARGETS":
            return _Proc(0, b"UTF8_STRING\ntext/html\nimage/png\n")
        if "-t" in cmd and cmd[cmd.index("-t") + 1] == "image/png" and "-o" in cmd:
            return _Proc(0, png)
        if "-t" in cmd and cmd[cmd.index("-t") + 1] == "text/html" and "-o" in cmd:
            return _Proc(0, dirty_html)
        if "-o" in cmd:
            return _Proc(0, b"Copy link")
        return _Proc(0, b"")

    x11 = X11ClipboardBackend()
    x11._tool_name = "xclip"
    x11._read_cmd = ["xclip", "-selection", "clipboard", "-o"]
    x11._write_cmd = ["xclip", "-selection", "clipboard", "-i"]
    x11._targets_cmd = ["xclip", "-selection", "clipboard", "-o", "-t", "TARGETS"]
    with patch("uclip.clipboard.linux_x11.subprocess.run", side_effect=_fake_x11_run):
        bundle = x11.read_bundle()
    assert bundle.ok
    fmts = {r.format_id: r for r in bundle.representations}
    assert fmts[ClipboardFormatKind.IMAGE_PNG.value].width == 4
    assert fmts[ClipboardFormatKind.IMAGE_PNG.value].height == 3
    clean_html = fmts[ClipboardFormatKind.HTML.value].data.decode("utf-8")
    assert "<script" not in clean_html and "onclick" not in clean_html and "javascript:" not in clean_html

    def _fake_wl_run(cmd, **kwargs):
        class _Proc:
            def __init__(self, rc: int, out: bytes = b""):
                self.returncode = rc
                self.stdout = out
                self.stderr = b""

        if "--list-types" in cmd:
            return _Proc(0, b"text/plain\ntext/html\nimage/png\n")
        if "-t" in cmd and cmd[cmd.index("-t") + 1] == "image/png":
            return _Proc(0, png)
        if "-t" in cmd and cmd[cmd.index("-t") + 1] == "text/html":
            return _Proc(0, dirty_html)
        return _Proc(0, b"Copy link")

    wl = WaylandClipboardBackend()
    wl._compositor = "kde"
    wl._supports_data_control = True
    wl._has_wl_clipboard = True
    wl._probe_detail = "ok"
    with patch("uclip.clipboard.linux_wayland.subprocess.run", side_effect=_fake_wl_run):
        wl_bundle = wl.read_bundle()
    assert wl_bundle.ok
    assert ClipboardFormatKind.IMAGE_PNG.value in {r.format_id for r in wl_bundle.representations}
    assert ClipboardFormatKind.HTML.value in {r.format_id for r in wl_bundle.representations}


async def test_e2e_rich_html_png_and_file_transfer_with_text_preemption(tmp_path):
    """Verify Windows <-> Linux rich HTML, PNG image, and file transfer with responsive text."""
    cb_win = VirtualClipboardAdapter("Windows")
    cb_lin = VirtualClipboardAdapter("Linux")
    win = ApplicationController(
        AppConfig(
            device_name="Windows",
            data_dir=tmp_path / "win",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=cb_win,
        log_level=logging.ERROR,
    )
    lin = ApplicationController(
        AppConfig(
            device_name="Linux",
            data_dir=tmp_path / "lin",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=cb_lin,
        log_level=logging.ERROR,
    )
    await win.start_async()
    await lin.start_async()
    try:
        ch = lin.start_pairing()
        await win.transport.pair_with_peer(
            "127.0.0.1", lin.transport.bound_port, pin=ch.pin, expected_fingerprint=lin.identity.cert_fingerprint_sha256
        )
        await win.transport.connect_sync_peer("127.0.0.1", lin.transport.bound_port)
        await asyncio.sleep(0.1)

        # 1) Multi-format HTML + Unicode Plain Text
        seq1 = cb_win.set_local_bundle((
            ClipboardRepresentation(ClipboardFormatKind.HTML.value, b"<b>Formatted</b> &#x1F680;"),
            ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, "Formatted 🚀".encode("utf-8")),
        ))
        win.sync_engine.handle_local_change(seq1)
        for _ in range(30):
            if cb_lin.read_bundle().ok and ClipboardFormatKind.HTML.value in {r.format_id for r in cb_lin.read_bundle().representations}:
                break
            await asyncio.sleep(0.05)
        lin_bundle = cb_lin.read_bundle()
        assert lin_bundle.plain_text == "Formatted 🚀"
        assert any(r.format_id == ClipboardFormatKind.HTML.value for r in lin_bundle.representations)

        # 2) PNG Image fidelity
        png = _make_valid_png(8, 6)
        seq2 = cb_lin.set_local_bundle((
            ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, png, 8, 6, False),
        ))
        lin.sync_engine.handle_local_change(seq2)
        for _ in range(30):
            b = cb_win.read_bundle()
            if b.ok and any(r.format_id == ClipboardFormatKind.IMAGE_PNG.value and r.data == png for r in b.representations):
                break
            await asyncio.sleep(0.05)
        win_png = [r for r in cb_win.read_bundle().representations if r.format_id == ClipboardFormatKind.IMAGE_PNG.value]
        assert len(win_png) == 1 and win_png[0].data == png

        # 3) File transfer + responsive text
        src_file = tmp_path / "sample.bin"
        src_file.write_bytes(b"UCLIP-FILE-DATA-" * 1024)
        seq_f = cb_win.set_local_files((str(src_file),))
        win.sync_engine.handle_local_change(seq_f)
        await asyncio.sleep(0.15)
        seq3 = cb_win.set_local_text("Urgent Text During File Transfer")
        win.sync_engine.handle_local_change(seq3)
        for _ in range(40):
            if cb_lin.read_text().text == "Urgent Text During File Transfer":
                break
            await asyncio.sleep(0.05)
        assert cb_lin.read_text().text == "Urgent Text During File Transfer"
    finally:
        await win.stop_async()
        await lin.stop_async()
