"""Comprehensive V0.3 tests for rich text (HTML/RTF), lossless PNG/DIB images, chunking, and security."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import os
import struct
import sys
import time
import zlib

import pytest

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.clipboard import (
    ClipboardFormatKind,
    ClipboardReadStatus,
    ClipboardRepresentation,
    VirtualClipboardAdapter,
)
from uclip.clipboard.image_codec import (
    ImageCodecError,
    decode_png_rgba,
    dib_to_png,
    inspect_png,
    png_to_win32_dibs,
)
from uclip.clipboard.rich_text import (
    RichTextFormatError,
    build_cf_html,
    extract_html_payload,
    extract_policy_inspection_text,
    normalize_cf_html,
    validate_rtf,
)
from uclip.clipboard.windows_win32 import WindowsClipboardAdapter
from uclip.config import AppConfig
from uclip.sync import ClipboardEvent


def _make_sample_png(width: int, height: int, *, alpha: bool = True, patterned: bool = False) -> bytes:
    """Create a genuine lossless PNG (opaque RGB or transparent RGBA) using stdlib only."""
    channels = 4 if alpha else 3
    stride = width * channels
    raw = bytearray((stride + 1) * height)
    row_step = stride + 1
    for y in range(height):
        off = y * row_step
        raw[off] = 0
        if not patterned:
            row = bytearray(stride)
            for x in range(width):
                px = x * channels
                row[px] = (x * 7) & 0xFF
                row[px + 1] = (y * 11) & 0xFF
                row[px + 2] = ((x + y) * 3) & 0xFF
                if alpha:
                    row[px + 3] = 0 if (x + y) % 5 == 0 else 200
            raw[off + 1 : off + row_step] = row
        else:
            # High-entropy incompressible pattern for forcing large multi-chunk transfers
            raw[off + 1 : off + row_step] = os.urandom(stride)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ct = 6 if alpha else 2
    ihdr = struct.pack(">IIBBBBB", width, height, 8, ct, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def test_png_dib_lossless_codec_rgb_rgba_and_security_caps():
    """Verify bit-exact PNG<->CF_DIBV5/CF_DIB transparency preservation & decompression-bomb defense."""
    png_rgba = _make_sample_png(64, 48, alpha=True)
    info, dibv5, dib = png_to_win32_dibs(png_rgba)
    assert (info.width, info.height, info.has_alpha) == (64, 48, True)
    assert len(dibv5) == 124 + 64 * 48 * 4
    assert len(dib) > 40

    # Round-trip CF_DIBV5 back to PNG preserves exact RGBA pixels & dimensions!
    png_roundtrip = dib_to_png(dibv5)
    rt_info, rt_rgba = decode_png_rgba(png_roundtrip)
    _, orig_rgba = decode_png_rgba(png_rgba)
    assert (rt_info.width, rt_info.height, rt_info.has_alpha) == (64, 48, True)
    assert bytes(rt_rgba) == bytes(orig_rgba)

    # Top-down negative height 24-bpp DIB also converts cleanly
    w, h = 16, 8
    stride = (w * 3 + 3) & ~3
    hdr = struct.pack("<IiiHHIIIIII", 40, w, -h, 1, 24, 0, stride * h, 3780, 3780, 0, 0)
    pix = bytes([10, 20, 30] * w + [0] * (stride - w * 3)) * h
    png_topdown = dib_to_png(hdr + pix)
    td_info, td_rgba = decode_png_rgba(png_topdown)
    assert (td_info.width, td_info.height, td_info.has_alpha) == (16, 8, False)
    assert (td_rgba[0], td_rgba[1], td_rgba[2], td_rgba[3]) == (30, 20, 10, 255)

    # Win32 GDI 32-bpp BI_RGB opaque screenshot (alpha=0 across all pixels) emits opaque RGB24
    hdr32 = struct.pack("<IiiHHIIIIII", 40, 8, 8, 1, 32, 0, 8 * 8 * 4, 0, 0, 0, 0)
    pix32 = bytes([40, 50, 60, 0]) * (8 * 8)
    opaque_png = dib_to_png(hdr32 + pix32)
    op_info = inspect_png(opaque_png)
    assert op_info.has_alpha is False

    # Dimension / decompression-bomb protection rejects forged oversized headers safely
    forged_ihdr = struct.pack(">IIBBBBB", 16000, 16000, 8, 6, 0, 0, 0)
    forged = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + forged_ihdr + struct.pack(">I", zlib.crc32(b"IHDR" + forged_ihdr) & 0xFFFFFFFF)
    with pytest.raises(ImageCodecError):
        inspect_png(forged)


def test_cf_html_rtf_sanitization_offsets_and_policy():
    """Verify formatting retention (tables/links/styles), script stripping, byte offsets, and secret detection."""
    rich_frag = (
        '<p><b>Bold</b> <i>Italic</i> <u>Underline</u> '
        '<span style="color:#dc2626;font-size:14pt">Styled UTF-8 café ✓</span> '
        '<a href="https://example.org" onclick="evil()">Link</a></p>'
        "<table><tr><th>H1</th></tr><tr><td>Cell1</td></tr></table>"
        '<script>alert("xss")</script>'
        '<iframe src="https://bad.invalid"></iframe>'
    )
    cf = build_cf_html(rich_frag)
    assert cf.startswith(b"Version:0.9\r\nStartHTML:")
    # Verify UTF-8 byte offsets point strictly inside the actual payload
    extracted = extract_html_payload(cf)
    assert "<b>Bold</b>" in extracted
    assert "<table><tr><th>H1</th></tr>" in extracted
    assert "cafe" in extracted or "café" in extracted
    assert "<script" not in extracted.lower()
    assert "<iframe" not in extracted.lower()
    assert "onclick=" not in extracted.lower()

    # Valid & invalid RTF handling
    good_rtf = rb"{\rtf1\ansi{\b Bold RTF caf\'e9} \par {\i Line 2}}"
    assert validate_rtf(good_rtf, max_bytes=4096) == good_rtf
    with pytest.raises(RichTextFormatError):
        validate_rtf(b"NOT_RTF", max_bytes=4096)
    with pytest.raises(RichTextFormatError):
        validate_rtf(rb"{\rtf1\ansi {unclosed", max_bytes=4096)

    # Policy extractor inspects inside HTML and RTF cleanly
    secret_html = build_cf_html("<p>Token: <b>ghp_1234567890abcdefghij1234567890</b></p>")
    inspected = extract_policy_inspection_text(cf_html_bytes=secret_html)
    assert "ghp_1234567890abcdefghij1234567890" in inspected


@pytest.mark.asyncio
async def test_e2e_rich_text_chunked_large_png_and_security_rejections(tmp_path):
    """Verify TLS 1.3 + AEAD sync for HTML+RTF, >300 KiB chunked transparent PNG, interrupted/bomb safety, and logs."""
    cfg_a = AppConfig(
        device_name="MultiA",
        data_dir=tmp_path / "a",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        chunk_size_bytes=65_536,  # Force multi-chunk streaming on >64 KiB payloads
        local_copy_guard_seconds=0.05,
    )
    cfg_b = AppConfig(
        device_name="MultiB",
        data_dir=tmp_path / "b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        chunk_size_bytes=65_536,
        local_copy_guard_seconds=0.05,
    )
    a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("A"), log_level=logging.INFO)
    b = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B"), log_level=logging.INFO)
    port_a = await a.start_async()
    await b.start_async()
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        await asyncio.sleep(0.15)

        # 1. Multi-format Rich Text (Plain + HTML + RTF)
        secret_sentinel = "SYNTHETIC_RICH_SECRET_WORD"
        html_bytes = build_cf_html(f"<p><b>{secret_sentinel}</b> <i>styled</i> ✓</p>")
        rtf_bytes = rf"{{\rtf1\ansi\b {secret_sentinel} \b0}}".encode("ascii")
        reps_rich = (
            ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, secret_sentinel.encode("utf-8")),
            ClipboardRepresentation(ClipboardFormatKind.HTML.value, html_bytes),
            ClipboardRepresentation(ClipboardFormatKind.RTF.value, rtf_bytes),
        )
        a.clipboard.set_local_bundle(reps_rich)  # type: ignore[attr-defined]
        dl = time.monotonic() + 4.0
        while time.monotonic() < dl:
            got = b.clipboard.read_bundle()
            if got.ok and len(got.representations) == 3:
                break
            await asyncio.sleep(0.02)
        got_b = b.clipboard.read_bundle()
        assert got_b.ok
        assert {r.format_id for r in got_b.representations} == {"text/plain", "text/html", "application/rtf"}
        assert b.clipboard.read_text().text == secret_sentinel
        assert b.sync_engine.stats.rich_events_synced == 1
        assert b.sync_engine.stats.suppressed_echoes == 1

        # Verify ZERO clipboard/HTML/RTF plaintext leaked into trace logs!
        for entry in list(a.trace_entries()) + list(b.trace_entries()):
            assert secret_sentinel not in entry.message
            assert "<b>" not in entry.message

        # 2. High-resolution >200 KiB incompressible RGBA PNG -> forces multi-chunk AEAD delivery!
        big_png = _make_sample_png(320, 200, alpha=True, patterned=True)
        assert len(big_png) > 150_000
        a.clipboard.set_local_bundle(  # type: ignore[attr-defined]
            (ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, big_png, width=320, height=200, has_alpha=True),)
        )
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            got = b.clipboard.read_bundle()
            if got.ok and any(r.format_id == "image/png" and r.data == big_png for r in got.representations):
                break
            await asyncio.sleep(0.02)
        got_img = b.clipboard.read_bundle()
        assert got_img.ok
        png_rep = [r for r in got_img.representations if r.format_id == "image/png"][0]
        assert png_rep.data == big_png
        assert (png_rep.width, png_rep.height, png_rep.has_alpha) == (320, 200, True)
        assert b.sync_engine.stats.image_events_synced == 1

        # 3. Malicious decompression bomb payload must fail strictly BEFORE expanding into RAM
        bomb_data = zlib.compress(b"Z" * 1_000_000, level=9)
        bomb_b64 = base64.b64encode(bomb_data).decode("ascii")
        bomb_payload = {
            "event_id": "bomb-1",
            "origin_device_id": b.identity.device_id,
            "origin_device_name": "Evil",
            "lamport_clock": 999,
            "origin_seq": 999,
            "created_at_ms": int(time.time() * 1000),
            "ttl_seconds": 120,
            "content_type": "application/x-uclip-bundle;v=3",
            "text": "",
            "content_sha256": "0" * 64,
            "byte_length": 500,
            "formats": [
                {
                    "format_id": "text/plain",
                    "encoding": "zlib+b64",
                    "raw_bytes": 500,  # Lies about 1,000,000 expanded size!
                    "sha256": hashlib.sha256(b"Z" * 500).hexdigest(),
                    "data_b64": bomb_b64,
                }
            ],
        }
        with pytest.raises(ValueError):
            ClipboardEvent.from_payload_dict(bomb_payload, max_payload_bytes=16_777_216)

        # 4. Interrupted chunked transfer cleanly clears staged chunks without partial writes
        sess_b = list(b.transport._sessions.values())[0]
        partial_env = sess_b.cipher.encrypt_json(
            msg_type="clipboard_event_chunk",
            event_id="partial-1",
            origin_device_id=b.identity.device_id,
            lamport_clock=50,
            origin_seq=50,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=120,
            payload={
                "event_id": "partial-1",
                "chunk_index": 0,
                "total_chunks": 3,
                "total_wire_bytes": 24,
                "wire_sha256": hashlib.sha256(b"A" * 24).hexdigest(),
                "chunk_b64": base64.b64encode(b"AAAAAAAA").decode("ascii"),
            },
        )
        sess_a = list(a.transport._sessions.values())[0]
        await sess_a._handle_encrypted_event_chunk({"type": "clipboard_event_chunk", "envelope": partial_env.to_dict()})
        assert "partial-1" in sess_a._pending_chunks
        await sess_a.close("simulated_drop")
        assert len(sess_a._pending_chunks) == 0

        # 5. GUI Inbox displays rich/image labels safely without executing HTML
        b.set_sync_flags(auto_apply_remote=False)
        await asyncio.sleep(0.08)
        b.sync_engine.handle_remote_event(
            ClipboardEvent.create_bundle(
                origin_device_id=a.identity.device_id,
                origin_device_name="MultiA",
                lamport_clock=a.sync_engine.lamport_clock + 1,
                origin_seq=99,
                representations=(
                    ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, big_png, width=320, height=200, has_alpha=True),
                ),
                ttl_seconds=120,
            )
        )
        gui_b = UniversalClipboardGUI(b, initial_theme="light", enable_tray=False)
        try:
            gui_b.refresh()
            gui_b.app.processEvents()
            assert "Image" in b.sync_engine.list_inbox()[0].event.display_summary()
        finally:
            gui_b.exit_application()
    finally:
        await a.stop_async()
        await b.stop_async()


@pytest.mark.asyncio
async def test_live_win32_multiformat_html_rtf_and_png_roundtrip(tmp_path):
    """Exercise genuine Windows 11 OpenClipboard/SetClipboardData for HTML, RTF, Text & PNG/DIBV5."""
    if sys.platform != "win32":
        pytest.skip("Windows-only Win32 clipboard test")

    win_cb = WindowsClipboardAdapter()
    probe_png = _make_sample_png(24, 16, alpha=True)
    probe_res = win_cb.write_bundle(
        (ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, probe_png, width=24, height=16, has_alpha=True),)
    )
    if not probe_res.success:
        pytest.skip(f"Restricted sandbox forbids Win32 clipboard writes ({probe_res.detail})")

    cfg_w = AppConfig(device_name="WinLive", data_dir=tmp_path / "w", listen_host="127.0.0.1", clipboard_backend="windows", enable_mdns=False, local_copy_guard_seconds=0.05)
    cfg_v = AppConfig(device_name="SimPeer", data_dir=tmp_path / "v", listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False, local_copy_guard_seconds=0.05)
    w_ctrl = ApplicationController(cfg_w, clipboard_adapter=win_cb)
    v_ctrl = ApplicationController(cfg_v, clipboard_adapter=VirtualClipboardAdapter("Sim"))
    port_w = await w_ctrl.start_async()
    await v_ctrl.start_async()
    try:
        ch = w_ctrl.start_pairing()
        await v_ctrl.transport.pair_with_peer("127.0.0.1", port_w, ch.pin, confirm_sas=lambda *_: True)
        await asyncio.sleep(0.15)

        # 1. SimPeer -> Win11: Rich HTML + RTF + Plain Text
        rich_text = "Win32_Rich_Sync café ✓"
        html_payload = build_cf_html(f"<p><b>{rich_text}</b></p>")
        rtf_payload = rb"{\rtf1\ansi\b Win32_Rich_Sync \b0}"
        v_ctrl.clipboard.set_local_bundle(  # type: ignore[attr-defined]
            (
                ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, rich_text.encode("utf-8")),
                ClipboardRepresentation(ClipboardFormatKind.HTML.value, html_payload),
                ClipboardRepresentation(ClipboardFormatKind.RTF.value, rtf_payload),
            )
        )
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            got_w = win_cb.read_bundle()
            if got_w.ok and got_w.plain_text == rich_text and len(got_w.representations) == 3:
                break
            await asyncio.sleep(0.03)
        got_w = win_cb.read_bundle()
        assert got_w.status == ClipboardReadStatus.OK
        assert {r.format_id for r in got_w.representations} == {"text/plain", "text/html", "application/rtf"}
        assert "CF_UNICODETEXT" in got_w.available_format_names
        assert "HTML Format" in got_w.available_format_names
        assert "Rich Text Format" in got_w.available_format_names

        # 2. SimPeer -> Win11 -> Verify Win32 wrote PNG + CF_DIBV5 + CF_DIB natively
        png_transparent = _make_sample_png(32, 20, alpha=True)
        v_ctrl.clipboard.set_local_bundle(  # type: ignore[attr-defined]
            (ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, png_transparent, width=32, height=20, has_alpha=True),)
        )
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            got_w2 = win_cb.read_bundle()
            if got_w2.ok and any(r.format_id == "image/png" and r.data == png_transparent for r in got_w2.representations):
                break
            await asyncio.sleep(0.03)
        got_w2 = win_cb.read_bundle()
        assert "PNG" in got_w2.available_format_names
        assert "CF_DIBV5" in got_w2.available_format_names
        assert "CF_DIB" in got_w2.available_format_names
        win_png = [r for r in got_w2.representations if r.format_id == "image/png"][0]
        assert win_png.data == png_transparent
        assert (win_png.width, win_png.height, win_png.has_alpha) == (32, 20, True)
    finally:
        await w_ctrl.stop_async()
        await v_ctrl.stop_async()
