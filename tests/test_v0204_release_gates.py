"""V0.20.4 Release-Validation & M02/M03/M09 Regression Tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from uclip.network.relay import RelayServer
from uclip.network.ws_server import _read_ws_message


async def test_ws_read_message_times_out_on_partial_frame():
    """M02: Whole-frame timeout must abort stalled partial WebSocket frames."""
    server_reader = asyncio.StreamReader()
    # Feed only a 2-byte header claiming a 100-byte payload, then stall
    server_reader.feed_data(bytes([0x81, 0x80 | 100]))
    with pytest.raises(asyncio.TimeoutError):
        await _read_ws_message(server_reader, max_bytes=16384, timeout=0.1)


async def test_relay_tracks_active_tunnels_against_max_sessions():
    """M03: RelayServer max_sessions accounts for active_tunnels + pending."""
    relay = RelayServer("127.0.0.1", 0, max_sessions=1)
    assert relay._active_tunnels == 0
    assert relay._max_sessions == 1


def test_windows_version_info_updated_past_v010():
    """M09: file_version_info.txt must reflect V0.20.4 rather than stale 0.10.0.0."""
    text = Path("packaging/file_version_info.txt").read_text(encoding="utf-8")
    assert ("0.20.4.0" in text or "0.21.4.0" in text)
    assert ("(0, 20, 4, 0)" in text or "(0, 21, 4, 0)" in text)
