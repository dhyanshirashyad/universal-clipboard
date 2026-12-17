"""V0.21.6 Final Security and Interoperability Remediation Tests."""

from __future__ import annotations

import asyncio
import logging
import ssl

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.base import AdapterCapabilities
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.pairing import PairingError
from uclip.network.capabilities import FILES_PROFILE
from uclip.network.relay import (
    RelayServer,
    _build_register_msg,
    _read_ctrl,
    _write_ctrl,
    create_relay_client_ssl_context,
    create_relay_server_ssl_context,
)


class _TextOnlyAdapter(VirtualClipboardAdapter):
    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            backend_name="text_only",
            platform_family="linux",
            supported_formats=("text/plain",),
            change_detection="poll",
            supports_privacy_markers=False,
            verified_in_current_env=True,
        )


def _node(tmp_path, name: str, adapter=VirtualClipboardAdapter) -> ApplicationController:
    return ApplicationController(
        AppConfig(
            device_name=name,
            data_dir=tmp_path / name,
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=adapter(name),
        log_level=logging.ERROR,
    )


async def test_d03_d04_authenticated_tls_relay_capacity_recovery_and_wrong_cert_rejected(tmp_path):
    """D03 & D04: Pinned/CA TLS relay rejects wrong cert, passes payload, and recovers 1-slot capacity after close."""
    a_id = _node(tmp_path, "One").identity
    b_id = _node(tmp_path, "Two").identity
    srv_id = _node(tmp_path, "Relay").identity
    other_id = _node(tmp_path, "WrongSrv").identity

    relay = RelayServer("127.0.0.1", 0, max_sessions=1, ssl_context=create_relay_server_ssl_context(srv_id))
    port = await relay.start()
    srv_pem = ssl.DER_cert_to_PEM_cert(srv_id.cert_der)
    wrong_pem = ssl.DER_cert_to_PEM_cert(other_id.cert_der)

    # Wrong server certificate must be rejected
    wrong_ctx = create_relay_client_ssl_context(verify_hostname=False, cadata=wrong_pem)
    with pytest.raises(ssl.SSLCertVerificationError):
        await asyncio.open_connection("127.0.0.1", port, ssl=wrong_ctx)

    good_ctx = create_relay_client_ssl_context(verify_hostname=False, cadata=srv_pem)
    writers = []

    async def reg(identity, **kw):
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=good_ctx)
        writers.append(w)
        await _write_ctrl(w, _build_register_msg(identity, **kw))
        return r, w

    try:
        sr, _ = await reg(b_id, role="standby")
        assert (await _read_ctrl(sr))["type"] == "relay_registered"
        r1, w1 = await reg(a_id, role="dial", target_device_id=b_id.device_id)
        req = await _read_ctrl(sr)
        r2, w2 = await reg(b_id, role="accept", session_id=req["session_id"])
        for r in (r1, r2):
            assert (await _read_ctrl(r))["type"] == "relay_paired"
        for w, r in ((w1, r2), (w2, r1)):
            w.write(b"ping")
            await w.drain()
            assert await r.readexactly(4) == b"ping"
        w1.close()
        w2.close()
        for _ in range(30):
            if not relay._active_tunnels:  # noqa: SLF001
                break
            await asyncio.sleep(0.05)
        assert relay._active_tunnels == 0  # noqa: SLF001
    finally:
        for w in writers:
            w.close()
        await relay.stop()


async def test_d06_send_file_control_blocks_text_only_peer(tmp_path):
    """D06: send_file_control refuses ft_offer to a peer that did not negotiate FILES_PROFILE."""
    a = _node(tmp_path, "WinHost")
    b = _node(tmp_path, "LinuxTextOnly", _TextOnlyAdapter)
    await a.start_async()
    await b.start_async()
    try:
        await a.transport.pair_with_peer(
            "127.0.0.1",
            b.transport.bound_port,
            b.start_pairing().pin,
            expected_fingerprint=b.identity.cert_fingerprint_sha256,
        )
        await asyncio.sleep(0.1)
        sess = a.transport._sessions[b.identity.device_id]  # noqa: SLF001
        assert FILES_PROFILE not in sess.peer_features
        assert a.transport.send_file_control(
            b.identity.device_id,
            "ft_offer",
            "tid_1",
            {"manifest": {"dir_count": 0, "files": []}},
        ) is False
    finally:
        await a.stop_async()
        await b.stop_async()
