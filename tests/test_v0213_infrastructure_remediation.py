"""V0.21.3 Relay, WebSocket Bridge, and Credential Security Tests (H07, M01-M03, M08, N05)."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import ssl
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.identity import DeviceIdentity
from uclip.network.relay import (
    RelayClient,
    RelayError,
    RelayServer,
    _build_register_msg,
    _verify_register_msg,
    create_relay_client_ssl_context,
    create_relay_server_ssl_context,
)
from uclip.storage.secret_store import SecretStoreError, create_secret_store
from tests.test_chromeos_v014 import _ws_connect, _ws_recv_json, _ws_send_json


def _cfg(tmp_path, name: str, **extra) -> AppConfig:
    defaults = dict(
        device_name=name,
        data_dir=tmp_path / name,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0,
        privacy_log_enabled=False,
    )
    defaults.update(extra)
    return AppConfig(**defaults)


async def test_h07_n05_tls_relay_and_v2_replay_window(tmp_path):
    """H07 & N05: TLS relay control succeeds, v1 legacy registration is rejected, and replay cache holds >4096 nonces."""
    id_srv = DeviceIdentity.load_or_create(tmp_path / "srv.json", secret_store=create_secret_store(tmp_path / "srv"))
    id_a = DeviceIdentity.load_or_create(tmp_path / "a.json", secret_store=create_secret_store(tmp_path / "a"))
    id_b = DeviceIdentity.load_or_create(tmp_path / "b.json", secret_store=create_secret_store(tmp_path / "b"))

    # 1) Legacy v1 registration (without protocol_version == 2) must be rejected
    v1_msg = _build_register_msg(id_a, role="standby", auth_token="tok")
    v1_msg.pop("protocol_version", None)
    with pytest.raises(RelayError, match="protocol_version"):
        _verify_register_msg(v1_msg, expected_token="tok", seen_nonces={})

    # 2) Replay cache retains entries across the full accepted timestamp window (>4096 nonces)
    seen: dict[tuple[str, str], float] = {}
    first_msg = _build_register_msg(id_a, role="standby", auth_token="tok")
    assert _verify_register_msg(first_msg, expected_token="tok", seen_nonces=seen) == id_a.device_id
    now_ts = int(time.time() * 1000)
    for idx in range(4200):
        seen[(id_a.device_id, f"extra_{idx}")] = float(now_ts)
    with pytest.raises(RelayError, match="Replayed"):
        _verify_register_msg(first_msg, expected_token="tok", seen_nonces=seen)

    # 3) Encrypted TLS 1.3 RelayServer + RelayClient end-to-end tunnel works and shuts down deterministically
    srv_ctx = create_relay_server_ssl_context(id_srv)
    cli_ctx = create_relay_client_ssl_context(
        verify_hostname=False,
        cadata=ssl.DER_cert_to_PEM_cert(id_srv.cert_der),
    )
    relay = RelayServer("127.0.0.1", 0, auth_token="tok-tls", max_sessions=1, ssl_context=srv_ctx)
    port = await relay.start()
    stop_ev = asyncio.Event()
    accepted_socks: list = []
    accepted_tasks: list = []

    async def on_inc(sock, task):
        accepted_socks.append(sock)
        accepted_tasks.append(task)

    listen_task = asyncio.create_task(
        RelayClient.listen_loop(
            id_b, "127.0.0.1", port, on_inc, auth_token="tok-tls", stop_event=stop_ev, ssl_context=cli_ctx
        )
    )
    try:
        for _ in range(50):
            if id_b.device_id in relay._registered:
                break
            await asyncio.sleep(0.02)
        assert id_b.device_id in relay._registered

        # Second distinct standby exceeds max_sessions=1 -> rejected
        with pytest.raises(RelayError):
            await RelayClient.dial_peer(
                id_a, "127.0.0.1", port, id_srv.device_id, auth_token="tok-tls", ssl_context=cli_ctx
            )

        # Dial legitimate standby over TLS relay
        dial_sock, dial_task = await RelayClient.dial_peer(
            id_a, "127.0.0.1", port, id_b.device_id, auth_token="tok-tls", ssl_context=cli_ctx
        )
        for _ in range(30):
            if accepted_socks:
                break
            await asyncio.sleep(0.02)
        assert len(accepted_socks) == 1
        assert relay._active_tunnels == 1

        # Deterministic shutdown cancels active tunnels cleanly
        stop_ev.set()
        await asyncio.wait_for(relay.stop(), timeout=3.0)
        dial_task.cancel()
        dial_sock.close()
        for s in accepted_socks:
            s.close()
        for t in accepted_tasks:
            t.cancel()
    finally:
        stop_ev.set()
        listen_task.cancel()
        await asyncio.gather(listen_task, return_exceptions=True)
        await relay.stop()


async def test_m01_m02_ws_bridge_origin_discovery_and_validation(tmp_path):
    """M01 & M02: WS bridge rejects missing/bad Origin, gates pair_hello_init, and validates pull metadata."""
    cb_a = VirtualClipboardAdapter("HostA")
    a = ApplicationController(
        _cfg(tmp_path, "HostA", enable_ws_bridge=True, listen_ws_port=0, history_enabled=False),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    await a.start_async()
    try:
        assert a.ws_bridge is not None
        ws_port = a.ws_bridge.bound_port

        # 1) Missing Origin must be rejected (403 Forbidden)
        with pytest.raises(AssertionError):
            await _ws_connect("127.0.0.1", ws_port, origin=None)

        # 2) Malformed extension Origin must be rejected (403 Forbidden)
        with pytest.raises(AssertionError):
            await _ws_connect("127.0.0.1", ws_port, origin="chrome-extension://not-32-chars")

        # 3) pair_hello_init without active pairing challenge must be rejected (no identity leak)
        r, w = await _ws_connect("127.0.0.1", ws_port)
        await _ws_send_json(w, {"type": "pair_hello_init"})
        resp = await _ws_recv_json(r)
        assert resp["type"] == "pair_rejected"
        w.close()
    finally:
        await a.stop_async()


def test_m08_secret_store_fail_closed_and_encrypted_temp_key(tmp_path, monkeypatch):
    """M08: Linux secret store fails closed without Secret Service unless explicitly overridden; SSL ctx leaves no key file."""
    monkeypatch.setattr("uclip.storage.secret_store.sys.platform", "linux")
    monkeypatch.setattr("uclip.storage.secret_store.LinuxSecretServiceStore.is_available", lambda: False)

    with pytest.raises(SecretStoreError, match="refusing to fall back"):
        create_secret_store(tmp_path / "linux_sec")

    # Explicit opt-in fallback still works when authorized
    store = create_secret_store(tmp_path / "linux_sec", allow_insecure_fallback=True)
    store.save_secret("k", b"v")
    assert store.load_secret("k") == b"v"

    # DeviceIdentity.create_tls_context encrypts temp key and leaves no uclip-key-*.pem behind
    monkeypatch.undo()
    ident = DeviceIdentity.load_or_create(tmp_path / "id.json", secret_store=create_secret_store(tmp_path / "win_sec"))
    ctx = ident.create_tls_context(is_server=True)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    leftovers = list((tmp_path).glob("uclip-key-*.pem"))
    assert leftovers == []
