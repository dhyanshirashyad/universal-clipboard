"""V0.17 Optional Remote Connectivity & Zero-Trust Blind Relay tests."""

from __future__ import annotations

import asyncio
import logging

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.identity import DeviceIdentity
from uclip.network.relay import RelayClient, RelayError, RelayServer, _build_register_msg, _verify_register_msg
from uclip.network.transport import TransportAuthError
from uclip.storage.secret_store import create_secret_store


async def test_remote_connectivity_is_strictly_opt_in(tmp_path):
    """Default local-only config refuses relay dialing while preserving local sync."""
    cb_a = VirtualClipboardAdapter("LocalA")
    cb_b = VirtualClipboardAdapter("LocalB")
    a = ApplicationController(
        AppConfig(device_name="LocalA", data_dir=tmp_path / "a", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False, history_enabled=False, privacy_log_enabled=False),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    b = ApplicationController(
        AppConfig(device_name="LocalB", data_dir=tmp_path / "b", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False, history_enabled=False, privacy_log_enabled=False),
        clipboard_adapter=cb_b,
        log_level=logging.ERROR,
    )
    await a.start_async()
    await b.start_async()
    try:
        assert a.config.remote_enabled is False
        assert a.config.remote_allow_relay is False
        with pytest.raises(TransportAuthError):
            await a.transport.connect_sync_peer_via_relay(b.identity.device_id)
    finally:
        await a.stop_async()
        await b.stop_async()


async def test_blind_relay_e2e_sync_cannot_decrypt_and_prioritizes_direct(tmp_path):
    """Relay forwards opaque TLS+AEAD bytes only; direct P2P is preferred when reachable."""
    relayed_chunks: list[bytes] = []
    relay = RelayServer(
        "127.0.0.1",
        0,
        auth_token="self-host-token",
        on_relayed_bytes=relayed_chunks.append,
    )
    relay_port = await relay.start()

    cb_a = VirtualClipboardAdapter("RemoteA")
    cb_b = VirtualClipboardAdapter("RemoteB")
    a = ApplicationController(
        AppConfig(
            device_name="RemoteA",
            data_dir=tmp_path / "a",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
            remote_enabled=True,
            remote_allow_relay=True,
            remote_relay_host="127.0.0.1",
            remote_relay_port=relay_port,
            remote_relay_token="self-host-token",
        ),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    b = ApplicationController(
        AppConfig(
            device_name="RemoteB",
            data_dir=tmp_path / "b",
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
            remote_enabled=True,
            remote_allow_relay=True,
            remote_relay_host="127.0.0.1",
            remote_relay_port=relay_port,
            remote_relay_token="self-host-token",
        ),
        clipboard_adapter=cb_b,
        log_level=logging.ERROR,
    )
    await a.start_async()
    await b.start_async()
    try:
        # Pair directly first to establish pinned cert + root_key
        ch = b.start_pairing()
        await a.transport.pair_with_peer(
            "127.0.0.1",
            b.transport.bound_port,
            pin=ch.pin,
            expected_fingerprint=b.identity.cert_fingerprint_sha256,
        )
        peer_b = a.trust_store.get(b.identity.device_id)
        assert peer_b is not None

        # 1) Direct connection is prioritized by connect_peer_auto when reachable
        direct_info = await a.transport.connect_peer_auto(peer_b)
        assert direct_info.host == "127.0.0.1"
        assert len(relayed_chunks) == 0
        await a.transport.disconnect_peer(b.identity.device_id)
        a.transport._paused_peers.discard(b.identity.device_id)

        # 2) Simulate unreachable direct LAN ports on both sides -> connect_peer_auto falls back to blind relay
        await b.transport.disconnect_peer(a.identity.device_id)
        b.transport._paused_peers.discard(a.identity.device_id)
        a.trust_store.update_endpoint(b.identity.device_id, "127.0.0.1", 1)
        b.trust_store.update_endpoint(a.identity.device_id, "127.0.0.1", 1)
        peer_b_unreachable = a.trust_store.get(b.identity.device_id)
        assert peer_b_unreachable is not None
        await asyncio.sleep(0.2)  # allow B's standby relay listener to register
        relay_info = await a.transport.connect_peer_auto(peer_b_unreachable)
        assert relay_info.host == "relay:127.0.0.1"

        # 3) Bidirectional E2EE clipboard sync over relay
        secret_a = "V017-Relayed-Clipboard-Payload-🔐-99182"
        seq_a = cb_a.set_local_text(secret_a)
        a.sync_engine.handle_local_change(seq_a)
        for _ in range(30):
            if cb_b.read_text().text == secret_a:
                break
            await asyncio.sleep(0.05)
        assert cb_b.read_text().text == secret_a

        secret_b = "V017-Reply-Payload-✨-44210"
        seq_b = cb_b.set_local_text(secret_b)
        b.sync_engine.handle_local_change(seq_b)
        for _ in range(30):
            if cb_a.read_text().text == secret_b:
                break
            await asyncio.sleep(0.05)
        assert cb_a.read_text().text == secret_b

        # 4) Verify relay saw ciphertext only, zero plaintext
        wire_bytes = b"".join(relayed_chunks)
        assert len(wire_bytes) > 0
        assert b"V017-Relayed-Clipboard-Payload" not in wire_bytes
        assert b"V017-Reply-Payload" not in wire_bytes

        # 5) Revocation blocks subsequent relayed reconnection
        await b.transport.revoke_peer(a.identity.device_id)
        await a.transport.disconnect_peer(b.identity.device_id)
        a.transport._paused_peers.discard(b.identity.device_id)
        with pytest.raises(Exception):
            await a.transport.connect_sync_peer_via_relay(b.identity.device_id)
    finally:
        await a.stop_async()
        await b.stop_async()
        await relay.stop()


async def test_relay_rejects_spoofed_identity_and_bad_tokens(tmp_path):
    """Relay registration enforces Ed25519 certificate ownership and optional auth token."""
    id_a = DeviceIdentity.load_or_create(tmp_path / "a.json", secret_store=create_secret_store(tmp_path / "a"))
    id_b = DeviceIdentity.load_or_create(tmp_path / "b.json", secret_store=create_secret_store(tmp_path / "b"))

    valid = _build_register_msg(id_a, auth_token="secret-tok")
    assert _verify_register_msg(valid, expected_token="secret-tok") == id_a.device_id

    with pytest.raises(RelayError):
        _verify_register_msg(valid, expected_token="wrong-tok")

    spoofed = dict(valid)
    spoofed["device_id"] = id_b.device_id
    with pytest.raises(RelayError):
        _verify_register_msg(spoofed, expected_token="secret-tok")

    stale = dict(valid)
    stale["timestamp_ms"] = 1_000
    with pytest.raises(RelayError):
        _verify_register_msg(stale, expected_token="secret-tok")

    relay = RelayServer("127.0.0.1", 0, auth_token="secret-tok")
    port = await relay.start()
    try:
        with pytest.raises(RelayError):
            await RelayClient.dial_peer(id_a, "127.0.0.1", port, id_b.device_id, auth_token="bad-tok")
    finally:
        await relay.stop()
