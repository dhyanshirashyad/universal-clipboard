"""V0.20.2 Independent Audit Reproduction & Security Remediation Tests (H05-H07)."""

from __future__ import annotations

import asyncio
import logging

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.identity import DeviceIdentity
from uclip.crypto.pairing import PairingError, PairingManager
from uclip.network.relay import RelayError, RelayServer, _build_register_msg, _verify_register_msg
from uclip.storage.secret_store import create_secret_store


def test_cancel_invalidates_pending_challenge(tmp_path):
    """H06: Canceling a pairing challenge must invalidate any retained challenge reference."""
    ident = DeviceIdentity.load_or_create(tmp_path / "id.json", secret_store=create_secret_store(tmp_path))
    pm = PairingManager(ident, "Host")
    ch = pm.start_challenge()
    assert ch.is_active() is True
    pm.cancel_challenge()
    assert pm.active_challenge() is None
    assert ch.is_active() is False


async def test_identity_rotation_includes_bridge(tmp_path):
    """H06: Rotating device identity must also rotate the WebSocket bridge identity."""
    cb = VirtualClipboardAdapter("Host")
    app = ApplicationController(
        AppConfig(
            device_name="Host",
            data_dir=tmp_path / "host",
            listen_host="127.0.0.1",
            listen_port=0,
            enable_ws_bridge=True,
            listen_ws_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=cb,
        log_level=logging.ERROR,
    )
    await app.start_async()
    assert app.ws_bridge is not None
    old_id = app.identity.device_id
    try:
        assert app.ws_bridge._identity.device_id == old_id
        new_id = await app.rotate_device_identity()
        assert new_id.device_id != old_id
        assert app.ws_bridge._identity.device_id == new_id.device_id
    finally:
        await app.stop_async()


async def test_relay_registration_is_single_use_and_role_bound(tmp_path):
    """H07: Relay registration must be single-use (anti-replay) and bind role/target/session."""
    id_a = DeviceIdentity.load_or_create(tmp_path / "a.json", secret_store=create_secret_store(tmp_path / "a"))
    id_b = DeviceIdentity.load_or_create(tmp_path / "b.json", secret_store=create_secret_store(tmp_path / "b"))
    id_c = DeviceIdentity.load_or_create(tmp_path / "c.json", secret_store=create_secret_store(tmp_path / "c"))

    seen_nonces: dict[tuple[str, str], float] = {}
    msg = _build_register_msg(id_a, role="dial", target_device_id=id_b.device_id, auth_token="tok")
    assert _verify_register_msg(msg, expected_token="tok", seen_nonces=seen_nonces) == id_a.device_id

    # Replaying the exact same valid registration must fail
    with pytest.raises(RelayError):
        _verify_register_msg(msg, expected_token="tok", seen_nonces=seen_nonces)

    # Tampering role or target_device_id after signing must fail Ed25519 verification
    tampered_role = dict(msg)
    tampered_role["role"] = "standby"
    with pytest.raises(RelayError):
        _verify_register_msg(tampered_role, expected_token="tok", seen_nonces={})

    tampered_target = dict(msg)
    tampered_target["target_device_id"] = id_c.device_id
    with pytest.raises(RelayError):
        _verify_register_msg(tampered_target, expected_token="tok", seen_nonces={})


async def test_manual_tcp_pairing_honors_sas_rejection(tmp_path):
    """H05: Manual TCP pairing must not persist trust when SAS confirmation is rejected."""
    cb_a = VirtualClipboardAdapter("HostA")
    cb_b = VirtualClipboardAdapter("HostB")
    a = ApplicationController(
        AppConfig(device_name="HostA", data_dir=tmp_path / "a", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False, history_enabled=False, privacy_log_enabled=False),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    b = ApplicationController(
        AppConfig(device_name="HostB", data_dir=tmp_path / "b", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False, history_enabled=False, privacy_log_enabled=False),
        clipboard_adapter=cb_b,
        log_level=logging.ERROR,
    )
    await a.start_async()
    await b.start_async()
    try:
        ch = b.start_pairing()
        with pytest.raises(PairingError):
            await a.transport.pair_with_peer(
                "127.0.0.1",
                b.transport.bound_port,
                pin=ch.pin,
                confirm_sas=lambda _sas, _name, _fp: False,
            )
        assert a.trust_store.get(b.identity.device_id) is None
    finally:
        await a.stop_async()
        await b.stop_async()
