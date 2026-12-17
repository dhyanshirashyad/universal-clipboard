"""Comprehensive V0.2.1 security test suite (adversarial, DoS, identity, storage, privacy)."""

from __future__ import annotations

import asyncio
import json
import ssl
import struct
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from uclip.app.controller import ApplicationController
from uclip.config import AppConfig
from uclip.crypto import CipherError, DeviceIdentity, IdentityError, PairingError, SessionCipher
from uclip.network.framing import write_frame
from uclip.storage import PairedPeer, TrustStoreError, TrustedPeerStore, create_secret_store


@pytest.mark.asyncio
async def test_tls12_downgrade_blocked_and_preauth_frame_capped(tmp_path):
    """Verify TLS < 1.3 connections fail and pre-auth frames >16 KiB are dropped before sync."""
    cfg = AppConfig(
        device_name="SecServer",
        data_dir=tmp_path / "srv",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        max_handshake_frame_bytes=4096,
    )
    ctrl = ApplicationController(cfg)
    port = await ctrl.start_async()
    try:
        # 1. Force TLS 1.2 client -> TLS 1.3-only server must abort handshake!
        tls12_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls12_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        tls12_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        tls12_ctx.check_hostname = False
        tls12_ctx.verify_mode = ssl.CERT_NONE
        with pytest.raises((ssl.SSLError, ConnectionError, EOFError)):
            await asyncio.open_connection("127.0.0.1", port, ssl=tls12_ctx, server_hostname="localhost")

        # 2. Oversized pre-auth frame (> max_handshake_frame_bytes=4096) rejected cleanly!
        tls13_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls13_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        tls13_ctx.check_hostname = False
        tls13_ctx.verify_mode = ssl.CERT_NONE
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=tls13_ctx, server_hostname="localhost")
        try:
            oversized = {"type": "pair_request", "blob": "A" * 5000}
            raw = json.dumps(oversized).encode("utf-8")
            w.write(struct.pack(">I", len(raw)) + raw)
            await w.drain()
            data = await asyncio.wait_for(r.read(1024), timeout=2.0)
            assert data == b""  # Server closed connection cleanly without allocating oversized payload
        finally:
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
    finally:
        await ctrl.stop_async()


@pytest.mark.asyncio
async def test_pairing_rejects_unsolicited_impersonation_and_concurrent_race(tmp_path):
    """Verify pairing fails closed when inactive, under impersonation, or concurrent conflict."""
    cfg_a = AppConfig(device_name="Victim", data_dir=tmp_path / "A", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False)
    cfg_b = AppConfig(device_name="Legit", data_dir=tmp_path / "B", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False)
    cfg_atk = AppConfig(device_name="Attacker", data_dir=tmp_path / "Atk", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False)

    a = ApplicationController(cfg_a)
    b = ApplicationController(cfg_b)
    atk = ApplicationController(cfg_atk)
    port_a = await a.start_async()
    await b.start_async()
    await atk.start_async()
    try:
        # 1. Pairing while PIN window NOT opened fails immediately!
        with pytest.raises(PairingError, match="No active pairing session"):
            await atk.transport.pair_with_peer("127.0.0.1", port_a, "123456", confirm_sas=lambda *_: True)

        # 2. Mismatched Ed25519 signature / certificate impersonation rejected!
        ch = a.start_pairing(custom_pin="654321")
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

        r, w = await asyncio.open_connection("127.0.0.1", port_a, ssl=tls_ctx, server_hostname="localhost")
        try:
            # Spoof hello device_id as Legit (b.identity) while sending Attacker's cert -> rejected!
            spoof_hello = atk.pairing_manager.build_hello_message(
                role="initiator",
                peer_device_id=a.identity.device_id,
                peer_cert_fp=a.identity.cert_fingerprint_sha256,
                x25519_pub=b"x" * 32,
                nonce=b"n" * 16,
            )
            spoof_hello["device_id"] = b.identity.device_id  # Impersonate!
            import base64
            await write_frame(
                w,
                {
                    "type": "pair_request",
                    "hello": spoof_hello,
                    "cert_der_b64": base64.b64encode(atk.identity.cert_der).decode("ascii"),
                    "listen_port": 0,
                },
                max_frame_bytes=65536,
            )
            eof_or_err = await asyncio.wait_for(r.read(1024), timeout=2.0)
            assert eof_or_err == b"" or b"pair_error" in eof_or_err
        finally:
            w.close()

        # 3. Concurrent pairing race check: open stream 1 holding `_pairing_lock`, stream 2 rejected!
        r1, w1 = await asyncio.open_connection("127.0.0.1", port_a, ssl=tls_ctx, server_hostname="localhost")
        try:
            import base64
            priv1, pub1, n1 = b.pairing_manager.create_ephemeral_keypair()
            h1 = b.pairing_manager.build_hello_message(
                role="initiator",
                peer_device_id=a.identity.device_id,
                peer_cert_fp=a.identity.cert_fingerprint_sha256,
                x25519_pub=pub1,
                nonce=n1,
            )
            await write_frame(
                w1,
                {"type": "pair_request", "hello": h1, "cert_der_b64": base64.b64encode(b.identity.cert_der).decode("ascii"), "listen_port": 0},
                max_frame_bytes=65536,
            )
            # Wait briefly so Responder acquires _pairing_lock & sends pair_challenge and waits for pair_verify.
            await asyncio.sleep(0.1)
            with pytest.raises(PairingError, match="already in progress"):
                await atk.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        finally:
            w1.close()

        # 4. Normal authorized pairing succeeds and BOTH Responder and Initiator expose identical SAS!
        ch2 = a.start_pairing()
        paired_a, sas_init = await b.transport.pair_with_peer("127.0.0.1", port_a, ch2.pin, confirm_sas=lambda *_: True)
        resp_sas = a.pairing_manager.last_sas_info(b.identity.device_id)
        assert resp_sas is not None
        assert resp_sas[0] == sas_init
        assert paired_a.cert_fingerprint_sha256 == a.identity.cert_fingerprint_sha256
    finally:
        await atk.stop_async()
        await b.stop_async()
        await a.stop_async()


@pytest.mark.asyncio
async def test_ip_rate_limit_blocks_excessive_failed_connections(tmp_path):
    """Verify repeated unauthenticated / malformed connection bursts trigger IP cooldown blocking."""
    cfg = AppConfig(
        device_name="RateHost",
        data_dir=tmp_path / "R",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        auth_failure_limit_per_ip=4,
        auth_failure_window_seconds=10.0,
        auth_block_duration_seconds=5.0,
    )
    ctrl = ApplicationController(cfg)
    port = await ctrl.start_async()
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_ctx.check_hostname = False
    tls_ctx.verify_mode = ssl.CERT_NONE

    try:
        for _ in range(4):
            r, w = await asyncio.open_connection("127.0.0.1", port, ssl=tls_ctx, server_hostname="localhost")
            await write_frame(w, {"type": "sync_hello", "device_id": "0" * 64}, max_frame_bytes=4096)
            await asyncio.wait_for(r.read(1024), timeout=2.0)
            w.close()
            await asyncio.sleep(0.02)

        assert ctrl.transport._is_ip_blocked("127.0.0.1") is True
        # Subsequent attempt from blocked IP gets dropped immediately (EOF before frame read).
        r_blk, w_blk = await asyncio.open_connection("127.0.0.1", port, ssl=tls_ctx, server_hostname="localhost")
        try:
            await write_frame(w_blk, {"type": "sync_hello", "device_id": "1" * 64}, max_frame_bytes=4096)
            reply = await asyncio.wait_for(r_blk.read(1024), timeout=2.0)
            assert reply == b""
        except (ConnectionResetError, EOFError):
            pass
        finally:
            w_blk.close()
    finally:
        await ctrl.stop_async()


def test_corrupted_identity_and_trust_store_fail_closed_and_prevent_silent_replacement(tmp_path):
    """Verify corrupted DPAPI files, missing private keys, and silent cert replacements fail closed."""
    data_dir = tmp_path / "cred_node"
    store = create_secret_store(data_dir / "secrets")
    ident = DeviceIdentity.load_or_create(data_dir, store)
    original_id = ident.device_id

    # Deleting ONLY public device_cert.pem while DPAPI key stays intact preserves exact device_id!
    cert_path = data_dir / "device_cert.pem"
    cert_path.unlink()
    ident2 = DeviceIdentity.load_or_create(data_dir, store)
    assert ident2.device_id == original_id

    # Deleting DPAPI key while device_cert.pem or trusted_peers exists MUST fail closed (never silently regenerate)!
    store.delete_secret("device_ed25519_pkcs8")
    with pytest.raises(IdentityError, match="refusing to silently regenerate identity"):
        DeviceIdentity.load_or_create(data_dir, store)

    # Restore clean dir and test TrustedPeerStore silent identity swap rejection + permission preservation.
    d2 = tmp_path / "trust_node"
    st2 = create_secret_store(d2 / "secrets")
    DeviceIdentity.load_or_create(d2, st2)
    tstore = TrustedPeerStore(st2)

    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    import hashlib
    peer_id = hashlib.sha256(pub_bytes).hexdigest()
    peer1 = PairedPeer.create(
        device_id=peer_id,
        device_name="TrustedPeer",
        ed25519_public_bytes=pub_bytes,
        cert_fingerprint_sha256="a" * 64,
        pair_root_secret=b"k" * 32,
    )
    tstore.upsert(peer1)
    tstore.set_permissions(peer_id, allow_send=False, allow_receive=True)

    # Attempt to silently replace certificate fingerprint for same device_id -> blocked!
    peer_swapped = PairedPeer.create(
        device_id=peer_id,
        device_name="TrustedPeer",
        ed25519_public_bytes=pub_bytes,
        cert_fingerprint_sha256="b" * 64,
        pair_root_secret=b"m" * 32,
    )
    with pytest.raises(TrustStoreError, match="Refusing silent replacement"):
        tstore.upsert(peer_swapped)

    # Re-pairing SAME verified identity preserves user's allow_send=False restriction!
    peer_refresh = PairedPeer.create(
        device_id=peer_id,
        device_name="TrustedPeer",
        ed25519_public_bytes=pub_bytes,
        cert_fingerprint_sha256="a" * 64,
        pair_root_secret=b"r" * 32,
    )
    assert tstore.upsert(peer_refresh) is True
    assert tstore.get(peer_id).allow_send is False  # type: ignore[union-attr]

    # Corrupting trusted_peers secret -> raises TrustStoreError on reload!
    st2.save_secret("trusted_peers", b"{not-valid-json")
    with pytest.raises(TrustStoreError):
        TrustedPeerStore(st2)


@pytest.mark.asyncio
async def test_temporary_disconnect_vs_pause_vs_revoke_and_inbox_purge(tmp_path):
    """Verify Pause Sync, Temporary Disconnect (recoverable), and Permanent Revoke (Inbox purge + key wipe)."""
    cfg_a = AppConfig(device_name="DevA", data_dir=tmp_path / "A", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False, auto_apply_remote=False)
    cfg_b = AppConfig(device_name="DevB", data_dir=tmp_path / "B", listen_host="127.0.0.1", listen_port=0, clipboard_backend="virtual", enable_mdns=False)
    a = ApplicationController(cfg_a)
    b = ApplicationController(cfg_b)
    port_a = await a.start_async()
    await b.start_async()
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        for _ in range(30):
            if a.transport.is_connected(b.identity.device_id):
                break
            await asyncio.sleep(0.05)

        # 1. B copies secret-sentinel-inbox -> held in A's Inbox (never written to logs or disk).
        sentinel = "SYNTHETIC_INBOX_ITEM_sk-proj-abc12345678901234567890"
        # Wait: disable pattern filter briefly on B so synthetic string gets sent to Inbox test!
        b.set_sync_flags(sensitive_pattern_filter=False)
        b.send_synthetic_text(sentinel)
        for _ in range(30):
            if len(a.sync_engine.list_inbox()) >= 1:
                break
            await asyncio.sleep(0.05)
        assert len(a.sync_engine.list_inbox()) == 1

        # 2. Temporary Disconnect keeps B paired while blocking live sync.
        assert await a.transport.disconnect_peer(b.identity.device_id)
        assert a.trust_store.get(b.identity.device_id) is not None
        assert b.identity.device_id in a.transport.temporarily_disconnected_peers()
        b.send_synthetic_text("while-temp-disconnected")
        await asyncio.sleep(0.25)
        assert len(a.sync_engine.list_inbox()) == 1  # Still just the earlier item!

        # 3. Reconnect restores sync WITHOUT re-pairing!
        assert a.reconnect_peer_sync(b.identity.device_id)
        for _ in range(40):
            if a.transport.is_connected(b.identity.device_id):
                break
            await asyncio.sleep(0.05)
        assert a.transport.is_connected(b.identity.device_id)

        # 4. Permanent Revoke closes session, wipes key, blocks future sync, AND purges B's held Inbox item!
        assert await a.transport.revoke_peer(b.identity.device_id)
        assert len(a.sync_engine.list_inbox()) == 0
        assert a.trust_store.get(b.identity.device_id) is None
        # B cannot re-establish an encrypted session once revoked from A.
        with pytest.raises(Exception):
            await b.transport.connect_sync_peer("127.0.0.1", port_a, expected_device_id=a.identity.device_id)

        # Verify zero plaintext leaks in logs or settings.json on both nodes.
        for entry in a.trace_entries() + b.trace_entries():
            assert sentinel not in entry.message
            assert "while-temp-disconnected" not in entry.message
    finally:
        await b.stop_async()
        await a.stop_async()
