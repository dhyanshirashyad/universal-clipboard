"""Conformance and Windows representation gates for the companion profile."""

from dataclasses import replace
import json
from pathlib import Path
import runpy
import pytest

from uclip.crypto.e2ee import EncryptedEnvelope, SessionCipher
from uclip.network.capabilities import TEXT_PROFILE_MAX_BYTES, fits_text_profile
from uclip.sync.models import BUNDLE_CONTENT_TYPE, ClipboardEvent

ROOT = Path(__file__).resolve().parents[1]


def test_versioned_vectors_are_reproducible_and_open_in_python():
    wire = json.loads((ROOT / "protocol" / "v1-text-vectors.json").read_text(encoding="utf-8"))
    assert wire == runpy.run_path(str(ROOT / "scripts" / "generate_protocol_vectors.py"))["vectors"]()
    pair, session = wire["pair"], wire["session"]
    envelope = EncryptedEnvelope.from_dict(session["frame"]["envelope"])
    receiver = SessionCipher(
        local_device_id=pair["responder"], peer_device_id=pair["initiator"],
        session_id=session["id"], pair_root_secret=bytes.fromhex(pair["root"]),
        ephemeral_shared=bytes.fromhex(session["shared"]), session_salt=bytes.fromhex(session["salt"]),
    )
    assert receiver.decrypt_json(envelope)["features"] == ["clipboard_text_v1"]


def test_text_profile_limits_preserve_legacy_formats_and_size():
    item = ClipboardEvent.create_text(
        origin_device_id="10" * 32, origin_device_name="Test", lamport_clock=1,
        origin_seq=1, text="✓", ttl_seconds=120,
    )
    limit = 2 * 1024 * 1024
    assert fits_text_profile(item, limit)
    assert not fits_text_profile(replace(item, content_type=BUNDLE_CONTENT_TYPE), limit)
    assert not fits_text_profile(replace(item, byte_length=TEXT_PROFILE_MAX_BYTES + 1), limit)
    assert not fits_text_profile(replace(item, text="abc\0def"), limit)


def test_on_demand_pull_candidate_respects_privacy_expiry_and_non_forwarding(tmp_path):
    import logging
    import time
    from uclip.clipboard import VirtualClipboardAdapter
    from uclip.config import AppConfig
    from uclip.sync.engine import SyncEngine

    clipboard = VirtualClipboardAdapter("Windows test")
    cfg = AppConfig(
        device_name="Windows test",
        data_dir=tmp_path,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0,
        history_enabled=False,
        privacy_log_enabled=False,
    )
    engine = SyncEngine(
        device_id="10" * 32,
        device_name="Windows test",
        config=cfg,
        clipboard=clipboard,
        logger=logging.getLogger("test.pull"),
        has_eligible_peers=lambda: False,
    )
    peer_id = "20" * 32

    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)

    seq = clipboard.set_local_text("Fresh offline Windows text")
    assert engine.handle_local_change(seq) is None
    status, candidate = engine.get_pull_candidate_for_peer(peer_id)
    assert status == "available"
    assert candidate is not None
    assert candidate.text == "Fresh offline Windows text"

    # Private mode clears the pull slot and rejects retrieval.
    engine.set_private_mode(True)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("rejected_policy", None)
    engine.set_private_mode(False)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)

    # Expired candidate is cleared and reported as expired.
    seq2 = clipboard.set_local_text("Expiring text")
    engine.handle_local_change(seq2)
    status, candidate = engine.get_pull_candidate_for_peer(peer_id)
    assert status == "available" and candidate is not None
    engine._latest_pull_candidate = replace(
        candidate, created_at_ms=int(time.time() * 1000) - 125_000
    )
    assert engine.get_pull_candidate_for_peer(peer_id) == ("expired", None)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)

    # Remote apply clears the pull slot (non-forwarding).
    seq3 = clipboard.set_local_text("Local before remote")
    engine.handle_local_change(seq3)
    assert engine.get_pull_candidate_for_peer(peer_id)[0] == "available"
    remote = ClipboardEvent.create_text(
        origin_device_id=peer_id,
        origin_device_name="Phone",
        lamport_clock=10,
        origin_seq=1,
        text="From phone",
        ttl_seconds=120,
    )
    engine.handle_remote_event(remote)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)


async def test_controller_e2e_on_demand_pull_and_policy_gates(tmp_path):
    import asyncio
    import base64
    import hashlib
    import logging
    import os
    import time
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from uclip.app.controller import ApplicationController
    from uclip.clipboard import VirtualClipboardAdapter
    from uclip.config import AppConfig
    from uclip.crypto.e2ee import EncryptedEnvelope, SessionCipher
    from uclip.crypto.identity import DeviceIdentity
    from uclip.crypto.pairing import PairingManager, build_text_companion_invitation, parse_pairing_uri
    from uclip.network.framing import read_frame, write_frame
    from uclip.storage.secret_store import create_secret_store

    win_dir = tmp_path / "win"
    win_dir.mkdir()
    clipboard = VirtualClipboardAdapter("Windows host")
    app = ApplicationController(
        AppConfig(
            device_name="Windows host",
            data_dir=win_dir,
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            history_sync_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=clipboard,
        log_level=logging.ERROR,
    )
    port = await app.start_async()
    try:
        challenge = app.start_pairing()
        inv = {
            "host": "127.0.0.1",
            "port": port,
            "pin": challenge.pin,
            "cert_fingerprint_sha256": app.identity.cert_fingerprint_sha256,
        }

        mob_dir = tmp_path / "mob"
        mob_dir.mkdir()
        mob_id = DeviceIdentity.load_or_create(
            mob_dir / "id.json",
            secret_store=create_secret_store(mob_dir),
        )
        mob_pairing = PairingManager(mob_id, "iPhone test")
        client_ssl = mob_id.create_tls_context(is_server=False)

        # Pair over TLS
        r, w = await asyncio.open_connection(inv["host"], inv["port"], ssl=client_ssl, server_hostname="localhost")
        priv_eph, pub_eph, nonce = mob_pairing.create_ephemeral_keypair()
        hello = mob_pairing.build_hello_message(
            role="initiator",
            peer_device_id=app.identity.device_id,
            peer_cert_fp=inv["cert_fingerprint_sha256"],
            x25519_pub=pub_eph,
            nonce=nonce,
        )
        await write_frame(
            w,
            {
                "type": "pair_request",
                "cert_der_b64": base64.b64encode(mob_id.cert_der).decode("ascii"),
                "platform_family": "ios",
                "is_simulated": True,
                "hello": hello,
            },
            max_frame_bytes=16384,
        )
        chal = await read_frame(r, max_frame_bytes=16384)
        assert chal["type"] == "pair_challenge"
        secrets = mob_pairing.build_initiator_transcript(
            pin=inv["pin"],
            self_x25519_priv=priv_eph,
            self_x25519_pub=pub_eph,
            self_nonce=nonce,
            peer_id=app.identity.device_id,
            peer_cert_fp=inv["cert_fingerprint_sha256"],
            peer_x25519_pub=base64.b64decode(chal["hello"]["x25519_pub_b64"]),
            peer_nonce=base64.b64decode(chal["hello"]["nonce_b64"]),
        )
        await write_frame(
            w,
            {"type": "pair_verify", "proof_b64": base64.b64encode(secrets.initiator_proof()).decode()},
            max_frame_bytes=16384,
        )
        conf = await read_frame(r, max_frame_bytes=16384)
        assert conf["type"] == "pair_confirm"
        w.close()
        await w.wait_closed()

        # Copy on Windows while iOS is disconnected
        clipboard.set_local_text("Cold-connect Windows text")
        await asyncio.sleep(0.05)

        # Cold connect with text_only + clipboard_pull_v1
        r2, w2 = await asyncio.open_connection(inv["host"], inv["port"], ssl=client_ssl, server_hostname="localhost")
        s_priv, s_pub, s_nonce = mob_pairing.create_ephemeral_keypair()
        s_sig = mob_id.sign(
            b"|".join(
                [
                    b"uclip-v1-sync-auth",
                    b"initiator",
                    mob_id.device_id.encode("ascii"),
                    app.identity.device_id.encode("ascii"),
                    mob_id.cert_fingerprint_sha256.encode("ascii"),
                    inv["cert_fingerprint_sha256"].encode("ascii"),
                    s_pub,
                    s_nonce,
                ]
            )
        )
        s_hello = {
            "type": "sync_hello",
            "device_id": mob_id.device_id,
            "x25519_pub_b64": base64.b64encode(s_pub).decode("ascii"),
            "nonce_b64": base64.b64encode(s_nonce).decode("ascii"),
            "signature_b64": base64.b64encode(s_sig).decode("ascii"),
        }
        await write_frame(w2, s_hello, max_frame_bytes=16384)
        ack = await read_frame(r2, max_frame_bytes=16384)
        assert ack["type"] == "sync_ack"
        apub = base64.b64decode(ack["x25519_pub_b64"])
        anonce = base64.b64decode(ack["nonce_b64"])
        s_shared = s_priv.exchange(X25519PublicKey.from_public_bytes(apub))
        salt = hashlib.sha256(min(s_nonce, anonce) + max(s_nonce, anonce)).digest()
        sid = hashlib.sha256(salt + b":uclip-sid").hexdigest()[:24]
        cipher = SessionCipher(
            local_device_id=mob_id.device_id,
            peer_device_id=app.identity.device_id,
            session_id=sid,
            pair_root_secret=secrets.pair_root_secret,
            ephemeral_shared=s_shared,
            session_salt=salt,
        )
        win_ready = await read_frame(r2, max_frame_bytes=16384)
        win_ready_payload = cipher.decrypt_json(EncryptedEnvelope.from_dict(win_ready["envelope"]))
        assert "clipboard_pull_v1" in win_ready_payload["features"]

        my_ready = cipher.encrypt_json(
            msg_type="sync_ready",
            event_id=sid,
            origin_device_id=mob_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=60,
            payload={
                "ready": True,
                "device_id": mob_id.device_id,
                "lamport_clock": 0,
                "features": ["clipboard_text_v1", "clipboard_text_only_v1", "clipboard_pull_v1"],
            },
        )
        await write_frame(w2, {"type": "sync_ready", "envelope": my_ready.to_dict()}, max_frame_bytes=16384)

        # Send clipboard_pull_request
        req_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        req_env = cipher.encrypt_json(
            msg_type="clipboard_pull_request",
            event_id=req_id,
            origin_device_id=mob_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={"request_id": req_id, "requester_device_id": mob_id.device_id, "lamport_clock": 0},
        )
        await write_frame(w2, {"type": "clipboard_pull_request", "envelope": req_env.to_dict()}, max_frame_bytes=16384)

        resp_msg = await read_frame(r2, max_frame_bytes=800 * 1024)
        assert resp_msg["type"] == "clipboard_pull_response"
        resp_payload = cipher.decrypt_json(EncryptedEnvelope.from_dict(resp_msg["envelope"]))
        assert resp_payload["status"] == "available"

        ev_msg = await read_frame(r2, max_frame_bytes=800 * 1024)
        assert ev_msg["type"] == "clipboard_event"
        ev_payload = cipher.decrypt_json(EncryptedEnvelope.from_dict(ev_msg["envelope"]))
        assert ev_payload["text"] == "Cold-connect Windows text"

        # Private mode policy rejection
        app.set_private_mode(True)
        req_id2 = "b1b2c3d4e5f60718293a4b5c6d7e8f90"
        req_env2 = cipher.encrypt_json(
            msg_type="clipboard_pull_request",
            event_id=req_id2,
            origin_device_id=mob_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={"request_id": req_id2, "requester_device_id": mob_id.device_id, "lamport_clock": 0},
        )
        await write_frame(w2, {"type": "clipboard_pull_request", "envelope": req_env2.to_dict()}, max_frame_bytes=16384)
        resp_msg2 = await read_frame(r2, max_frame_bytes=800 * 1024)
        resp_payload2 = cipher.decrypt_json(EncryptedEnvelope.from_dict(resp_msg2["envelope"]))
        assert resp_payload2["status"] == "rejected_policy"

        # Exiting private mode must not resurrect the cleared pull candidate (slot stays empty)
        app.set_private_mode(False)
        req_id3 = "c1b2c3d4e5f60718293a4b5c6d7e8f90"
        req_env3 = cipher.encrypt_json(
            msg_type="clipboard_pull_request",
            event_id=req_id3,
            origin_device_id=mob_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={"request_id": req_id3, "requester_device_id": mob_id.device_id, "lamport_clock": 0},
        )
        await write_frame(w2, {"type": "clipboard_pull_request", "envelope": req_env3.to_dict()}, max_frame_bytes=16384)
        resp_msg3 = await read_frame(r2, max_frame_bytes=800 * 1024)
        resp_payload3 = cipher.decrypt_json(EncryptedEnvelope.from_dict(resp_msg3["envelope"]))
        assert resp_payload3["status"] == "empty"

        # Per-peer allow_send=False blocks retrieval even when fresh text exists
        app.trust_store.set_permissions(mob_id.device_id, allow_send=False)
        app.transport.refresh_live_peer(mob_id.device_id)
        clipboard.set_local_text("Fresh text blocked by peer policy")
        await asyncio.sleep(0.05)
        req_id4 = "d1b2c3d4e5f60718293a4b5c6d7e8f90"
        req_env4 = cipher.encrypt_json(
            msg_type="clipboard_pull_request",
            event_id=req_id4,
            origin_device_id=mob_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={"request_id": req_id4, "requester_device_id": mob_id.device_id, "lamport_clock": 0},
        )
        await write_frame(w2, {"type": "clipboard_pull_request", "envelope": req_env4.to_dict()}, max_frame_bytes=16384)
        resp_msg4 = await read_frame(r2, max_frame_bytes=800 * 1024)
        resp_payload4 = cipher.decrypt_json(EncryptedEnvelope.from_dict(resp_msg4["envelope"]))
        assert resp_payload4["status"] == "rejected_policy"

        # Spoofed requester_device_id is ignored (no pull response returned)
        spoof_id = "e1b2c3d4e5f60718293a4b5c6d7e8f90"
        spoof_env = cipher.encrypt_json(
            msg_type="clipboard_pull_request",
            event_id=spoof_id,
            origin_device_id=mob_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={"request_id": spoof_id, "requester_device_id": "ff" * 32, "lamport_clock": 0},
        )
        await write_frame(w2, {"type": "clipboard_pull_request", "envelope": spoof_env.to_dict()}, max_frame_bytes=16384)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(read_frame(r2, max_frame_bytes=800 * 1024), timeout=0.15)

        w2.close()
        await w2.wait_closed()
    finally:
        await app.stop_async()


async def test_windows_accepts_macos_platform_family_pairing_and_sync(tmp_path):
    import asyncio
    import base64
    import hashlib
    import logging
    import time
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from uclip.app.controller import ApplicationController
    from uclip.clipboard import VirtualClipboardAdapter
    from uclip.config import AppConfig
    from uclip.crypto.e2ee import EncryptedEnvelope, SessionCipher
    from uclip.crypto.identity import DeviceIdentity
    from uclip.crypto.pairing import PairingManager
    from uclip.network.framing import read_frame, write_frame
    from uclip.storage.secret_store import create_secret_store

    win_dir = tmp_path / "win"
    win_dir.mkdir()
    clipboard = VirtualClipboardAdapter("Windows host")
    app = ApplicationController(
        AppConfig(
            device_name="Windows host",
            data_dir=win_dir,
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            history_sync_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=clipboard,
        log_level=logging.ERROR,
    )
    port = await app.start_async()
    try:
        challenge = app.start_pairing()
        mac_dir = tmp_path / "mac"
        mac_dir.mkdir()
        mac_id = DeviceIdentity.load_or_create(
            mac_dir / "id.json",
            secret_store=create_secret_store(mac_dir),
        )
        mac_pairing = PairingManager(mac_id, "MacBook Pro")
        client_ssl = mac_id.create_tls_context(is_server=False)

        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=client_ssl, server_hostname="localhost")
        priv_eph, pub_eph, nonce = mac_pairing.create_ephemeral_keypair()
        hello = mac_pairing.build_hello_message(
            role="initiator",
            peer_device_id=app.identity.device_id,
            peer_cert_fp=app.identity.cert_fingerprint_sha256,
            x25519_pub=pub_eph,
            nonce=nonce,
        )
        await write_frame(
            w,
            {
                "type": "pair_request",
                "cert_der_b64": base64.b64encode(mac_id.cert_der).decode("ascii"),
                "platform_family": "macos",
                "is_simulated": False,
                "hello": hello,
            },
            max_frame_bytes=16384,
        )
        chal = await read_frame(r, max_frame_bytes=16384)
        assert chal["type"] == "pair_challenge"
        secrets = mac_pairing.build_initiator_transcript(
            pin=challenge.pin,
            self_x25519_priv=priv_eph,
            self_x25519_pub=pub_eph,
            self_nonce=nonce,
            peer_id=app.identity.device_id,
            peer_cert_fp=app.identity.cert_fingerprint_sha256,
            peer_x25519_pub=base64.b64decode(chal["hello"]["x25519_pub_b64"]),
            peer_nonce=base64.b64decode(chal["hello"]["nonce_b64"]),
        )
        await write_frame(
            w,
            {"type": "pair_verify", "proof_b64": base64.b64encode(secrets.initiator_proof()).decode()},
            max_frame_bytes=16384,
        )
        conf = await read_frame(r, max_frame_bytes=16384)
        assert conf["type"] == "pair_confirm"
        w.close()
        await w.wait_closed()

        stored = app.trust_store.get(mac_id.device_id)
        assert stored is not None
        assert stored.platform_family == "macos"
    finally:
        await app.stop_async()
