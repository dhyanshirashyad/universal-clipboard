"""Tests for DPAPI secret storage, Ed25519 identity, trusted peers, AEAD E2EE, and pairing."""

from __future__ import annotations

import hashlib
import sys

import pytest

from uclip.crypto import (
    CipherError,
    DeviceIdentity,
    EncryptedEnvelope,
    PairingError,
    PairingManager,
    ReplayError,
    SessionCipher,
)
from uclip.storage import PairedPeer, SecretStoreError, TrustedPeerStore, create_secret_store


def test_secret_store_roundtrip_and_tamper(tmp_path):
    store = create_secret_store(tmp_path / "secrets")
    if sys.platform == "win32":
        assert store.protection_level == "windows_dpapi_current_user"

    secret = b"synthetic-secret-material-32bytes"
    store.save_secret("test_blob", secret)
    assert store.load_secret("test_blob") == secret

    if sys.platform == "win32":
        blob_path = tmp_path / "secrets" / "test_blob.dpapi"
        raw = bytearray(blob_path.read_bytes())
        assert secret not in raw
        raw[-1] ^= 0xFF
        blob_path.write_bytes(bytes(raw))
        with pytest.raises(SecretStoreError):
            store.load_secret("test_blob")

    store.delete_secret("test_blob")
    assert store.load_secret("test_blob") is None


def test_device_identity_persists_and_signs(tmp_path):
    store = create_secret_store(tmp_path / "secrets")
    id1 = DeviceIdentity.load_or_create(tmp_path, store)
    id2 = DeviceIdentity.load_or_create(tmp_path, store)

    assert id1.device_id == id2.device_id
    assert id1.cert_fingerprint_sha256 == id2.cert_fingerprint_sha256
    assert len(id1.device_id) == 64

    msg = b"uclip-signature-check"
    sig = id1.sign(msg)
    assert DeviceIdentity.verify_signature(id1.ed25519_public_bytes, sig, msg)
    assert not DeviceIdentity.verify_signature(id1.ed25519_public_bytes, sig, msg + b"!")


def test_trusted_peer_store_crud_and_revocation(tmp_path):
    store = create_secret_store(tmp_path / "secrets")
    ts = TrustedPeerStore(store)
    pub_bytes = b"\x01" * 32
    peer_id = hashlib.sha256(pub_bytes).hexdigest()
    peer = PairedPeer.create(
        device_id=peer_id,
        device_name="PeerA",
        ed25519_public_bytes=pub_bytes,
        cert_fingerprint_sha256="b" * 64,
        pair_root_secret=b"\x02" * 32,
        last_host="127.0.0.1",
        last_port=45000,
    )
    ts.upsert(peer)

    reloaded = TrustedPeerStore(store)
    loaded = reloaded.get(peer_id)
    assert loaded is not None
    assert loaded.device_name == "PeerA"
    assert reloaded.is_trusted_cert(peer_id, "B" * 64)
    assert not reloaded.is_trusted_cert(peer_id, "c" * 64)

    assert reloaded.set_permissions(peer_id, allow_send=False)
    assert reloaded.get(peer_id).allow_send is False

    assert reloaded.revoke(peer_id)
    assert reloaded.get(peer_id) is None


def test_session_cipher_aead_tamper_and_replay():
    dev_a = "1" * 64
    dev_b = "2" * 64
    pair_root = b"\x11" * 32
    eph_shared = b"\x22" * 32
    salt = SessionCipher.compute_session_salt(b"\x01" * 16, b"\x02" * 16)

    cipher_a = SessionCipher(
        local_device_id=dev_a,
        peer_device_id=dev_b,
        session_id="sess-001",
        pair_root_secret=pair_root,
        ephemeral_shared=eph_shared,
        session_salt=salt,
    )
    cipher_b = SessionCipher(
        local_device_id=dev_b,
        peer_device_id=dev_a,
        session_id="sess-001",
        pair_root_secret=pair_root,
        ephemeral_shared=eph_shared,
        session_salt=salt,
    )

    env1 = cipher_a.encrypt_json(
        msg_type="clipboard_event",
        event_id="evt-1",
        origin_device_id=dev_a,
        lamport_clock=1,
        origin_seq=1,
        created_at_ms=1_700_000_000_000,
        ttl_seconds=120,
        payload={"text": "synthetic café"},
    )
    assert cipher_b.decrypt_json(env1) == {"text": "synthetic café"}

    # Replay of same counter must fail.
    with pytest.raises(ReplayError):
        cipher_b.decrypt_json(env1)

    # Tampered AAD metadata (lamport_clock) must fail AEAD authentication.
    env2 = cipher_a.encrypt_json(
        msg_type="clipboard_event",
        event_id="evt-2",
        origin_device_id=dev_a,
        lamport_clock=2,
        origin_seq=2,
        created_at_ms=1_700_000_000_001,
        ttl_seconds=120,
        payload={"text": "second"},
    )
    tampered_aad = EncryptedEnvelope(
        protocol_version=env2.protocol_version,
        msg_type=env2.msg_type,
        event_id=env2.event_id,
        origin_device_id=env2.origin_device_id,
        target_device_id=env2.target_device_id,
        lamport_clock=999,
        origin_seq=env2.origin_seq,
        created_at_ms=env2.created_at_ms,
        ttl_seconds=env2.ttl_seconds,
        session_id=env2.session_id,
        msg_counter=env2.msg_counter,
        nonce_b64=env2.nonce_b64,
        ciphertext_b64=env2.ciphertext_b64,
    )
    with pytest.raises(CipherError):
        cipher_b.decrypt_json(tampered_aad)

    # Valid envelope still decrypts after rejected tampered frame.
    assert cipher_b.decrypt_json(env2) == {"text": "second"}


def test_pairing_lockout_and_single_use_pin(tmp_path):
    s_a = create_secret_store(tmp_path / "a")
    s_b = create_secret_store(tmp_path / "b")
    id_a = DeviceIdentity.load_or_create(tmp_path / "da", s_a)
    id_b = DeviceIdentity.load_or_create(tmp_path / "db", s_b)
    pm_a = PairingManager(id_a, "A", max_attempts=3)
    pm_b = PairingManager(id_b, "B", max_attempts=3)

    ch = pm_a.start_challenge(custom_pin="654321")
    priv_b, pub_b, nonce_b = pm_b.create_ephemeral_keypair()
    priv_a, pub_a, nonce_a = pm_a.create_ephemeral_keypair()

    hello_b = pm_b.build_hello_message(
        role="initiator",
        peer_device_id=id_a.device_id,
        peer_cert_fp=id_a.cert_fingerprint_sha256,
        x25519_pub=pub_b,
        nonce=nonce_b,
    )
    v = pm_a.verify_peer_hello(peer_role="initiator", hello=hello_b, peer_cert_der=id_b.cert_der)

    # Three wrong PIN attempts must lock out the pairing session.
    import base64

    for attempt in range(3):
        bad_t = pm_b.build_initiator_transcript(
            pin="000000",
            self_x25519_priv=priv_b,
            self_x25519_pub=pub_b,
            self_nonce=nonce_b,
            peer_id=id_a.device_id,
            peer_cert_fp=id_a.cert_fingerprint_sha256,
            peer_x25519_pub=pub_a,
            peer_nonce=nonce_a,
        )
        with pytest.raises(PairingError):
            pm_a.complete_responder_verification(
                self_x25519_priv=priv_a,
                self_x25519_pub=pub_a,
                self_nonce=nonce_a,
                peer_id=v[0],
                peer_name=v[1],
                peer_ed25519_pub=v[2],
                peer_cert_fp=v[3],
                peer_x25519_pub=v[4],
                peer_nonce=v[5],
                initiator_proof_b64=base64.b64encode(bad_t.initiator_proof()).decode("ascii"),
            )
    assert pm_a.active_challenge() is None
