"""Tests for V0.14 ChromeOS Manifest V3 extension and WebSocket uclip-v1 bridge."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.e2ee import EncryptedEnvelope, SessionCipher
from uclip.crypto.identity import DeviceIdentity
from uclip.crypto.pairing import PairingManager
from uclip.storage.secret_store import create_secret_store

ROOT = Path(__file__).resolve().parents[1]


async def _ws_connect(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    writer.write(req)
    await writer.drain()
    resp = await reader.readuntil(b"\r\n\r\n")
    assert b"101 Switching Protocols" in resp
    return reader, writer


async def _ws_send_json(writer: asyncio.StreamWriter, obj: dict) -> None:
    data = json.dumps(obj).encode("utf-8")
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    n = len(data)
    if n < 126:
        hdr = bytes([0x81, 0x80 | n])
    elif n < 65536:
        hdr = struct.pack("!BBH", 0x81, 0x80 | 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
    writer.write(hdr + mask + masked)
    await writer.drain()


async def _ws_recv_json(reader: asyncio.StreamReader) -> dict:
    hdr = await reader.readexactly(2)
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    payload = await reader.readexactly(length)
    return json.loads(payload.decode("utf-8"))


def test_chromeos_manifest_v3_permissions():
    manifest = json.loads((ROOT / "chromeos" / "extension" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert int(manifest["minimum_chrome_version"]) >= 116
    assert set(["offscreen", "clipboardRead", "clipboardWrite", "storage"]).issubset(manifest["permissions"])
    assert manifest["background"]["service_worker"] == "service_worker.js"


def test_chromeos_chacha20poly1305_matches_protocol_vectors():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not installed for JS crypto vector check")
    vectors = json.loads((ROOT / "protocol" / "v1-text-vectors.json").read_text(encoding="utf-8"))
    script = (
        "import fs from 'node:fs';\n"
        f"import {{ openChaCha20Poly1305 }} from '{(ROOT / 'chromeos/extension/crypto/chacha20poly1305.js').as_posix()}';\n"
        f"const v = JSON.parse(fs.readFileSync('{(ROOT / 'protocol/v1-text-vectors.json').as_posix()}', 'utf8'));\n"
        "const key = Uint8Array.from(Buffer.from(v.session.low_to_high_key, 'hex'));\n"
        "const env = v.session.frame.envelope;\n"
        "const aad = new TextEncoder().encode(v.session.aad);\n"
        "const nonce = Uint8Array.from(Buffer.from(env.nonce_b64, 'base64'));\n"
        "const ct = Uint8Array.from(Buffer.from(env.ciphertext_b64, 'base64'));\n"
        "const pt = openChaCha20Poly1305(key, nonce, ct, aad);\n"
        "const obj = JSON.parse(new TextDecoder().decode(pt));\n"
        "if (obj.ready !== true) throw new Error('bad vector');\n"
        "console.log('OK');\n"
    )
    proc = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout


async def test_chromeos_ws_bridge_pair_bidirectional_sync_and_security_gates(tmp_path):
    win_dir = tmp_path / "win"
    cb = VirtualClipboardAdapter("Windows")
    app = ApplicationController(
        AppConfig(
            device_name="Windows Host",
            data_dir=win_dir,
            listen_host="127.0.0.1",
            listen_port=0,
            enable_ws_bridge=True,
            listen_ws_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=cb,
        log_level=logging.ERROR,
    )
    await app.start_async()
    assert app.ws_bridge is not None
    ws_port = app.ws_bridge.bound_port
    assert ws_port > 0

    try:
        # Untrusted sync_hello must be rejected
        r_bad, w_bad = await _ws_connect("127.0.0.1", ws_port)
        await _ws_send_json(w_bad, {"type": "sync_hello", "device_id": "ff" * 32})
        rej = await _ws_recv_json(r_bad)
        assert rej["type"] == "sync_rejected"
        w_bad.close()

        # Pair ChromeOS client
        ch = app.start_pairing()
        cr_dir = tmp_path / "chromeos"
        cr_id = DeviceIdentity.load_or_create(cr_dir / "id.json", secret_store=create_secret_store(cr_dir))
        cr_pair = PairingManager(cr_id, "ChromeOS")

        r, w = await _ws_connect("127.0.0.1", ws_port)
        priv, pub, nonce = cr_pair.create_ephemeral_keypair()
        hello = cr_pair.build_hello_message(
            role="initiator",
            peer_device_id=app.identity.device_id,
            peer_cert_fp=app.identity.cert_fingerprint_sha256,
            x25519_pub=pub,
            nonce=nonce,
        )
        await _ws_send_json(
            w,
            {
                "type": "pair_request",
                "platform_family": "chromeos",
                "cert_der_b64": base64.b64encode(cr_id.cert_der).decode("ascii"),
                "hello": hello,
            },
        )
        chal = await _ws_recv_json(r)
        assert chal["type"] == "pair_challenge"
        secrets = cr_pair.build_initiator_transcript(
            pin=ch.pin,
            self_x25519_priv=priv,
            self_x25519_pub=pub,
            self_nonce=nonce,
            peer_id=app.identity.device_id,
            peer_cert_fp=app.identity.cert_fingerprint_sha256,
            peer_x25519_pub=base64.b64decode(chal["hello"]["x25519_pub_b64"]),
            peer_nonce=base64.b64decode(chal["hello"]["nonce_b64"]),
        )
        await _ws_send_json(w, {"type": "pair_verify", "proof_b64": base64.b64encode(secrets.initiator_proof()).decode("ascii")})
        conf = await _ws_recv_json(r)
        assert conf["type"] == "pair_confirm"
        w.close()

        stored = app.trust_store.get(cr_id.device_id)
        assert stored is not None
        assert stored.platform_family == "chromeos"

        # Open authenticated sync session
        r2, w2 = await _ws_connect("127.0.0.1", ws_port)
        s_priv, s_pub, s_nonce = cr_pair.create_ephemeral_keypair()
        await _ws_send_json(
            w2,
            {
                "type": "sync_hello",
                "device_id": cr_id.device_id,
                "x25519_pub_b64": base64.b64encode(s_pub).decode("ascii"),
                "nonce_b64": base64.b64encode(s_nonce).decode("ascii"),
            },
        )
        ack = await _ws_recv_json(r2)
        assert ack["type"] == "sync_ack"
        apub = base64.b64decode(ack["x25519_pub_b64"])
        anonce = base64.b64decode(ack["nonce_b64"])
        s_shared = s_priv.exchange(X25519PublicKey.from_public_bytes(apub))
        salt = hashlib.sha256(min(s_nonce, anonce) + max(s_nonce, anonce)).digest()
        sid = hashlib.sha256(salt + b":uclip-sid").hexdigest()[:24]
        cipher = SessionCipher(
            local_device_id=cr_id.device_id,
            peer_device_id=app.identity.device_id,
            session_id=sid,
            pair_root_secret=secrets.pair_root_secret,
            ephemeral_shared=s_shared,
            session_salt=salt,
        )
        win_ready = await _ws_recv_json(r2)
        assert cipher.decrypt_json(EncryptedEnvelope.from_dict(win_ready["envelope"]))["ready"] is True
        my_ready = cipher.encrypt_json(
            msg_type="sync_ready",
            event_id=sid,
            origin_device_id=cr_id.device_id,
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=60,
            payload={"ready": True, "device_id": cr_id.device_id, "lamport_clock": 0, "features": ["clipboard_text_v1", "clipboard_text_only_v1"]},
        )
        await _ws_send_json(w2, {"type": "sync_ready", "envelope": my_ready.to_dict()})

        # ChromeOS -> Windows
        ev_id = "11223344556677889900aabbccddeeff"
        text = "From ChromeOS ✓"
        raw = text.encode("utf-8")
        ev_env = cipher.encrypt_json(
            msg_type="clipboard_event",
            event_id=ev_id,
            origin_device_id=cr_id.device_id,
            lamport_clock=1,
            origin_seq=1,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=120,
            payload={
                "event_id": ev_id,
                "origin_device_id": cr_id.device_id,
                "origin_device_name": "ChromeOS",
                "lamport_clock": 1,
                "origin_seq": 1,
                "created_at_ms": int(time.time() * 1000),
                "ttl_seconds": 120,
                "content_type": "text/plain;charset=utf-8",
                "text": text,
                "content_sha256": hashlib.sha256(raw).hexdigest(),
                "byte_length": len(raw),
            },
        )
        await _ws_send_json(w2, {"type": "clipboard_event", "envelope": ev_env.to_dict()})
        rec = await _ws_recv_json(r2)
        assert cipher.decrypt_json(EncryptedEnvelope.from_dict(rec["envelope"]))["outcome"] == "applied_to_os"
        assert cb.read_text().text == text

        # Windows -> ChromeOS
        win_seq = cb.set_local_text("From Windows to ChromeOS")
        app.sync_engine.handle_local_change(win_seq)
        pushed = await _ws_recv_json(r2)
        assert cipher.decrypt_json(EncryptedEnvelope.from_dict(pushed["envelope"]))["text"] == "From Windows to ChromeOS"

        w2.close()
    finally:
        await app.stop_async()
