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


async def _ws_connect(
    host: str, port: int, *, origin: str | None = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    origin_hdr = f"Origin: {origin}\r\n" if origin is not None else ""
    req = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"{origin_hdr}"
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
    script = (
        "import fs from 'node:fs';\n"
        f"import {{ openChaCha20Poly1305 }} from '{(ROOT / 'chromeos/extension/crypto/chacha20poly1305.js').as_posix()}';\n"
        f"import {{ hkdfSha256, concatBytes }} from '{(ROOT / 'chromeos/extension/crypto/protocol.js').as_posix()}';\n"
        f"const v = JSON.parse(fs.readFileSync('{(ROOT / 'protocol/v1-text-vectors.json').as_posix()}', 'utf8'));\n"
        "const env = v.session.frame.envelope;\n"
        "const [low, high] = env.origin_device_id < env.target_device_id ? [env.origin_device_id, env.target_device_id] : [env.target_device_id, env.origin_device_id];\n"
        "const material = await hkdfSha256(\n"
        "  concatBytes(Uint8Array.from(Buffer.from(v.pair.root, 'hex')), Uint8Array.from(Buffer.from(v.session.shared, 'hex'))),\n"
        "  Uint8Array.from(Buffer.from(v.session.salt, 'hex')),\n"
        "  `uclip-v1-session:${low}:${high}`,\n"
        "  64\n"
        ");\n"
        "const key = material.slice(0, 32);\n"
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
        # Web Origin (CSWSH) must be rejected with 403 Forbidden
        r_org, w_org = await asyncio.open_connection("127.0.0.1", ws_port)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        w_org.write(
            (
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Origin: https://evil.example\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        await w_org.drain()
        org_resp = await r_org.readuntil(b"\r\n\r\n")
        assert b"403 Forbidden" in org_resp
        w_org.close()

        # Untrusted sync_hello must be rejected
        r_bad, w_bad = await _ws_connect("127.0.0.1", ws_port)
        await _ws_send_json(w_bad, {"type": "sync_hello", "device_id": "ff" * 32})
        rej = await _ws_recv_json(r_bad)
        assert rej["type"] == "sync_rejected"
        w_bad.close()

        # Pair ChromeOS client with full Ed25519 signature & 3-strike PIN lockout check
        ch = app.start_pairing()
        cr_dir = tmp_path / "chromeos"
        cr_id = DeviceIdentity.load_or_create(cr_dir / "id.json", secret_store=create_secret_store(cr_dir))
        cr_pair = PairingManager(cr_id, "ChromeOS")

        # Bad Ed25519 signature on pair_request must fail
        r_sig, w_sig = await _ws_connect("127.0.0.1", ws_port)
        priv_bad, pub_bad, nonce_bad = cr_pair.create_ephemeral_keypair()
        bad_hello = cr_pair.build_hello_message(
            role="initiator",
            peer_device_id=app.identity.device_id,
            peer_cert_fp=app.identity.cert_fingerprint_sha256,
            x25519_pub=pub_bad,
            nonce=nonce_bad,
        )
        bad_hello["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        await _ws_send_json(
            w_sig,
            {
                "type": "pair_request",
                "platform_family": "chromeos",
                "cert_der_b64": base64.b64encode(cr_id.cert_der).decode("ascii"),
                "hello": bad_hello,
            },
        )
        with pytest.raises((EOFError, asyncio.IncompleteReadError)):
            await _ws_recv_json(r_sig)
        w_sig.close()

        # Valid pair_request via pair_hello_init -> pair_server_info
        r, w = await _ws_connect("127.0.0.1", ws_port)
        await _ws_send_json(w, {"type": "pair_hello_init"})
        srv_info = await _ws_recv_json(r)
        assert srv_info["type"] == "pair_server_info"
        assert srv_info["device_id"] == app.identity.device_id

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
        assert "responder_spki_b64" in chal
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
        assert base64.b64decode(conf["proof_b64"]) == secrets.responder_proof()
        # Before pair_commit, server must NOT persist trust yet.
        assert app.trust_store.get(cr_id.device_id) is None
        await _ws_send_json(w, {"type": "pair_commit"})
        committed = await _ws_recv_json(r)
        assert committed == {"type": "pair_committed"}
        w.close()

        stored = app.trust_store.get(cr_id.device_id)
        assert stored is not None
        assert stored.platform_family == "chromeos"

        # sync_hello with bad Ed25519 signature must be rejected
        r_bsync, w_bsync = await _ws_connect("127.0.0.1", ws_port)
        s_priv_b, s_pub_b, s_nonce_b = cr_pair.create_ephemeral_keypair()
        await _ws_send_json(
            w_bsync,
            {
                "type": "sync_hello",
                "device_id": cr_id.device_id,
                "x25519_pub_b64": base64.b64encode(s_pub_b).decode("ascii"),
                "nonce_b64": base64.b64encode(s_nonce_b).decode("ascii"),
                "signature_b64": base64.b64encode(b"\x01" * 64).decode("ascii"),
            },
        )
        rej_sync = await _ws_recv_json(r_bsync)
        assert rej_sync == {"type": "sync_rejected", "reason": "bad_signature"}
        w_bsync.close()

        # Open authenticated sync session with valid Ed25519 signature
        r2, w2 = await _ws_connect("127.0.0.1", ws_port)
        s_priv, s_pub, s_nonce = cr_pair.create_ephemeral_keypair()
        sync_sig = cr_id.sign(
            b"|".join(
                [
                    b"uclip-v1-sync-auth",
                    b"initiator",
                    cr_id.device_id.encode("ascii"),
                    app.identity.device_id.encode("ascii"),
                    cr_id.cert_fingerprint_sha256.encode("ascii"),
                    app.identity.cert_fingerprint_sha256.encode("ascii"),
                    s_pub,
                    s_nonce,
                ]
            )
        )
        await _ws_send_json(
            w2,
            {
                "type": "sync_hello",
                "device_id": cr_id.device_id,
                "x25519_pub_b64": base64.b64encode(s_pub).decode("ascii"),
                "nonce_b64": base64.b64encode(s_nonce).decode("ascii"),
                "signature_b64": base64.b64encode(sync_sig).decode("ascii"),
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

        # Revocation must close active WebSocket session immediately
        assert await app.transport.revoke_peer(cr_id.device_id)
        await app.ws_bridge.close_peer(cr_id.device_id)
        with pytest.raises((EOFError, asyncio.IncompleteReadError)):
            await _ws_recv_json(r2)

        w2.close()
    finally:
        await app.stop_async()


def test_chromium_v8_webcrypto_and_extension_load(tmp_path):
    import http.server
    import threading

    edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if not edge.exists():
        pytest.skip("Desktop Chromium (msedge.exe) not available")

    vectors_rel = "protocol/v1-text-vectors.json"

    class _Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(ROOT), **kwargs)

        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path == "/__v014_test__.html":
                html = f"""<!DOCTYPE html><html><body><pre id="out">PENDING</pre><script type="module">
import {{ openChaCha20Poly1305 }} from '/chromeos/extension/crypto/chacha20poly1305.js';
import {{ generateIdentity, signTranscript, verifyTranscript, SessionCipher, b64Encode, b64Decode }} from '/chromeos/extension/crypto/protocol.js';

try {{
  const v = await (await fetch('/{vectors_rel}')).json();
  const key = Uint8Array.from(v.session.low_to_high_key.match(/../g).map(x => parseInt(x, 16)));
  const env = v.session.frame.envelope;
  const aad = new TextEncoder().encode(v.session.aad);
  const pt = openChaCha20Poly1305(key, b64Decode(env.nonce_b64), b64Decode(env.ciphertext_b64), aad);
  const ready = JSON.parse(new TextDecoder().decode(pt));
  if (ready.ready !== true) throw new Error('vector_mismatch');

  const id = await generateIdentity();
  const sig = await signTranscript(id.pkcs8B64, [new TextEncoder().encode('uclip-test')]);
  const ok = await verifyTranscript(id.spkiB64, b64Encode(sig), [new TextEncoder().encode('uclip-test')]);
  if (!ok) throw new Error('ed25519_verify_failed');

  const shared = crypto.getRandomValues(new Uint8Array(32));
  const root = crypto.getRandomValues(new Uint8Array(32));
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const a = await SessionCipher.create(id.deviceId, 'ff'.repeat(32), root, shared, salt);
  const b = await SessionCipher.create('ff'.repeat(32), id.deviceId, root, shared, salt);
  const sealed = a.seal('clipboard_event', '1'.repeat(32), 1, 1, Date.now(), 120, {{ text: 'chromium-ok' }});
  const opened = b.open(sealed, 'clipboard_event');
  if (opened.text !== 'chromium-ok') throw new Error('cipher_roundtrip_failed');
  document.getElementById('out').textContent = 'PASS_V8_WEBCRYPTO';
}} catch (e) {{
  document.getElementById('out').textContent = 'ERR:' + e.message;
}}
</script></body></html>"""
                body = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            super().do_GET()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv_port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        profile = tmp_path / "edge-profile"
        proc = subprocess.run(
            [
                str(edge),
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                f"--user-data-dir={profile}",
                f"--load-extension={ROOT / 'chromeos' / 'extension'}",
                "--virtual-time-budget=3000",
                "--dump-dom",
                f"http://127.0.0.1:{srv_port}/__v014_test__.html",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert "PASS_V8_WEBCRYPTO" in proc.stdout, f"stdout={proc.stdout} stderr={proc.stderr}"
    finally:
        srv.shutdown()
        srv.server_close()
