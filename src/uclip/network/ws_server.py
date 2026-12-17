"""Pure-stdlib RFC 6455 WebSocket server for ChromeOS Manifest V3 interoperability."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import struct
import time
from typing import Any, Awaitable, Callable

from uclip.config import AppConfig
from uclip.crypto.e2ee import CipherError, EncryptedEnvelope, SessionCipher
from uclip.crypto.identity import DeviceIdentity
from uclip.crypto.pairing import PairingError, PairingManager
from uclip.network.capabilities import PULL_PROFILE, TEXT_ONLY, TEXT_PROFILE, fits_text_profile
from uclip.storage.trust_store import PairedPeer, TrustedPeerStore
from uclip.sync.models import ClipboardEvent, SyncReceipt

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WebSocketError(RuntimeError):
    """Raised on malformed RFC 6455 WebSocket frames or handshake errors."""


async def _read_ws_message(reader: asyncio.StreamReader, *, max_bytes: int, timeout: float | None = None) -> str:
    """Read one complete RFC 6455 text frame (rejecting oversized or fragmented abuse)."""
    chunks: list[bytes] = []
    total = 0
    while True:
        hdr_coro = reader.readexactly(2)
        hdr = await (asyncio.wait_for(hdr_coro, timeout=timeout) if timeout else hdr_coro)
        b1, b2 = hdr[0], hdr[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if opcode == 0x8:
            raise EOFError("WebSocket closed by peer")
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        if length > max_bytes or total + length > max_bytes:
            raise WebSocketError(f"WebSocket frame exceeds ceiling ({max_bytes} bytes)")
        mask_key = await reader.readexactly(4) if masked else b""
        payload = bytearray(await reader.readexactly(length)) if length else bytearray()
        if masked:
            for idx in range(length):
                payload[idx] ^= mask_key[idx % 4]
        if opcode in (0x9, 0xA):  # ping / pong control frames
            continue
        if opcode not in (0x1, 0x0):
            raise WebSocketError(f"Unsupported WebSocket opcode {opcode}")
        chunks.append(bytes(payload))
        total += length
        if fin:
            return b"".join(chunks).decode("utf-8")


async def _write_ws_text(writer: asyncio.StreamWriter, text: str) -> None:
    data = text.encode("utf-8")
    n = len(data)
    if n < 126:
        header = bytes([0x81, n])
    elif n < 65536:
        header = struct.pack("!BBH", 0x81, 126, n)
    else:
        header = struct.pack("!BBQ", 0x81, 127, n)
    writer.write(header + data)
    await writer.drain()


class WebSocketBridgeServer:
    """Exposes authenticated uclip-v1 JSON/E2EE frames over RFC 6455 WebSocket for ChromeOS."""

    def __init__(
        self,
        *,
        config: AppConfig,
        identity: DeviceIdentity,
        trust_store: TrustedPeerStore,
        pairing_manager: PairingManager,
        logger: logging.Logger,
        on_remote_event: Callable[[ClipboardEvent, PairedPeer], Awaitable[SyncReceipt]],
        on_pull_request: Callable[[PairedPeer], tuple[str, ClipboardEvent | None]] | None = None,
        get_lamport_clock: Callable[[], int] | None = None,
        privacy_paused: Callable[[], bool] | None = None,
    ) -> None:
        self._config = config
        self._identity = identity
        self._trust_store = trust_store
        self._pairing = pairing_manager
        self._logger = logger
        self._on_remote_event = on_remote_event
        self._on_pull_request = on_pull_request
        self._get_lamport_clock = get_lamport_clock or (lambda: 0)
        self._privacy_paused = privacy_paused or (lambda: False)
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self._sessions: dict[str, tuple[asyncio.StreamWriter, SessionCipher, PairedPeer]] = {}

    async def start(self, host: str = "0.0.0.0", port: int = 47832) -> int:
        self._server = await asyncio.start_server(self._handle_client, host=host, port=port)
        socks = self._server.sockets
        if socks:
            self.bound_port = int(socks[0].getsockname()[1])
        return self.bound_port

    async def stop(self) -> None:
        for peer_id in list(self._sessions.keys()):
            await self.close_peer(peer_id)
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def close_peer(self, device_id: str) -> None:
        entry = self._sessions.pop(device_id, None)
        if entry is not None:
            writer, _cipher, _peer = entry
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def connected_count(self) -> int:
        return len(self._sessions)

    async def broadcast_event(self, event: ClipboardEvent) -> int:
        if not fits_text_profile(event, 800 * 1024):
            return 0
        sent = 0
        for peer_id, (writer, cipher, peer) in list(self._sessions.items()):
            if not peer.allow_send or not peer.allow_text or peer.is_trust_expired():
                continue
            try:
                env = cipher.encrypt_json(
                    msg_type="clipboard_event",
                    event_id=event.event_id,
                    origin_device_id=event.origin_device_id,
                    lamport_clock=event.lamport_clock,
                    origin_seq=event.origin_seq,
                    created_at_ms=event.created_at_ms,
                    ttl_seconds=event.ttl_seconds,
                    payload=event.to_payload_dict(enable_compression=False),
                )
                await _write_ws_text(writer, json.dumps({"type": "clipboard_event", "envelope": env.to_dict()}))
                sent += 1
            except Exception:
                await self.close_peer(peer_id)
        return sent

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer_id: str | None = None
        try:
            raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            headers: dict[str, str] = {}
            for line in raw_req.decode("latin1").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            ws_key = headers.get("sec-websocket-key")
            if not ws_key:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
            writer.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            await writer.drain()

            first_raw = await _read_ws_message(reader, max_bytes=self._config.max_handshake_frame_bytes, timeout=10.0)
            first = json.loads(first_raw)
            mtype = first.get("type")
            if mtype == "pair_request":
                await self._handle_pair(first, reader, writer)
                return
            if mtype == "sync_hello":
                peer_id, cipher, peer = await self._handle_sync(first, reader, writer)
                self._sessions[peer_id] = (writer, cipher, peer)
                await self._sync_loop(peer_id, peer, cipher, reader, writer)
        except (asyncio.TimeoutError, EOFError, WebSocketError, PairingError, CipherError, ValueError, OSError):
            pass
        finally:
            if peer_id is not None:
                self._sessions.pop(peer_id, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_pair(
        self, first: dict[str, Any], reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        challenge = self._pairing.active_challenge()
        if challenge is None or not challenge.is_active():
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pairing_not_open"}))
            return
        hello = first.get("hello") or {}
        cert_der_b64 = first.get("cert_der_b64", "")
        cert_der = base64.b64decode(cert_der_b64)
        peer_id = str(hello.get("device_id", ""))
        peer_fp = hashlib.sha256(cert_der).hexdigest()
        if peer_id == self._identity.device_id or hello.get("cert_fp") != peer_fp:
            raise PairingError("Invalid peer identity in pair_request")

        priv, pub, nonce = self._pairing.create_ephemeral_keypair()
        resp_hello = self._pairing.build_hello_message(
            role="responder",
            peer_device_id=peer_id,
            peer_cert_fp=peer_fp,
            x25519_pub=pub,
            nonce=nonce,
        )
        await _write_ws_text(writer, json.dumps({"type": "pair_challenge", "hello": resp_hello}))

        verify_raw = await _read_ws_message(reader, max_bytes=self._config.max_handshake_frame_bytes, timeout=15.0)
        verify = json.loads(verify_raw)
        if verify.get("type") != "pair_verify":
            raise PairingError("Expected pair_verify")
        secrets = self._pairing.build_initiator_transcript(
            pin=challenge.pin,
            self_x25519_priv=priv,
            self_x25519_pub=pub,
            self_nonce=nonce,
            peer_id=peer_id,
            peer_cert_fp=peer_fp,
            peer_x25519_pub=base64.b64decode(hello["x25519_pub_b64"]),
            peer_nonce=base64.b64decode(hello["nonce_b64"]),
        )
        if not hmac.compare_digest(base64.b64decode(verify["proof_b64"]), secrets.initiator_proof()):
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pin_rejected"}))
            return

        from cryptography import x509 as cx509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        pub_obj = None
        try:
            pub_obj = cx509.load_der_x509_certificate(cert_der).public_key()
        except Exception:
            pub_obj = serialization.load_der_public_key(cert_der)
        if not isinstance(pub_obj, Ed25519PublicKey):
            raise PairingError("Peer key is not Ed25519")
        raw_pub = pub_obj.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if hashlib.sha256(raw_pub).hexdigest() != peer_id:
            raise PairingError("Peer device_id does not match Ed25519 public key")
        ed25519_pub_b64 = base64.b64encode(raw_pub).decode("ascii")
        peer = PairedPeer(
            device_id=peer_id,
            device_name=str(hello.get("device_name", "ChromeOS"))[:64],
            ed25519_public_b64=ed25519_pub_b64,
            cert_fingerprint_sha256=peer_fp,
            pair_root_secret_b64=base64.b64encode(secrets.pair_root_secret).decode("ascii"),
            paired_at_iso=datetime.now(timezone.utc).isoformat(),
            platform_family=str(first.get("platform_family", "chromeos"))[:24],
        )
        self._trust_store.upsert(peer, allow_identity_change=False)
        self._pairing.cancel_challenge()
        await _write_ws_text(
            writer,
            json.dumps(
                {
                    "type": "pair_confirm",
                    "proof_b64": base64.b64encode(secrets.responder_proof()).decode("ascii"),
                    "responder_cert_fp": self._identity.cert_fingerprint_sha256,
                    "responder_device_id": self._identity.device_id,
                    "responder_device_name": self._config.device_name,
                }
            ),
        )

    async def _handle_sync(
        self, hello: dict[str, Any], reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> tuple[str, SessionCipher, PairedPeer]:
        peer_id = str(hello.get("device_id", ""))
        peer = self._trust_store.get(peer_id)
        if peer is None or self._trust_store.is_blocked(peer_id) or peer.is_trust_expired():
            await _write_ws_text(writer, json.dumps({"type": "sync_rejected", "reason": "unpaired_or_untrusted_device"}))
            raise ValueError("Untrusted WebSocket peer")

        peer_pub = base64.b64decode(hello["x25519_pub_b64"])
        peer_nonce = base64.b64decode(hello["nonce_b64"])
        priv, pub, nonce = self._pairing.create_ephemeral_keypair()
        ack_sig = self._identity.sign(
            b"|".join(
                [
                    b"uclip-v1-sync-auth",
                    b"responder",
                    self._identity.device_id.encode("ascii"),
                    peer_id.encode("ascii"),
                    self._identity.cert_fingerprint_sha256.encode("ascii"),
                    peer.cert_fingerprint_sha256.encode("ascii"),
                    pub,
                    nonce,
                ]
            )
        )
        await _write_ws_text(
            writer,
            json.dumps(
                {
                    "type": "sync_ack",
                    "device_id": self._identity.device_id,
                    "x25519_pub_b64": base64.b64encode(pub).decode("ascii"),
                    "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                    "signature_b64": base64.b64encode(ack_sig).decode("ascii"),
                }
            ),
        )
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
        salt = hashlib.sha256(min(peer_nonce, nonce) + max(peer_nonce, nonce)).digest()
        sid = hashlib.sha256(salt + b":uclip-sid").hexdigest()[:24]
        cipher = SessionCipher(
            local_device_id=self._identity.device_id,
            peer_device_id=peer_id,
            session_id=sid,
            pair_root_secret=peer.pair_root_secret_bytes(),
            ephemeral_shared=shared,
            session_salt=salt,
        )
        clock = self._get_lamport_clock()
        ready_env = cipher.encrypt_json(
            msg_type="sync_ready",
            event_id=sid,
            origin_device_id=self._identity.device_id,
            lamport_clock=clock,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=60,
            payload={
                "ready": True,
                "device_id": self._identity.device_id,
                "lamport_clock": clock,
                "features": [TEXT_PROFILE, TEXT_ONLY, PULL_PROFILE],
            },
        )
        await _write_ws_text(writer, json.dumps({"type": "sync_ready", "envelope": ready_env.to_dict()}))
        peer_ready_raw = await _read_ws_message(reader, max_bytes=self._config.max_handshake_frame_bytes, timeout=10.0)
        peer_ready = json.loads(peer_ready_raw)
        payload = cipher.decrypt_json(EncryptedEnvelope.from_dict(peer_ready["envelope"]))
        if payload.get("ready") is not True or payload.get("device_id") != peer_id:
            raise ValueError("Invalid sync_ready from WebSocket peer")
        return peer_id, cipher, peer

    async def _sync_loop(
        self,
        peer_id: str,
        peer: PairedPeer,
        cipher: SessionCipher,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while True:
            raw = await _read_ws_message(reader, max_bytes=800 * 1024, timeout=45.0)
            msg = json.loads(raw)
            mtype = msg.get("type")
            if mtype == "ping":
                await _write_ws_text(writer, json.dumps({"type": "pong", "ts": msg.get("ts")}))
                continue
            if mtype == "pong":
                continue
            if mtype == "clipboard_event":
                env = EncryptedEnvelope.from_dict(msg["envelope"])
                payload = cipher.decrypt_json(env)
                event = ClipboardEvent.from_payload_dict(payload)
                receipt = await self._on_remote_event(event, peer)
                rec_env = cipher.encrypt_json(
                    msg_type="clipboard_receipt",
                    event_id=receipt.event_id,
                    origin_device_id=self._identity.device_id,
                    lamport_clock=receipt.responder_lamport_clock,
                    origin_seq=0,
                    created_at_ms=int(time.time() * 1000),
                    ttl_seconds=60,
                    payload=receipt.to_payload_dict(),
                )
                await _write_ws_text(writer, json.dumps({"type": "clipboard_receipt", "envelope": rec_env.to_dict()}))
            elif mtype == "clipboard_pull_request":
                env = EncryptedEnvelope.from_dict(msg["envelope"])
                payload = cipher.decrypt_json(env)
                req_id = str(payload.get("request_id", ""))
                if (
                    self._privacy_paused()
                    or not peer.allow_send
                    or not peer.allow_text
                    or peer.is_trust_expired()
                    or self._on_pull_request is None
                ):
                    status, event = "rejected_policy", None
                else:
                    status, event = self._on_pull_request(peer)
                resp_clock = event.lamport_clock if event is not None else env.lamport_clock
                resp_env = cipher.encrypt_json(
                    msg_type="clipboard_pull_response",
                    event_id=req_id,
                    origin_device_id=self._identity.device_id,
                    lamport_clock=resp_clock,
                    origin_seq=0,
                    created_at_ms=int(time.time() * 1000),
                    ttl_seconds=30,
                    payload={
                        "request_id": req_id,
                        "responder_device_id": self._identity.device_id,
                        "status": status,
                        "lamport_clock": resp_clock,
                    },
                )
                await _write_ws_text(writer, json.dumps({"type": "clipboard_pull_response", "envelope": resp_env.to_dict()}))
                if status == "available" and event is not None:
                    ev_env = cipher.encrypt_json(
                        msg_type="clipboard_event",
                        event_id=event.event_id,
                        origin_device_id=event.origin_device_id,
                        lamport_clock=event.lamport_clock,
                        origin_seq=event.origin_seq,
                        created_at_ms=event.created_at_ms,
                        ttl_seconds=event.ttl_seconds,
                        payload=event.to_payload_dict(enable_compression=False),
                    )
                    await _write_ws_text(writer, json.dumps({"type": "clipboard_event", "envelope": ev_env.to_dict()}))
