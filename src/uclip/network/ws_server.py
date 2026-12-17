"""Pure-stdlib RFC 6455 WebSocket server for ChromeOS Manifest V3 interoperability."""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import re
import struct
import time
from typing import Any, Awaitable, Callable

from cryptography import x509 as cx509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from uclip.config import AppConfig
from uclip.crypto.e2ee import CipherError, EncryptedEnvelope, SessionCipher
from uclip.crypto.identity import DeviceIdentity
from uclip.crypto.pairing import PairingError, PairingManager
from uclip.network.capabilities import PULL_PROFILE, TEXT_ONLY, TEXT_PROFILE, fits_text_profile
from uclip.storage.trust_store import PairedPeer, TrustedPeerStore
from uclip.sync.models import ClipboardEvent, SyncReceipt

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_HTTP_HEADER_BYTES = 16 * 1024


class WebSocketError(RuntimeError):
    """Raised on malformed RFC 6455 WebSocket frames or handshake errors."""


_CHROME_EXT_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}$")


def _is_allowed_ws_origin(origin: str | None, *, allowed_origins: tuple[str, ...] = ()) -> bool:
    """Reject missing or web origins; allow only configured origins or valid 32-char Chrome extension IDs."""
    if not origin:
        return False
    cleaned = origin.strip().lower().rstrip("/")
    if allowed_origins:
        normalized = {o.strip().lower().rstrip("/") for o in allowed_origins if o.strip()}
        return cleaned in normalized
    return bool(_CHROME_EXT_ORIGIN_RE.match(cleaned))


async def _read_ws_message(reader: asyncio.StreamReader, *, max_bytes: int, timeout: float | None = None) -> str:
    """Read one complete masked client RFC 6455 text frame with whole-frame timeout."""

    async def _read_inner() -> str:
        chunks: list[bytes] = []
        total = 0
        while True:
            hdr = await reader.readexactly(2)
            b1, b2 = hdr[0], hdr[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if opcode == 0x8:
                raise EOFError("WebSocket closed by peer")
            if not masked:
                raise WebSocketError("Unmasked client WebSocket frame rejected")
            if length == 126:
                length = struct.unpack("!H", await reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", await reader.readexactly(8))[0]
            if length > max_bytes or total + length > max_bytes:
                raise WebSocketError(f"WebSocket frame exceeds ceiling ({max_bytes} bytes)")
            mask_key = await reader.readexactly(4)
            payload = bytearray(await reader.readexactly(length)) if length else bytearray()
            for idx in range(length):
                payload[idx] ^= mask_key[idx % 4]
            if opcode in (0x9, 0xA):
                continue
            if opcode not in (0x1, 0x0):
                raise WebSocketError(f"Unsupported WebSocket opcode {opcode}")
            chunks.append(bytes(payload))
            total += length
            if fin:
                return b"".join(chunks).decode("utf-8")

    return await (asyncio.wait_for(_read_inner(), timeout=timeout) if timeout else _read_inner())


async def _write_ws_text(writer: asyncio.StreamWriter, text: str, *, timeout: float = 5.0) -> None:
    data = text.encode("utf-8")
    n = len(data)
    if n < 126:
        header = bytes([0x81, n])
    elif n < 65536:
        header = struct.pack("!BBH", 0x81, 126, n)
    else:
        header = struct.pack("!BBQ", 0x81, 127, n)
    writer.write(header + data)
    await asyncio.wait_for(writer.drain(), timeout=timeout)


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
        pairing_allowed: Callable[[], bool] | None = None,
        is_peer_paused: Callable[[str], bool] | None = None,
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
        self._pairing_allowed = pairing_allowed or (lambda: True)
        self._is_peer_paused = is_peer_paused or (lambda _peer_id: False)
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self._sessions: dict[str, tuple[asyncio.StreamWriter, SessionCipher, PairedPeer]] = {}
        self._active_connections = 0
        self._sync_paused = not config.sync_enabled
        self._auth_failures_by_ip: dict[str, deque[float]] = {}
        self._blocked_ips_until: dict[str, float] = {}
        self._pair_failed_attempts = 0
        self._last_pair_pin: str | None = None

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

    async def replace_identity(self, identity: DeviceIdentity) -> None:
        """Rotate the WebSocket bridge's identity and drop all prior sessions."""
        for peer_id in list(self._sessions.keys()):
            await self.close_peer(peer_id)
        self._identity = identity
        self._pairing.replace_identity(identity)

    def set_sync_paused(self, paused: bool) -> None:
        self._sync_paused = bool(paused)
        if self._sync_paused:
            for peer_id in list(self._sessions.keys()):
                asyncio.create_task(self.close_peer(peer_id))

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

    def _is_ip_blocked(self, ip: str) -> bool:
        until = self._blocked_ips_until.get(ip, 0.0)
        if until > time.monotonic():
            return True
        self._blocked_ips_until.pop(ip, None)
        return False

    def _record_ip_failure(self, ip: str) -> None:
        now = time.monotonic()
        dq = self._auth_failures_by_ip.setdefault(ip, deque())
        cutoff = now - self._config.auth_failure_window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(now)
        if len(dq) >= self._config.auth_failure_limit_per_ip:
            self._blocked_ips_until[ip] = now + self._config.auth_block_duration_seconds

    async def broadcast_event(self, event: ClipboardEvent, *, source_app: str = "") -> int:
        from uclip.sync.policy import authorize_peer_outbound

        if self._sync_paused or self._privacy_paused():
            return 0
        if not fits_text_profile(event, 800 * 1024):
            return 0
        sent = 0
        for peer_id, (writer, cipher, _cached_peer) in list(self._sessions.items()):
            peer = self._trust_store.get(peer_id)
            decision = authorize_peer_outbound(
                peer,
                config=self._config,
                is_blocked=self._trust_store.is_blocked(peer_id),
                is_peer_paused=self._is_peer_paused(peer_id),
                privacy_paused=self._privacy_paused(),
                categories=("text",),
                source_app=source_app,
            )
            if not decision.allowed:
                if peer is None or self._trust_store.is_blocked(peer_id) or peer.is_trust_expired() or peer.suspended:
                    await self.close_peer(peer_id)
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
        remote_ip = "unknown"
        sock_peer = writer.get_extra_info("peername")
        if isinstance(sock_peer, tuple) and sock_peer:
            remote_ip = str(sock_peer[0])

        if self._active_connections >= self._config.max_concurrent_inbound_connections or self._is_ip_blocked(remote_ip):
            writer.close()
            return

        self._active_connections += 1
        try:
            raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            if len(raw_req) > _MAX_HTTP_HEADER_BYTES:
                return
            lines = raw_req.decode("latin1").split("\r\n")
            req_line = lines[0].split()
            if len(req_line) < 2 or req_line[0] != "GET":
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if not _is_allowed_ws_origin(
                headers.get("origin"),
                allowed_origins=getattr(self._config, "ws_allowed_origins", ()),
            ):
                writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                await asyncio.wait_for(writer.drain(), timeout=5.0)
                return

            ws_key = headers.get("sec-websocket-key")
            if (
                not ws_key
                or headers.get("upgrade", "").lower() != "websocket"
                or headers.get("sec-websocket-version") != "13"
            ):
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
            if mtype == "pair_hello_init":
                if not self._pairing_allowed() or self._pairing.active_challenge() is None:
                    await _write_ws_text(
                        writer,
                        json.dumps({"type": "pair_rejected", "reason": "pairing_inactive_or_locked"}),
                    )
                    return
                await _write_ws_text(
                    writer,
                    json.dumps(
                        {
                            "type": "pair_server_info",
                            "device_id": self._identity.device_id,
                            "cert_fp": self._identity.cert_fingerprint_sha256,
                            "device_name": self._config.device_name,
                        }
                    ),
                )
                next_raw = await _read_ws_message(reader, max_bytes=self._config.max_handshake_frame_bytes, timeout=10.0)
                first = json.loads(next_raw)
                mtype = first.get("type")
            if mtype == "pair_request":
                await self._handle_pair(first, reader, writer, remote_ip)
                return
            if mtype == "sync_hello":
                peer_id, cipher, peer = await self._handle_sync(first, reader, writer, remote_ip)
                await self.close_peer(peer_id)
                self._sessions[peer_id] = (writer, cipher, peer)
                await self._sync_loop(peer_id, peer, cipher, reader, writer)
        except (
            asyncio.TimeoutError,
            asyncio.LimitOverrunError,
            EOFError,
            WebSocketError,
            PairingError,
            CipherError,
            ValueError,
            OSError,
        ):
            pass
        finally:
            self._active_connections = max(0, self._active_connections - 1)
            if peer_id is not None:
                cur = self._sessions.get(peer_id)
                if cur is not None and cur[0] is writer:
                    self._sessions.pop(peer_id, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_pair(
        self, first: dict[str, Any], reader: asyncio.StreamReader, writer: asyncio.StreamWriter, remote_ip: str
    ) -> None:
        if not self._pairing_allowed():
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pairing_locked"}))
            return
        challenge = self._pairing.active_challenge()
        if challenge is None or not challenge.is_active():
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pairing_not_open"}))
            return
        if self._last_pair_pin != challenge.pin:
            self._last_pair_pin = challenge.pin
            self._pair_failed_attempts = 0

        hello = first.get("hello") or {}
        cert_der_b64 = first.get("cert_der_b64", "")
        cert_der = base64.b64decode(cert_der_b64)
        peer_id = str(hello.get("device_id", ""))
        peer_fp = hashlib.sha256(cert_der).hexdigest()
        if peer_id == self._identity.device_id or hello.get("cert_fp") != peer_fp:
            self._record_ip_failure(remote_ip)
            raise PairingError("Invalid peer identity in pair_request")

        try:
            pub_obj = cx509.load_der_x509_certificate(cert_der).public_key()
        except Exception:
            pub_obj = serialization.load_der_public_key(cert_der)
        if not isinstance(pub_obj, Ed25519PublicKey):
            raise PairingError("Peer key is not Ed25519")
        raw_pub = pub_obj.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if hashlib.sha256(raw_pub).hexdigest() != peer_id:
            self._record_ip_failure(remote_ip)
            raise PairingError("Peer device_id does not match Ed25519 public key")

        peer_eph_pub = base64.b64decode(hello["x25519_pub_b64"])
        peer_nonce = base64.b64decode(hello["nonce_b64"])
        peer_sig = base64.b64decode(hello["signature_b64"])
        signed_hello = b"|".join(
            [
                b"uclip-v1-pair-hello",
                b"initiator",
                peer_id.encode("ascii"),
                self._identity.device_id.encode("ascii"),
                peer_fp.encode("ascii"),
                self._identity.cert_fingerprint_sha256.encode("ascii"),
                peer_eph_pub,
                peer_nonce,
            ]
        )
        try:
            pub_obj.verify(peer_sig, signed_hello)
        except InvalidSignature as exc:
            self._record_ip_failure(remote_ip)
            raise PairingError("Invalid pair_request Ed25519 signature") from exc

        priv, pub, nonce = self._pairing.create_ephemeral_keypair()
        resp_hello = self._pairing.build_hello_message(
            role="responder",
            peer_device_id=peer_id,
            peer_cert_fp=peer_fp,
            x25519_pub=pub,
            nonce=nonce,
        )
        await _write_ws_text(
            writer,
            json.dumps(
                {
                    "type": "pair_challenge",
                    "hello": resp_hello,
                    "responder_spki_b64": base64.b64encode(
                        Ed25519PublicKey.from_public_bytes(self._identity.ed25519_public_bytes).public_bytes(
                            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                        )
                    ).decode("ascii"),
                }
            ),
        )

        verify_raw = await _read_ws_message(reader, max_bytes=self._config.max_handshake_frame_bytes, timeout=15.0)
        verify = json.loads(verify_raw)
        if verify.get("type") != "pair_verify":
            raise PairingError("Expected pair_verify")
        if not challenge.is_active():
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pairing_expired"}))
            return

        secrets = self._pairing.build_initiator_transcript(
            pin=challenge.pin,
            self_x25519_priv=priv,
            self_x25519_pub=pub,
            self_nonce=nonce,
            peer_id=peer_id,
            peer_cert_fp=peer_fp,
            peer_x25519_pub=peer_eph_pub,
            peer_nonce=peer_nonce,
        )
        if not hmac.compare_digest(base64.b64decode(verify["proof_b64"]), secrets.initiator_proof()):
            self._pair_failed_attempts += 1
            self._record_ip_failure(remote_ip)
            if self._pair_failed_attempts >= 3:
                self._pairing.cancel_challenge()
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pin_rejected"}))
            return

        peer = PairedPeer(
            device_id=peer_id,
            device_name=str(hello.get("device_name", "ChromeOS"))[:64],
            ed25519_public_b64=base64.b64encode(raw_pub).decode("ascii"),
            cert_fingerprint_sha256=peer_fp,
            pair_root_secret_b64=base64.b64encode(secrets.pair_root_secret).decode("ascii"),
            paired_at_iso=datetime.now(timezone.utc).isoformat(),
            platform_family=str(first.get("platform_family", "chromeos"))[:24],
        )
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
        # Hold trust in memory until initiator explicitly confirms SAS via pair_commit.
        commit_raw = await _read_ws_message(
            reader,
            max_bytes=self._config.max_handshake_frame_bytes,
            timeout=max(5.0, float(challenge.seconds_remaining())),
        )
        commit_msg = json.loads(commit_raw)
        if (
            commit_msg.get("type") != "pair_commit"
            or not self._pairing_allowed()
            or self._pairing.active_challenge() is not challenge
            or not challenge.is_active()
        ):
            await _write_ws_text(writer, json.dumps({"type": "pair_rejected", "reason": "pairing_aborted"}))
            return
        self._trust_store.upsert(peer, allow_identity_change=False)
        self._pairing.cancel_challenge()
        await _write_ws_text(writer, json.dumps({"type": "pair_committed"}))

    async def _handle_sync(
        self, hello: dict[str, Any], reader: asyncio.StreamReader, writer: asyncio.StreamWriter, remote_ip: str
    ) -> tuple[str, SessionCipher, PairedPeer]:
        peer_id = str(hello.get("device_id", ""))
        peer = self._trust_store.get(peer_id)
        if peer is None or self._trust_store.is_blocked(peer_id) or peer.is_trust_expired():
            self._record_ip_failure(remote_ip)
            await _write_ws_text(writer, json.dumps({"type": "sync_rejected", "reason": "unpaired_or_untrusted_device"}))
            raise ValueError("Untrusted WebSocket peer")

        peer_pub = base64.b64decode(hello["x25519_pub_b64"])
        peer_nonce = base64.b64decode(hello["nonce_b64"])
        peer_sig = base64.b64decode(hello.get("signature_b64", ""))
        if len(peer_pub) != 32 or len(peer_nonce) != 16 or len(peer_sig) != 64:
            self._record_ip_failure(remote_ip)
            await _write_ws_text(writer, json.dumps({"type": "sync_rejected", "reason": "bad_signature"}))
            raise ValueError("Invalid sync_hello field lengths")

        pub_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(peer.ed25519_public_b64))
        signed_sync = b"|".join(
            [
                b"uclip-v1-sync-auth",
                b"initiator",
                peer_id.encode("ascii"),
                self._identity.device_id.encode("ascii"),
                peer.cert_fingerprint_sha256.encode("ascii"),
                self._identity.cert_fingerprint_sha256.encode("ascii"),
                peer_pub,
                peer_nonce,
            ]
        )
        try:
            pub_key.verify(peer_sig, signed_sync)
        except InvalidSignature as exc:
            self._record_ip_failure(remote_ip)
            await _write_ws_text(writer, json.dumps({"type": "sync_rejected", "reason": "bad_signature"}))
            raise ValueError("Invalid sync_hello Ed25519 signature") from exc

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
                    "responder_spki_b64": base64.b64encode(
                        Ed25519PublicKey.from_public_bytes(self._identity.ed25519_public_bytes).public_bytes(
                            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                        )
                    ).decode("ascii"),
                }
            ),
        )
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
        if peer_ready.get("type") != "sync_ready":
            raise ValueError("Expected sync_ready")
        ready_env_obj = EncryptedEnvelope.from_dict(peer_ready["envelope"])
        if ready_env_obj.msg_type != "sync_ready":
            raise ValueError("Mismatched sync_ready envelope type")
        payload = cipher.decrypt_json(ready_env_obj)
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
            live_peer = self._trust_store.get(peer_id)
            if (
                live_peer is None
                or self._trust_store.is_blocked(peer_id)
                or live_peer.is_trust_expired()
                or self._sync_paused
                or self._is_peer_paused(peer_id)
            ):
                break
            msg = json.loads(raw)
            mtype = msg.get("type")
            if mtype == "ping":
                await _write_ws_text(writer, json.dumps({"type": "pong", "ts": msg.get("ts")}))
                continue
            if mtype == "pong":
                continue
            if mtype == "clipboard_event":
                env = EncryptedEnvelope.from_dict(msg["envelope"])
                if env.msg_type != "clipboard_event":
                    raise ValueError("Mismatched clipboard_event envelope type")
                payload = cipher.decrypt_json(env)
                if (
                    env.origin_device_id != peer_id
                    or payload.get("event_id") != env.event_id
                    or payload.get("origin_device_id") != env.origin_device_id
                    or payload.get("lamport_clock") != env.lamport_clock
                    or payload.get("origin_seq") != env.origin_seq
                    or payload.get("created_at_ms") != env.created_at_ms
                    or payload.get("ttl_seconds") != env.ttl_seconds
                ):
                    raise ValueError("Mismatched clipboard_event envelope metadata")
                event = ClipboardEvent.from_payload_dict(payload)
                if (
                    len(event.event_id) != 32
                    or event.ttl_seconds <= 0
                    or event.ttl_seconds > 300
                    or not fits_text_profile(event, min(self._config.max_text_bytes, 800 * 1024))
                ):
                    raise ValueError("WebSocket clipboard_event violates text profile or bounds")
                receipt = await self._on_remote_event(event, live_peer)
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
                if env.msg_type != "clipboard_pull_request":
                    raise ValueError("Mismatched clipboard_pull_request envelope type")
                payload = cipher.decrypt_json(env)
                req_id = payload.get("request_id")
                requester = payload.get("requester_device_id")
                if (
                    not isinstance(req_id, str)
                    or len(req_id) != 32
                    or req_id != env.event_id
                    or requester != live_peer.device_id
                ):
                    raise ValueError("Invalid WebSocket clipboard_pull_request metadata")
                if (
                    self._privacy_paused()
                    or self._is_peer_paused(live_peer.device_id)
                    or not live_peer.allow_send
                    or not live_peer.allow_text
                    or live_peer.is_trust_expired()
                    or self._on_pull_request is None
                ):
                    status, event = "rejected_policy", None
                else:
                    status, event = self._on_pull_request(live_peer)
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
                        "event_id": event.event_id if (status == "available" and event is not None) else "",
                    },
                )
                await _write_ws_text(writer, json.dumps({"type": "clipboard_pull_response", "envelope": resp_env.to_dict()}))
                post_peer = self._trust_store.get(peer_id)
                if (
                    status == "available"
                    and event is not None
                    and post_peer is not None
                    and not self._trust_store.is_blocked(peer_id)
                    and not post_peer.suspended
                    and not post_peer.is_trust_expired()
                    and post_peer.allow_send
                    and post_peer.allow_text
                    and not self._is_peer_paused(peer_id)
                    and not self._sync_paused
                    and self._config.sync_enabled
                    and self._config.send_enabled
                    and not self._privacy_paused()
                ):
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
