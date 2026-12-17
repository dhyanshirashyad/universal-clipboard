"""Zero-trust blind E2EE relay server and client tunnel for V0.17 optional remote connectivity.

The relay only authenticates device_id ownership during registration (via Ed25519
signature over the device certificate) and pipes opaque TLS 1.3 + SessionCipher AEAD
bytes between paired sessions. It cannot decrypt, inspect, or forge clipboard data.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import secrets
import socket
import ssl
import struct
import time
from typing import Any, Awaitable, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from uclip.crypto.identity import DeviceIdentity, extract_ed25519_pub_from_cert_der

_HDR = struct.Struct(">I")
_MAX_CONTROL_BYTES = 8192
_MAX_CLOCK_SKEW_MS = 60_000


class RelayError(RuntimeError):
    """Raised on relay registration, dialing, or protocol validation errors."""


async def _read_ctrl(reader: asyncio.StreamReader) -> dict[str, Any]:
    try:
        raw_len = await reader.readexactly(4)
        (length,) = _HDR.unpack(raw_len)
        if length < 2 or length > _MAX_CONTROL_BYTES:
            raise RelayError(f"Invalid relay control frame length: {length}")
        payload = await reader.readexactly(length)
    except asyncio.IncompleteReadError as exc:
        raise RelayError("Relay connection closed") from exc
    obj = json.loads(payload.decode("utf-8"))
    if not isinstance(obj, dict):
        raise RelayError("Relay control frame must be a JSON object")
    return obj


async def _write_ctrl(writer: asyncio.StreamWriter, msg: dict[str, Any], *, timeout: float = 5.0) -> None:
    raw = json.dumps(msg, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(raw) > _MAX_CONTROL_BYTES:
        raise RelayError("Relay control frame exceeds limit")
    writer.write(_HDR.pack(len(raw)) + raw)
    await asyncio.wait_for(writer.drain(), timeout=timeout)


def create_relay_server_ssl_context(identity: DeviceIdentity) -> ssl.SSLContext:
    """Create a TLS 1.3 SSLContext for RelayServer using its DeviceIdentity certificate."""
    return identity.create_tls_context(is_server=True)


def create_relay_client_ssl_context(
    identity: DeviceIdentity | None = None,
    *,
    verify_hostname: bool = True,
    cafile: str | None = None,
    cadata: str | None = None,
) -> ssl.SSLContext:
    """Create a TLS 1.3 client SSLContext with server certificate and hostname verification."""
    _ = identity  # Optional client identity must never weaken relay server authentication (E06).
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile, cadata=cadata)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = verify_hostname
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_RELAY_PROTOCOL_VERSION = 2
_RELAY_SIG_LABEL = "uclip-relay-v2"


def _build_register_msg(
    identity: DeviceIdentity,
    *,
    role: str = "standby",
    target_device_id: str = "",
    session_id: str = "",
    auth_token: str = "",
) -> dict[str, Any]:
    ts = int(time.time() * 1000)
    nonce_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    msg = (
        f"{_RELAY_SIG_LABEL}|{identity.device_id}|{role}|{target_device_id}|{session_id}|{ts}|{nonce_b64}"
    ).encode("utf-8")
    sig_b64 = base64.b64encode(identity.sign(msg)).decode("ascii")
    out: dict[str, Any] = {
        "type": "relay_register",
        "protocol_version": _RELAY_PROTOCOL_VERSION,
        "device_id": identity.device_id,
        "role": role,
        "target_device_id": target_device_id,
        "session_id": session_id,
        "cert_der_b64": base64.b64encode(identity.cert_der).decode("ascii"),
        "timestamp_ms": ts,
        "nonce_b64": nonce_b64,
        "signature_b64": sig_b64,
    }
    if auth_token:
        out["auth_token"] = auth_token
    return out


def _verify_register_msg(
    msg: dict[str, Any],
    *,
    expected_token: str = "",
    seen_nonces: dict[tuple[str, str], float] | None = None,
) -> str:
    if msg.get("type") != "relay_register":
        raise RelayError("Expected relay_register")
    if msg.get("protocol_version") != _RELAY_PROTOCOL_VERSION:
        raise RelayError("Unsupported or legacy relay registration protocol_version")
    if expected_token:
        provided = str(msg.get("auth_token", ""))
        if not hmac.compare_digest(provided, expected_token):
            raise RelayError("Invalid relay auth token")
    device_id = str(msg.get("device_id", ""))
    role = str(msg.get("role", "standby"))
    target_device_id = str(msg.get("target_device_id", ""))
    session_id = str(msg.get("session_id", ""))
    cert_der_b64 = str(msg.get("cert_der_b64", ""))
    nonce_b64 = str(msg.get("nonce_b64", ""))
    sig_b64 = str(msg.get("signature_b64", ""))
    ts = msg.get("timestamp_ms")
    if not isinstance(ts, int):
        raise RelayError("Missing timestamp_ms")
    now_ms = int(time.time() * 1000)
    if abs(now_ms - ts) > _MAX_CLOCK_SKEW_MS:
        raise RelayError("Relay registration timestamp out of bounds")
    try:
        cert_der = base64.b64decode(cert_der_b64, validate=True)
        sig = base64.b64decode(sig_b64, validate=True)
        nonce_raw = base64.b64decode(nonce_b64, validate=True)
    except Exception as exc:
        raise RelayError("Invalid base64 in relay_register") from exc
    if len(nonce_raw) < 16:
        raise RelayError("Relay registration nonce too short")
    cert_device_id, raw_pub, _cert_fp = extract_ed25519_pub_from_cert_der(cert_der)
    if cert_device_id != device_id:
        raise RelayError("device_id does not match Ed25519 public key SHA-256")
    pub = Ed25519PublicKey.from_public_bytes(raw_pub)
    signed_bytes = (
        f"{_RELAY_SIG_LABEL}|{device_id}|{role}|{target_device_id}|{session_id}|{ts}|{nonce_b64}"
    ).encode("utf-8")
    try:
        pub.verify(sig, signed_bytes)
    except InvalidSignature as exc:
        raise RelayError("Invalid Ed25519 signature in relay_register") from exc
    if seen_nonces is not None:
        # Retain every nonce for the full accepted timestamp window (now_ms - ts <= _MAX_CLOCK_SKEW_MS).
        for k in [k for k, exp_ts in seen_nonces.items() if (now_ms - exp_ts) > _MAX_CLOCK_SKEW_MS]:
            seen_nonces.pop(k, None)
        nonce_key = (device_id, nonce_b64)
        if nonce_key in seen_nonces:
            raise RelayError("Replayed relay registration nonce")
        if len(seen_nonces) >= 65536:
            raise RelayError("Relay replay cache saturated")
        seen_nonces[nonce_key] = float(ts)
    return device_id


async def _pipe_streams(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    observer: Callable[[bytes], None] | None = None,
) -> None:
    try:
        while True:
            chunk = await src.read(65536)
            if not chunk:
                break
            if observer is not None:
                observer(chunk)
            dst.write(chunk)
            await dst.drain()
    except Exception:
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except Exception:
            pass


async def _bridge_socketpair(
    relay_reader: asyncio.StreamReader,
    relay_writer: asyncio.StreamWriter,
) -> tuple[socket.socket, asyncio.Task[None]]:
    """Create a local socketpair bridged to an open relay data stream."""
    app_sock, bridge_sock = socket.socketpair()
    app_sock.setblocking(False)
    bridge_sock.setblocking(False)
    bridge_reader, bridge_writer = await asyncio.open_connection(sock=bridge_sock)

    async def _pump() -> None:
        t1 = asyncio.create_task(_pipe_streams(relay_reader, bridge_writer))
        t2 = asyncio.create_task(_pipe_streams(bridge_reader, relay_writer))
        try:
            await asyncio.gather(t1, t2, return_exceptions=True)
        finally:
            for w in (bridge_writer, relay_writer):
                try:
                    w.close()
                except Exception:
                    pass

    task = asyncio.create_task(_pump())
    return app_sock, task


class RelayServer:
    """Self-hostable zero-trust blind byte-forwarding relay for Universal Clipboard."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        auth_token: str = "",
        max_sessions: int = 128,
        ssl_context: ssl.SSLContext | None = None,
        standby_timeout: float = 120.0,
        on_relayed_bytes: Callable[[bytes], None] | None = None,
    ) -> None:
        if host not in ("127.0.0.1", "::1", "localhost") and ssl_context is None:
            raise RelayError("Non-loopback RelayServer requires ssl_context (TLS 1.3)")
        self.host = host
        self.port = port
        self._auth_token = auth_token
        self._max_sessions = max_sessions
        self._ssl_context = ssl_context
        self._standby_timeout = standby_timeout
        self._on_relayed_bytes = on_relayed_bytes
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self._registered: dict[str, tuple[asyncio.StreamReader, asyncio.StreamWriter]] = {}
        self._pending: dict[str, tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]], str]] = {}
        self._active_tunnels = 0
        self._tunnel_tasks: set[asyncio.Task[None]] = set()
        self._seen_nonces: dict[tuple[str, str], float] = {}
        self._lock = asyncio.Lock()
        self._logger = logging.getLogger("uclip.relay")

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=self.port,
            ssl=self._ssl_context,
        )
        if self._server.sockets:
            self.bound_port = int(self._server.sockets[0].getsockname()[1])
        return self.bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        async with self._lock:
            for _, w in self._registered.values():
                try:
                    w.close()
                except Exception:
                    pass
            self._registered.clear()
            for _, w, fut, _target in self._pending.values():
                if not fut.done():
                    fut.cancel()
                try:
                    w.close()
                except Exception:
                    pass
            self._pending.clear()
            tasks = list(self._tunnel_tasks)
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=2.0)
        if self._server is not None:
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except Exception:
                pass
            self._server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        device_id: str | None = None
        keep_open = False
        try:
            reg = await asyncio.wait_for(_read_ctrl(reader), timeout=10.0)
            async with self._lock:
                device_id = _verify_register_msg(
                    reg, expected_token=self._auth_token, seen_nonces=self._seen_nonces
                )
            role = str(reg.get("role", "standby"))
            if role == "standby":
                async with self._lock:
                    if device_id not in self._registered and len(self._registered) >= self._max_sessions:
                        await _write_ctrl(writer, {"type": "relay_error", "reason": "relay_busy"})
                        return
                    old = self._registered.get(device_id)
                    if old is not None:
                        try:
                            old[1].close()
                        except Exception:
                            pass
                    self._registered[device_id] = (reader, writer)
                await _write_ctrl(writer, {"type": "relay_registered", "device_id": device_id})
                # Keep standby control socket open until peer disconnects, times out, or sends ping
                while True:
                    msg = await asyncio.wait_for(_read_ctrl(reader), timeout=self._standby_timeout)
                    if msg.get("type") == "relay_ping":
                        await _write_ctrl(writer, {"type": "relay_pong"})
            elif role == "dial":
                target_id = str(reg.get("target_device_id", ""))
                session_id = secrets.token_hex(16)
                loop = asyncio.get_running_loop()
                fut: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = loop.create_future()
                async with self._lock:
                    if len(self._pending) + self._active_tunnels >= self._max_sessions:
                        await _write_ctrl(writer, {"type": "relay_error", "reason": "relay_busy"})
                        return
                    standby = self._registered.get(target_id)
                    if standby is None:
                        await _write_ctrl(writer, {"type": "relay_error", "reason": "peer_offline"})
                        return
                    self._pending[session_id] = (reader, writer, fut, target_id)
                try:
                    await _write_ctrl(
                        standby[1],
                        {"type": "relay_incoming", "session_id": session_id, "peer_device_id": device_id},
                    )
                    resp_reader, resp_writer = await asyncio.wait_for(fut, timeout=10.0)
                except Exception:
                    async with self._lock:
                        popped = self._pending.pop(session_id, None)
                        if popped is None and fut.done() and not fut.cancelled():
                            self._active_tunnels = max(0, self._active_tunnels - 1)
                    await _write_ctrl(writer, {"type": "relay_error", "reason": "accept_timeout"})
                    return
                keep_open = True
                tunnel_task: asyncio.Task[None] | None = None
                try:
                    await _write_ctrl(writer, {"type": "relay_paired", "session_id": session_id})
                    await _write_ctrl(resp_writer, {"type": "relay_paired", "session_id": session_id})

                    async def _run_tunnel() -> None:
                        await asyncio.gather(
                            _pipe_streams(reader, resp_writer, self._on_relayed_bytes),
                            _pipe_streams(resp_reader, writer, self._on_relayed_bytes),
                            return_exceptions=True,
                        )

                    tunnel_task = asyncio.create_task(_run_tunnel())
                    async with self._lock:
                        self._tunnel_tasks.add(tunnel_task)
                    await tunnel_task
                finally:
                    async with self._lock:
                        if tunnel_task is not None:
                            self._tunnel_tasks.discard(tunnel_task)
                        self._active_tunnels = max(0, self._active_tunnels - 1)
                    for w in (writer, resp_writer):
                        try:
                            w.close()
                        except Exception:
                            pass
            elif role == "accept":
                session_id = str(reg.get("session_id", ""))
                async with self._lock:
                    pending = self._pending.get(session_id)
                    if pending is None or pending[2].done() or pending[3] != device_id:
                        pending = None
                    else:
                        self._pending.pop(session_id, None)
                        self._active_tunnels += 1
                if pending is None:
                    await _write_ctrl(writer, {"type": "relay_error", "reason": "unknown_or_unauthorized_session"})
                    return
                keep_open = True
                pending[2].set_result((reader, writer))
                # Event-driven wait until the pipe closes the writer (zero polling)
                await writer.wait_closed()
            else:
                await _write_ctrl(writer, {"type": "relay_error", "reason": "invalid_role"})
        except Exception:
            pass
        finally:
            if device_id is not None:
                async with self._lock:
                    cur = self._registered.get(device_id)
                    if cur is not None and cur[1] is writer:
                        self._registered.pop(device_id, None)
            if not keep_open:
                try:
                    writer.close()
                except Exception:
                    pass


class RelayClient:
    """Client helper for dialing and accepting TLS-over-relay tunnels."""

    @staticmethod
    async def dial_peer(
        identity: DeviceIdentity,
        relay_host: str,
        relay_port: int,
        target_device_id: str,
        *,
        auth_token: str = "",
        connect_timeout: float = 5.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> tuple[socket.socket, asyncio.Task[None]]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(relay_host, relay_port, ssl=ssl_context),
            timeout=connect_timeout,
        )
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        try:
            msg = _build_register_msg(
                identity, role="dial", target_device_id=target_device_id, auth_token=auth_token
            )
            await _write_ctrl(writer, msg)
            resp = await asyncio.wait_for(_read_ctrl(reader), timeout=connect_timeout + 5.0)
            if resp.get("type") != "relay_paired":
                raise RelayError(f"Relay dial rejected: {resp.get('reason', resp.get('type'))}")
            return await _bridge_socketpair(reader, writer)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            raise

    @staticmethod
    async def listen_loop(
        identity: DeviceIdentity,
        relay_host: str,
        relay_port: int,
        on_incoming_socket: Callable[[socket.socket, asyncio.Task[None]], Awaitable[None]],
        *,
        auth_token: str = "",
        stop_event: asyncio.Event,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        backoff = 1.0
        while not stop_event.is_set():
            writer: asyncio.StreamWriter | None = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(relay_host, relay_port, ssl=ssl_context),
                    timeout=5.0,
                )
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                msg = _build_register_msg(identity, role="standby", auth_token=auth_token)
                await _write_ctrl(writer, msg)
                ack = await asyncio.wait_for(_read_ctrl(reader), timeout=5.0)
                if ack.get("type") != "relay_registered":
                    raise RelayError("Relay standby registration rejected")
                backoff = 1.0
                while not stop_event.is_set():
                    read_task = asyncio.create_task(_read_ctrl(reader))
                    stop_task = asyncio.create_task(stop_event.wait())
                    try:
                        done, pending = await asyncio.wait(
                            {read_task, stop_task},
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        for p in pending:
                            p.cancel()
                        await asyncio.gather(*pending, return_exceptions=True)
                        if stop_task in done and stop_event.is_set():
                            if read_task in done and not read_task.cancelled():
                                read_task.exception()
                            break
                        incoming = read_task.result()
                    finally:
                        for t in (read_task, stop_task):
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(read_task, stop_task, return_exceptions=True)
                    if incoming.get("type") == "relay_incoming":
                        session_id = str(incoming["session_id"])
                        asyncio.create_task(
                            RelayClient._accept_session(
                                identity,
                                relay_host,
                                relay_port,
                                session_id,
                                on_incoming_socket,
                                auth_token=auth_token,
                                ssl_context=ssl_context,
                            )
                        )
            except asyncio.CancelledError:
                break
            except Exception:
                if stop_event.is_set():
                    break
                jitter = (secrets.randbelow(500) / 1000.0) * backoff
                await asyncio.sleep(min(30.0, backoff + jitter))
                backoff = min(30.0, backoff * 2.0)
            finally:
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass

    @staticmethod
    async def _accept_session(
        identity: DeviceIdentity,
        relay_host: str,
        relay_port: int,
        session_id: str,
        on_incoming_socket: Callable[[socket.socket, asyncio.Task[None]], Awaitable[None]],
        *,
        auth_token: str = "",
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(relay_host, relay_port, ssl=ssl_context),
                timeout=5.0,
            )
            msg = _build_register_msg(identity, role="accept", session_id=session_id, auth_token=auth_token)
            await _write_ctrl(writer, msg)
            ack = await asyncio.wait_for(_read_ctrl(reader), timeout=5.0)
            if ack.get("type") != "relay_paired":
                raise RelayError(f"Relay accept failed: {ack}")
            app_sock, bridge_task = await _bridge_socketpair(reader, writer)
            await on_incoming_socket(app_sock, bridge_task)
        except Exception:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass
