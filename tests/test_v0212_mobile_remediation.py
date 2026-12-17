"""V0.21.2 Mobile Clipboard Safety, Pull Correlation, and CLI Pairing Tests."""

from __future__ import annotations

import asyncio
import logging
import subprocess
import sys

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig


def _cfg(tmp_path, name: str, **extra) -> AppConfig:
    defaults = dict(
        device_name=name,
        data_dir=tmp_path / name,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0,
        privacy_log_enabled=False,
    )
    defaults.update(extra)
    return AppConfig(**defaults)


async def test_tcp_pull_response_binds_exact_event_id(tmp_path):
    """H08/N03: Python TCP clipboard_pull_response must include exact event_id when available and empty otherwise."""
    cb_a = VirtualClipboardAdapter("HostA")
    cb_b = VirtualClipboardAdapter("PeerB")
    a = ApplicationController(_cfg(tmp_path, "HostA", history_enabled=False), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(_cfg(tmp_path, "PeerB", history_enabled=False), clipboard_adapter=cb_b, log_level=logging.ERROR)
    await a.start_async()
    await b.start_async()
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer(
            "127.0.0.1", a.transport.bound_port, pin=ch.pin, expected_fingerprint=a.identity.cert_fingerprint_sha256
        )
        await b.transport.connect_sync_peer("127.0.0.1", a.transport.bound_port)
        await asyncio.sleep(0.1)

        # Capture local text on A while B is connected
        seq = cb_a.set_local_text("Pulled Mobile Text")
        a.sync_engine.handle_local_change(seq, bypass_offline_gate=True)
        expected_ev = a.sync_engine._latest_pull_candidate
        assert expected_ev is not None

        sess_b = b.transport._sessions.get(a.identity.device_id)
        sess_a = a.transport._sessions.get(b.identity.device_id)
        assert sess_b is not None and sess_a is not None

        captured_payloads: list[dict] = []
        orig_send_raw = sess_a._send_raw

        async def spy_send_raw(msg) -> None:
            if isinstance(msg, dict) and msg.get("type") == "clipboard_pull_response":
                from uclip.crypto.e2ee import EncryptedEnvelope
                env = EncryptedEnvelope.from_dict(msg["envelope"])
                captured_payloads.append(sess_b.cipher.decrypt_json(env))
            await orig_send_raw(msg)

        sess_a._send_raw = spy_send_raw  # type: ignore[method-assign]
        import time
        import uuid
        sess_a.peer_features = tuple(set(sess_a.peer_features) | {"clipboard_pull_v1"})
        req_id = uuid.uuid4().hex
        req_env = sess_b.cipher.encrypt_json(
            msg_type="clipboard_pull_request",
            event_id=req_id,
            origin_device_id=b.identity.device_id,
            lamport_clock=1,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=30,
            payload={"request_id": req_id, "requester_device_id": b.identity.device_id},
        )
        await sess_a._handle_encrypted_pull_request({"type": "clipboard_pull_request", "envelope": req_env.to_dict()})
        assert len(captured_payloads) == 1
        assert captured_payloads[0]["request_id"] == req_id
        assert captured_payloads[0]["status"] == "available"
        assert captured_payloads[0]["event_id"] == expected_ev.event_id
    finally:
        await a.stop_async()
        await b.stop_async()


def test_noninteractive_cli_pairing_rejects_without_sas_confirmation(tmp_path):
    """Prerequisite: Noninteractive CLI pairing must fail closed on 'n' or EOF rather than bypassing SAS."""
    env = {"PYTHONPATH": "src", "PYTHONIOENCODING": "utf-8"}
    import os
    merged_env = dict(os.environ)
    merged_env.update(env)

    proc_a = subprocess.Popen(
        [sys.executable, "-u", "-m", "uclip", "daemon", "--name", "CliA", "--data-dir", str(tmp_path / "CliA"), "--host", "127.0.0.1", "--port", "0", "--backend", "virtual", "--no-mdns"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=merged_env,
    )
    proc_b = subprocess.Popen(
        [sys.executable, "-u", "-m", "uclip", "daemon", "--name", "CliB", "--data-dir", str(tmp_path / "CliB"), "--host", "127.0.0.1", "--port", "0", "--backend", "virtual", "--no-mdns"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=merged_env,
    )
    try:
        assert proc_a.stdout is not None and proc_b.stdout is not None
        assert proc_a.stdin is not None and proc_b.stdin is not None

        port_a = None
        for _ in range(100):
            line = proc_a.stdout.readline()
            if "Listening:" in line:
                port_a = int(line.split(":")[-1].split()[0])
            if "Type 'help'" in line:
                break
        assert port_a is not None

        for _ in range(100):
            line = proc_b.stdout.readline()
            if "Type 'help'" in line:
                break

        proc_a.stdin.write("pair-start 654321\n")
        proc_a.stdin.flush()
        for _ in range(20):
            if "Pairing PIN:" in proc_a.stdout.readline():
                break

        # Non-TTY B attempts pair and rejects SAS with 'n'
        proc_b.stdin.write(f"pair 127.0.0.1 {port_a} 654321\n")
        proc_b.stdin.flush()
        saw_prompt = False
        saw_error = False
        for _ in range(30):
            line = proc_b.stdout.readline()
            if "Confirm SAS" in line:
                saw_prompt = True
                proc_b.stdin.write("n\n")
                proc_b.stdin.flush()
            if "Pairing error:" in line or "SAS confirmation rejected" in line:
                saw_error = True
                break
        assert saw_prompt and saw_error

        # Verify neither side persisted trust
        proc_b.stdin.write("peers\nquit\n")
        proc_b.stdin.flush()
        out_b = proc_b.stdout.read()
        assert "CliA" not in out_b
    finally:
        proc_a.kill()
        proc_b.kill()
        proc_a.wait(timeout=5)
        proc_b.wait(timeout=5)
