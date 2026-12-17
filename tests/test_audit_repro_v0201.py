"""V0.20.1 Independent Audit Reproduction & Regression Tests (H01-H04)."""

from __future__ import annotations

import asyncio
import logging
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.sync.models import ClipboardEvent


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


async def test_pull_must_respect_policy(tmp_path):
    """H01: Pull must enforce source-app exclusions, peer suspension, revocation, and send_enabled."""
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
        peer_b = a.trust_store.get(b.identity.device_id)
        assert peer_b is not None

        # Simulate local copy from an excluded app
        cb_a.get_source_app_name = lambda verified_only=True: "secretapp.exe"  # type: ignore[method-assign]
        seq = cb_a.set_local_text("Secret from excluded app")
        a.sync_engine.handle_local_change(seq, bypass_offline_gate=True)

        # 1) Excluded app
        a.trust_store.set_permissions(b.identity.device_id, excluded_apps=("secretapp.exe",))
        fresh_b = a.trust_store.get(b.identity.device_id)
        assert fresh_b is not None
        status, ev = a._handle_pull_request(fresh_b)
        assert status != "available" and ev is None

        # 2) Clear exclusion -> now suspended peer must still be rejected
        a.trust_store.set_permissions(b.identity.device_id, excluded_apps=())
        a.trust_store.set_permissions(b.identity.device_id, suspended=True)
        status2, ev2 = a._handle_pull_request(fresh_b)  # Note: stale cached peer object passed!
        assert status2 != "available" and ev2 is None

        # 3) Unsuspend, but disable global send_enabled -> must be rejected
        a.trust_store.set_permissions(b.identity.device_id, suspended=False)
        a.config.send_enabled = False
        fresh_b2 = a.trust_store.get(b.identity.device_id)
        assert fresh_b2 is not None
        status3, ev3 = a._handle_pull_request(fresh_b2)
        assert status3 != "available" and ev3 is None
    finally:
        await a.stop_async()
        await b.stop_async()


async def test_offline_copy_before_pairing_not_retroactive(tmp_path):
    """H01: A copy made before a peer was paired must not be retrievable by that new peer."""
    cb_a = VirtualClipboardAdapter("HostA")
    cb_b = VirtualClipboardAdapter("PeerB")
    a = ApplicationController(_cfg(tmp_path, "HostA", history_enabled=False), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(_cfg(tmp_path, "PeerB", history_enabled=False), clipboard_adapter=cb_b, log_level=logging.ERROR)
    await a.start_async()
    await b.start_async()
    try:
        # Copy BEFORE pairing
        seq = cb_a.set_local_text("Pre-pairing confidential text")
        a.sync_engine.handle_local_change(seq)

        await asyncio.sleep(0.02)
        ch = a.start_pairing()
        await b.transport.pair_with_peer(
            "127.0.0.1", a.transport.bound_port, pin=ch.pin, expected_fingerprint=a.identity.cert_fingerprint_sha256
        )
        fresh_b = a.trust_store.get(b.identity.device_id)
        assert fresh_b is not None
        status, ev = a._handle_pull_request(fresh_b)
        assert status != "available" and ev is None
    finally:
        await a.stop_async()
        await b.stop_async()


async def test_suspended_bridge_does_not_schedule_delivery(tmp_path):
    """H02: WS bridge must enforce peer suspension, app exclusions, and send_enabled."""
    cb_a = VirtualClipboardAdapter("HostA")
    a = ApplicationController(
        _cfg(tmp_path, "HostA", enable_ws_bridge=True, listen_ws_port=0, history_enabled=False),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    await a.start_async()
    assert a.ws_bridge is not None
    try:
        from uclip.crypto.identity import DeviceIdentity
        from uclip.storage.secret_store import create_secret_store
        from uclip.storage.trust_store import PairedPeer
        import base64, os

        cr_dir = tmp_path / "cr"
        cr_id = DeviceIdentity.load_or_create(cr_dir / "id.json", secret_store=create_secret_store(cr_dir))
        a.trust_store.upsert(
            PairedPeer(
                device_id=cr_id.device_id,
                device_name="ChromeOS",
                ed25519_public_b64=base64.b64encode(cr_id.ed25519_public_bytes).decode("ascii"),
                cert_fingerprint_sha256=cr_id.cert_fingerprint_sha256,
                pair_root_secret_b64=base64.b64encode(os.urandom(32)).decode("ascii"),
                paired_at_iso="2026-12-16T00:00:00+00:00",
                platform_family="chromeos",
            )
        )
        peer = a.trust_store.get(cr_id.device_id)
        assert peer is not None

        class _SpyCipher:
            def __init__(self):
                self.calls = 0

            def encrypt_json(self, **kwargs):
                self.calls += 1
                raise RuntimeError("Should not encrypt for unauthorized/suspended peer")

        class _DummyWriter:
            def close(self):
                pass

        spy = _SpyCipher()
        a.ws_bridge._sessions[cr_id.device_id] = (_DummyWriter(), spy, peer)

        ev = ClipboardEvent.create_text(
            origin_device_id=a.identity.device_id,
            origin_device_name="HostA",
            lamport_clock=1,
            origin_seq=1,
            text="Bridge policy test",
            ttl_seconds=120,
        )

        # 1) Suspended peer must NOT reach encryption
        a.trust_store.set_permissions(cr_id.device_id, suspended=True)
        sent = await a.ws_bridge.broadcast_event(ev)
        assert sent == 0 and spy.calls == 0

        # 2) Re-insert dummy session, unsuspend, exclude source_app -> must NOT reach encryption
        a.trust_store.set_permissions(cr_id.device_id, suspended=False)
        a.trust_store.set_permissions(cr_id.device_id, excluded_apps=("vault.exe",))
        a.ws_bridge._sessions[cr_id.device_id] = (_DummyWriter(), spy, peer)
        sent2 = await a.ws_bridge.broadcast_event(ev, source_app="vault.exe")
        assert sent2 == 0 and spy.calls == 0

        # 3) Clear exclusion, disable send_enabled -> must NOT broadcast
        a.trust_store.set_permissions(cr_id.device_id, excluded_apps=())
        a.ws_bridge._sessions[cr_id.device_id] = (_DummyWriter(), spy, peer)
        a.config.send_enabled = False
        sent3 = await a.ws_bridge.broadcast_event(ev)
        assert sent3 == 0 and spy.calls == 0
    finally:
        await a.stop_async()


async def test_history_edits_do_not_forward_remote_preview(tmp_path):
    """H03: Favoriting an item received from A on B must never forward A's preview to C."""
    cb_a = VirtualClipboardAdapter("NodeA")
    cb_b = VirtualClipboardAdapter("NodeB")
    cb_c = VirtualClipboardAdapter("NodeC")
    a = ApplicationController(_cfg(tmp_path, "NodeA", history_enabled=True, history_sync_enabled=True), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(_cfg(tmp_path, "NodeB", history_enabled=True, history_sync_enabled=True), clipboard_adapter=cb_b, log_level=logging.ERROR)
    c = ApplicationController(_cfg(tmp_path, "NodeC", history_enabled=True, history_sync_enabled=True), clipboard_adapter=cb_c, log_level=logging.ERROR)
    await a.start_async()
    await b.start_async()
    await c.start_async()
    try:
        # Pair A<->B and B<->C (NO A<->C trust!)
        ch_b = b.start_pairing()
        await a.transport.pair_with_peer("127.0.0.1", b.transport.bound_port, pin=ch_b.pin, expected_fingerprint=b.identity.cert_fingerprint_sha256)
        await a.transport.connect_sync_peer("127.0.0.1", b.transport.bound_port)

        ch_c = c.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", c.transport.bound_port, pin=ch_c.pin, expected_fingerprint=c.identity.cert_fingerprint_sha256)
        await b.transport.connect_sync_peer("127.0.0.1", c.transport.bound_port)
        await asyncio.sleep(0.15)

        observed_c_history: list[tuple[str, dict]] = []
        orig_c_hist = c.transport._on_history_message

        def _spy_c_hist(peer_id: str, msg_type: str, payload: dict):
            observed_c_history.append((msg_type, payload))
            return orig_c_hist(peer_id, msg_type, payload)

        c.transport._on_history_message = _spy_c_hist  # type: ignore[method-assign]
        for sess in c.transport._sessions.values():
            sess._on_history_message = _spy_c_hist  # type: ignore[method-assign]

        # A copies secret text -> reaches B
        seq_a = cb_a.set_local_text("TopSecretFromA-DoNotForwardToC")
        a.sync_engine.handle_local_change(seq_a)
        for _ in range(30):
            if cb_b.read_text().text == "TopSecretFromA-DoNotForwardToC":
                break
            await asyncio.sleep(0.05)
        assert cb_b.read_text().text == "TopSecretFromA-DoNotForwardToC"
        await asyncio.sleep(0.1)

        # Find A's item in B's history and favorite it
        entries_b = b.history_manager.search()
        a_items = [e for e in entries_b if "TopSecretFromA-DoNotForwardToC" in (e.preview_text or "")]
        assert len(a_items) >= 1
        b.history_manager.update_item_metadata(a_items[0].item_id, is_favorite=True)
        await asyncio.sleep(0.25)

        # C must NEVER receive A's preview in any hist_meta/hist_item message
        for _mtype, payload in observed_c_history:
            item = payload.get("item", {}) if isinstance(payload, dict) else {}
            assert "TopSecretFromA-DoNotForwardToC" not in str(item.get("preview_text", ""))
            assert item.get("origin_device_id") != a.identity.device_id
    finally:
        await a.stop_async()
        await b.stop_async()
        await c.stop_async()


async def test_files_respect_clipboard_policy(tmp_path):
    """H04: Staged files must not overwrite local clipboard in inbox-only, guard, or lock states."""
    cb_a = VirtualClipboardAdapter("Sender")
    cb_b = VirtualClipboardAdapter("Receiver")
    a = ApplicationController(_cfg(tmp_path, "Sender", history_enabled=False), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(
        _cfg(
            tmp_path,
            "Receiver",
            history_enabled=False,
            auto_apply_remote=False,
            local_copy_guard_seconds=5.0,
        ),
        clipboard_adapter=cb_b,
        log_level=logging.ERROR,
    )
    await a.start_async()
    await b.start_async()
    try:
        ch = b.start_pairing()
        await a.transport.pair_with_peer("127.0.0.1", b.transport.bound_port, pin=ch.pin, expected_fingerprint=b.identity.cert_fingerprint_sha256)
        await a.transport.connect_sync_peer("127.0.0.1", b.transport.bound_port)
        await asyncio.sleep(0.1)

        src = tmp_path / "doc.txt"
        src.write_text("file contents", encoding="utf-8")

        # 1) Inbox-only mode (auto_apply_remote=False): Receiver holds local text intact
        cb_b.set_local_text("Local User Text")
        seq_f = cb_a.set_local_files((str(src),))
        a.sync_engine.handle_local_change(seq_f)
        await asyncio.sleep(0.3)
        assert cb_b.read_text().text == "Local User Text"

        # 2) Auto-apply enabled, but within local_copy_guard_seconds after a fresh local copy
        b.config.auto_apply_remote = True
        seq_local = cb_b.set_local_text("Fresh Local Guarded Text")
        b.sync_engine._last_local_change_monotonic = time.monotonic()
        b.sync_engine.apply_staged_files_to_clipboard((str(src),))
        assert cb_b.read_text().text == "Fresh Local Guarded Text"

        # 3) Screen locked: must not overwrite clipboard
        b.sync_engine._last_local_change_monotonic = 0.0
        b.sync_engine._screen_locked_paused = True
        b.sync_engine.apply_staged_files_to_clipboard((str(src),))
        assert cb_b.read_text().text == "Fresh Local Guarded Text"
    finally:
        await a.stop_async()
        await b.stop_async()
