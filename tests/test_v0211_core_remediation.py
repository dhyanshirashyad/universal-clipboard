"""V0.21.1 Targeted Remediation & Negative Security Tests (H01, H02, H04, H05, N01, N02, N04)."""

from __future__ import annotations

import asyncio
import logging
import threading
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.pairing import PairingError
from uclip.files.models import TransferState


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


async def test_h01_pull_reenforces_global_source_exclusion_after_capture(tmp_path):
    """H01: Global sync_excluded_apps added after capture must block on-demand pull."""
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
        await asyncio.sleep(0.02)

        cb_a.get_source_app_name = lambda verified_only=True: "custom_app_v0211.exe"  # type: ignore[method-assign]
        seq = cb_a.set_local_text("Captured before exclusion")
        a.sync_engine.handle_local_change(seq, bypass_offline_gate=True)
        assert a.sync_engine._latest_pull_candidate is not None

        # Before exclusion -> available
        st0, ev0 = a._handle_pull_request(peer_b)
        assert st0 == "available" and ev0 is not None

        # Now add global source exclusion AFTER capture
        a.config.sync_excluded_apps = ("custom_app_v0211.exe",)
        st1, ev1 = a._handle_pull_request(peer_b)
        assert st1 == "rejected_policy" and ev1 is None

        # Direct engine pull check must also fail closed
        st2, ev2 = a.sync_engine.get_pull_candidate_for_peer(peer_b.device_id)
        assert st2 == "rejected_policy" and ev2 is None
    finally:
        await a.stop_async()
        await b.stop_async()


async def test_h02_ws_bridge_enforces_temporary_peer_pause(tmp_path):
    """H02: WebSocketBridgeServer must block broadcast_event and pull for temporarily paused peers."""
    cb_a = VirtualClipboardAdapter("HostA")
    a = ApplicationController(
        _cfg(tmp_path, "HostA", enable_ws_bridge=True, listen_ws_port=0, history_enabled=False),
        clipboard_adapter=cb_a,
        log_level=logging.ERROR,
    )
    await a.start_async()
    try:
        assert a.ws_bridge is not None
        # Create a trusted peer and inject a mock WS session tuple
        from uclip.crypto.e2ee import SessionCipher
        from uclip.crypto.identity import DeviceIdentity
        from uclip.storage.trust_store import PairedPeer

        b = ApplicationController(_cfg(tmp_path, "Chromebook", history_enabled=False), clipboard_adapter=VirtualClipboardAdapter("Chromebook"), log_level=logging.ERROR)
        ws_ident = b.identity
        peer = PairedPeer.create(
            device_id=ws_ident.device_id,
            device_name="Chromebook",
            ed25519_public_bytes=ws_ident.ed25519_public_bytes,
            cert_fingerprint_sha256=ws_ident.cert_fingerprint_sha256,
            pair_root_secret=b"\x02" * 32,
            platform_family="chromeos",
        )
        a.trust_store.upsert(peer)

        sent_frames: list[str] = []

        class _FakeWriter:
            def write(self, data: bytes) -> None:
                sent_frames.append(data.decode("utf-8", errors="ignore"))

            async def drain(self) -> None:
                return None

        cipher = SessionCipher(
            local_device_id=a.identity.device_id,
            peer_device_id=peer.device_id,
            session_id="ws_sess_test_1",
            pair_root_secret=b"\x02" * 32,
            ephemeral_shared=b"\x03" * 32,
            session_salt=b"\x04" * 32,
        )
        a.ws_bridge._sessions[peer.device_id] = (_FakeWriter(), cipher, peer)  # type: ignore[assignment]

        seq = cb_a.set_local_text("Normal WS message")
        a.sync_engine.handle_local_change(seq, bypass_offline_gate=True)
        ev = a.sync_engine._latest_pull_candidate
        assert ev is not None

        # Unpaused -> sends 1 encrypted frame
        assert await a.ws_bridge.broadcast_event(ev) == 1
        assert len(sent_frames) == 1

        # Temporarily disconnect/pause peer via transport -> must send 0 frames
        await a.transport.disconnect_peer(peer.device_id)
        assert await a.ws_bridge.broadcast_event(ev) == 0
        assert len(sent_frames) == 1
    finally:
        await a.stop_async()


async def test_n02_send_disabled_blocks_history_sync_and_queued_events(tmp_path):
    """N02: Disabling send_enabled must block history sync broadcasts and transport.broadcast_event."""
    cb_a = VirtualClipboardAdapter("NodeA")
    cb_b = VirtualClipboardAdapter("NodeB")
    a = ApplicationController(_cfg(tmp_path, "NodeA", history_enabled=True, history_sync_enabled=True), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(_cfg(tmp_path, "NodeB", history_enabled=True, history_sync_enabled=True), clipboard_adapter=cb_b, log_level=logging.ERROR)
    await a.start_async()
    await b.start_async()
    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer(
            "127.0.0.1", a.transport.bound_port, pin=ch.pin, expected_fingerprint=a.identity.cert_fingerprint_sha256
        )
        await b.transport.connect_sync_peer("127.0.0.1", a.transport.bound_port)
        await asyncio.sleep(0.1)

        # Send one item while send_enabled=True
        seq = cb_a.set_local_text("Allowed History Item")
        a.sync_engine.handle_local_change(seq)
        await asyncio.sleep(0.2)
        items_b = b.search_history()
        assert any(it.preview_text == "Allowed History Item" for it in items_b)

        # Now disable global send_enabled
        a.set_sync_flags(send_enabled=False)
        local_items_a = [it for it in a.search_history() if it.origin_device_id == a.identity.device_id]
        assert local_items_a
        item_id = local_items_a[0].item_id

        # Toggle favorite/pin on A while send_enabled=False -> must NOT broadcast to B
        a.update_history_metadata(item_id, is_favorite=True)
        await asyncio.sleep(0.2)
        b_item = b.get_history_entry(item_id)
        assert b_item is not None and b_item.is_favorite is False

        # Direct transport broadcast_history_message and broadcast_event must return 0
        assert a.transport.broadcast_history_message("hist_meta", {"item_id": item_id, "item": {"origin_device_id": a.identity.device_id}}) == 0
        ev = a.sync_engine._latest_pull_candidate
        if ev is not None:
            assert a.transport.broadcast_event(ev) == 0
    finally:
        await a.stop_async()
        await b.stop_async()


async def test_h04_n01_file_staging_completion_and_explicit_copy_policy(tmp_path):
    """H04 & N01: Transfer completes when auto-apply is deferred; explicit Copy works in inbox mode but respects privacy/lock."""
    cb_a = VirtualClipboardAdapter("FileA")
    cb_b = VirtualClipboardAdapter("FileB")
    a = ApplicationController(_cfg(tmp_path, "FileA", history_enabled=False), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(
        _cfg(tmp_path, "FileB", history_enabled=False, auto_apply_remote=False, local_copy_guard_seconds=5.0),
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

        src = tmp_path / "payload.bin"
        raw_bytes = b"UniversalClipboard-V0211-TestBytes" * 10
        src.write_bytes(raw_bytes)

        cb_b.set_local_text("User Local Clipboard")
        seq_f = cb_a.set_local_files((str(src),))
        a.sync_engine.handle_local_change(seq_f)
        await asyncio.sleep(0.35)

        # Transfer must be COMPLETED even though auto_apply_remote=False
        transfers_b = [t for t in b.file_manager.list_transfers() if t.direction.value == "incoming"]
        assert len(transfers_b) == 1
        tr = transfers_b[0]
        assert tr.state == TransferState.COMPLETED
        assert len(tr.staged_paths) == 1
        from pathlib import Path
        assert Path(tr.staged_paths[0]).read_bytes() == raw_bytes
        assert cb_b.read_text().text == "User Local Clipboard"

        # Privacy mode blocks explicit copy
        b.set_private_mode(True)
        ok_priv, _ = b.copy_staged_files_to_clipboard(tr.staged_paths)
        assert not ok_priv
        assert cb_b.read_text().text == "User Local Clipboard"
        b.set_private_mode(False)

        # Screen lock blocks explicit copy
        b.sync_engine.set_power_or_lock_pause(screen_locked=True)
        ok_lock, _ = b.copy_staged_files_to_clipboard(tr.staged_paths)
        assert not ok_lock
        b.sync_engine.set_power_or_lock_pause(screen_locked=False)

        # Explicit user Copy succeeds in inbox-only mode (auto_apply_remote=False)
        ok_exp, _ = b.copy_staged_files_to_clipboard(tr.staged_paths)
        assert ok_exp
        fsel = cb_b.read_file_selection()
        assert fsel.ok and fsel.paths == tr.staged_paths
    finally:
        await a.stop_async()
        await b.stop_async()


async def test_h05_n04_mutual_sas_rejection_nonblocking_and_revalidation(tmp_path):
    """H05 & N04: Rejected SAS leaves both trust stores clean; SAS wait does not block unrelated sync sessions."""
    cb_a = VirtualClipboardAdapter("NodeA")
    cb_b = VirtualClipboardAdapter("NodeB")
    cb_c = VirtualClipboardAdapter("NodeC")
    a = ApplicationController(_cfg(tmp_path, "NodeA", history_enabled=False), clipboard_adapter=cb_a, log_level=logging.ERROR)
    b = ApplicationController(_cfg(tmp_path, "NodeB", history_enabled=False), clipboard_adapter=cb_b, log_level=logging.ERROR)
    c = ApplicationController(_cfg(tmp_path, "NodeC", history_enabled=False), clipboard_adapter=cb_c, log_level=logging.ERROR)
    await a.start_async()
    await b.start_async()
    await c.start_async()
    try:
        # Pair A <-> C first so we have an active unrelated session
        ch_ac = c.start_pairing()
        await a.transport.pair_with_peer("127.0.0.1", c.transport.bound_port, pin=ch_ac.pin, expected_fingerprint=c.identity.cert_fingerprint_sha256)
        await a.transport.connect_sync_peer("127.0.0.1", c.transport.bound_port)
        await asyncio.sleep(0.1)

        # 1) Rejected SAS between A (initiator) and B (responder): neither may retain trust
        ch_b = b.start_pairing()
        with pytest.raises(PairingError, match="SAS confirmation rejected"):
            await a.transport.pair_with_peer(
                "127.0.0.1",
                b.transport.bound_port,
                pin=ch_b.pin,
                expected_fingerprint=b.identity.cert_fingerprint_sha256,
                confirm_sas=lambda _sas, _name, _fp: False,
            )
        await asyncio.sleep(0.05)
        assert a.trust_store.get(b.identity.device_id) is None
        assert b.trust_store.get(a.identity.device_id) is None

        # 2) Non-blocking SAS wait: while A is blocked in confirm_sas with B, A <-> C sync still works!
        ch_b2 = b.start_pairing()
        entered_sas = threading.Event()
        release_sas = threading.Event()

        def slow_sas(_sas: str, _name: str, _fp: str) -> bool:
            entered_sas.set()
            release_sas.wait(timeout=5.0)
            return False

        pair_task = asyncio.create_task(
            a.transport.pair_with_peer(
                "127.0.0.1",
                b.transport.bound_port,
                pin=ch_b2.pin,
                expected_fingerprint=b.identity.cert_fingerprint_sha256,
                confirm_sas=slow_sas,
            )
        )
        # Wait until confirm_sas thread is actively waiting
        for _ in range(50):
            if entered_sas.is_set():
                break
            await asyncio.sleep(0.02)
        assert entered_sas.is_set()

        # Unrelated A -> C clipboard sync must succeed WITHOUT waiting for slow_sas
        seq_ac = cb_a.set_local_text("Responsive During SAS")
        a.sync_engine.handle_local_change(seq_ac)
        for _ in range(30):
            if cb_c.read_text().text == "Responsive During SAS":
                break
            await asyncio.sleep(0.02)
        assert cb_c.read_text().text == "Responsive During SAS"

        # Now cancel responder pairing before SAS finishes -> neither side persists trust
        b.cancel_pairing()
        release_sas.set()
        with pytest.raises(PairingError):
            await pair_task
        assert a.trust_store.get(b.identity.device_id) is None
        assert b.trust_store.get(a.identity.device_id) is None
    finally:
        await a.stop_async()
        await b.stop_async()
        await c.stop_async()
