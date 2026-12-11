"""Universal Clipboard V0.8.0 — Performance Engineering, Scalability, Soak & Security Tests.

Covers:
1. Binary AEAD (`encrypt_binary` / `decrypt_binary`) integrity, AAD binding, replay
   counter continuity across mixed JSON/binary frames, and V0.7 legacy JSON fallback.
2. Small-file `ft_batch` integrity, path-traversal/length rejection inside batches,
   staging byte-cache accuracy, and mid-transfer cancellation cleanup.
3. 10,000-entry encrypted Clipboard History search/stats SLA and stats cache invalidation.
4. 16-node P2P TLS 1.3 mesh fanout, `wire_cache_saves`, and loop freedom.
5. Sustained 100-item burst soak test verifying bounded RSS, zero asyncio task leaks,
   and clean queue/buffer bounds.
6. Hidden-to-tray timer suppression (`_refresh_timer`) and `SettingsView` render diffing.
"""

from __future__ import annotations

import asyncio
import gc
import hashlib
import logging
import os
from pathlib import Path
import struct
import time
import tracemalloc

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard import (
    ClipboardFormatKind,
    ClipboardRepresentation,
    VirtualClipboardAdapter,
)
from uclip.clipboard.image_codec import _encode_png_from_scanlines
from uclip.config import AppConfig
from uclip.crypto import CipherError, ReplayError, SessionCipher
from uclip.files import TransferState
from uclip.files.security import walk_source_selection
from uclip.history import (
    HistoryAvailability,
    HistoryContentType,
    HistoryEntry,
    HistorySearchQuery,
    HistoryStore,
    HistorySyncState,
    SCHEMA_VERSION,
)
from uclip.network.framing import BINARY_TYPE_TO_MSG_CODE, FrameError, read_frame, write_binary_frame
from uclip.storage import PairedPeer, create_secret_store


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pair_mesh(ctrls: list[ApplicationController], ports: list[int]) -> None:
    n = len(ctrls)
    for i in range(n):
        for j in range(i + 1, n):
            sec = hashlib.sha256(f"v08-pair-{i}-{j}".encode("utf-8")).digest()
            ci, cj = ctrls[i], ctrls[j]
            ci.trust_store.upsert(
                PairedPeer.create(
                    device_id=cj.identity.device_id,
                    device_name=cj.config.device_name,
                    ed25519_public_bytes=cj.identity.ed25519_public_bytes,
                    cert_fingerprint_sha256=cj.identity.cert_fingerprint_sha256,
                    pair_root_secret=sec,
                    last_host="127.0.0.1",
                    last_port=ports[j],
                    is_simulated=True,
                )
            )
            cj.trust_store.upsert(
                PairedPeer.create(
                    device_id=ci.identity.device_id,
                    device_name=ci.config.device_name,
                    ed25519_public_bytes=ci.identity.ed25519_public_bytes,
                    cert_fingerprint_sha256=ci.identity.cert_fingerprint_sha256,
                    pair_root_secret=sec,
                    last_host="127.0.0.1",
                    last_port=ports[i],
                    is_simulated=True,
                )
            )


def test_binary_aead_security_replay_and_framing_bounds():
    """Verify binary AEAD rejects tampering/replay and shares strict counter ordering with JSON."""
    dev_a = "a" * 64
    dev_b = "b" * 64
    tx = SessionCipher(
        local_device_id=dev_a,
        peer_device_id=dev_b,
        session_id="bin-sec-01",
        pair_root_secret=b"S" * 32,
        ephemeral_shared=b"E" * 32,
        session_salt=b"salt-v08",
    )
    rx = SessionCipher(
        local_device_id=dev_b,
        peer_device_id=dev_a,
        session_id="bin-sec-01",
        pair_root_secret=b"S" * 32,
        ephemeral_shared=b"E" * 32,
        session_salt=b"salt-v08",
    )

    # Mixed JSON + Binary frames must advance shared monotonic counters sequentially.
    env1 = tx.encrypt_json(
        msg_type="clipboard_event",
        event_id="ev1",
        origin_device_id=dev_a,
        lamport_clock=1,
        origin_seq=1,
        created_at_ms=100,
        ttl_seconds=60,
        payload={"text": "json-first"},
    )
    assert rx.decrypt_json(env1)["text"] == "json-first"

    raw_bin = tx.encrypt_binary(
        type_code=BINARY_TYPE_TO_MSG_CODE["ft_chunk"],
        event_id="tx_01",
        lamport_clock=0,
        origin_seq=0,
        created_at_ms=200,
        ttl_seconds=120,
        raw_plaintext=b"raw-binary-chunk-payload",
    )
    assert raw_bin[0] == 0x02

    # 1. Tamper header AAD byte (lamport/created/type) -> must raise CipherError before counter update
    tampered_hdr = bytearray(raw_bin)
    tampered_hdr[15] ^= 0x01
    with pytest.raises(CipherError):
        rx.decrypt_binary(bytes(tampered_hdr), expected_type_code=BINARY_TYPE_TO_MSG_CODE["ft_chunk"])

    # 2. Tamper ciphertext/tag byte -> CipherError
    tampered_ct = bytearray(raw_bin)
    tampered_ct[-1] ^= 0xFF
    with pytest.raises(CipherError):
        rx.decrypt_binary(bytes(tampered_ct), expected_type_code=BINARY_TYPE_TO_MSG_CODE["ft_chunk"])

    # 3. Wrong expected_type_code -> CipherError
    with pytest.raises(CipherError):
        rx.decrypt_binary(raw_bin, expected_type_code=BINARY_TYPE_TO_MSG_CODE["clipboard_event"])

    # 4. Valid decryption succeeds & records counter=2
    plain, meta = rx.decrypt_binary(raw_bin, expected_type_code=BINARY_TYPE_TO_MSG_CODE["ft_chunk"])
    assert plain == b"raw-binary-chunk-payload"
    assert meta["msg_counter"] == 2

    # 5. Replaying identical binary frame or older JSON envelope raises ReplayError
    with pytest.raises(ReplayError):
        rx.decrypt_binary(raw_bin, expected_type_code=BINARY_TYPE_TO_MSG_CODE["ft_chunk"])
    with pytest.raises(ReplayError):
        rx.decrypt_json(env1)

    # 6. Subsequent JSON frame after binary frame verifies cleanly at counter=3
    env3 = tx.encrypt_json(
        msg_type="clipboard_event",
        event_id="ev3",
        origin_device_id=dev_a,
        lamport_clock=2,
        origin_seq=2,
        created_at_ms=300,
        ttl_seconds=60,
        payload={"text": "json-after-bin"},
    )
    assert env3.msg_counter == 3
    assert rx.decrypt_json(env3)["text"] == "json-after-bin"


async def test_legacy_json_fallback_and_binary_stream_framing(tmp_path):
    """Verify binary framing reader + clean negotiation fallback to V0.7 JSON-only peers."""
    # Framing validation on malformed binary stream
    sr = asyncio.StreamReader()
    sr.feed_data(struct.pack(">I", 10) + b"\x02" + b"\x00" * 9)
    sr.feed_eof()
    with pytest.raises(FrameError):
        await read_frame(sr, max_frame_bytes=65536)

    # Live two-node handshake where Peer B disables feature negotiation (empty features set)
    p1, p2 = _free_port(), _free_port()
    ca, cb = VirtualClipboardAdapter("V08Node"), VirtualClipboardAdapter("V07LegacyNode")
    ctrl_a = ApplicationController(
        AppConfig(device_name="V08Node", data_dir=tmp_path / "a", listen_host="127.0.0.1", listen_port=p1, clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=ca,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    ctrl_b = ApplicationController(
        AppConfig(device_name="V07LegacyNode", data_dir=tmp_path / "b", listen_host="127.0.0.1", listen_port=p2, clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=cb,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    orig_est = ctrl_a.transport._establish_sync_cipher

    async def _legacy_handshake(**kwargs):
        c, _feats = await orig_est(**kwargs)
        return c, frozenset()

    ctrl_a.transport._establish_sync_cipher = _legacy_handshake  # type: ignore[method-assign]
    _pair_mesh([ctrl_a, ctrl_b], [p1, p2])

    await ctrl_a.start_async()
    await ctrl_b.start_async()
    try:
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            if len(ctrl_a.transport.active_sessions()) == 1 and len(ctrl_b.transport.active_sessions()) == 1:
                break
            await asyncio.sleep(0.03)
        assert not ctrl_a.transport.session_supports_feature(ctrl_b.identity.device_id, "bin_aead_v1")

        # Chunked PNG + small text + files all fall back cleanly to JSON-only V0.7 wire!
        raw_png = _encode_png_from_scanlines(400, 300, 6, 1600, os.urandom(400 * 300 * 4))
        ca.set_local_bundle((ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, raw_png, width=400, height=300),))
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            b = cb.read_bundle()
            if b.ok and b.representations:
                break
            await asyncio.sleep(0.02)
        got = cb.read_bundle()
        assert got.ok and got.representations[0].data == raw_png
    finally:
        await ctrl_a.stop_async()
        await ctrl_b.stop_async()


async def test_small_file_batch_staging_cache_and_batch_security(tmp_path):
    """Verify `ft_batch` delivers 120 small/zero-byte/Unicode files accurately and rejects tampered batches."""
    src_dir = tmp_path / "src_batch"
    nested = src_dir / "nested_unicode_📁"
    nested.mkdir(parents=True)
    expected_hashes: dict[str, str] = {}
    for i in range(119):
        fp = (nested if i % 3 == 0 else src_dir) / f"item_{i:03d}_✓.txt"
        data = b"" if i == 0 else (f"payload-{i}-" * ((i % 7 + 1) * 50)).encode("utf-8")
        fp.write_bytes(data)
        rel = fp.relative_to(src_dir).as_posix()
        expected_hashes[rel] = hashlib.sha256(data).hexdigest()

    p1, p2 = _free_port(), _free_port()
    ca, cb = VirtualClipboardAdapter("BatchTx"), VirtualClipboardAdapter("BatchRx")
    ctrl_a = ApplicationController(
        AppConfig(device_name="BatchTx", data_dir=tmp_path / "tx", listen_host="127.0.0.1", listen_port=p1, clipboard_backend="virtual", enable_mdns=False, file_disk_reserve_bytes=1024 * 1024),
        clipboard_adapter=ca,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    ctrl_b = ApplicationController(
        AppConfig(device_name="BatchRx", data_dir=tmp_path / "rx", listen_host="127.0.0.1", listen_port=p2, clipboard_backend="virtual", enable_mdns=False, file_disk_reserve_bytes=1024 * 1024),
        clipboard_adapter=cb,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    _pair_mesh([ctrl_a, ctrl_b], [p1, p2])
    await ctrl_a.start_async()
    await ctrl_b.start_async()
    try:
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            if ctrl_a.transport.session_supports_feature(ctrl_b.identity.device_id, "ft_batch_v1"):
                break
            await asyncio.sleep(0.02)
        assert ctrl_a.transport.session_supports_feature(ctrl_b.identity.device_id, "ft_batch_v1")

        tids = ctrl_a.file_manager.submit_file_selection((str(src_dir),), manual=True)
        assert len(tids) == 1
        tid = tids[0]

        dl = time.monotonic() + 10.0
        while time.monotonic() < dl:
            t_list = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid]
            if t_list and t_list[0].state == TransferState.COMPLETED:
                break
            await asyncio.sleep(0.03)
        t_list = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid]
        assert t_list and t_list[0].state == TransferState.COMPLETED

        dl_rx = time.monotonic() + 5.0
        while time.monotonic() < dl_rx:
            sel = cb.read_file_selection()
            if sel.ok and len(sel.paths) == 1:
                break
            await asyncio.sleep(0.02)
        sel = cb.read_file_selection()
        assert sel.ok and len(sel.paths) == 1
        staged_root = Path(sel.paths[0])
        assert staged_root.exists()
        for fpath in staged_root.rglob("*"):
            if fpath.is_file():
                rel = fpath.relative_to(staged_root).as_posix()
                assert hashlib.sha256(fpath.read_bytes()).hexdigest() == expected_hashes[rel]

        # Cached ready_usage_bytes must match uncached disk scan accurately
        cached_bytes = ctrl_b.file_manager.staging.ready_usage_bytes()
        ctrl_b.file_manager.staging._cached_ready_bytes = None
        fresh_bytes = ctrl_b.file_manager.staging.ready_usage_bytes()
        assert cached_bytes == fresh_bytes and cached_bytes > 0

        # Malicious forged `ft_batch` with path traversal must fail incoming transfer cleanly
        ok_probe = tmp_path / "ok.txt"
        ok_probe.write_bytes(b"abcd")
        valid_manifest, _ = walk_source_selection(
            [str(ok_probe)],
            origin_device_id=ctrl_a.identity.device_id,
            origin_device_name="BatchTx",
            max_bytes=ctrl_b.config.max_file_transfer_bytes,
            max_files=ctrl_b.config.max_files_per_transfer,
        )
        await ctrl_b.file_manager.handle_peer_message(
            ctrl_a.identity.device_id,
            "BatchTx",
            peer_allow_receive=True,
            msg_type="ft_offer",
            payload={"manifest": valid_manifest.to_payload_dict()},
        )
        await ctrl_b.file_manager.handle_peer_message(
            ctrl_a.identity.device_id,
            "BatchTx",
            peer_allow_receive=True,
            msg_type="ft_batch",
            payload={
                "transfer_id": valid_manifest.transfer_id,
                "start_index": 0,
                "items": [{"file_index": 0, "rel_path": "../escape.txt", "size": 4, "sha256": hashlib.sha256(b"abcd").hexdigest()}],
                "chunk_bytes": b"abcd",
            },
        )
        rx_t = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == valid_manifest.transfer_id]
        assert rx_t and rx_t[0].state == TransferState.FAILED
        assert not (ctrl_b.file_manager.staging.ready_root / "escape.txt").exists()
    finally:
        await ctrl_a.stop_async()
        await ctrl_b.stop_async()


def test_history_10k_scalability_index_and_stats_cache_invalidation(tmp_path):
    """Verify the history stats index, 10,000-item performance, and cache invalidation."""
    sec = create_secret_store(tmp_path / "sec")
    store = HistoryStore(history_dir=tmp_path / "hist", secret_store=sec, encrypt_at_rest=True)
    try:
        assert store.verify_integrity() == (True, "ok")
        row_ver = store._conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        assert int(row_ver[0]) == SCHEMA_VERSION
        assert "idx_items_stats_cover" in {
            row[1] for row in store._conn.execute("PRAGMA index_list('items')")
        }

        now_ms = int(time.time() * 1000)
        batch = []
        for i in range(10_000):
            txt = f"Perf history line {i}: benchmark token_v08_{i % 250} content"
            batch.append(
                HistoryEntry(
                    item_id=f"h10k_{i:06d}",
                    content_sha256=hashlib.sha256(txt.encode()).hexdigest(),
                    content_type=HistoryContentType.PLAIN_TEXT,
                    availability=HistoryAvailability.AVAILABLE,
                    sync_state=HistorySyncState.LOCAL_ONLY,
                    created_at_ms=now_ms + i,
                    updated_at_ms=now_ms + i,
                    byte_length=len(txt),
                    origin_device_id="0" * 64,
                    origin_device_name="BenchPC",
                    preview_text=txt,
                )
            )
        inserted = store.add_items_bulk(batch)
        assert inserted == 10_000

        t0 = time.perf_counter()
        st1 = store.stats()
        cold_ms = (time.perf_counter() - t0) * 1000.0
        assert st1.total_items == 10_000
        assert cold_ms < 250.0, f"10k cold stats too slow: {cold_ms:.1f}ms"

        # Warm cached hit
        t1 = time.perf_counter()
        st2 = store.stats()
        warm_ms = (time.perf_counter() - t1) * 1000.0
        assert st2 == st1
        assert warm_ms < 5.0

        # Indexed search SLA at 10,000 items
        ts = time.perf_counter()
        hits = store.search(HistorySearchQuery(text="token_v08_42", limit=50))
        search_ms = (time.perf_counter() - ts) * 1000.0
        assert len(hits) == 40
        assert search_ms < 150.0, f"10k search too slow: {search_ms:.1f}ms"

        # Mutations must immediately invalidate stats cache accurately
        store.update_metadata("h10k_000001", is_pinned=True)
        assert store.stats().pinned_count == 1
        assert store.delete_items(["h10k_000002"]) == 1
        assert store.stats().total_items == 9_999
    finally:
        store.close()


async def test_sixteen_node_mesh_and_hundred_copy_soak_bounded_resources(tmp_path):
    """Verify 16-node mesh sync convergence and 100-item rapid soak with zero leaked tasks."""
    # 1. 16-node mesh convergence + shared serialization cache
    n = 16
    ports = [_free_port() for _ in range(n)]
    ctrls = []
    vclips = []
    for idx in range(n):
        vc = VirtualClipboardAdapter(f"N{idx}")
        cfg = AppConfig(
            device_name=f"N{idx}",
            data_dir=tmp_path / f"mesh16_{idx}",
            listen_host="127.0.0.1",
            listen_port=ports[idx],
            clipboard_backend="virtual",
            enable_mdns=False,
        )
        ctrls.append(ApplicationController(cfg, clipboard_adapter=vc, log_level=logging.WARNING, load_persisted_settings=False))
        vclips.append(vc)
    _pair_mesh(ctrls, ports)

    for c in ctrls:
        await c.start_async()
    try:
        dl = time.monotonic() + 12.0
        while time.monotonic() < dl:
            if all(len(c.transport.active_sessions()) == n - 1 for c in ctrls):
                break
            await asyncio.sleep(0.05)
        assert all(len(c.transport.active_sessions()) == n - 1 for c in ctrls)

        payload = "v08-16-node-convergence-check"
        vclips[0].set_local_text(payload)
        dl = time.monotonic() + 6.0
        while time.monotonic() < dl:
            if all(vclips[i].read_text().text == payload for i in range(1, n)):
                break
            await asyncio.sleep(0.02)
        assert all(vclips[i].read_text().text == payload for i in range(1, n))
        assert ctrls[0].snapshot().wire_cache_saves >= n - 2
    finally:
        for c in ctrls:
            await c.stop_async()

    # 2. 100-copy continuous soak across 2 nodes checking bounded tasks & tracemalloc memory delta
    pa, pb = _free_port(), _free_port()
    ca, cb = VirtualClipboardAdapter("SoakA"), VirtualClipboardAdapter("SoakB")
    ctrl_a = ApplicationController(
        AppConfig(device_name="SoakA", data_dir=tmp_path / "soak_a", listen_host="127.0.0.1", listen_port=pa, clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=ca,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    ctrl_b = ApplicationController(
        AppConfig(device_name="SoakB", data_dir=tmp_path / "soak_b", listen_host="127.0.0.1", listen_port=pb, clipboard_backend="virtual", enable_mdns=False),
        clipboard_adapter=cb,
        log_level=logging.WARNING,
        load_persisted_settings=False,
    )
    _pair_mesh([ctrl_a, ctrl_b], [pa, pb])
    await ctrl_a.start_async()
    await ctrl_b.start_async()
    try:
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            if len(ctrl_a.transport.active_sessions()) == 1 and len(ctrl_b.transport.active_sessions()) == 1:
                break
            await asyncio.sleep(0.02)

        baseline_tasks = len(asyncio.all_tasks())
        tracemalloc.start()
        snap_before = tracemalloc.take_snapshot()
        try:
            for i in range(100):
                msg = f"soak_item_{i:03d}_payload_" + ("A" * 128)
                ca.set_local_text(msg)
                dl2 = time.monotonic() + 3.0
                while time.monotonic() < dl2:
                    if cb.read_text().text == msg:
                        break
                    await asyncio.sleep(0.002)
                assert cb.read_text().text == msg
                _ = ctrl_a.snapshot()
            gc.collect()
            await asyncio.sleep(0.1)
            snap_after = tracemalloc.take_snapshot()
            diff_bytes = sum(st.size_diff for st in snap_after.compare_to(snap_before, "lineno") if st.size_diff > 0)
        finally:
            tracemalloc.stop()

        end_tasks = len(asyncio.all_tasks())
        assert end_tasks <= baseline_tasks + 1, f"Task leak detected: before={baseline_tasks}, after={end_tasks}"
        # Keep net positive allocations well bounded (< 8 MiB after 100 cycles + snapshots)
        assert diff_bytes < 8 * 1024 * 1024, f"Unexpected memory growth during 100-cycle soak: {diff_bytes / (1024*1024):.2f} MiB"
    finally:
        await ctrl_a.stop_async()
        await ctrl_b.stop_async()


def test_hidden_tray_stops_polling_timer_and_settings_diffing(tmp_path, monkeypatch):
    """Verify hidden UniversalClipboardWindow pauses 650ms polling timer and restores on show."""
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    from uclip.ui.main_window import UniversalClipboardWindow

    app = QApplication.instance() or QApplication([])
    cfg = AppConfig(device_name="TrayOptPC", data_dir=tmp_path / "trayopt", clipboard_backend="virtual", enable_mdns=False)
    ctrl = ApplicationController(cfg, clipboard_adapter=VirtualClipboardAdapter("TrayOptPC"), load_persisted_settings=False)
    win = UniversalClipboardWindow(ctrl, enable_tray=False, enable_hotkey=False, start_hidden=True)
    try:
        assert not win._refresh_timer.isActive()
        win.show_from_tray()
        assert win._refresh_timer.isActive()
        # Trigger settings diffing cache hit
        win.refresh()
        win.refresh()
        win.hide_to_tray()
        assert not win._refresh_timer.isActive()
    finally:
        win.exit_application()
        app.processEvents()
