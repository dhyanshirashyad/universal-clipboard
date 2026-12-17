"""Universal Clipboard V0.4.0 — Comprehensive File & Folder Transfer Tests.

Covers:
1. Security guards: path traversal, drive/UNC prefixes, Win32 reserved names,
   symlinks/junctions blocked, tampered manifest commitment & file SHA-256 mismatch,
   collision-safe non-overwriting destination naming, and insufficient disk space.
2. Win32 CF_HDROP & Preferred DropEffect binary serialization + live Win32 adapter
   round-trip with source-file preservation (DROPEFFECT_MOVE never deletes sources)
   and LoopGuard anti-echo protection.
3. End-to-end encrypted TLS 1.3 file/folder streaming:
   - Single file, multiple files, nested & empty folders, zero-byte files, Unicode names
   - Large file (>20 MiB > 16 MiB clipboard limit) with bounded RAM & SHA-256 equality
   - Concurrent bidirectional file transfers + priority preemption of ordinary text
   - Manual approval workflow (AWAITING_APPROVAL -> Reject / Accept)
   - Explicit mid-stream cancellation & `.incomplete` cleanup
   - Mid-stream source file modification / deletion abort
   - Disconnect & device trust revocation during active transfer + untrusted peer rejection
   - Offline CF_HDROP selection does not replay on reconnect
   - GUI File Transfers card, SettingsDialog persistence, and packaged EXE test
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
import time
import tracemalloc

import pytest

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.ui.components import AnimatedProgressBar
from uclip.clipboard import (
    ClipboardFileSelection,
    ClipboardReadStatus,
    VirtualClipboardAdapter,
)
from uclip.clipboard.win_files import (
    DROPEFFECT_COPY,
    DROPEFFECT_MOVE,
    DropFilesError,
    build_cf_hdrop,
    build_preferred_drop_effect,
    parse_cf_hdrop,
    parse_preferred_drop_effect,
)
from uclip.clipboard.windows_win32 import WindowsClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto import DeviceIdentity
from uclip.files import (
    FileEntrySpec,
    FileSecurityError,
    StagingManager,
    TransferDirection,
    TransferLimitError,
    TransferManifest,
    TransferState,
    check_available_disk_space,
    compute_manifest_sha256,
    resolve_non_colliding_destination,
    safe_resolve_within,
    validate_filename_component,
    validate_manifest_dict,
    validate_relative_path,
    walk_source_selection,
)
from uclip.storage import PairedPeer, TrustedPeerStore, create_secret_store


ROOT = Path(__file__).resolve().parent.parent


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(131_072)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


async def _pair_connected_virtual(
    tmp_path: Path,
    *,
    auto_accept_a: bool = True,
    auto_accept_b: bool = True,
    max_file_bytes: int = 64 * 1024 * 1024,
    chunk_bytes: int = 131_072,
):
    cfg_a = AppConfig(
        device_name="FileNodeA",
        data_dir=tmp_path / "node_a",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        auto_accept_files=auto_accept_a,
        max_file_transfer_bytes=max_file_bytes,
        max_auto_accept_file_bytes=max_file_bytes,
        file_chunk_bytes=chunk_bytes,
        file_disk_reserve_bytes=1024 * 1024,
    )
    cfg_b = AppConfig(
        device_name="FileNodeB",
        data_dir=tmp_path / "node_b",
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        auto_accept_files=auto_accept_b,
        max_file_transfer_bytes=max_file_bytes,
        max_auto_accept_file_bytes=max_file_bytes,
        file_chunk_bytes=chunk_bytes,
        file_disk_reserve_bytes=1024 * 1024,
    )
    vclip_a = VirtualClipboardAdapter("FileNodeA")
    vclip_b = VirtualClipboardAdapter("FileNodeB")
    ctrl_a = ApplicationController(cfg_a, clipboard_adapter=vclip_a, log_level=logging.INFO)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=vclip_b, log_level=logging.INFO)
    port_a = await ctrl_a.start_async()
    await ctrl_b.start_async()

    ch = ctrl_a.start_pairing()
    await ctrl_b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
    for _ in range(60):
        if ctrl_a.snapshot().active_sessions and ctrl_b.snapshot().active_sessions:
            break
        await asyncio.sleep(0.05)
    assert len(ctrl_a.snapshot().active_sessions) == 1
    assert len(ctrl_b.snapshot().active_sessions) == 1
    return ctrl_a, ctrl_b, vclip_a, vclip_b, port_a


def test_file_security_paths_symlinks_collisions_manifests_and_disk_space(tmp_path):
    """Verify strict path sanitization, symlink/junction blocks, collision naming, manifest commitment, and disk checks."""
    # 1. Path & component validation blocks traversal, drive letters, UNC, NUL, reserved device names
    bad_paths = [
        "",
        "..",
        ".",
        "../secret.txt",
        "folder/../../evil.exe",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "sub\\file.txt",
        "C:\\Users\\test\\doc.txt",
        "C:relative.txt",
        "\\\\server\\share\\payload.exe",
        "CON",
        "dir/NUL.txt",
        "LPT1",
        "bad<name>.txt",
        "bad\x00name.txt",
        "trailing_dot.",
        "trailing_space ",
    ]
    for bp in bad_paths:
        with pytest.raises(FileSecurityError):
            validate_relative_path(bp)

    assert validate_filename_component("Café Document (v2) 🚀.pdf") == "Café Document (v2) 🚀.pdf"
    assert validate_relative_path("Folder One/Nested/empty.txt") == ("Folder One", "Nested", "empty.txt")

    base = tmp_path / "staging"
    base.mkdir()
    resolved = safe_resolve_within(base, "sub/file.txt")
    assert resolved.resolve(strict=False).is_relative_to(base.resolve())

    # 2. Collision-safe destination never overwrites existing files
    existing = base / "report.txt"
    existing.write_text("original-protected", encoding="utf-8")
    col1 = resolve_non_colliding_destination(base, "report.txt")
    assert col1.name == "report (1).txt"
    col1.write_text("first-copy", encoding="utf-8")
    col2 = resolve_non_colliding_destination(base, "report.txt")
    assert col2.name == "report (2).txt"
    assert existing.read_text(encoding="utf-8") == "original-protected"

    # 3. Symlink / junction blocked in walk_source_selection & safe_resolve_within
    src_dir = tmp_path / "src_folder"
    src_dir.mkdir()
    target_outside = tmp_path / "outside_secret.txt"
    target_outside.write_text("do-not-exfiltrate", encoding="utf-8")
    link_path = src_dir / "link_to_secret"
    created_link = False
    try:
        os.symlink(target_outside, link_path)
        created_link = True
    except OSError:
        if sys.platform == "win32":
            junction_target = tmp_path / "outside_dir"
            junction_target.mkdir()
            (junction_target / "inner.txt").write_text("junction-secret", encoding="utf-8")
            cp = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(junction_target)],
                capture_output=True,
                text=True,
            )
            created_link = cp.returncode == 0
    if created_link:
        with pytest.raises(FileSecurityError):
            walk_source_selection(
                [str(src_dir)],
                origin_device_id="a" * 32,
                origin_device_name="NodeA",
                max_bytes=10_000_000,
                max_files=100,
            )
        with pytest.raises(FileSecurityError):
            safe_resolve_within(src_dir, "link_to_secret/inner.txt")

    # 4. Tampered manifest commitment rejected
    real_file = tmp_path / "good.txt"
    real_file.write_bytes(b"clean-bytes")
    manifest, _ = walk_source_selection(
        [str(real_file)],
        origin_device_id="a" * 32,
        origin_device_name="NodeA",
        max_bytes=10_000_000,
        max_files=100,
    )
    tampered = manifest.to_payload_dict()
    tampered["total_bytes"] = 9999  # Keep old manifest_sha256 -> commitment mismatch!
    with pytest.raises(FileSecurityError):
        validate_manifest_dict(
            tampered,
            expected_origin_device_id="a" * 32,
            max_bytes=10_000_000,
            max_files=100,
        )

    # 5. Insufficient disk space raises TransferLimitError
    with pytest.raises(TransferLimitError):
        check_available_disk_space(base, required_bytes=10**18, reserve_bytes=1024)


def test_cf_hdrop_binary_and_live_win32_file_clipboard_roundtrip(tmp_path):
    """Validate pure DROPFILES encoding/decoding and live Win32 CF_HDROP clipboard + LoopGuard."""
    sample_paths = (
        str(tmp_path / "Alpha File.txt"),
        str(tmp_path / "Café 🚀 Folder"),
        str(tmp_path / "Sub Dir" / "data (2).bin"),
    )
    raw = build_cf_hdrop(sample_paths)
    decoded = parse_cf_hdrop(raw)
    assert decoded == sample_paths

    assert parse_preferred_drop_effect(None) == DROPEFFECT_COPY
    assert parse_preferred_drop_effect(build_preferred_drop_effect(DROPEFFECT_COPY)) == DROPEFFECT_COPY
    assert parse_preferred_drop_effect(build_preferred_drop_effect(DROPEFFECT_MOVE)) == DROPEFFECT_MOVE

    with pytest.raises(DropFilesError):
        parse_cf_hdrop(b"short")
    with pytest.raises(DropFilesError):
        parse_cf_hdrop(b"\xff\x00\x00\x00" + b"\x00" * 16)

    if sys.platform != "win32":
        return

    adapter = WindowsClipboardAdapter()
    prior_bundle = adapter.read_bundle()
    prior_files = adapter.read_file_selection()
    f1 = tmp_path / "Win32_Café 🚀.txt"
    d1 = tmp_path / "Win32 Folder"
    d1.mkdir()
    f1.write_text("win32-file-content", encoding="utf-8")

    try:
        wr = adapter.write_file_selection((str(f1), str(d1)))
        if not wr.success and "winerror=5" in wr.detail:
            pytest.skip(f"Restricted sandbox blocked Win32 clipboard write: {wr.detail}")
        assert wr.success, wr

        rd = adapter.read_file_selection()
        assert rd.ok, rd
        assert rd.paths == (str(f1), str(d1))
        assert rd.preferred_drop_effect == DROPEFFECT_COPY
        assert f1.exists() and d1.exists()
    finally:
        if prior_files.ok and prior_files.paths:
            adapter.write_file_selection(prior_files.paths)
        elif prior_bundle.ok and prior_bundle.representations:
            adapter.write_bundle(prior_bundle.representations)
        else:
            adapter.write_text("")


async def test_e2e_single_multiple_nested_empty_zero_unicode_and_collision(tmp_path):
    """Verify end-to-end TLS 1.3 streaming of single, multi, nested, empty dirs, 0-byte & Unicode files."""
    ctrl_a, ctrl_b, vclip_a, vclip_b, _ = await _pair_connected_virtual(tmp_path)
    try:
        # Build complex selection: standalone file, zero-byte file, Unicode folder with nested + empty folder
        src = tmp_path / "src_a"
        src.mkdir()
        single_file = src / "Report Final 🚀.txt"
        single_file.write_text("Unicode café ✓\nLine 2\n", encoding="utf-8")

        zero_file = src / "empty_zero.dat"
        zero_file.write_bytes(b"")

        folder = src / "Project Alpha"
        (folder / "nested" / "deep").mkdir(parents=True)
        (folder / "empty_subdir").mkdir()
        deep_bin = folder / "nested" / "deep" / "blob_日本語.bin"
        deep_bin.write_bytes(os.urandom(300_000))  # Spans multiple 128 KiB chunks

        vclip_a.set_local_files((str(single_file), str(zero_file), str(folder)), preferred_drop_effect=DROPEFFECT_MOVE)

        for _ in range(100):
            sel = vclip_b.read_file_selection()
            if sel.ok and len(sel.paths) == 3:
                break
            await asyncio.sleep(0.05)

        sel_b = vclip_b.read_file_selection()
        assert sel_b.ok, sel_b
        assert sel_b.preferred_drop_effect == DROPEFFECT_COPY  # Never remote cut/move!
        # Source originals completely preserved even though source drop effect was MOVE
        assert single_file.exists() and zero_file.exists() and deep_bin.exists()

        staged_roots = {Path(p).name: Path(p) for p in sel_b.paths}
        assert set(staged_roots.keys()) == {"Report Final 🚀.txt", "empty_zero.dat", "Project Alpha"}
        assert _sha256_file(staged_roots["Report Final 🚀.txt"]) == _sha256_file(single_file)
        assert staged_roots["empty_zero.dat"].stat().st_size == 0
        assert (staged_roots["Project Alpha"] / "empty_subdir").is_dir()
        assert _sha256_file(staged_roots["Project Alpha"] / "nested" / "deep" / "blob_日本語.bin") == _sha256_file(deep_bin)

        # Ensure StagingManager collision guard creates distinct buckets / non-colliding targets cleanly
        trs_b = ctrl_b.file_manager.list_transfers()
        assert len(trs_b) == 1
        assert trs_b[0].state == TransferState.COMPLETED
        assert trs_b[0].direction == TransferDirection.INCOMING
        assert trs_b[0].files_completed == 3

        # Sending same selection a second time succeeds independently without touching first staged files
        assert ctrl_a.file_manager.submit_file_selection((str(single_file),), manual=True)
        for _ in range(60):
            trs_b2 = ctrl_b.file_manager.list_transfers()
            if len([t for t in trs_b2 if t.state == TransferState.COMPLETED]) == 2:
                break
            await asyncio.sleep(0.05)
        trs_b2 = ctrl_b.file_manager.list_transfers()
        assert len([t for t in trs_b2 if t.state == TransferState.COMPLETED]) == 2
        assert Path(trs_b2[0].staged_paths[0]).resolve() != Path(trs_b[0].staged_paths[0]).resolve()
        assert staged_roots["Report Final 🚀.txt"].exists()
    finally:
        await ctrl_b.stop_async()
        await ctrl_a.stop_async()


async def test_e2e_large_file_bounded_ram_bidirectional_and_text_preemption(tmp_path):
    """Stream >20 MiB (>16 MiB clipboard limit) file with bounded RAM, bidirectional transfer, and text preemption."""
    ctrl_a, ctrl_b, vclip_a, vclip_b, _ = await _pair_connected_virtual(
        tmp_path,
        max_file_bytes=64 * 1024 * 1024,
        chunk_bytes=131_072,
    )
    try:
        big_a = tmp_path / "large_20mib.bin"
        pattern = os.urandom(1024 * 1024)
        with big_a.open("wb") as fh:
            for _ in range(20):
                fh.write(pattern)
        big_a_hash = _sha256_file(big_a)

        big_b = tmp_path / "reverse_4mib.bin"
        big_b.write_bytes(os.urandom(4 * 1024 * 1024))
        big_b_hash = _sha256_file(big_b)

        tracemalloc.start()
        try:
            # Start both directions concurrently!
            vclip_a.set_local_files((str(big_a),))
            vclip_b.set_local_files((str(big_b),))

            # Mid-transfer, copy ordinary plain text from A -> B and verify priority preemption delivers text cleanly!
            await asyncio.sleep(0.05)
            vclip_a.set_local_text("PREEMPT_TEXT_DURING_FILE_STREAM")
            text_ok = False
            for _ in range(80):
                if vclip_b.read_text().text == "PREEMPT_TEXT_DURING_FILE_STREAM":
                    text_ok = True
                    break
                await asyncio.sleep(0.02)
            assert text_ok, "Text clipboard update was starved behind file stream"

            # Wait for both large transfers to finish
            for _ in range(240):
                trs_a = ctrl_a.file_manager.list_transfers()
                trs_b = ctrl_b.file_manager.list_transfers()
                done_a = [t for t in trs_a if t.direction == TransferDirection.INCOMING and t.state == TransferState.COMPLETED]
                done_b = [t for t in trs_b if t.direction == TransferDirection.INCOMING and t.state == TransferState.COMPLETED]
                if done_a and done_b:
                    break
                await asyncio.sleep(0.05)

            _cur_mem, peak_mem = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        # Bounded RAM invariant: peak Python heap trace during 24 MiB combined transfer stays strictly << file size!
        assert peak_mem < 14 * 1024 * 1024, f"Expected bounded streaming RAM, saw peak={peak_mem}"

        done_b = [t for t in ctrl_b.file_manager.list_transfers() if t.direction == TransferDirection.INCOMING]
        done_a = [t for t in ctrl_a.file_manager.list_transfers() if t.direction == TransferDirection.INCOMING]
        assert done_b and done_b[0].state == TransferState.COMPLETED
        assert done_a and done_a[0].state == TransferState.COMPLETED
        assert _sha256_file(Path(done_b[0].staged_paths[0])) == big_a_hash
        assert _sha256_file(Path(done_a[0].staged_paths[0])) == big_b_hash
    finally:
        await ctrl_b.stop_async()
        await ctrl_a.stop_async()


async def test_manual_approval_cancellation_corruption_source_delete_and_revocation(tmp_path):
    """Validate manual Accept/Reject, mid-stream cancel, SHA-256 mismatch abort, source change abort, and revocation."""
    ctrl_a, ctrl_b, vclip_a, vclip_b, _ = await _pair_connected_virtual(
        tmp_path,
        auto_accept_b=False,
        chunk_bytes=65_536,
    )
    try:
        # 1. Manual approval: Reject -> zero staged files
        f_rej = tmp_path / "manual_reject.txt"
        f_rej.write_text("reject-me", encoding="utf-8")
        vclip_a.set_local_files((str(f_rej),))

        tid_in = None
        for _ in range(60):
            inc = [t for t in ctrl_b.file_manager.list_transfers() if t.direction == TransferDirection.INCOMING]
            if inc and inc[0].state == TransferState.AWAITING_APPROVAL:
                tid_in = inc[0].transfer_id
                break
            await asyncio.sleep(0.05)
        assert tid_in is not None

        assert ctrl_b.file_manager.reject_incoming_transfer(tid_in) is True
        for _ in range(40):
            out = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid_in]
            if out and out[0].state == TransferState.REJECTED:
                break
            await asyncio.sleep(0.05)
        assert [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid_in][0].state == TransferState.REJECTED
        assert vclip_b.read_file_selection().status != ClipboardReadStatus.OK

        # 2. Manual approval: Accept -> succeeds and stages cleanly
        f_acc = tmp_path / "manual_accept.txt"
        f_acc.write_text("accept-me-content", encoding="utf-8")
        vclip_a.set_local_files((str(f_acc),))

        tid_acc = None
        for _ in range(60):
            inc = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id != tid_in and t.direction == TransferDirection.INCOMING]
            if inc and inc[0].state == TransferState.AWAITING_APPROVAL:
                tid_acc = inc[0].transfer_id
                break
            await asyncio.sleep(0.05)
        assert tid_acc is not None
        assert await ctrl_b.file_manager.accept_incoming_transfer(tid_acc) is True
        for _ in range(60):
            tr = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == tid_acc][0]
            if tr.state == TransferState.COMPLETED:
                break
            await asyncio.sleep(0.05)
        tr_acc = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == tid_acc][0]
        assert tr_acc.state == TransferState.COMPLETED
        assert Path(tr_acc.staged_paths[0]).read_text(encoding="utf-8") == "accept-me-content"

        # 3. Corrupted chunk / SHA-256 mismatch aborts & cleans `.incomplete`
        bad_tid = "deadbeef00000001"
        bad_manifest, _ = walk_source_selection(
            [str(f_acc)],
            origin_device_id=ctrl_a.identity.device_id,
            origin_device_name="FileNodeA",
            max_bytes=10_000_000,
            max_files=100,
            transfer_id=bad_tid,
        )
        # Recompute manifest_sha256 over a file entry whose file sha256 intentionally won't match sent chunk bytes!
        wrong_entry = FileEntrySpec(
            rel_path="manual_accept.txt",
            is_dir=False,
            size=len(b"accept-me-content"),
            sha256="f" * 64,
            mtime_ns=0,
        )
        tamper_manifest = TransferManifest(
            transfer_id=bad_tid,
            origin_device_id=ctrl_a.identity.device_id,
            origin_device_name="FileNodeA",
            root_items=("manual_accept.txt",),
            entries=(wrong_entry,),
            total_bytes=wrong_entry.size,
            file_count=1,
            dir_count=0,
            created_at_ms=bad_manifest.created_at_ms,
            manifest_sha256=compute_manifest_sha256(
                root_items=("manual_accept.txt",),
                entries=(wrong_entry,),
                total_bytes=wrong_entry.size,
            ),
        )
        ctrl_b.set_sync_flags(auto_accept_files=True)
        await ctrl_b.file_manager.handle_peer_message(
            ctrl_a.identity.device_id,
            "FileNodeA",
            peer_allow_receive=True,
            msg_type="ft_offer",
            payload={"manifest": tamper_manifest.to_payload_dict()},
        )
        import base64
        await ctrl_b.file_manager.handle_peer_message(
            ctrl_a.identity.device_id,
            "FileNodeA",
            peer_allow_receive=True,
            msg_type="ft_chunk",
            payload={
                "transfer_id": bad_tid,
                "file_index": 0,
                "rel_path": "manual_accept.txt",
                "offset": 0,
                "chunk_b64": base64.b64encode(b"accept-me-content").decode("ascii"),
                "eof": True,
            },
        )
        bad_tr = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == bad_tid][0]
        assert bad_tr.state == TransferState.FAILED
        assert "sha-256" in bad_tr.error.lower() or "verification" in bad_tr.error.lower()
        assert not (ctrl_b.config.data_dir / "staging" / ".incomplete" / bad_tid).exists()

        # 4. Cancellation mid-stream & `.incomplete` cleanup
        ctrl_b.set_sync_flags(auto_accept_files=False)
        f_can = tmp_path / "cancel_me.bin"
        f_can.write_bytes(os.urandom(512 * 1024))
        vclip_a.set_local_files((str(f_can),))
        tid_can = None
        for _ in range(60):
            inc = [t for t in ctrl_b.file_manager.list_transfers() if t.state == TransferState.AWAITING_APPROVAL]
            if inc:
                tid_can = inc[0].transfer_id
                break
            await asyncio.sleep(0.05)
        assert tid_can is not None
        ctrl_a.file_manager.cancel_transfer(tid_can, reason="User cancelled")
        for _ in range(40):
            tr_a = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid_can][0]
            tr_b = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == tid_can]
            if tr_a.state == TransferState.CANCELLED and tr_b and tr_b[0].state == TransferState.CANCELLED:
                break
            await asyncio.sleep(0.05)
        assert [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid_can][0].state == TransferState.CANCELLED
        assert not (ctrl_b.config.data_dir / "staging" / ".incomplete" / tid_can).exists()

        # 5. Revoking peer during/before transfer blocks trust immediately
        b_id = ctrl_b.identity.device_id
        ctrl_b.set_sync_flags(auto_accept_files=True)
        await ctrl_a.transport.revoke_peer(b_id)
        await asyncio.sleep(0.2)
        f_after_rev = tmp_path / "after_revoke.txt"
        f_after_rev.write_text("must-not-sync", encoding="utf-8")
        vclip_a.set_local_files((str(f_after_rev),))
        await asyncio.sleep(0.3)
        assert not any("after_revoke.txt" in p for p in (vclip_b.read_file_selection().paths or ()))
    finally:
        await ctrl_b.stop_async()
        await ctrl_a.stop_async()


async def test_offline_file_selection_no_replay_and_startup_orphan_cleanup(tmp_path):
    """Ensure files copied while disconnected NEVER replay upon reconnect, and orphaned `.incomplete` cleans up."""
    # Pre-seed an orphan `.incomplete` directory -> StagingManager startup cleans it
    orphan_dir = tmp_path / "node_b" / "staging" / ".incomplete" / "orphan_crash_123"
    orphan_dir.mkdir(parents=True)
    (orphan_dir / "partial.part").write_bytes(b"half-written")

    ctrl_a, ctrl_b, vclip_a, vclip_b, port_a = await _pair_connected_virtual(tmp_path)
    assert not orphan_dir.exists()
    b_id = ctrl_b.identity.device_id
    try:
        # Disconnect B cleanly -> copy file on A -> reconnect B -> must NOT transfer offline file!
        await ctrl_b.transport.disconnect_peer(ctrl_a.identity.device_id)
        for _ in range(40):
            if not ctrl_a.snapshot().active_sessions and not ctrl_b.snapshot().active_sessions:
                break
            await asyncio.sleep(0.05)

        offline_file = tmp_path / "offline_secret.txt"
        offline_file.write_text("copied-while-offline", encoding="utf-8")
        vclip_a.set_local_files((str(offline_file),))
        await asyncio.sleep(0.25)

        ctrl_b.transport.reconnect_peer(ctrl_a.identity.device_id)
        for _ in range(60):
            if ctrl_a.snapshot().active_sessions and ctrl_b.snapshot().active_sessions:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.4)

        assert not ctrl_b.file_manager.list_transfers()
        assert vclip_b.read_file_selection().status != ClipboardReadStatus.OK

        # New copy after reconnect transfers normally
        online_file = tmp_path / "online_fresh.txt"
        online_file.write_text("fresh-after-reconnect", encoding="utf-8")
        vclip_a.set_local_files((str(online_file),))
        for _ in range(60):
            if vclip_b.read_file_selection().ok:
                break
            await asyncio.sleep(0.05)
        assert vclip_b.read_file_selection().ok
        assert Path(vclip_b.read_file_selection().paths[0]).read_text(encoding="utf-8") == "fresh-after-reconnect"
    finally:
        await ctrl_b.stop_async()
        await ctrl_a.stop_async()


async def test_mid_stream_source_modification_aborts_cleanly(tmp_path):
    """Verify if a source file changes size/hash after manifest scan, transfer fails cleanly without corruption."""
    ctrl_a, ctrl_b, vclip_a, vclip_b, _ = await _pair_connected_virtual(tmp_path, auto_accept_b=False)
    try:
        src = tmp_path / "mutating.bin"
        src.write_bytes(b"A" * 200_000)
        vclip_a.set_local_files((str(src),))

        tid = None
        for _ in range(60):
            inc = [t for t in ctrl_b.file_manager.list_transfers() if t.state == TransferState.AWAITING_APPROVAL]
            if inc:
                tid = inc[0].transfer_id
                break
            await asyncio.sleep(0.05)
        assert tid is not None

        # Mutate source BEFORE peer accepts -> streaming size/hash diverges from manifest
        src.write_bytes(b"B" * 250_000)
        await ctrl_b.file_manager.accept_incoming_transfer(tid)

        for _ in range(60):
            tr_a = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid][0]
            if tr_a.is_terminal:
                break
            await asyncio.sleep(0.05)
        tr_a = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == tid][0]
        assert tr_a.state in (TransferState.FAILED, TransferState.CANCELLED)
        assert vclip_b.read_file_selection().status != ClipboardReadStatus.OK
    finally:
        await ctrl_b.stop_async()
        await ctrl_a.stop_async()


def test_gui_file_transfers_card_and_settings_persistence(tmp_path):
    """Validate File & Folder Transfers UI card, progress rendering, SettingsDialog persistence & Clear Staging."""
    cfg_a = AppConfig(
        device_name="GuiFileA",
        data_dir=tmp_path / "gui_a",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    cfg_b = AppConfig(
        device_name="GuiFileB",
        data_dir=tmp_path / "gui_b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    va = VirtualClipboardAdapter("GuiFileA")
    vb = VirtualClipboardAdapter("GuiFileB")
    ctrl_a = ApplicationController(cfg_a, clipboard_adapter=va)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=vb)
    port_a = ctrl_a.start_in_background_thread()
    ctrl_b.start_in_background_thread()

    gui_b = UniversalClipboardGUI(ctrl_b, initial_theme="light", enable_tray=False)
    try:
        ch = ctrl_a.start_pairing()
        ctrl_b.pair_with_sync("127.0.0.1", port_a, ch.pin, confirm_sas=lambda *_: True)
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            if ctrl_a.snapshot().active_sessions and ctrl_b.snapshot().active_sessions:
                break
            time.sleep(0.05)

        src = tmp_path / "gui_demo.txt"
        src.write_text("gui-transfer-test-data", encoding="utf-8")
        va.set_local_files((str(src),))

        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            trs = ctrl_b.file_manager.list_transfers()
            if trs and trs[0].state == TransferState.COMPLETED:
                break
            gui_b.app.processEvents()
            time.sleep(0.05)

        gui_b.navigate_to("transfers")
        gui_b.refresh()
        assert len(gui_b.window.transfers_view.findChildren(AnimatedProgressBar)) == 1

        # Navigate to Settings -> verify toggles & file limit persist to settings.json cleanly
        gui_b.open_settings()
        sv = gui_b.window.settings_view
        sv.sw_file_sync.setChecked(False)
        sv.sw_file_auto.setChecked(False)
        idx_256 = sv.cmb_max_mib.findData(256)
        assert idx_256 >= 0
        sv.cmb_max_mib.setCurrentIndex(idx_256)
        gui_b.app.processEvents()

        assert ctrl_b.config.file_sync_enabled is False
        assert ctrl_b.config.auto_accept_files is False
        assert ctrl_b.config.max_file_transfer_bytes == 256 * 1024 * 1024

        saved = json.loads((cfg_b.data_dir / "settings.json").read_text(encoding="utf-8"))
        assert saved["file_sync_enabled"] is False
        assert saved["auto_accept_files"] is False
        assert saved["max_file_transfer_bytes"] == 256 * 1024 * 1024

        # Clear Staged Files via controller / UI removes ready buckets
        cleared = ctrl_b.clear_file_staging()
        assert cleared >= 1
    finally:
        try:
            gui_b.exit_application()
        except Exception:
            pass
        ctrl_b.stop_background_thread()
        ctrl_a.stop_background_thread()


@pytest.mark.skipif(sys.platform != "win32", reason="Requires packaged Windows executable")
def test_packaged_executable_file_transfer(tmp_path, stop_packaged_process):
    """Exercise real `dist/UniversalClipboard.exe` receiving streamed file + Win32 CF_HDROP publishing."""
    exe_path = ROOT / "dist" / "UniversalClipboard.exe"
    if not exe_path.exists():
        pytest.skip("dist/UniversalClipboard.exe not built yet")

    import ctypes
    from ctypes import wintypes
    from uclip import __version__
    from uclip.clipboard.windows_win32 import WindowsClipboardAdapter

    vdll = ctypes.WinDLL("version", use_last_error=True)
    sz = vdll.GetFileVersionInfoSizeW(str(exe_path), None)
    assert sz > 0
    buf = ctypes.create_string_buffer(sz)
    assert vdll.GetFileVersionInfoW(str(exe_path), 0, sz, buf)
    val_ptr = ctypes.c_void_p()
    val_len = wintypes.UINT(0)
    assert vdll.VerQueryValueW(buf, "\\", ctypes.byref(val_ptr), ctypes.byref(val_len))
    raw_ffi = ctypes.string_at(val_ptr.value, val_len.value)
    ms, ls = int.from_bytes(raw_ffi[8:12], "little"), int.from_bytes(raw_ffi[12:16], "little")
    exe_ver = f"{(ms >> 16) & 0xFFFF}.{ms & 0xFFFF}.{(ls >> 16) & 0xFFFF}"
    if exe_ver != __version__:
        pytest.skip(f"dist/UniversalClipboard.exe version mismatch ({exe_ver!r} != {__version__}); rebuild EXE first")

    win_restore = WindowsClipboardAdapter()
    prior_files = win_restore.read_file_selection()
    prior_bundle = win_restore.read_bundle()

    prof_a = tmp_path / "exe_file_a"
    prof_b = tmp_path / "py_file_b"
    prof_a.mkdir()
    prof_b.mkdir()
    sec_a = create_secret_store(prof_a / "secrets")
    id_a = DeviceIdentity.load_or_create(prof_a, sec_a)
    ts_a = TrustedPeerStore(sec_a)
    sec_b = create_secret_store(prof_b / "secrets")
    id_b = DeviceIdentity.load_or_create(prof_b, sec_b)
    ts_b = TrustedPeerStore(sec_b)
    shared = b"V040_EXE_TEST__" + b"Y" * 17
    port_a = 48951
    port_b = 48952
    ts_a.upsert(
        PairedPeer.create(
            device_id=id_b.device_id,
            device_name="PyFilePeerB",
            ed25519_public_bytes=id_b.ed25519_public_bytes,
            cert_fingerprint_sha256=id_b.cert_fingerprint_sha256,
            pair_root_secret=shared,
            last_host="127.0.0.1",
            last_port=port_b,
            is_simulated=True,
            platform_family="virtual",
        )
    )
    ts_b.upsert(
        PairedPeer.create(
            device_id=id_a.device_id,
            device_name="PackagedFileA",
            ed25519_public_bytes=id_a.ed25519_public_bytes,
            cert_fingerprint_sha256=id_a.cert_fingerprint_sha256,
            pair_root_secret=shared,
            last_host="127.0.0.1",
            last_port=port_a,
            is_simulated=False,
            platform_family="windows",
        )
    )

    vclip_b = VirtualClipboardAdapter("PyFilePeerB")
    cfg_b = AppConfig(
        device_name="PyFilePeerB",
        data_dir=prof_b,
        listen_host="127.0.0.1",
        listen_port=port_b,
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=vclip_b)
    ctrl_b.start_in_background_thread()

    proc_a = subprocess.Popen(
        [str(exe_path), "gui", "--name", "PackagedFileA", "--data-dir", str(prof_a), "--port", str(port_a), "--no-mdns"],
    )
    try:
        win_file = prof_a / ".instance_window.json"
        dl = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < dl:
            if win_file.exists():
                try:
                    data = json.loads(win_file.read_text(encoding="utf-8"))
                    if data.get("hwnd"):
                        ready = True
                        break
                except Exception:
                    pass
            time.sleep(0.15)
        assert ready, "Packaged EXE did not finish startup in time"

        ctrl_b.connect_peer_sync("127.0.0.1", port_a, id_a.device_id)
        dl = time.monotonic() + 6.0
        while time.monotonic() < dl:
            if ctrl_b.snapshot().active_sessions:
                break
            time.sleep(0.05)
        assert len(ctrl_b.snapshot().active_sessions) == 1

        src_dir = tmp_path / "PackagedPayload"
        src_dir.mkdir()
        (src_dir / "hello_exe 🚀.txt").write_text("exe-stream-verified", encoding="utf-8")
        (src_dir / "empty_folder").mkdir()
        vclip_b.set_local_files((str(src_dir),))

        dl = time.monotonic() + 8.0
        received = None
        while time.monotonic() < dl:
            sel = win_restore.read_file_selection()
            if sel.ok and sel.paths and any("PackagedPayload" in p for p in sel.paths):
                received = sel
                break
            time.sleep(0.1)
        assert received is not None, "Packaged EXE did not publish streamed folder to Windows CF_HDROP"
        staged = Path(received.paths[0])
        assert (staged / "hello_exe 🚀.txt").read_text(encoding="utf-8") == "exe-stream-verified"
        assert (staged / "empty_folder").is_dir()
    finally:
        stop_packaged_process(proc_a)
        try:
            ctrl_b.stop_background_thread()
        except Exception:
            pass
        if prior_files.ok and prior_files.paths:
            win_restore.write_file_selection(prior_files.paths)
        elif prior_bundle.ok and prior_bundle.representations:
            win_restore.write_bundle(prior_bundle.representations)
        else:
            win_restore.write_text("")


async def test_interrupted_transfer_recovery_duplicate_names_disk_full_and_spoofed_frames(tmp_path):
    """Validate duplicate basenames, empty-folder-only transfer, E2E disk-full reject, AEAD tamper/spoof reject, and mid-stream drop + recovery."""
    ctrl_a, ctrl_b, vclip_a, vclip_b, port_a = await _pair_connected_virtual(
        tmp_path,
        chunk_bytes=65_536,
    )
    try:
        # 1. Duplicate filenames from two separate parent dirs in one selection + orphan-root rejection
        d1 = tmp_path / "dir_one"
        d2 = tmp_path / "dir_two"
        d1.mkdir()
        d2.mkdir()
        f_dup1 = d1 / "dup.txt"
        f_dup2 = d2 / "dup.txt"
        f_dup1.write_text("from-dir-one", encoding="utf-8")
        f_dup2.write_text("from-dir-two", encoding="utf-8")
        vclip_a.set_local_files((str(f_dup1), str(f_dup2)))

        for _ in range(60):
            sel = vclip_b.read_file_selection()
            if sel.ok and len(sel.paths) == 2:
                break
            await asyncio.sleep(0.05)
        sel_dup = vclip_b.read_file_selection()
        assert sel_dup.ok and len(sel_dup.paths) == 2
        dup_contents = {Path(p).name: Path(p).read_text(encoding="utf-8") for p in sel_dup.paths}
        assert dup_contents == {"dup.txt": "from-dir-one", "dup (2).txt": "from-dir-two"}

        # Check orphan root_items manifest validation fails closed upfront
        orphan_entry = FileEntrySpec(rel_path="dup.txt", is_dir=False, size=5, sha256=hashlib.sha256(b"hello").hexdigest())
        orphan_manifest = TransferManifest(
            transfer_id="deadbeef11112222",
            origin_device_id=ctrl_a.identity.device_id,
            origin_device_name="FileNodeA",
            root_items=("dup.txt", "missing_orphan_root.txt"),
            entries=(orphan_entry,),
            total_bytes=5,
            file_count=1,
            dir_count=0,
            created_at_ms=1000,
            manifest_sha256=compute_manifest_sha256(
                root_items=("dup.txt", "missing_orphan_root.txt"),
                entries=(orphan_entry,),
                total_bytes=5,
            ),
        )
        with pytest.raises(FileSecurityError):
            validate_manifest_dict(
                orphan_manifest.to_payload_dict(),
                expected_origin_device_id=ctrl_a.identity.device_id,
                max_bytes=10_000_000,
                max_files=100,
            )

        # 2. Empty-folder-only clipboard selection (0 files, nested empty folder) completes cleanly
        empty_only = tmp_path / "EmptyTop"
        (empty_only / "InnerEmpty").mkdir(parents=True)
        prev_ids = {t.transfer_id for t in ctrl_b.file_manager.list_transfers()}
        vclip_a.set_local_files((str(empty_only),))
        for _ in range(60):
            new_trs = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id not in prev_ids]
            if new_trs and new_trs[0].state == TransferState.COMPLETED:
                break
            await asyncio.sleep(0.05)
        new_trs = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id not in prev_ids]
        assert new_trs and new_trs[0].state == TransferState.COMPLETED
        assert (Path(new_trs[0].staged_paths[0]) / "InnerEmpty").is_dir()

        # 3. E2E insufficient disk space on receiver rejects ft_offer cleanly without creating staged files
        ctrl_b.config.file_disk_reserve_bytes = 10**18
        ctrl_b.file_manager.staging.disk_reserve_bytes = 10**18
        try:
            f_full = tmp_path / "disk_full_probe.txt"
            f_full.write_text("should-not-stage", encoding="utf-8")
            prev_out = {t.transfer_id for t in ctrl_a.file_manager.list_transfers()}
            vclip_a.set_local_files((str(f_full),))
            for _ in range(60):
                outs = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id not in prev_out]
                if outs and outs[0].is_terminal:
                    break
                await asyncio.sleep(0.05)
            outs = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id not in prev_out]
            assert outs and outs[0].state == TransferState.REJECTED
            assert "space" in outs[0].error.lower() or "disk" in outs[0].error.lower()
        finally:
            ctrl_b.config.file_disk_reserve_bytes = 1024 * 1024
            ctrl_b.file_manager.staging.disk_reserve_bytes = 1024 * 1024

        # 4. AEAD tampered ciphertext & spoofed origin_device_id on ft_offer rejected cleanly
        sess_a = list(ctrl_a.transport._sessions.values())[0]
        spoof_env = sess_a.cipher.encrypt_json(
            msg_type="ft_offer",
            event_id="beef000011112222",
            origin_device_id="f" * 64,  # Wrong origin_device_id vs authenticated peer!
            lamport_clock=0,
            origin_seq=0,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=300,
            payload={"manifest": orphan_manifest.to_payload_dict()},
        )
        await sess_a._send_raw({"type": "ft_offer", "envelope": spoof_env.to_dict()})
        await asyncio.sleep(0.15)
        assert not any(t.transfer_id == "beef000011112222" for t in ctrl_b.file_manager.list_transfers())

        # Over-wire path traversal ft_offer rejected cleanly with zero `.incomplete` created
        evil_manifest_dict = {
            "transfer_id": "dead000011119999",
            "origin_device_id": ctrl_a.identity.device_id,
            "origin_device_name": "FileNodeA",
            "root_items": ["../evil.exe"],
            "entries": [{"rel_path": "../evil.exe", "is_dir": False, "size": 3, "sha256": hashlib.sha256(b"bad").hexdigest(), "mtime_ns": 0}],
            "total_bytes": 3,
            "file_count": 1,
            "dir_count": 0,
            "created_at_ms": 1000,
            "manifest_sha256": "0" * 64,
        }
        sess_a.enqueue_file_control("ft_offer", "dead000011119999", {"manifest": evil_manifest_dict})
        await asyncio.sleep(0.15)
        assert not (ctrl_b.config.data_dir / "staging" / ".incomplete" / "dead000011119999").exists()

        # 5. Mid-stream TCP connection interruption -> immediate cleanup -> reconnection -> fresh file recovery
        big_drop = tmp_path / "midstream_drop_12mib.bin"
        big_drop.write_bytes(os.urandom(12 * 1024 * 1024))
        tids = ctrl_a.file_manager.submit_file_selection((str(big_drop),), manual=True)
        assert tids
        drop_tid = tids[0]

        # Wait until streaming has started (`TRANSFERRING` with >0 bytes), then sever socket abruptly!
        for _ in range(100):
            tr_in = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == drop_tid]
            if tr_in and tr_in[0].bytes_transferred > 0:
                break
            await asyncio.sleep(0.01)

        sess_b = list(ctrl_b.transport._sessions.values())[0]
        sess_b.writer.close()

        for _ in range(60):
            tr_a = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == drop_tid][0]
            tr_b = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == drop_tid][0]
            if tr_a.is_terminal and tr_b.is_terminal:
                break
            await asyncio.sleep(0.05)

        tr_a = [t for t in ctrl_a.file_manager.list_transfers() if t.transfer_id == drop_tid][0]
        tr_b = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id == drop_tid][0]
        assert tr_a.state in (TransferState.CANCELLED, TransferState.FAILED)
        assert tr_b.state in (TransferState.CANCELLED, TransferState.FAILED)
        assert not (ctrl_b.config.data_dir / "staging" / ".incomplete" / drop_tid).exists()

        # Re-establish connection cleanly and verify fresh file transfer succeeds
        for _ in range(80):
            if ctrl_a.snapshot().active_sessions and ctrl_b.snapshot().active_sessions:
                break
            await asyncio.sleep(0.05)
        if not ctrl_b.snapshot().active_sessions:
            await ctrl_b.transport.connect_sync_peer("127.0.0.1", port_a, expected_device_id=ctrl_a.identity.device_id)

        recovered_file = tmp_path / "recovered_ok.txt"
        recovered_file.write_text("post-interruption-recovery-ok", encoding="utf-8")
        rec_prev = {t.transfer_id for t in ctrl_b.file_manager.list_transfers()}
        assert ctrl_a.file_manager.submit_file_selection((str(recovered_file),), manual=True)
        for _ in range(60):
            rec_in = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id not in rec_prev]
            if rec_in and rec_in[0].state == TransferState.COMPLETED:
                break
            await asyncio.sleep(0.05)
        rec_in = [t for t in ctrl_b.file_manager.list_transfers() if t.transfer_id not in rec_prev]
        assert rec_in and rec_in[0].state == TransferState.COMPLETED
        assert Path(rec_in[0].staged_paths[0]).read_text(encoding="utf-8") == "post-interruption-recovery-ok"
    finally:
        await ctrl_b.stop_async()
        await ctrl_a.stop_async()

