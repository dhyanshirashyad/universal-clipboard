"""V0.3.1 regression tests targeting all 4 physical-device discrepancies.

Distinguishes clearly between:
- Native Win32 clipboard + real GUI `WM_CLOSE` tests (`@pytest.mark.skipif(sys.platform != "win32")`)
- Loopback TLS 1.3 + `VirtualClipboardAdapter` protocol/policy/revocation tests
- Packaged standalone `UniversalClipboard.exe` end-to-end verification (when `dist/UniversalClipboard.exe` exists)

All clipboard payloads used in these tests are strictly synthetic.
"""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import json
import logging
from pathlib import Path
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox

import pytest

from uclip.app.controller import ApplicationController
from uclip.app.gui import UniversalClipboardGUI
from uclip.app.settings_dialog import SettingsDialog
from uclip.clipboard import (
    ClipboardFormatKind,
    ClipboardRepresentation,
    VirtualClipboardAdapter,
)
from uclip.clipboard.rich_text import build_cf_html
from uclip.clipboard.windows_win32 import WindowsClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto import DeviceIdentity
from uclip.network.transport import TransportAuthError
from uclip.storage import PairedPeer, TrustedPeerStore, create_secret_store
from uclip.sync import EventOutcome


ROOT = Path(__file__).resolve().parent.parent


def _write_win32_external_process(text: str) -> None:
    """Write synthetic text from a completely independent OS process via Win32."""
    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from uclip.clipboard.windows_win32 import WindowsClipboardAdapter; "
                f"res = WindowsClipboardAdapter().write_text({text!r}); "
                "assert res.success, res"
            ),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def _find_buttons(widget: tk.Misc, label_text: str) -> list[tk.Widget]:
    hits: list[tk.Widget] = []
    try:
        if isinstance(widget, (tk.Button, tk.Label)) and str(widget.cget("text")) == label_text:
            hits.append(widget)
    except tk.TclError:
        pass
    for child in widget.winfo_children():
        hits.extend(_find_buttons(child, label_text))
    return hits


@pytest.mark.skipif(sys.platform != "win32", reason="Requires native Windows Win32 clipboard & tray")
def test_win32_gui_wm_close_preserves_live_clipboard_sync_and_tray(tmp_path):
    """Send real Win32 WM_CLOSE (clicking X) and verify separate-process Win32 sync continues."""
    win_restore = WindowsClipboardAdapter()
    prior_bundle = win_restore.read_bundle()

    cfg_a = AppConfig(
        device_name="WinGuiCloseA",
        data_dir=tmp_path / "win_gui_a",
        listen_host="127.0.0.1",
        clipboard_backend="windows",
        enable_mdns=False,
    )
    cfg_b = AppConfig(
        device_name="PeerCloseB",
        data_dir=tmp_path / "peer_close_b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
    )
    vclip_b = VirtualClipboardAdapter("PeerCloseB")
    ctrl_a = ApplicationController(cfg_a, log_level=logging.INFO)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=vclip_b, log_level=logging.INFO)
    port_a = ctrl_a.start_in_background_thread()
    ctrl_b.start_in_background_thread()
    gui_a = UniversalClipboardGUI(ctrl_a, initial_theme="light", enable_tray=True)

    outcome: dict[str, object] = {}

    def driver() -> None:
        try:
            time.sleep(0.5)
            ch = ctrl_a.start_pairing()
            ctrl_b.pair_with_sync("127.0.0.1", port_a, ch.pin)
            dl = time.monotonic() + 4.0
            while time.monotonic() < dl:
                if ctrl_a.snapshot().active_sessions and ctrl_b.snapshot().active_sessions:
                    break
                time.sleep(0.05)

            # 1. Verify A -> B before closing window (cross-process Win32 EmptyClipboard+SetClipboardData)
            _write_win32_external_process("V031_Before_Close_1")
            dl = time.monotonic() + 3.0
            while time.monotonic() < dl:
                if vclip_b.read_text().text == "V031_Before_Close_1":
                    break
                time.sleep(0.05)
            outcome["before"] = vclip_b.read_text().text

            # 2. Send real Win32 WM_CLOSE (exact X-button message) cleanly to GUI HWND
            u32 = ctypes.WinDLL("user32", use_last_error=True)
            u32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
            u32.GetAncestor.restype = wintypes.HWND
            u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            u32.PostMessageW.restype = wintypes.BOOL
            hwnd_box: list[int] = []
            ev_hwnd = threading.Event()
            gui_a.root.after(0, lambda: (hwnd_box.append(int(u32.GetAncestor(wintypes.HWND(gui_a.root.winfo_id()), 2))), ev_hwnd.set()))
            assert ev_hwnd.wait(timeout=2.0)
            u32.PostMessageW(wintypes.HWND(hwnd_box[0]), 0x0010, 0, 0)
            time.sleep(0.8)

            state_box: list[str] = []
            ev_st = threading.Event()
            gui_a.root.after(0, lambda: (state_box.append(gui_a.root.state()), ev_st.set()))
            assert ev_st.wait(timeout=2.0)
            outcome["state_after_close"] = state_box[0]
            outcome["tray_hwnd"] = gui_a._tray.hwnd if gui_a._tray is not None else 0
            outcome["listener_alive"] = ctrl_a.clipboard.is_listener_alive()

            # 3. Multiple sequential separate-process Win32 copies AFTER closing window X!
            synced_after: list[str | None] = []
            for idx in range(1, 4):
                expected = f"V031_Hidden_After_Close_{idx}"
                _write_win32_external_process(expected)
                dl = time.monotonic() + 3.0
                while time.monotonic() < dl:
                    if vclip_b.read_text().text == expected:
                        break
                    time.sleep(0.05)
                synced_after.append(vclip_b.read_text().text)
            outcome["after_list"] = synced_after

            # 4. Also verify B -> A while A is hidden in system tray
            vclip_b.set_local_text("V031_Remote_To_Hidden_A")
            dl = time.monotonic() + 3.0
            while time.monotonic() < dl:
                if win_restore.read_text().text == "V031_Remote_To_Hidden_A":
                    break
                time.sleep(0.05)
            outcome["b_to_a"] = win_restore.read_text().text
        except Exception as exc:
            outcome["error"] = repr(exc)
        finally:
            gui_a.root.after(0, gui_a.exit_application)

    threading.Thread(target=driver, daemon=True).start()
    try:
        gui_a.run()
    finally:
        ctrl_b.stop_background_thread()
        if prior_bundle.ok and prior_bundle.representations:
            win_restore.write_bundle(prior_bundle.representations)

    assert "error" not in outcome, outcome.get("error")
    assert outcome["before"] == "V031_Before_Close_1"
    assert outcome["state_after_close"] == "withdrawn"
    assert int(outcome["tray_hwnd"]) > 0
    assert outcome["listener_alive"] is True
    assert outcome["after_list"] == [
        "V031_Hidden_After_Close_1",
        "V031_Hidden_After_Close_2",
        "V031_Hidden_After_Close_3",
    ]
    assert outcome["b_to_a"] == "V031_Remote_To_Hidden_A"


@pytest.mark.asyncio
async def test_offline_clipboard_replay_blocked_across_disconnect_pause_restart_and_queue_expiry(tmp_path):
    """Ensure offline/paused/restarted clipboard copies NEVER replay upon reconnection."""
    dir_a = tmp_path / "offline_a"
    dir_b = tmp_path / "offline_b"
    cfg_a = AppConfig(
        device_name="OffA",
        data_dir=dir_a,
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        max_outbound_queue_age_seconds=0.15,
        local_copy_guard_seconds=0.05,
    )
    cfg_b = AppConfig(
        device_name="OffB",
        data_dir=dir_b,
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        max_outbound_queue_age_seconds=0.15,
        local_copy_guard_seconds=0.05,
    )
    vclip_a = VirtualClipboardAdapter("OffA")
    vclip_b = VirtualClipboardAdapter("OffB")
    a = ApplicationController(cfg_a, clipboard_adapter=vclip_a, log_level=logging.INFO)
    b = ApplicationController(cfg_b, clipboard_adapter=vclip_b, log_level=logging.INFO)
    port_a = await a.start_async()
    await b.start_async()

    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin)
        await asyncio.sleep(0.15)
        b_id = b.identity.device_id
        a_id = a.identity.device_id

        # 1. Manual temporary disconnect -> local copy on A -> reconnect -> NO replay
        assert await a.transport.disconnect_peer(b_id)
        await asyncio.sleep(0.15)
        emitted_before = a.sync_engine.stats.local_events_emitted
        vclip_a.set_local_text("OFFLINE_MANUAL_DISCONNECT_SECRET")
        await asyncio.sleep(0.1)
        assert a.sync_engine.stats.local_events_emitted == emitted_before

        assert a.transport.reconnect_peer(b_id)
        for _ in range(30):
            if a.transport.is_connected(b_id) and b.transport.is_connected(a_id):
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.25)
        assert vclip_b.read_text().text != "OFFLINE_MANUAL_DISCONNECT_SECRET"

        # 2. Simulate late OS re-fire of the exact offline content at <= baseline seq -> blocked!
        baseline_seq = vclip_a.get_sequence_number()
        a.sync_engine.handle_local_change(baseline_seq)
        await asyncio.sleep(0.15)
        assert vclip_b.read_text().text != "OFFLINE_MANUAL_DISCONNECT_SECRET"

        # 3. Pause sync -> local copy -> resume sync -> NO replay
        a.set_sync_flags(sync_enabled=False)
        vclip_a.set_local_text("PAUSED_LOCAL_COPY_NEVER_REPLAY")
        await asyncio.sleep(0.1)
        a.set_sync_flags(sync_enabled=True)
        await asyncio.sleep(0.25)
        assert vclip_b.read_text().text != "PAUSED_LOCAL_COPY_NEVER_REPLAY"

        # 4. New genuine copy AFTER reconnection & unpause syncs normally!
        vclip_a.set_local_text("GENUINE_ONLINE_COPY_AFTER_RECONNECT")
        for _ in range(30):
            if vclip_b.read_text().text == "GENUINE_ONLINE_COPY_AFTER_RECONNECT":
                break
            await asyncio.sleep(0.05)
        assert vclip_b.read_text().text == "GENUINE_ONLINE_COPY_AFTER_RECONNECT"

        # 5. Stale outbound queue drop: enqueue event with aged timestamp inside ActivePeerSession
        sess = list(a.transport._sessions.values())[0]
        from uclip.sync import ClipboardEvent

        stale_ev = ClipboardEvent.create_text(
            origin_device_id=a_id,
            origin_device_name="OffA",
            lamport_clock=a.sync_engine.lamport_clock + 10,
            origin_seq=999,
            text="STALE_QUEUED_EVENT_MUST_DROP",
            ttl_seconds=120,
        )
        sess._outbound_queue.put_nowait((time.monotonic() - 5.0, stale_ev))
        await asyncio.sleep(0.25)
        assert vclip_b.read_text().text == "GENUINE_ONLINE_COPY_AFTER_RECONNECT"

        # 6. Power suspend / sleep -> local copy -> wake -> NO replay
        a._on_power_suspend()
        vclip_a.set_local_text("SLEEP_LOCAL_COPY_MUST_NOT_REPLAY")
        await asyncio.sleep(0.1)
        a._on_power_resume()
        await asyncio.sleep(0.25)
        assert vclip_b.read_text().text == "GENUINE_ONLINE_COPY_AFTER_RECONNECT"

        # 7. Peer restart: shut down B, copy on A offline, restart B cleanly -> NO replay
        await b.stop_async()
        await asyncio.sleep(0.2)
        vclip_a.set_local_text("PEER_DOWN_OFFLINE_COPY")
        await asyncio.sleep(0.15)
        vclip_b2 = VirtualClipboardAdapter("OffB2")
        b2 = ApplicationController(cfg_b, clipboard_adapter=vclip_b2, log_level=logging.INFO)
        await b2.start_async()
        try:
            await b2.transport.connect_sync_peer("127.0.0.1", port_a, expected_device_id=a_id)
            await asyncio.sleep(0.35)
            assert vclip_b2.read_text().text is None
            # Post-restart fresh copy DOES sync!
            vclip_a.set_local_text("FRESH_AFTER_PEER_RESTART")
            for _ in range(30):
                if vclip_b2.read_text().text == "FRESH_AFTER_PEER_RESTART":
                    break
                await asyncio.sleep(0.05)
            assert vclip_b2.read_text().text == "FRESH_AFTER_PEER_RESTART"
        finally:
            await b2.stop_async()
    finally:
        await a.stop_async()


@pytest.mark.asyncio
async def test_expanded_sensitive_credential_detection_and_low_false_positives(tmp_path):
    """Verify common dummy API keys are blocked across formats while normal code/prose passes cleanly."""
    cfg_a = AppConfig(
        device_name="PolA",
        data_dir=tmp_path / "pol_a",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        duplicate_debounce_seconds=0.0,
    )
    cfg_b = AppConfig(
        device_name="PolB",
        data_dir=tmp_path / "pol_b",
        listen_host="127.0.0.1",
        clipboard_backend="virtual",
        enable_mdns=False,
        duplicate_debounce_seconds=0.0,
    )
    vclip_a = VirtualClipboardAdapter("PolA")
    vclip_b = VirtualClipboardAdapter("PolB")
    a = ApplicationController(cfg_a, clipboard_adapter=vclip_a, log_level=logging.INFO)
    b = ApplicationController(cfg_b, clipboard_adapter=vclip_b, log_level=logging.INFO)
    port_a = await a.start_async()
    await b.start_async()

    dummy_secrets = [
        "sk-dummyOpenAIStyleKey1234567890",
        "AIzaSyDummyGoogleApiKey1234567890abcd",
        "sk_test_51DummyStripeSecretKey999999",
        "glpat-DummyGitLabToken123456",
        "hf_DummyHuggingFaceToken1234567890",
        "Authorization: Bearer synthetic_bearer_tok_123456",
        "api_key=dummy_api_key_987654",
        "postgresql://svc_user:SyntheticPass99@db.local:5432/prod",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ]
    safe_samples = [
        "Meeting notes for Tuesday: review distributed clock tests.",
        "https://docs.python.org/3/library/asyncio-stream.html",
        "const api_key = config.getKey(); // non-secret expression",
        "Commit 13cd2d9491ace7eaaa66c63be15b9e57c261d76c verified OK",
        "UUID 550e8400-e29b-41d4-a716-446655440000 and status 200",
    ]

    try:
        ch = a.start_pairing()
        await b.transport.pair_with_peer("127.0.0.1", port_a, ch.pin)
        await asyncio.sleep(0.15)

        # Every synthetic secret MUST be blocked in plain text AND inside HTML/RTF rich bundles.
        for idx, secret in enumerate(dummy_secrets):
            vclip_a.set_local_text(secret)
            await asyncio.sleep(0.05)
            assert vclip_b.read_text().text is None, f"Plaintext secret leaked: {secret!r}"

            # Also hide secret inside rich HTML + PNG bundle without plain text fallback!
            tiny_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\xc9\xfe\x92\xef\x00\x00\x00\x00IEND\xaeB`\x82"
            vclip_a.set_local_bundle(
                (
                    ClipboardRepresentation(ClipboardFormatKind.HTML.value, build_cf_html(f"<p>{secret}</p>")),
                    ClipboardRepresentation(ClipboardFormatKind.IMAGE_PNG.value, tiny_png, width=1, height=1, has_alpha=False),
                )
            )
            await asyncio.sleep(0.05)
            assert vclip_b.read_bundle().ok is False, f"Rich secret leaked in bundle #{idx}"

        # Confirm ZERO secret values ever entered logs/traces
        for entry in list(a.trace_entries()) + list(b.trace_entries()):
            for secret in dummy_secrets:
                assert secret not in entry.message

        # Benign normal strings MUST sync without false positives!
        for sample in safe_samples:
            vclip_a.set_local_text(sample)
            dl = time.monotonic() + 2.5
            while time.monotonic() < dl:
                if vclip_b.read_text().text == sample:
                    break
                await asyncio.sleep(0.03)
            assert vclip_b.read_text().text == sample, f"False positive blocked benign sample: {sample!r}"
    finally:
        await b.stop_async()
        await a.stop_async()


def test_gui_main_window_and_settings_revoke_trust_e2e(tmp_path, monkeypatch):
    """Verify user-visible Revoke Trust buttons on Main Window + Settings revoke immediately and persist."""
    dir_a = tmp_path / "rev_a"
    dir_b = tmp_path / "rev_b"
    cfg_a = AppConfig(device_name="RevA", data_dir=dir_a, listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False)
    cfg_b = AppConfig(device_name="RevB", data_dir=dir_b, listen_host="127.0.0.1", clipboard_backend="virtual", enable_mdns=False)

    ctrl_a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("RevA"))
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("RevB"))
    port_a = ctrl_a.start_in_background_thread()
    ctrl_b.start_in_background_thread()
    gui_a = UniversalClipboardGUI(ctrl_a, initial_theme="light", enable_tray=False)

    monkeypatch.setattr(messagebox, "askyesno", lambda *args, **kwargs: True)
    try:
        ch = ctrl_a.start_pairing()
        ctrl_b.pair_with_sync("127.0.0.1", port_a, ch.pin)
        dl = time.monotonic() + 4.0
        while time.monotonic() < dl:
            gui_a.root.update()
            gui_a.refresh()
            if len(ctrl_a.snapshot().active_sessions) == 1:
                break
            time.sleep(0.03)
        assert len(ctrl_a.snapshot().active_sessions) == 1

        # Main window Paired Devices row MUST directly expose a visible "Revoke Trust" button!
        main_revoke_btns = _find_buttons(gui_a.devices_container, "Revoke Trust")
        assert len(main_revoke_btns) == 1
        main_disconnect_btns = _find_buttons(gui_a.devices_container, "Disconnect")
        assert len(main_disconnect_btns) == 1

        # Verify Settings dialog ALSO exposes "Revoke Trust"
        settings_dlg = gui_a.open_settings()
        gui_a.root.update()
        settings_revoke_btns = _find_buttons(settings_dlg.devices_frame, "Revoke Trust")
        assert len(settings_revoke_btns) == 1
        settings_dlg._close()
        gui_a.root.update()

        # Click the main-window Revoke Trust button
        main_revoke_btns[0].invoke()
        gui_a.root.update()
        gui_a.refresh()

        assert ctrl_a.snapshot().paired_peers == []
        assert ctrl_a.snapshot().active_sessions == []

        # Revoked PeerB must be rejected if it attempts to reconnect
        with pytest.raises(TransportAuthError):
            ctrl_b.submit_coro(
                ctrl_b.transport.connect_sync_peer("127.0.0.1", port_a, expected_device_id=ctrl_a.identity.device_id)
            ).result(timeout=5.0)
    finally:
        gui_a.exit_application()
        ctrl_b.stop_background_thread()

    # Restart Node A against DPAPI store -> revocation MUST persist across restarts
    ctrl_a_reloaded = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("RevA2"))
    assert ctrl_a_reloaded.trust_store.list_peers() == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows packaged EXE verification requires win32")
def test_packaged_executable_wm_close_sync_and_no_offline_replay(tmp_path):
    """End-to-end verification of packaged UniversalClipboard.exe with native Win32 & default settings."""
    exe_path = ROOT / "dist" / "UniversalClipboard.exe"
    if not exe_path.exists():
        pytest.skip("dist/UniversalClipboard.exe not present in build tree")

    from uclip import __version__

    # Inspect embedded Windows PE VS_FIXEDFILEINFO ProductVersion without relying on console stdout
    ver_dll = ctypes.WinDLL("version", use_last_error=True)
    size = ver_dll.GetFileVersionInfoSizeW(str(exe_path), None)
    assert size > 0, "Missing embedded PE version resource in UniversalClipboard.exe"
    buf = ctypes.create_string_buffer(size)
    assert ver_dll.GetFileVersionInfoW(str(exe_path), 0, size, buf)
    p_val = ctypes.c_void_p()
    v_len = wintypes.UINT()
    assert ver_dll.VerQueryValueW(buf, "\\", ctypes.byref(p_val), ctypes.byref(v_len))
    raw_ffi = ctypes.string_at(p_val.value, 52)
    ms, ls = int.from_bytes(raw_ffi[8:12], "little"), int.from_bytes(raw_ffi[12:16], "little")
    exe_ver = f"{(ms >> 16) & 0xFFFF}.{ms & 0xFFFF}.{(ls >> 16) & 0xFFFF}"
    if exe_ver != __version__:
        pytest.skip(f"dist/UniversalClipboard.exe version mismatch ({exe_ver!r} != {__version__}); rebuild EXE first")

    win_restore = WindowsClipboardAdapter()
    prior_bundle = win_restore.read_bundle()

    prof_a = tmp_path / "exe_a"
    prof_b = tmp_path / "ctrl_b"
    prof_a.mkdir()
    prof_b.mkdir()

    # Pre-pair isolated test profiles using DPAPI so default GUI launches straight into paired state.
    sec_a = create_secret_store(prof_a / "secrets")
    id_a = DeviceIdentity.load_or_create(prof_a, sec_a)
    ts_a = TrustedPeerStore(sec_a)
    sec_b = create_secret_store(prof_b / "secrets")
    id_b = DeviceIdentity.load_or_create(prof_b, sec_b)
    ts_b = TrustedPeerStore(sec_b)
    shared = b"V031_TEST_ROOT_" + b"X" * 17
    port_a = 48941
    port_b = 48942
    ts_a.upsert(PairedPeer.create(device_id=id_b.device_id, device_name="PyPeerB", ed25519_public_bytes=id_b.ed25519_public_bytes, cert_fingerprint_sha256=id_b.cert_fingerprint_sha256, pair_root_secret=shared, last_host="127.0.0.1", last_port=port_b, is_simulated=True, platform_family="virtual"))
    ts_b.upsert(PairedPeer.create(device_id=id_a.device_id, device_name="PackagedExeA", ed25519_public_bytes=id_a.ed25519_public_bytes, cert_fingerprint_sha256=id_a.cert_fingerprint_sha256, pair_root_secret=shared, last_host="127.0.0.1", last_port=port_a, is_simulated=False, platform_family="windows"))

    vclip_b = VirtualClipboardAdapter("PyPeerB")
    cfg_b = AppConfig(device_name="PyPeerB", data_dir=prof_b, listen_host="127.0.0.1", listen_port=port_b, clipboard_backend="virtual", enable_mdns=False)
    ctrl_b = ApplicationController(cfg_b, clipboard_adapter=vclip_b)
    ctrl_b.start_in_background_thread()

    proc_a = subprocess.Popen(
        [str(exe_path), "gui", "--name", "PackagedExeA", "--data-dir", str(prof_a), "--port", str(port_a), "--no-mdns"],
    )
    try:
        win_file = prof_a / ".instance_window.json"
        win_info = None
        dl = time.monotonic() + 15.0
        while time.monotonic() < dl:
            if win_file.exists():
                try:
                    data = json.loads(win_file.read_text(encoding="utf-8"))
                    if data.get("hwnd") and data.get("tray_hwnd"):
                        win_info = data
                        break
                except Exception:
                    pass
            time.sleep(0.15)
        assert win_info is not None, "Packaged EXE did not register main HWND + tray HWND in time"

        ctrl_b.connect_peer_sync("127.0.0.1", port_a, id_a.device_id)
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            if ctrl_b.snapshot().active_sessions:
                break
            time.sleep(0.05)
        assert len(ctrl_b.snapshot().active_sessions) == 1

        # 1. Pre-close sync
        _write_win32_external_process("EXE_Before_Close_1")
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            if vclip_b.read_text().text == "EXE_Before_Close_1":
                break
            time.sleep(0.05)
        assert vclip_b.read_text().text == "EXE_Before_Close_1"

        # 2. Send real WM_CLOSE -> hides EXE to tray; verify process stays running & continues syncing!
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        u32.PostMessageW.restype = wintypes.BOOL
        u32.PostMessageW(wintypes.HWND(int(win_info["hwnd"])), 0x0010, 0, 0)
        time.sleep(1.0)
        assert proc_a.poll() is None

        _write_win32_external_process("EXE_Hidden_After_Close_2")
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            if vclip_b.read_text().text == "EXE_Hidden_After_Close_2":
                break
            time.sleep(0.05)
        assert vclip_b.read_text().text == "EXE_Hidden_After_Close_2"

        # 3. Offline replay prevention on packaged EXE: close PeerB, copy offline, reconnect -> NO replay!
        ctrl_b.stop_background_thread()
        time.sleep(0.8)
        _write_win32_external_process("EXE_Offline_Secret_Must_Not_Replay")
        time.sleep(1.0)

        vclip_b2 = VirtualClipboardAdapter("PyPeerB_Reborn")
        ctrl_b2 = ApplicationController(cfg_b, clipboard_adapter=vclip_b2)
        ctrl_b2.start_in_background_thread()
        try:
            ctrl_b2.connect_peer_sync("127.0.0.1", port_a, id_a.device_id)
            dl = time.monotonic() + 5.0
            while time.monotonic() < dl:
                if ctrl_b2.snapshot().active_sessions:
                    break
                time.sleep(0.05)
            time.sleep(1.2)
            assert vclip_b2.read_text().text is None

            # Fresh copy AFTER reconnect syncs!
            _write_win32_external_process("EXE_Fresh_After_Reconnect_3")
            dl = time.monotonic() + 3.0
            while time.monotonic() < dl:
                if vclip_b2.read_text().text == "EXE_Fresh_After_Reconnect_3":
                    break
                time.sleep(0.05)
            assert vclip_b2.read_text().text == "EXE_Fresh_After_Reconnect_3"
        finally:
            ctrl_b2.stop_background_thread()
    finally:
        proc_a.kill()
        proc_a.wait(timeout=3)
        try:
            ctrl_b.stop_background_thread()
        except Exception:
            pass
        if prior_bundle.ok and prior_bundle.representations:
            win_restore.write_bundle(prior_bundle.representations)
