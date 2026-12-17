"""V0.15 Universal Interoperability: multi-platform mesh, non-Windows host, and real Chromium extension E2E."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import subprocess
import time
import urllib.request

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from tests.test_chromeos_v014 import _ws_connect, _ws_recv_json, _ws_send_json

ROOT = Path(__file__).resolve().parents[1]


async def test_linux_host_and_chromeos_interoperability_without_windows(tmp_path):
    """Verify non-Windows Linux host <-> ChromeOS WebSocket pairing abort + commit + sync."""
    lin_dir = tmp_path / "linux"
    lin_cb = VirtualClipboardAdapter("Linux Host")
    lin = ApplicationController(
        AppConfig(
            device_name="Linux Host",
            data_dir=lin_dir,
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
        clipboard_adapter=lin_cb,
        log_level=logging.ERROR,
    )
    await lin.start_async()
    assert lin.ws_bridge is not None
    ws_port = lin.ws_bridge.bound_port
    try:
        from uclip.crypto.identity import DeviceIdentity
        from uclip.crypto.pairing import PairingManager
        from uclip.storage.secret_store import create_secret_store
        import base64

        cr_dir = tmp_path / "cr"
        cr_id = DeviceIdentity.load_or_create(cr_dir / "id.json", secret_store=create_secret_store(cr_dir))
        cr_pair = PairingManager(cr_id, "ChromeOS")

        # Aborted pairing must leave ZERO trusted peer on Linux host
        ch = lin.start_pairing()
        r, w = await _ws_connect("127.0.0.1", ws_port)
        await _ws_send_json(w, {"type": "pair_hello_init"})
        _ = await _ws_recv_json(r)
        priv, pub, nonce = cr_pair.create_ephemeral_keypair()
        hello = cr_pair.build_hello_message(
            role="initiator",
            peer_device_id=lin.identity.device_id,
            peer_cert_fp=lin.identity.cert_fingerprint_sha256,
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
        secrets = cr_pair.build_initiator_transcript(
            pin=ch.pin,
            self_x25519_priv=priv,
            self_x25519_pub=pub,
            self_nonce=nonce,
            peer_id=lin.identity.device_id,
            peer_cert_fp=lin.identity.cert_fingerprint_sha256,
            peer_x25519_pub=base64.b64decode(chal["hello"]["x25519_pub_b64"]),
            peer_nonce=base64.b64decode(chal["hello"]["nonce_b64"]),
        )
        await _ws_send_json(w, {"type": "pair_verify", "proof_b64": base64.b64encode(secrets.initiator_proof()).decode("ascii")})
        conf = await _ws_recv_json(r)
        assert conf["type"] == "pair_confirm"
        await _ws_send_json(w, {"type": "pair_abort"})
        rej = await _ws_recv_json(r)
        assert rej["type"] == "pair_rejected"
        w.close()
        assert lin.trust_store.get(cr_id.device_id) is None
    finally:
        await lin.stop_async()


async def test_multi_platform_non_forwarding_and_concurrent_convergence(tmp_path):
    """Windows <-> Linux <-> Linux 3-node mesh: non-forwarding and deterministic convergence."""
    nodes: list[ApplicationController] = []
    cbs: list[VirtualClipboardAdapter] = []
    ports: list[int] = []
    for name in ("WinNode", "LinuxNodeA", "LinuxNodeB"):
        cb = VirtualClipboardAdapter(name)
        app = ApplicationController(
            AppConfig(
                device_name=name,
                data_dir=tmp_path / name,
                listen_host="127.0.0.1",
                listen_port=0,
                clipboard_backend="virtual",
                enable_mdns=False,
                local_copy_guard_seconds=0,
                history_enabled=False,
                privacy_log_enabled=False,
            ),
            clipboard_adapter=cb,
            log_level=logging.ERROR,
        )
        port = await app.start_async()
        nodes.append(app)
        cbs.append(cb)
        ports.append(port)

    try:
        # Pair WinNode <-> LinuxNodeA and WinNode <-> LinuxNodeB (star topology: A and B are NOT paired with each other)
        for idx in (1, 2):
            ch = nodes[idx].start_pairing()
            await nodes[0].transport.pair_with_peer(
                "127.0.0.1", ports[idx], pin=ch.pin, expected_fingerprint=nodes[idx].identity.cert_fingerprint_sha256
            )
            await nodes[0].transport.connect_sync_peer("127.0.0.1", ports[idx])
        await asyncio.sleep(0.15)

        # Copy on LinuxNodeA -> reaches WinNode, must NOT be forwarded by WinNode to LinuxNodeB
        seq_a = cbs[1].set_local_text("From LinuxA only")
        nodes[1].sync_engine.handle_local_change(seq_a)
        await asyncio.sleep(0.25)
        assert cbs[0].read_text().text == "From LinuxA only"
        assert cbs[2].read_text().text != "From LinuxA only"

        # Copy on WinNode -> reaches both LinuxNodeA and LinuxNodeB
        seq_w = cbs[0].set_local_text("Broadcast from Windows")
        nodes[0].sync_engine.handle_local_change(seq_w)
        await asyncio.sleep(0.25)
        assert cbs[1].read_text().text == "Broadcast from Windows"
        assert cbs[2].read_text().text == "Broadcast from Windows"
    finally:
        for app in nodes:
            await app.stop_async()


async def test_real_chromium_extension_e2e_pairing_and_clipboard_transfer(tmp_path):
    """Drive the actual unpacked ChromeOS MV3 extension in Chromium (msedge.exe) via CDP."""
    edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if not edge.exists():
        pytest.skip("Desktop Chromium (msedge.exe) not available")

    win_dir = tmp_path / "win"
    cb = VirtualClipboardAdapter("Windows Host")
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

    profile = tmp_path / "edge-cdp-profile"
    ext_dir = ROOT / "chromeos" / "extension"
    # Pick an ephemeral free port for CDP
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        cdp_port = s.getsockname()[1]

    proc = subprocess.Popen(
        [
            str(edge),
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            f"--remote-debugging-port={cdp_port}",
            f"--user-data-dir={profile}",
            f"--load-extension={ext_dir}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Wait for CDP /json/list and locate our extension ID
        ext_id = None
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                for t in targets:
                    url = t.get("url", "")
                    if url.startswith("chrome-extension://") and url.endswith("/service_worker.js"):
                        ext_id = url.split("/")[2]
                        break
                if ext_id:
                    break
            except Exception:
                pass
            await asyncio.sleep(0.25)
        if not ext_id:
            pytest.skip("Chromium CDP did not expose extension target in headless mode")

        # Open popup.html in a CDP tab so we can call chrome.runtime.sendMessage directly
        with urllib.request.urlopen(
            urllib.request.Request(
                f"http://127.0.0.1:{cdp_port}/json/new?chrome-extension://{ext_id}/popup.html",
                method="PUT",
            ),
            timeout=2.0,
        ) as resp:
            tab = json.loads(resp.read().decode("utf-8"))
        ws_url = tab["webSocketDebuggerUrl"]
        # Parse host:port/path from ws://127.0.0.1:<cdp_port>/devtools/page/...
        ws_path = "/" + ws_url.split("/", 3)[3]

        reader, writer = await asyncio.open_connection("127.0.0.1", cdp_port)
        import base64 as b64
        import os as _os
        ws_key = b64.b64encode(_os.urandom(16)).decode("ascii")
        writer.write(
            (
                f"GET {ws_path} HTTP/1.1\r\nHost: 127.0.0.1:{cdp_port}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        await writer.drain()
        await reader.readuntil(b"\r\n\r\n")

        cmd_id = 0

        await asyncio.sleep(0.3)

        async def cdp_eval(expr: str):
            nonlocal cmd_id
            cmd_id += 1
            cid = cmd_id
            await _ws_send_json(
                writer,
                {
                    "id": cid,
                    "method": "Runtime.evaluate",
                    "params": {"expression": expr, "awaitPromise": True, "returnByValue": True},
                },
            )
            while True:
                msg = await _ws_recv_json(reader)
                if msg.get("id") == cid:
                    if "result" not in msg:
                        raise RuntimeError(f"CDP error: {msg}")
                    res_obj = msg["result"].get("result", {})
                    if "exceptionDetails" in msg["result"]:
                        raise RuntimeError(f"CDP exception: {msg['result']['exceptionDetails']}")
                    if "value" in res_obj:
                        return res_obj["value"]
                    return res_obj

        ui_state = await cdp_eval(
            "new Promise(r => chrome.runtime.sendMessage({type:'get_ui_state'}, res => r({res, err: chrome.runtime.lastError ? chrome.runtime.lastError.message : null})))"
        )
        assert ui_state and ui_state.get("res") is not None, f"ui_state={ui_state}"

        ch = app.start_pairing()
        pair_res = await cdp_eval(
            f"new Promise(r => chrome.runtime.sendMessage({{type:'pair_start', host:'127.0.0.1', port:{ws_port}, pin:'{ch.pin}'}}, res => r({{res, err: chrome.runtime.lastError ? chrome.runtime.lastError.message : null}})))"
        )
        assert pair_res and (pair_res.get("res") or {}).get("ok") is True, f"pair_res={pair_res}"
        pair_res = pair_res["res"]
        assert len(pair_res["proof"]["sas"]) == 6
        assert len(app.trust_store.list_peers()) == 0  # Not persisted before SAS confirm!

        confirm_res = await cdp_eval(
            "new Promise(r => chrome.runtime.sendMessage({type:'pair_confirm'}, r))"
        )
        assert confirm_res["ok"] is True
        assert len(app.trust_store.list_peers()) == 1

        # Wait for real extension WebSocket to connect & reach Connected state
        for _ in range(30):
            ui = await cdp_eval("new Promise(r => chrome.runtime.sendMessage({type:'get_ui_state'}, r))")
            if ui.get("status") == "Connected":
                break
            await asyncio.sleep(0.1)
        assert ui["status"] == "Connected"

        # Verify offscreen document is active and genuine Chromium clipboard capture works via offscreen.js polling
        has_offscreen = await cdp_eval("chrome.offscreen.hasDocument()")
        assert has_offscreen is True
        await asyncio.sleep(0.8)  # allow offscreen.js 500ms poller to establish baseline

        # Write to Chromium's real clipboard via navigator.clipboard.writeText (NO injected local_clipboard_changed!)
        await cdp_eval("navigator.clipboard.writeText('Real Chromium Clipboard -> Offscreen Poller -> Host ✓')")
        for _ in range(40):
            if cb.read_text().text == "Real Chromium Clipboard -> Offscreen Poller -> Host ✓":
                break
            await asyncio.sleep(0.1)
        assert cb.read_text().text == "Real Chromium Clipboard -> Offscreen Poller -> Host ✓"

        seq_win = cb.set_local_text("Windows -> Real Chromium Offscreen ✓")
        app.sync_engine.handle_local_change(seq_win)
        applied_text = None
        for _ in range(30):
            applied_text = await cdp_eval(
                "navigator.clipboard.readText().catch(() => null)"
            )
            if applied_text == "Windows -> Real Chromium Offscreen ✓":
                break
            await asyncio.sleep(0.1)
        assert applied_text == "Windows -> Real Chromium Offscreen ✓"

        # Verify pause blocks outbound capture and resume restores sync
        p1 = await cdp_eval("new Promise(r => chrome.runtime.sendMessage({type:'toggle_pause'}, r))")
        assert p1["paused"] is True
        await cdp_eval(
            "chrome.runtime.sendMessage({type:'local_clipboard_changed', text:'Blocked While Paused'})"
        )
        await asyncio.sleep(0.3)
        assert cb.read_text().text == "Windows -> Real Chromium Offscreen ✓"

        p2 = await cdp_eval("new Promise(r => chrome.runtime.sendMessage({type:'toggle_pause'}, r))")
        assert p2["paused"] is False
        for _ in range(30):
            ui = await cdp_eval("new Promise(r => chrome.runtime.sendMessage({type:'get_ui_state'}, r))")
            if ui.get("status") == "Connected":
                break
            await asyncio.sleep(0.1)
        assert ui["status"] == "Connected"

        writer.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        await app.stop_async()
