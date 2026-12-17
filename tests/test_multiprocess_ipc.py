"""Multi-process OS IPC test and Windows Win32 clipboard adapter tests."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time

import pytest


class _LinePump:
    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self._proc = proc
        self._q: queue.Queue[str] = queue.Queue()
        self._history: list[str] = []
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        assert self._proc.stdout is not None
        for line in self._proc.stdout:
            self._q.put(line)

    def read_until(self, substring: str, timeout: float = 8.0) -> str:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.02, deadline - time.monotonic())
            try:
                line = self._q.get(timeout=min(0.1, remaining))
                self._history.append(line)
                if substring in line:
                    return "".join(self._history)
            except queue.Empty:
                if self._proc.poll() is not None and self._q.empty():
                    break
        raise AssertionError(f"Timed out waiting for {substring!r}. Output:\n{''.join(self._history)}")


def test_two_independent_os_processes_bidirectional_sync(tmp_path):
    """Spawn two independent Python OS processes running `uclip daemon` and sync both ways."""
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"

    cmd_a = [
        sys.executable,
        "-u",
        "-m",
        "uclip",
        "daemon",
        "--name",
        "ProcA",
        "--data-dir",
        str(tmp_path / "proc_a"),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--backend",
        "virtual",
        "--no-mdns",
        "--pair-pin",
        "741852",
    ]
    cmd_b = [
        sys.executable,
        "-u",
        "-m",
        "uclip",
        "daemon",
        "--name",
        "ProcB",
        "--data-dir",
        str(tmp_path / "proc_b"),
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--backend",
        "virtual",
        "--no-mdns",
    ]

    proc_a = subprocess.Popen(
        cmd_a,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=env,
    )
    proc_b = subprocess.Popen(
        cmd_b,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        env=env,
    )
    pump_a = _LinePump(proc_a)
    pump_b = _LinePump(proc_b)
    try:
        out_a = pump_a.read_until("Type 'help'")
        pump_b.read_until("Type 'help'")

        # Parse bound port of ProcA.
        port_a = None
        for line in out_a.splitlines():
            if "Listening:" in line:
                port_a = int(line.split(":")[-1].split()[0])
                break
        assert port_a is not None, out_a

        assert proc_b.stdin is not None and proc_a.stdin is not None
        proc_b.stdin.write(f"pair 127.0.0.1 {port_a} 741852\n")
        proc_b.stdin.flush()
        pump_b.read_until("Confirm SAS")
        proc_b.stdin.write("y\n")
        proc_b.stdin.flush()
        pump_b.read_until("Paired with ProcA")
        pump_a.read_until("Authenticated E2EE sync session active")

        # ProcA -> ProcB (with Unicode café)
        proc_a.stdin.write("copy synthetic-from-procA-café\n")
        proc_a.stdin.flush()
        pump_b.read_until("outcome=applied_to_os")
        pump_a.read_until("Stage 8 Receipt:")

        # ProcB -> ProcA (with Unicode ✓)
        proc_b.stdin.write("copy synthetic-from-procB-✓\n")
        proc_b.stdin.flush()
        pump_a.read_until("outcome=applied_to_os")
        pump_b.read_until("Stage 8 Receipt:")

        proc_a.stdin.write("status\n")
        proc_a.stdin.flush()
        st_a = pump_a.read_until("tx=")
        assert "tx=1 rx=1" in st_a

        proc_b.stdin.write("status\n")
        proc_b.stdin.flush()
        st_b = pump_b.read_until("tx=")
        assert "tx=1 rx=1" in st_b
    finally:
        for p in (proc_a, proc_b):
            if p.poll() is None and p.stdin is not None:
                try:
                    p.stdin.write("quit\n")
                    p.stdin.flush()
                except Exception:
                    pass
            try:
                p.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                p.kill()


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 clipboard tests require Windows")
def test_windows_win32_clipboard_adapter_live(tmp_path):
    """Verify native Win32 clipboard read/write, WM_CLIPBOARDUPDATE, exclusion markers, and real Win32<->Virtual sync.

    Note: Inside restricted Windows sandboxes, OpenClipboard/SetClipboardData may return
    winerror=5 (ERROR_ACCESS_DENIED); in that case this test skips cleanly rather than hiding the restriction.
    """
    import asyncio
    import ctypes
    import logging
    from uclip.app.controller import ApplicationController
    from uclip.clipboard import VirtualClipboardAdapter
    from uclip.clipboard.base import ClipboardReadStatus
    from uclip.clipboard.windows_win32 import WindowsClipboardAdapter
    from uclip.config import AppConfig

    adapter = WindowsClipboardAdapter(respect_os_privacy_formats=True)
    prior = adapter.read_text()

    events: list[int] = []
    ev = threading.Event()
    target_seq = [0]

    def _on_win_clip(s: int) -> None:
        events.append(s)
        if target_seq[0] and s >= target_seq[0]:
            ev.set()

    adapter.start(_on_win_clip)
    try:
        synth = "UCLIP_WIN32_LIVE_SYNTHETIC café ✓ 🎯\r\nLine2"
        wr = adapter.write_text(synth)
        if not wr.success and "winerror=5" in wr.detail:
            pytest.skip(f"Restricted sandbox blocked Win32 clipboard write: {wr.detail}")

        assert wr.success, wr
        target_seq[0] = wr.sequence_number
        if any(s >= wr.sequence_number for s in events):
            ev.set()
        assert ev.wait(timeout=2.0), f"WM_CLIPBOARDUPDATE did not fire for seq={wr.sequence_number} (saw={events})"
        assert wr.sequence_number in events or any(s >= wr.sequence_number for s in events)

        rd = adapter.read_text()
        assert rd.ok and rd.text == synth, rd

        # Verify ExcludeClipboardContentFromMonitorProcessing and CanUploadToCloudClipboard=0.
        u32 = adapter._user32
        k32 = adapter._kernel32
        assert adapter._hwnd is not None
        for fmt in (adapter._cf_exclude_monitor, adapter._cf_can_upload_cloud):
            opened, open_err = adapter._open_clipboard_with_retry(adapter._hwnd)
            assert opened, f"OpenClipboard failed (winerror={open_err})"
            try:
                u32.EmptyClipboard()
                txt_bytes = "sensitive-test".encode("utf-16-le") + b"\x00\x00"
                h_txt = k32.GlobalAlloc(0x0002, len(txt_bytes))
                p_txt = k32.GlobalLock(h_txt)
                ctypes.memmove(p_txt, txt_bytes, len(txt_bytes))
                k32.GlobalUnlock(h_txt)
                u32.SetClipboardData(13, h_txt)

                h_ex = k32.GlobalAlloc(0x0002, 4)
                p_ex = k32.GlobalLock(h_ex)
                val = b"\x01\x00\x00\x00" if fmt == adapter._cf_exclude_monitor else b"\x00\x00\x00\x00"
                ctypes.memmove(p_ex, val, 4)
                k32.GlobalUnlock(h_ex)
                u32.SetClipboardData(fmt, h_ex)
            finally:
                u32.CloseClipboard()
            rd_excluded = adapter.read_text()
            assert rd_excluded.status == ClipboardReadStatus.SENSITIVE_EXCLUDED, rd_excluded
    finally:
        adapter.stop()

    # Full end-to-end sync between a real Win32 host controller and a Virtual peer controller.
    async def run_win32_e2e():
        cfg_win = AppConfig(
            device_name="WinHost",
            data_dir=tmp_path / "win",
            listen_host="127.0.0.1",
            clipboard_backend="windows",
            enable_mdns=False,
        )
        cfg_virt = AppConfig(
            device_name="SimPeer",
            data_dir=tmp_path / "virt",
            listen_host="127.0.0.1",
            clipboard_backend="virtual",
            enable_mdns=False,
        )
        win_ctrl = ApplicationController(cfg_win, log_level=logging.WARNING)
        virt_ctrl = ApplicationController(
            cfg_virt,
            clipboard_adapter=VirtualClipboardAdapter("SimPeer"),
            log_level=logging.WARNING,
        )
        port_w = await win_ctrl.start_async()
        await virt_ctrl.start_async()
        try:
            ch = win_ctrl.start_pairing()
            await virt_ctrl.transport.pair_with_peer("127.0.0.1", port_w, ch.pin)
            await asyncio.sleep(0.1)

            # Win32 host writes -> WM_CLIPBOARDUPDATE -> TLS 1.3 -> SimPeer receives!
            outbound_text = "Win32_Live_To_SimPeer café 🎯"
            wr_live = win_ctrl.clipboard.write_text(outbound_text)
            assert wr_live.success, wr_live
            for _ in range(40):
                if virt_ctrl.clipboard.read_text().text == outbound_text:
                    break
                await asyncio.sleep(0.05)
            assert virt_ctrl.clipboard.read_text().text == outbound_text

            # SimPeer writes -> TLS 1.3 -> Win32 host applies to OS clipboard & suppresses echo!
            inbound_text = "SimPeer_To_Win32_Live ✓"
            virt_ctrl.clipboard.set_local_text(inbound_text)
            for _ in range(40):
                if win_ctrl.clipboard.read_text().text == inbound_text:
                    break
                await asyncio.sleep(0.05)
            assert win_ctrl.clipboard.read_text().text == inbound_text
            await asyncio.sleep(0.2)
            assert win_ctrl.sync_engine.stats.local_events_emitted == 1
            assert win_ctrl.sync_engine.stats.suppressed_echoes >= 1
        finally:
            await win_ctrl.stop_async()
            await virt_ctrl.stop_async()

    try:
        asyncio.run(run_win32_e2e())
    finally:
        if prior.ok and prior.text is not None:
            restore = WindowsClipboardAdapter()
            restore.write_text(prior.text)
