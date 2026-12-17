"""Tests for V0.13 native Linux X11/Wayland backends, autostart, secret store, and peer interop."""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
from unittest.mock import patch

import pytest

from uclip.app.controller import ApplicationController
from uclip.app.startup import LinuxStartupManager
from uclip.clipboard import VirtualClipboardAdapter
from uclip.clipboard.base import ClipboardReadStatus
from uclip.clipboard.linux_adapter import LinuxClipboardAdapter
from uclip.clipboard.linux_wayland import WaylandClipboardBackend
from uclip.clipboard.linux_x11 import X11ClipboardBackend
from uclip.config import AppConfig
from uclip.storage.secret_store import LinuxSecretServiceStore, PosixFileSecretStore, SecretStoreError


def test_linux_adapter_selects_wayland_x11_or_unavailable(monkeypatch):
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    unavail = LinuxClipboardAdapter()
    assert unavail.capabilities().backend_name == "linux_unavailable"
    assert not unavail.read_text().ok
    assert not unavail.write_text("hi").success

    monkeypatch.setenv("DISPLAY", ":0")
    with patch("shutil.which", side_effect=lambda name: "/usr/bin/xclip" if name == "xclip" else None):
        with patch.object(X11ClipboardBackend, "_probe_xfixes", return_value=True):
            x11 = LinuxClipboardAdapter()
            caps = x11.capabilities()
            assert caps.backend_name == "linux_x11_xclip"
            assert caps.change_detection == "xfixes_event"
            assert caps.supports_privacy_markers

    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setenv("SWAYSOCK", "/run/user/1000/sway-ipc.sock")
    with patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("wl-paste", "wl-copy") else None):
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(["wl-paste", "--list-types"], 0, b"text/plain\n", b""),
        ):
            wl = LinuxClipboardAdapter()
            caps = wl.capabilities()
            assert caps.backend_name == "linux_wayland_sway"
            assert caps.change_detection == "wayland_data_control_watch"


def test_wayland_gnome_mutter_reports_restricted_capability(monkeypatch):
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.delenv("SWAYSOCK", raising=False)
    monkeypatch.delenv("HYPRLAND_INSTANCE_SIGNATURE", raising=False)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "GNOME")
    with patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("wl-paste", "wl-copy") else None):
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                ["wl-paste", "--list-types"],
                1,
                b"",
                b"Compositor doesn't support the data-control protocol\n",
            ),
        ):
            backend = WaylandClipboardBackend()
            caps = backend.capabilities()
            assert not backend.supports_background_sync
            assert caps.backend_name == "linux_wayland_gnome_mutter_restricted"
            assert caps.change_detection == "restricted"
            assert not backend.read_text().ok
            assert not backend.write_text("test").success


def test_x11_and_wayland_privacy_hints_and_loop_suppression(monkeypatch):
    monkeypatch.setenv("DISPLAY", ":0")
    with patch("shutil.which", side_effect=lambda name: "/usr/bin/xclip" if name == "xclip" else None):
        with patch.object(X11ClipboardBackend, "_probe_xfixes", return_value=False):
            x11 = X11ClipboardBackend()
            events: list[int] = []
            x11._on_change = events.append

            with patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["xclip"], 0, b"UTF8_STRING\nx-kde-passwordManagerHint\n", b""
                ),
            ):
                res = x11.read_text()
                assert res.status == ClipboardReadStatus.ERROR
                assert "sensitive" in res.detail.lower()

            with patch("subprocess.run", return_value=subprocess.CompletedProcess(["xclip"], 0, b"", b"")):
                assert x11.write_text("From remote").success

            # Echo of our own write must be suppressed
            with patch(
                "subprocess.run",
                side_effect=[
                    subprocess.CompletedProcess(["xclip"], 0, b"UTF8_STRING\n", b""),
                    subprocess.CompletedProcess(["xclip"], 0, b"From remote", b""),
                    subprocess.CompletedProcess(["xclip"], 0, b"UTF8_STRING\n", b""),
                ],
            ):
                x11._emit_if_changed()
                assert events == []

            # Different local copy must emit
            with patch(
                "subprocess.run",
                side_effect=[
                    subprocess.CompletedProcess(["xclip"], 0, b"UTF8_STRING\n", b""),
                    subprocess.CompletedProcess(["xclip"], 0, b"New local copy", b""),
                    subprocess.CompletedProcess(["xclip"], 0, b"UTF8_STRING\n", b""),
                ],
            ):
                x11._emit_if_changed()
                assert len(events) == 1


def test_linux_startup_manager_xdg_and_systemd(tmp_path):
    mgr = LinuxStartupManager(xdg_config_home=tmp_path, custom_data_dir=tmp_path / "data", headless=True)
    assert not mgr.is_enabled()

    desktop = mgr.enable_xdg_autostart()
    assert desktop.exists()
    content = desktop.read_text(encoding="utf-8")
    assert "daemon --headless" in content
    assert mgr.is_enabled()

    unit = mgr.enable_systemd_user()
    assert unit.exists()
    assert "WantedBy=default.target" in unit.read_text(encoding="utf-8")

    assert mgr.disable()
    assert not mgr.is_enabled()


def test_linux_secret_service_store_fails_closed_without_downgrade(tmp_path):
    store = LinuxSecretServiceStore(tmp_path)
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == "store":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[1] == "lookup":
            import base64
            return subprocess.CompletedProcess(cmd, 0, base64.b64encode(b"topsecret").decode(), "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patch("subprocess.run", side_effect=fake_run):
        store.save_secret("identity", b"topsecret")
        assert store.load_secret("identity") == b"topsecret"
        store.delete_secret("identity")
    assert any(c[1] == "store" for c in calls)
    assert any(c[1] == "lookup" for c in calls)
    assert any(c[1] == "clear" for c in calls)
    # Must never silently write unencrypted .secret fallback files
    assert list(tmp_path.glob("*.secret")) == []

    with patch("subprocess.run", return_value=subprocess.CompletedProcess(["secret-tool"], 1, "", "D-Bus locked")):
        with pytest.raises(SecretStoreError):
            store.save_secret("identity", b"topsecret")
        with pytest.raises(SecretStoreError):
            store.load_secret("identity")
        with pytest.raises(SecretStoreError):
            store.delete_secret("identity")
    assert list(tmp_path.glob("*.secret")) == []

    # PosixFileSecretStore creates files with 0o600 atomically
    posix_store = PosixFileSecretStore(tmp_path / "posix")
    posix_store.save_secret("identity", b"local")
    assert posix_store.load_secret("identity") == b"local"


def test_wayland_and_x11_fail_closed_on_enumeration_error_and_race(monkeypatch):
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setenv("SWAYSOCK", "/run/user/1000/sway.sock")
    with patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("wl-paste", "wl-copy") else None):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess(["wl-paste"], 0, b"text/plain\n", b"")):
            wl = WaylandClipboardBackend()
            assert wl.supports_background_sync

        # Enumeration failure must fail closed and never read payload
        with patch("subprocess.run", return_value=subprocess.CompletedProcess(["wl-paste"], 1, b"", b"ipc error")):
            res = wl.read_text()
            assert res.status == ClipboardReadStatus.ERROR
            assert "fail-closed" in res.detail.lower()

        # Post-read race changing to sensitive marker must discard payload
        with patch(
            "subprocess.run",
            side_effect=[
                subprocess.CompletedProcess(["wl-paste"], 0, b"text/plain\n", b""),
                subprocess.CompletedProcess(["wl-paste"], 0, b"secret-during-race", b""),
                subprocess.CompletedProcess(["wl-paste"], 0, b"text/plain\nx-kde-passwordManagerHint\n", b""),
            ],
        ):
            res_race = wl.read_text()
            assert res_race.status == ClipboardReadStatus.ERROR
            assert res_race.text is None


def test_wayland_protocol_probe_checks_wayland_info_globals(monkeypatch):
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.delenv("SWAYSOCK", raising=False)
    monkeypatch.delenv("HYPRLAND_INSTANCE_SIGNATURE", raising=False)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "unknown-compositor")
    with patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}" if name in ("wl-paste", "wl-copy", "wayland-info") else None):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess(["wayland-info"], 0, b"interface: wl_compositor\n", b"")):
            restricted = WaylandClipboardBackend()
            assert not restricted.supports_background_sync

        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(["wayland-info"], 0, b"interface: ext_data_control_manager_v1\n", b""),
        ):
            supported = WaylandClipboardBackend()
            assert supported.supports_background_sync


def test_live_x11_clipboard_roundtrip_when_display_available():
    if os.name != "posix" or not os.environ.get("DISPLAY") or not shutil.which("xclip"):
        pytest.skip("Requires a live X11 DISPLAY (e.g. Xvfb) and xclip")
    x11 = X11ClipboardBackend()
    sample = "Universal Clipboard X11 live ✓ 🐧"
    assert x11.write_text(sample).success
    res = x11.read_text()
    assert res.ok
    assert res.text == sample


async def test_windows_linux_peer_symmetric_bidirectional_sync(tmp_path):
    win_dir = tmp_path / "win"
    lin_dir = tmp_path / "lin"
    win_cb = VirtualClipboardAdapter("Windows")
    lin_cb = VirtualClipboardAdapter("Linux")

    win = ApplicationController(
        AppConfig(
            device_name="Windows Peer",
            data_dir=win_dir,
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=win_cb,
        log_level=logging.ERROR,
    )
    lin = ApplicationController(
        AppConfig(
            device_name="Linux Peer",
            data_dir=lin_dir,
            listen_host="127.0.0.1",
            listen_port=0,
            clipboard_backend="virtual",
            enable_mdns=False,
            local_copy_guard_seconds=0,
            history_enabled=False,
            privacy_log_enabled=False,
        ),
        clipboard_adapter=lin_cb,
        log_level=logging.ERROR,
    )

    win_port = await win.start_async()
    lin_port = await lin.start_async()
    try:
        ch = lin.start_pairing()
        await win.transport.pair_with_peer(
            "127.0.0.1",
            lin_port,
            pin=ch.pin,
            expected_fingerprint=lin.identity.cert_fingerprint_sha256,
        )
        await win.transport.connect_sync_peer("127.0.0.1", lin_port)
        await asyncio.sleep(0.1)

        # Windows -> Linux
        win_seq = win_cb.set_local_text("Windows to Linux ✓")
        win.sync_engine.handle_local_change(win_seq)
        await asyncio.sleep(0.2)
        assert lin_cb.read_text().text == "Windows to Linux ✓"

        # Linux -> Windows
        lin_seq = lin_cb.set_local_text("Linux to Windows 🐧")
        lin.sync_engine.handle_local_change(lin_seq)
        await asyncio.sleep(0.2)
        assert win_cb.read_text().text == "Linux to Windows 🐧"

        # Revoke from Linux side
        assert await lin.transport.revoke_peer(win.identity.device_id)
        assert lin.trust_store.get(win.identity.device_id) is None
    finally:
        await win.stop_async()
        await lin.stop_async()
