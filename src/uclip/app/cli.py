"""CLI entry points: `gui`, `daemon`, and `demo-sync`."""

from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
import sys
import tempfile

from uclip import __version__
from uclip.app.single_instance import SingleInstanceGuard
from uclip.config import DEFAULT_LISTEN_PORT, AppConfig, default_data_dir


def _build_config_from_args(args: argparse.Namespace) -> AppConfig:
    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir(args.name or "")
    port = int(args.port) if args.port is not None else (DEFAULT_LISTEN_PORT if args.command == "gui" else 0)
    return AppConfig(
        device_name=args.name or "",
        data_dir=data_dir,
        listen_host=args.host,
        listen_port=port,
        clipboard_backend=args.backend,
        enable_mdns=not args.no_mdns,
        enable_ws_bridge=bool(getattr(args, "enable_ws_bridge", False)),
        listen_ws_port=int(getattr(args, "ws_port", 47832)),
        ws_listen_host=str(getattr(args, "ws_listen_host", "127.0.0.1")),
        auto_apply_remote=not getattr(args, "inbox_only", False),
        redact_clipboard_in_logs=not getattr(args, "unsafe_debug_logs", False),
    )


def _run_gui(args: argparse.Namespace) -> int:
    cfg = _build_config_from_args(args)
    guard = SingleInstanceGuard(
        cfg.data_dir,
        enabled=not getattr(args, "allow_multiple_instances", False),
    )
    if not guard.try_acquire():
        guard.activate_existing_window()
        print("Universal Clipboard is already running; activating existing window.")
        return 0

    from uclip.app.controller import ApplicationController
    from uclip.app.gui import UniversalClipboardGUI, _ensure_qt_application
    from uclip.history.store import HistoryStoreError
    from uclip.storage.settings_store import SettingsRecoveryError

    try:
        controller = ApplicationController(cfg, log_level=logging.INFO)
        if getattr(args, "inbox_only", False):
            controller.set_sync_flags(auto_apply_remote=False)
        explicit_theme = getattr(args, "theme", None)
        initial_theme = explicit_theme if explicit_theme in ("light", "dark", "system") else controller.saved_theme
        gui = UniversalClipboardGUI(
            controller,
            initial_theme=initial_theme,
            single_instance_guard=guard,
            start_hidden=getattr(args, "background", False),
        )
        gui.run()
        return 0
    except (SettingsRecoveryError, HistoryStoreError) as exc:
        from PySide6.QtWidgets import QMessageBox

        app = _ensure_qt_application()
        QMessageBox.critical(None, app.applicationName() or "Universal Clipboard", str(exc))
        return 1
    finally:
        guard.release()


async def _run_daemon_async(args: argparse.Namespace) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    cfg = _build_config_from_args(args)
    guard = SingleInstanceGuard(
        cfg.data_dir,
        enabled=not getattr(args, "allow_multiple_instances", False),
    )
    if not guard.try_acquire():
        print("Universal Clipboard daemon is already running for this profile.")
        return 0

    from uclip.app.controller import ApplicationController

    from uclip.history.store import HistoryStoreError
    from uclip.storage.settings_store import SettingsRecoveryError

    try:
        controller = ApplicationController(cfg, log_level=logging.INFO)
        port = await controller.start_async()
    except (SettingsRecoveryError, HistoryStoreError) as exc:
        guard.release()
        print(str(exc), file=sys.stderr)
        return 1

    print(f"Universal Clipboard v{__version__} daemon ready")
    print(f"  Device:    {controller.config.device_name} ({controller.identity.short_id})")
    print(f"  Listening: {controller.config.listen_host}:{port} (TLS 1.3)")
    print(f"  Backend:   {controller.clipboard.capabilities().backend_name}")
    print(f"  Secrets:   {controller.secret_store.protection_level}")
    if controller.secret_store.protection_level == "filesystem_permissions_only_unencrypted_at_rest":
        print("  Notice:    Secrets are stored unencrypted at rest with 0o600 file permissions (no OS keyring active).")
    if args.pair_pin:
        from uclip.crypto.pairing import build_text_companion_invitation
        from uclip.discovery.network_info import get_best_local_ipv4s

        ch = controller.start_pairing(custom_pin=args.pair_pin)
        host_ip = (get_best_local_ipv4s() or ["127.0.0.1"])[0]
        uri = build_text_companion_invitation(
            host=host_ip,
            port=port,
            pin=ch.pin,
            fingerprint=controller.identity.cert_fingerprint_sha256,
        )
        print(f"  Pairing PIN active: {ch.pin} (TTL {ch.seconds_remaining()}s)")
        print(f"  Pairing URI:        {uri}")
    print("Type 'help' for interactive commands, or Ctrl+C to stop.", flush=True)

    loop = asyncio.get_running_loop()
    headless = bool(getattr(args, "headless", False))
    try:
        if headless:
            import signal

            stop_event = asyncio.Event()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop_event.set)
                except NotImplementedError:
                    pass
            await stop_event.wait()
            return 0
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                await asyncio.sleep(0.5)
                continue
            parts = line.strip().split()
            if not parts:
                continue
            cmd = parts[0].lower()
            if cmd in ("quit", "exit"):
                break
            elif cmd == "help":
                print(
                    "Commands: status | pair-start [pin] | pair <host> <port> <pin> | "
                    "discovered | peers | inbox | apply <event_id_prefix> | "
                    "copy <text> | pause | resume | revoke <device_id_prefix> | quit"
                )
            elif cmd == "status":
                s = controller.snapshot()
                print(
                    f"port={s.listen_port} L={s.lamport_clock} seq={s.clipboard_seq} "
                    f"sync={s.sync_enabled} auto_apply={s.auto_apply_remote} "
                    f"sessions={len(s.active_sessions)} tx={s.stats.local_events_emitted} "
                    f"rx={s.stats.remote_events_received}"
                )
            elif cmd == "pair-start":
                from uclip.crypto.pairing import build_text_companion_invitation
                from uclip.discovery.network_info import get_best_local_ipv4s

                custom = parts[1] if len(parts) > 1 else None
                ch = controller.start_pairing(custom_pin=custom)
                host_ip = (get_best_local_ipv4s() or ["127.0.0.1"])[0]
                uri = build_text_companion_invitation(
                    host=host_ip,
                    port=port,
                    pin=ch.pin,
                    fingerprint=controller.identity.cert_fingerprint_sha256,
                )
                print(f"Pairing PIN: {ch.pin} (valid {ch.seconds_remaining()}s)")
                print(f"Pairing URI: {uri}")
            elif cmd == "pair" and len(parts) >= 4:
                try:
                    def _cli_confirm_sas(sas_code: str, peer_name: str, fp_hex: str) -> bool:
                        print(f"Confirm SAS {sas_code} for {peer_name} ({fp_hex[:16]}) [y/N]:", flush=True)
                        try:
                            ans = input().strip().lower()
                        except EOFError:
                            return False
                        return ans in ("y", "yes")

                    peer, sas = await controller.transport.pair_with_peer(
                        parts[1], int(parts[2]), parts[3], confirm_sas=_cli_confirm_sas
                    )
                    print(f"Paired with {peer.device_name} ({peer.short_id}) SAS={sas}")
                except Exception as exc:
                    print(f"Pairing error: {exc}")
            elif cmd == "discovered":
                for d in controller.discovery.discovered_peers():
                    print(f"  {d.device_name} ({d.short_id}) @ {d.host}:{d.port}")
            elif cmd == "peers":
                for p in controller.trust_store.list_peers():
                    conn = "ONLINE" if controller.transport.is_connected(p.device_id) else "OFFLINE"
                    print(
                        f"  {p.device_name} ({p.short_id}) [{conn}] "
                        f"send={p.allow_send} recv={p.allow_receive}"
                    )
            elif cmd == "inbox":
                for item in controller.sync_engine.list_inbox():
                    ev = item.event
                    print(
                        f"  {ev.event_id[:8]} [{item.outcome.value}] from {ev.origin_device_name} "
                        f"L={ev.lamport_clock} {ev.byte_length}B ({item.reason})"
                    )
            elif cmd == "apply" and len(parts) >= 2:
                prefix = parts[1]
                matched = [
                    it.event.event_id
                    for it in controller.sync_engine.list_inbox()
                    if it.event.event_id.startswith(prefix)
                ]
                if not matched:
                    print("No matching inbox item.")
                else:
                    ok = controller.apply_inbox_item(matched[0])
                    print(f"Apply {matched[0][:8]} -> {ok}")
            elif cmd == "copy" and len(parts) >= 2:
                controller.send_synthetic_text(" ".join(parts[1:]))
            elif cmd == "pause":
                controller.set_sync_flags(sync_enabled=False)
                print("Sync paused.")
            elif cmd == "resume":
                controller.set_sync_flags(sync_enabled=True)
                print("Sync resumed.")
            elif cmd == "revoke" and len(parts) >= 2:
                prefix = parts[1]
                targets = [
                    p.device_id
                    for p in controller.trust_store.list_peers()
                    if p.device_id.startswith(prefix)
                ]
                if not targets:
                    print("No matching peer.")
                else:
                    await controller.transport.revoke_peer(targets[0])
                    print(f"Revoked {targets[0][:12]}")
            else:
                print("Unknown or incomplete command. Type 'help'.")
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await controller.stop_async()
        guard.release()
    return 0


async def _run_demo_sync_async() -> int:
    """Self-contained synthetic dual-instance demo (never reads user's OS clipboard)."""
    from uclip.app.controller import ApplicationController
    from uclip.clipboard import VirtualClipboardAdapter

    print("Running synthetic dual-instance Universal Clipboard v0.1 demonstration...")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cfg_a = AppConfig(
            device_name="SimNode-A",
            data_dir=root / "a",
            listen_host="127.0.0.1",
            clipboard_backend="virtual",
            enable_mdns=False,
        )
        cfg_b = AppConfig(
            device_name="SimNode-B",
            data_dir=root / "b",
            listen_host="127.0.0.1",
            clipboard_backend="virtual",
            enable_mdns=False,
        )
        a = ApplicationController(cfg_a, clipboard_adapter=VirtualClipboardAdapter("A"))
        b = ApplicationController(cfg_b, clipboard_adapter=VirtualClipboardAdapter("B"))
        port_a = await a.start_async()
        port_b = await b.start_async()
        try:
            challenge = a.start_pairing()
            print(f"[1] SimNode-A ({a.identity.short_id}) listening on 127.0.0.1:{port_a}; PIN={challenge.pin}")
            peer, sas = await b.transport.pair_with_peer("127.0.0.1", port_a, challenge.pin)
            print(f"[2] SimNode-B ({b.identity.short_id}) paired with {peer.device_name} over TLS 1.3; SAS={sas}")
            await asyncio.sleep(0.1)

            sample_a = "Synthetic demo item A -> B: café ✓ 🎯"
            a.send_synthetic_text(sample_a)
            await asyncio.sleep(0.25)
            got_b = b.clipboard.read_text()
            print(f"[3] SimNode-B clipboard after sync A->B: ok={got_b.ok} match={got_b.text == sample_a}")

            sample_b = "Synthetic reply B -> A: Lamport verified!"
            b.send_synthetic_text(sample_b)
            await asyncio.sleep(0.25)
            got_a = a.clipboard.read_text()
            print(f"[4] SimNode-A clipboard after sync B->A: ok={got_a.ok} match={got_a.text == sample_b}")
            print(
                f"[5] LoopGuard verification: NodeA emitted={a.sync_engine.stats.local_events_emitted}, "
                f"suppressed_echoes={a.sync_engine.stats.suppressed_echoes}; "
                f"NodeB emitted={b.sync_engine.stats.local_events_emitted}, "
                f"suppressed_echoes={b.sync_engine.stats.suppressed_echoes}"
            )
            _ = port_b
        finally:
            await a.stop_async()
            await b.stop_async()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uclip",
        description=f"Universal Clipboard v{__version__} local-network prototype",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    for name in ("gui", "daemon"):
        p = sub.add_parser(name, help=f"Run Universal Clipboard {name}")
        p.add_argument("--name", default="", help="Friendly device name")
        p.add_argument("--data-dir", default="", help="Directory for encrypted device identity & peer store")
        p.add_argument("--host", default="0.0.0.0", help="Bind host (default 0.0.0.0)")
        p.add_argument(
            "--port",
            type=int,
            default=None,
            help=f"TCP listen port (default {DEFAULT_LISTEN_PORT} for gui, 0 for daemon)",
        )
        p.add_argument(
            "--backend",
            default="auto",
            choices=["auto", "windows", "virtual", "linux", "macos"],
            help="Clipboard adapter backend",
        )
        p.add_argument("--no-mdns", action="store_true", help="Disable mDNS multicast discovery")
        p.add_argument("--enable-ws-bridge", action="store_true", help="Enable authenticated WebSocket bridge for ChromeOS")
        p.add_argument(
            "--ws-host",
            dest="ws_listen_host",
            default="127.0.0.1",
            help="WebSocket bridge bind host (default 127.0.0.1 loopback; set LAN IP or 0.0.0.0 explicitly for separate Chromebook)",
        )
        p.add_argument("--ws-port", type=int, default=47832, help="WebSocket bridge listen port (default 47832)")
        p.add_argument("--inbox-only", action="store_true", help="Hold incoming items in Inbox instead of auto-applying")
        p.add_argument("--unsafe-debug-logs", action="store_true", help="Disable clipboard log redaction (debug only)")
        p.add_argument(
            "--allow-multiple-instances",
            action="store_true",
            help="Bypass single-instance lock (development and testing only)",
        )
        if name == "gui":
            p.add_argument("--theme", default=None, choices=["light", "dark", "system"], help="Initial UI theme")
            p.add_argument(
                "--background",
                action="store_true",
                help="Launch directly into the system tray without opening the main window",
            )
        if name == "daemon":
            p.add_argument("--pair-pin", default="", help="Optional initial pairing PIN to advertise")
            p.add_argument(
                "--headless",
                action="store_true",
                help="Run daemon without reading stdin (for systemd --user / XDG autostart)",
            )

    sub.add_parser("demo-sync", help="Run synthetic dual-instance TLS 1.3 loopback sync demo")
    return parser


def main(argv: list[str] | None = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    # Double-clicking the packaged Windows executable passes no subcommand -> launch GUI directly.
    if not effective_argv:
        effective_argv = ["gui"]
    parser = build_parser()
    args = parser.parse_args(effective_argv)
    if not args.command or args.command == "gui":
        return _run_gui(args)
    if args.command == "daemon":
        return asyncio.run(_run_daemon_async(args))
    if args.command == "demo-sync":
        return asyncio.run(_run_demo_sync_async())
    return 1
