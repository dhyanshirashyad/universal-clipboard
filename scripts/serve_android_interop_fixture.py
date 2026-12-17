"""Run the production Windows transport with isolated virtual-clipboard test fixtures."""

import asyncio
import json
import logging
from pathlib import Path
import sys
import tempfile

from uclip.app.controller import ApplicationController
from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.crypto.pairing import build_text_companion_invitation
from uclip.crypto.qr_encoder import encode_qr_matrix
from uclip.sync.models import ClipboardEvent

WINDOWS_SAMPLE = "Windows fixture: café e\u0301 日本語 🚀\r\nsecond line\n" * 1_600
WINDOWS_PULL_SAMPLE = "Windows pull fixture: café e\u0301 日本語 🚀\nsecond line"
ANDROID_SAMPLE = "Android fixture: café e\u0301 日本語 🪐\nsecond line"


async def serve(directory: Path) -> None:
    clipboard = VirtualClipboardAdapter("Windows test")
    app = ApplicationController(
        AppConfig(
            device_name="Windows test", data_dir=directory, listen_host="127.0.0.1", listen_port=0,
            clipboard_backend="virtual", enable_mdns=False, local_copy_guard_seconds=0,
            history_enabled=False, history_sync_enabled=False, privacy_log_enabled=False,
        ),
        clipboard_adapter=clipboard, log_level=logging.ERROR,
    )
    port = await app.start_async()
    try:
        challenge = app.start_pairing()
        invitation = build_text_companion_invitation(
            host="127.0.0.1", port=port, pin=challenge.pin,
            fingerprint=app.identity.cert_fingerprint_sha256,
        )
        print(invitation, flush=True)
        while line := await asyncio.to_thread(sys.stdin.readline):
            command = line.strip()
            if command == "stop":
                return
            if command == "copy":
                clipboard.set_local_text(WINDOWS_SAMPLE)
                print("copied", flush=True)
            elif command == "copy-pull":
                clipboard.set_local_text(WINDOWS_PULL_SAMPLE)
                print("copied", flush=True)
            elif command == "qr":
                rows = ["".join("1" if bit else "0" for bit in row) for row in encode_qr_matrix(invitation)]
                print(json.dumps(rows), flush=True)
            elif command == "oversized":
                event = ClipboardEvent.create_text(
                    origin_device_id=app.identity.device_id, origin_device_name="Windows test",
                    lamport_clock=5, origin_seq=5, text="x" * (96 * 1024 + 1), ttl_seconds=120,
                )
                print(app.transport.broadcast_event(event), flush=True)
            elif command == "verify":
                print("matched" if clipboard.read_text().text == ANDROID_SAMPLE else "different", flush=True)
            elif command == "file-peers":
                print(len(app.transport.eligible_file_peers()), flush=True)
            elif command == "connected":
                print(len(app.transport.active_sessions()), flush=True)
            elif command == "revoke":
                peer = app.trust_store.list_peers()[0]
                print("revoked" if await app.transport.revoke_peer(peer.device_id) else "failed", flush=True)
    finally:
        await app.stop_async()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="uclip-android-interop-") as directory:
        asyncio.run(serve(Path(directory)))
