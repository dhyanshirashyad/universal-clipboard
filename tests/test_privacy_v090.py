"""V0.9 privacy and trust regression tests over isolated Windows state and loopback."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path
import threading
import time

import pytest

from uclip.app.controller import ApplicationController
from uclip.clipboard import ClipboardFormatKind, ClipboardRepresentation, VirtualClipboardAdapter
from uclip.clipboard.rich_text import build_cf_html
from uclip.config import AppConfig
from uclip.crypto import LocalAuthManager, PairingError, encode_qr_matrix, parse_pairing_uri
from uclip.history import HistorySearchQuery, HistorySyncState
from uclip.history.crypto_vault import HistoryCryptoError
from uclip.storage import create_secret_store
from uclip.sync import SharingPolicy


def make_controller(path: Path, **overrides) -> tuple[ApplicationController, VirtualClipboardAdapter]:
    clipboard = VirtualClipboardAdapter(path.name)
    config = AppConfig(
        device_name=path.name,
        data_dir=path,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        **overrides,
    )
    return ApplicationController(config, clipboard_adapter=clipboard), clipboard


async def wait_for(check, timeout: float = 4) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        await asyncio.sleep(0.02)
    assert check(), "Condition was not satisfied"


async def pair(a: ApplicationController, b: ApplicationController) -> None:
    challenge = a.start_pairing()
    await b.transport.pair_with_peer("127.0.0.1", a.transport.bound_port, challenge.pin, confirm_sas=lambda *_: True)
    await wait_for(lambda: bool(a.transport.active_sessions() and b.transport.active_sessions()))


def test_passcode_and_windows_verification_respect_lock_generation(tmp_path: Path) -> None:
    verifier_started = threading.Event()
    verifier_done = threading.Event()

    def verifier(hwnd: int, _message: str) -> tuple[bool, str]:
        assert hwnd == 42
        verifier_started.set()
        assert verifier_done.wait(timeout=5)
        return True, "windows_hello_verified"

    auth = LocalAuthManager(create_secret_store(tmp_path / "secrets"), windows_hello_verifier=verifier)
    auth.set_passcode("my-local-test-passcode")
    auth.lock()
    assert auth.verify_passcode("my-local-test-passcode")
    assert not auth.verify_passcode("a-different-passcode")
    assert not auth.unlock(method="passcode")[0]
    result = []
    worker = threading.Thread(target=lambda: result.append(auth.unlock(parent_hwnd=42)))
    worker.start()
    try:
        assert verifier_started.wait(timeout=5)
        auth.lock()
    finally:
        verifier_done.set()
        worker.join(timeout=5)
    assert result == [(False, "privacy_lock_changed")]
    assert not auth.is_unlocked
    assert auth.unlock(passcode="my-local-test-passcode") == (True, "passcode_verified")


@pytest.mark.asyncio
async def test_qr_pairing_pins_certificate_and_rotation_accepts_fresh_pairing(tmp_path: Path) -> None:
    a, _ = make_controller(tmp_path / "alpha")
    b, _ = make_controller(tmp_path / "beta")
    try:
        await a.start_async()
        await b.start_async()
        a.start_pairing()
        uri = a.get_active_pairing_uri()
        assert uri is not None
        info = parse_pairing_uri(uri)
        matrix = encode_qr_matrix(uri)
        assert len(matrix) >= 21 and len(matrix) % 4 == 1
        format_value = 0x5412
        assert [matrix[i][8] for i in range(6)] == [bool(format_value & (1 << i)) for i in range(6)]
        with pytest.raises(PairingError):
            parse_pairing_uri(uri + "&id=" + info["short_id"])
        with pytest.raises(PairingError):
            parse_pairing_uri(uri.replace("&fp=", "&x="))
        with pytest.raises(PairingError, match="fingerprint"):
            await b.transport.pair_with_peer(
                "127.0.0.1", a.transport.bound_port, info["pin"], expected_fingerprint="0" * 16,
            )
        assert a.trust_store.list_peers() == b.trust_store.list_peers() == []
        assert a.pairing_manager.active_challenge() is not None
        await b.transport.pair_with_peer(
            "127.0.0.1", a.transport.bound_port, info["pin"],
            expected_fingerprint=info["cert_fp_prefix"], expected_device_prefix=info["short_id"],
        )
        await wait_for(lambda: bool(a.transport.active_sessions()))
        old_id = a.identity.device_id
        new_identity = await a.rotate_device_identity()
        assert new_identity.device_id != old_id
        assert not a.trust_store.list_peers()
        await pair(a, b)
        assert b.trust_store.get(new_identity.device_id) is not None
    finally:
        await b.stop_async()
        await a.stop_async()
    restored, _ = make_controller(tmp_path / "alpha")
    assert restored.identity.device_id == new_identity.device_id


@pytest.mark.asyncio
async def test_private_copy_and_app_exclusion_never_replicate_history(tmp_path: Path) -> None:
    a, source = make_controller(
        tmp_path / "alpha", history_sync_enabled=True, sync_excluded_apps=("localwork.exe",),
    )
    b, dest = make_controller(tmp_path / "beta", history_sync_enabled=True)
    try:
        await a.start_async()
        await b.start_async()
        await pair(a, b)
        source.set_source_app("notepad.exe")
        a.arm_private_next_copy()
        private_value = "local clipboard marker 16943"
        source.set_local_text(private_value)
        await wait_for(lambda: not a.sync_engine.is_next_copy_private())
        assert not a.search_history(HistorySearchQuery(text=private_value))
        assert dest.read_text().text != private_value

        a.set_sync_flags(private_copy_record_history=True)
        a.set_private_mode(True, duration_minutes=0)
        kept_value = "locally recorded marker 73443"
        source.set_local_text(kept_value)
        await wait_for(lambda: bool(a.search_history(HistorySearchQuery(text=kept_value))))
        entry = a.search_history(HistorySearchQuery(text=kept_value))[0]
        assert entry.sync_state is HistorySyncState.PRIVATE
        a.set_private_mode(False)
        a.update_history_metadata(entry.item_id, custom_title="private title 9991")

        source.set_source_app("localwork.exe")
        app_value = "excluded source marker 7103"
        source.set_local_text(app_value)
        await wait_for(lambda: bool(a.search_history(HistorySearchQuery(text=app_value))))
        assert a.search_history(HistorySearchQuery(text=app_value))[0].sync_state is HistorySyncState.PRIVATE

        source.set_source_app("notepad.exe")
        public_value = "ordinary clipboard marker 3701"
        source.set_local_text(public_value)
        await wait_for(lambda: dest.read_text().text == public_value)
        await wait_for(lambda: bool(b.search_history(HistorySearchQuery(text=public_value))))
        for value in (private_value, kept_value, app_value, "private title 9991"):
            assert not b.search_history(HistorySearchQuery(text=value))
            assert value not in a.export_privacy_events_json()
        assert private_value.encode() not in a.privacy_log.log_path.read_bytes()
    finally:
        await b.stop_async()
        await a.stop_async()


@pytest.mark.asyncio
async def test_peer_content_permissions_and_trust_expiry_enforced(tmp_path: Path) -> None:
    a, source = make_controller(tmp_path / "alpha")
    b, dest = make_controller(tmp_path / "beta")
    try:
        await a.start_async()
        await b.start_async()
        await pair(a, b)
        peer_id = b.identity.device_id
        assert a.set_peer_permissions(peer_id, allow_text=False)
        source.set_local_bundle((
            ClipboardRepresentation(ClipboardFormatKind.HTML.value, build_cf_html("<b>rich gated</b>")),
            ClipboardRepresentation(ClipboardFormatKind.PLAIN_TEXT.value, b"plain gated"),
        ))
        await asyncio.sleep(0.20)
        assert dest.read_text().text != "plain gated"

        assert a.set_peer_permissions(peer_id, allow_text=True, allow_files=False, allow_folders=True)
        await asyncio.sleep(0.10)
        assert not a.transport.send_file_control(peer_id, "ft_offer", "file", {"manifest": {"dir_count": 0}})
        source.set_local_text("allowed ordinary text 0821")
        await wait_for(lambda: dest.read_text().text == "allowed ordinary text 0821")

        assert a.set_peer_permissions(peer_id, trust_expires_at_ms=int(time.time() * 1000) - 10)
        await wait_for(lambda: a.trust_store.get(peer_id) is None and not a.transport.active_sessions())
        source.set_local_text("text after expiry 3392")
        await asyncio.sleep(0.20)
        assert dest.read_text().text != "text after expiry 3392"
        assert sum(e.category == "trust_expiry" for e in a.list_privacy_events()) == 1
    finally:
        await b.stop_async()
        await a.stop_async()


def test_encrypted_backup_wrong_password_tamper_and_idempotent_restore(tmp_path: Path) -> None:
    a, _ = make_controller(tmp_path / "alpha", lock_enabled=True, lock_method="passcode")
    # Configure the passcode through the same controller path used after first-run setup.
    a.local_auth.force_unlock_state(True)
    a.configure_passcode("privacy-example-1049")
    original = a.create_history_snippet("Portable snippet", "Sample content for backup test 5592")
    backup = tmp_path / "portable.uclipbak"
    a.lock_privacy()
    with pytest.raises(PermissionError):
        a.export_encrypted_history_backup(backup, "sample-archive-passphrase")
    assert not a.search_history()
    assert a.unlock_privacy(passcode="privacy-example-1049")[0]
    assert a.export_encrypted_history_backup(backup, "sample-archive-passphrase")["items"] == 1
    assert b"Portable snippet" not in backup.read_bytes()
    b, _ = make_controller(tmp_path / "beta")
    with pytest.raises(HistoryCryptoError):
        b.restore_encrypted_history_backup(backup, "different-archive-passphrase")
    corrupt = tmp_path / "corrupt.uclipbak"
    raw = backup.read_bytes()
    corrupt.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(HistoryCryptoError):
        b.restore_encrypted_history_backup(corrupt, "sample-archive-passphrase")
    assert not b.search_history()
    assert b.restore_encrypted_history_backup(backup, "sample-archive-passphrase")["restored"] == 1
    assert b.restore_encrypted_history_backup(backup, "sample-archive-passphrase")["skipped_existing"] == 1
    assert b.extract_history_plain_text(original.item_id) == "Sample content for backup test 5592"


def test_policy_only_uses_known_owner_for_an_allowlist(tmp_path: Path) -> None:
    config = AppConfig(data_dir=tmp_path, sync_app_allowlist=("writer.exe",))
    policy = SharingPolicy(config)
    assert not policy.evaluate_source("").allowed
    assert policy.evaluate_source("writer.exe").allowed
    strict_file = SharingPolicy(replace(config, file_excluded_apps=("writer.exe",)))
    assert not strict_file.evaluate_source("writer.exe", files=True).allowed
    for sample in ("4111 1111 1111 1111", "password: ExampleMarker933"):
        assert SharingPolicy.sensitive_reason(sample)
    assert not SharingPolicy.sensitive_reason("Discussion notes on Tuesday")


@pytest.mark.asyncio
async def test_sensitive_approval_is_redacted_and_cleared_on_lock(tmp_path: Path) -> None:
    a, source = make_controller(
        tmp_path / "alpha", sensitive_content_action="require_approval",
        redact_clipboard_in_logs=False,
    )
    b, dest = make_controller(tmp_path / "beta")
    try:
        await a.start_async()
        await b.start_async()
        await pair(a, b)
        a.configure_passcode("test-only-lock-781313")
        a.set_sync_flags(lock_enabled=True, lock_method="passcode", lock_suspends_sync=True)
        secret = "password: TestOnlyPassword73413"
        source.set_local_text(secret)
        await wait_for(lambda: bool(a.sync_engine.list_pending_sensitive()))
        pending = a.sync_engine.list_pending_sensitive()[0]
        assert secret not in pending.summary
        assert secret not in a.export_privacy_events_json()
        assert not a.search_history(HistorySearchQuery(text=secret))
        assert dest.read_text().text != secret
        a.lock_privacy()
        assert not a.approve_pending_sensitive(pending.approval_id)
        assert a.unlock_privacy(passcode="test-only-lock-781313")[0]
        assert not a.sync_engine.list_pending_sensitive()
        assert dest.read_text().text != secret
        second = "password: TestOnlySecret46734"
        source.set_local_text(second)
        await wait_for(lambda: bool(a.sync_engine.list_pending_sensitive()))
        assert a.approve_pending_sensitive(a.sync_engine.list_pending_sensitive()[0].approval_id)
        await wait_for(lambda: dest.read_text().text == second)
        assert not a.search_history(HistorySearchQuery(text=second))
    finally:
        await b.stop_async()
        await a.stop_async()


@pytest.mark.asyncio
async def test_pairing_copy_does_not_replicate_or_enter_history(tmp_path: Path) -> None:
    a, source = make_controller(tmp_path / "alpha", history_sync_enabled=True)
    b, dest = make_controller(tmp_path / "beta", history_sync_enabled=True)
    try:
        await a.start_async()
        await b.start_async()
        await pair(a, b)
        a.start_pairing()
        uri = a.get_active_pairing_uri()
        assert uri and a.copy_pairing_text(uri)
        assert source.read_text().text == uri
        await asyncio.sleep(0.2)
        assert dest.read_text().text != uri
        assert not a.search_history()
        assert not b.search_history()
    finally:
        await b.stop_async()
        await a.stop_async()
