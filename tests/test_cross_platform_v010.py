"""Conformance and Windows representation gates for the companion profile."""

from dataclasses import replace
import json
from pathlib import Path
import runpy

from uclip.crypto.e2ee import EncryptedEnvelope, SessionCipher
from uclip.network.capabilities import TEXT_PROFILE_MAX_BYTES, fits_text_profile
from uclip.sync.models import BUNDLE_CONTENT_TYPE, ClipboardEvent

ROOT = Path(__file__).resolve().parents[1]


def test_versioned_vectors_are_reproducible_and_open_in_python():
    wire = json.loads((ROOT / "protocol" / "v1-text-vectors.json").read_text(encoding="utf-8"))
    assert wire == runpy.run_path(str(ROOT / "scripts" / "generate_protocol_vectors.py"))["vectors"]()
    pair, session = wire["pair"], wire["session"]
    envelope = EncryptedEnvelope.from_dict(session["frame"]["envelope"])
    receiver = SessionCipher(
        local_device_id=pair["responder"], peer_device_id=pair["initiator"],
        session_id=session["id"], pair_root_secret=bytes.fromhex(pair["root"]),
        ephemeral_shared=bytes.fromhex(session["shared"]), session_salt=bytes.fromhex(session["salt"]),
    )
    assert receiver.decrypt_json(envelope)["features"] == ["clipboard_text_v1"]


def test_text_profile_limits_preserve_legacy_formats_and_size():
    item = ClipboardEvent.create_text(
        origin_device_id="10" * 32, origin_device_name="Test", lamport_clock=1,
        origin_seq=1, text="✓", ttl_seconds=120,
    )
    limit = 2 * 1024 * 1024
    assert fits_text_profile(item, limit)
    assert not fits_text_profile(replace(item, content_type=BUNDLE_CONTENT_TYPE), limit)
    assert not fits_text_profile(replace(item, byte_length=TEXT_PROFILE_MAX_BYTES + 1), limit)
    assert not fits_text_profile(replace(item, text="abc\0def"), limit)


def test_on_demand_pull_candidate_respects_privacy_expiry_and_non_forwarding(tmp_path):
    import logging
    import time
    from uclip.clipboard import VirtualClipboardAdapter
    from uclip.config import AppConfig
    from uclip.sync.engine import SyncEngine

    clipboard = VirtualClipboardAdapter("Windows test")
    cfg = AppConfig(
        device_name="Windows test",
        data_dir=tmp_path,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0,
        history_enabled=False,
        privacy_log_enabled=False,
    )
    engine = SyncEngine(
        device_id="10" * 32,
        device_name="Windows test",
        config=cfg,
        clipboard=clipboard,
        logger=logging.getLogger("test.pull"),
        has_eligible_peers=lambda: False,
    )
    peer_id = "20" * 32

    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)

    seq = clipboard.set_local_text("Fresh offline Windows text")
    assert engine.handle_local_change(seq) is None
    status, candidate = engine.get_pull_candidate_for_peer(peer_id)
    assert status == "available"
    assert candidate is not None
    assert candidate.text == "Fresh offline Windows text"

    # Private mode clears the pull slot and rejects retrieval.
    engine.set_private_mode(True)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("rejected_policy", None)
    engine.set_private_mode(False)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)

    # Expired candidate is cleared and reported as expired.
    seq2 = clipboard.set_local_text("Expiring text")
    engine.handle_local_change(seq2)
    status, candidate = engine.get_pull_candidate_for_peer(peer_id)
    assert status == "available" and candidate is not None
    engine._latest_pull_candidate = replace(
        candidate, created_at_ms=int(time.time() * 1000) - 125_000
    )
    assert engine.get_pull_candidate_for_peer(peer_id) == ("expired", None)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)

    # Remote apply clears the pull slot (non-forwarding).
    seq3 = clipboard.set_local_text("Local before remote")
    engine.handle_local_change(seq3)
    assert engine.get_pull_candidate_for_peer(peer_id)[0] == "available"
    remote = ClipboardEvent.create_text(
        origin_device_id=peer_id,
        origin_device_name="Phone",
        lamport_clock=10,
        origin_seq=1,
        text="From phone",
        ttl_seconds=120,
    )
    engine.handle_remote_event(remote)
    assert engine.get_pull_candidate_for_peer(peer_id) == ("empty", None)
