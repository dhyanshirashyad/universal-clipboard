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
