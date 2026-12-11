"""Generate reproducible public interoperability fixtures; never use these keys in an app."""

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

from uclip.crypto.e2ee import SessionCipher
from uclip.crypto.pairing import compute_pairing_transcript


def vectors() -> dict:
    initiator = "10" * 32
    responder = "20" * 32
    initiator_nonce = bytes(range(16))
    responder_nonce = bytes(range(16, 32))
    initiator_ephemeral = bytes(range(32, 64))
    responder_ephemeral = bytes(range(64, 96))
    pair_shared = bytes(range(96, 128))
    session_shared = bytes(range(160, 192))
    pair = compute_pairing_transcript(
        pin="001234", device_a_id=initiator, device_b_id=responder,
        cert_fp_a="ab" * 32, cert_fp_b="cd" * 32, x25519_pub_a=initiator_ephemeral,
        x25519_pub_b=responder_ephemeral, nonce_a=initiator_nonce, nonce_b=responder_nonce,
        x25519_shared=pair_shared,
    )
    salt = SessionCipher.compute_session_salt(initiator_nonce, responder_nonce)
    sid = hashlib.sha256(salt + b":uclip-sid").hexdigest()[:24]
    with patch("uclip.crypto.e2ee.os.urandom", return_value=b"\x01\x02\x03\x04"):
        sender = SessionCipher(
            local_device_id=initiator, peer_device_id=responder, session_id=sid,
            pair_root_secret=pair.pair_root_secret, ephemeral_shared=session_shared, session_salt=salt,
        )
    envelope = sender.encrypt_json(
        msg_type="sync_ready", event_id=sid, origin_device_id=initiator, lamport_clock=7,
        origin_seq=0, created_at_ms=1_800_000_000_000, ttl_seconds=60,
        payload={"ready": True, "device_id": initiator, "lamport_clock": 7, "features": ["clipboard_text_v1"]},
    )
    return {
        "pair": {
            "pin": "001234", "initiator": initiator, "responder": responder,
            "initiator_fp": "ab" * 32, "responder_fp": "cd" * 32,
            "initiator_nonce": initiator_nonce.hex(), "responder_nonce": responder_nonce.hex(),
            "initiator_x25519": initiator_ephemeral.hex(), "responder_x25519": responder_ephemeral.hex(),
            "shared": pair_shared.hex(), "hash": pair.transcript_hash.hex(),
            "root": pair.pair_root_secret.hex(), "sas": pair.sas_code,
            "initiator_proof": pair.initiator_proof().hex(), "responder_proof": pair.responder_proof().hex(),
        },
        "session": {
            "id": sid, "salt": salt.hex(), "shared": session_shared.hex(),
            "aad": envelope.aad_bytes().decode("ascii"),
            "frame": {"type": "sync_ready", "envelope": envelope.to_dict()},
        },
    }


if __name__ == "__main__":
    output = Path(__file__).resolve().parents[1] / "protocol" / "v1-text-vectors.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(vectors(), indent=2) + "\n", encoding="utf-8")
