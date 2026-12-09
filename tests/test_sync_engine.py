"""Tests for SyncEngine, LoopGuard, SharingPolicy, conflict guard, and log redaction."""

from __future__ import annotations

import hashlib
import logging
import time

from uclip.clipboard import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.logging_setup import configure_logging
from uclip.sync import ClipboardEvent, EventOutcome, SyncEngine


def _make_engine(tmp_path, name: str, **cfg_kwargs):
    cfg = AppConfig(
        device_name=name,
        data_dir=tmp_path / name,
        clipboard_backend="virtual",
        enable_mdns=False,
        **cfg_kwargs,
    )
    logger, trace = configure_logging(f"test.{name}.{time.time_ns()}", logging.DEBUG)
    cb = VirtualClipboardAdapter(name)
    eng = SyncEngine(
        device_id=("1" if name == "A" else "2") * 64,
        device_name=name,
        config=cfg,
        clipboard=cb,
        logger=logger,
    )
    return eng, cb, trace, cfg


def test_loop_prevention_and_rapid_distinct_local_copy(tmp_path):
    eng, cb, _, _ = _make_engine(tmp_path, "A")
    emitted: list[ClipboardEvent] = []
    eng.set_callbacks(on_outgoing_event=emitted.append)
    cb.start(eng.handle_local_change)

    remote_evt = ClipboardEvent.create_text(
        origin_device_id="2" * 64,
        origin_device_name="B",
        lamport_clock=5,
        origin_seq=1,
        text="remote-value",
        ttl_seconds=120,
    )
    receipt = eng.handle_remote_event(remote_evt)
    assert receipt.outcome == EventOutcome.APPLIED_TO_OS
    assert receipt.applied_to_os is True
    assert cb.read_text().text == "remote-value"
    assert len(emitted) == 0
    assert eng.stats.suppressed_echoes == 1

    # Simulate Windows 11 sequence bump (+2 within 1s) with same hash: still suppressed!
    same_hash = hashlib.sha256(b"remote-value").hexdigest()
    assert eng.loop_guard.is_own_write_echo(cb.get_sequence_number() + 2, same_hash)

    # Rapid genuine local copy of DIFFERENT text 1ms later must NOT be suppressed!
    cb.set_local_text("brand-new-local-copy")
    assert len(emitted) == 1
    assert emitted[0].text == "brand-new-local-copy"


def test_idempotent_retry_deduplication_and_duplicate_debounce(tmp_path):
    eng, cb, _, _ = _make_engine(tmp_path, "A", duplicate_debounce_seconds=2.0)
    emitted: list[ClipboardEvent] = []
    eng.set_callbacks(on_outgoing_event=emitted.append)
    cb.start(eng.handle_local_change)

    cb.set_local_text("dup-text")
    cb.set_local_text("dup-text")
    assert len(emitted) == 1
    assert eng.stats.suppressed_duplicates == 1

    # Remote retry with identical event_id must return ALREADY_PROCESSED without re-writing OS.
    evt = ClipboardEvent.create_text(
        origin_device_id="2" * 64,
        origin_device_name="B",
        lamport_clock=10,
        origin_seq=2,
        text="retry-payload",
        ttl_seconds=120,
    )
    r1 = eng.handle_remote_event(evt)
    seq_after_r1 = cb.get_sequence_number()
    r2 = eng.handle_remote_event(evt)
    assert r1.outcome == EventOutcome.APPLIED_TO_OS
    assert r2.outcome == EventOutcome.ALREADY_PROCESSED
    assert r2.applied_to_os is True
    assert cb.get_sequence_number() == seq_after_r1


def test_fresh_local_copy_conflict_protection_and_manual_inbox_apply(tmp_path):
    eng, cb, _, _ = _make_engine(tmp_path, "A", local_copy_guard_seconds=5.0)
    emitted: list[ClipboardEvent] = []
    eng.set_callbacks(on_outgoing_event=emitted.append)
    cb.start(eng.handle_local_change)

    # User copies local text on A (Lamport L=1 -> L=2 if prior).
    cb.set_local_text("fresh-local-2fa-998877")
    assert len(emitted) == 1
    assert eng.lamport_clock == 1

    # Concurrent remote event from B with L=1 arrives while local copy is fresh.
    concurrent_remote = ClipboardEvent.create_text(
        origin_device_id="2" * 64,
        origin_device_name="B",
        lamport_clock=1,
        origin_seq=1,
        text="concurrent-remote-link",
        ttl_seconds=120,
    )
    receipt = eng.handle_remote_event(concurrent_remote)
    assert receipt.outcome == EventOutcome.HELD_IN_INBOX
    assert receipt.applied_to_os is False
    assert cb.read_text().text == "fresh-local-2fa-998877"

    # User manually applies the held inbox item -> OS updates without re-broadcasting!
    assert eng.apply_inbox_item(concurrent_remote.event_id)
    assert cb.read_text().text == "concurrent-remote-link"
    assert len(emitted) == 1


def test_policy_ttl_size_sensitive_filters_and_log_redaction(tmp_path):
    eng, cb, trace, _ = _make_engine(tmp_path, "A", max_text_bytes=64, clock_skew_allowance_seconds=5)
    emitted: list[ClipboardEvent] = []
    eng.set_callbacks(on_outgoing_event=emitted.append)
    cb.start(eng.handle_local_change)

    # Synthetic secret patterns should be blocked by default heuristic filter.
    cb.set_local_text("-----BEGIN RSA PRIVATE KEY-----\nABC")
    cb.set_local_text("ghp_1234567890abcdefghij1234567890")
    cb.set_local_text("x" * 100)  # oversized
    assert len(emitted) == 0
    assert eng.stats.suppressed_policy == 3

    # OS-marked sensitive clip and non-text clip must be ignored.
    cb.set_local_text("os-marked-secret", sensitive_excluded=True)
    cb.set_non_text_item()
    assert eng.stats.suppressed_sensitive_os == 1

    # Synthetic ordinary Unicode + multiline text passes and is NEVER leaked in logs!
    secret_sentinel = "SYNTHETIC_MULTILINE_SENTINEL\nLine2_café_✓"
    cb.set_local_text(secret_sentinel)
    assert len(emitted) == 1
    assert emitted[0].text == secret_sentinel

    for entry in trace.snapshot():
        assert "SYNTHETIC_MULTILINE_SENTINEL" not in entry.message
        assert "os-marked-secret" not in entry.message

    # Expired remote event must be rejected.
    expired_evt = ClipboardEvent(
        event_id="expired-1",
        origin_device_id="2" * 64,
        origin_device_name="B",
        lamport_clock=99,
        origin_seq=1,
        created_at_ms=int((time.time() - 600) * 1000),
        ttl_seconds=60,
        content_type="text/plain;charset=utf-8",
        text="stale-item",
        content_sha256=hashlib.sha256(b"stale-item").hexdigest(),
        byte_length=10,
    )
    r_exp = eng.handle_remote_event(expired_evt)
    assert r_exp.outcome == EventOutcome.REJECTED_EXPIRED
    assert r_exp.applied_to_os is False


def test_clipboard_busy_fault_injection(tmp_path):
    eng, cb, _, _ = _make_engine(tmp_path, "A")
    cb.inject_busy_once(1)
    evt = ClipboardEvent.create_text(
        origin_device_id="2" * 64,
        origin_device_name="B",
        lamport_clock=1,
        origin_seq=1,
        text="busy-write-test",
        ttl_seconds=120,
    )
    receipt = eng.handle_remote_event(evt)
    assert receipt.outcome == EventOutcome.WRITE_FAILED
    assert receipt.applied_to_os is False
