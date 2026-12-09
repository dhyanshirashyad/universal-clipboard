"""Synchronization data models, receipts, inbox items, and metrics."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import time
import uuid


class EventOutcome(str, Enum):
    """Explicit semantic milestones (never conflating delivery with OS paste)."""

    APPLIED_TO_OS = "applied_to_os"
    HELD_IN_INBOX = "held_in_inbox"
    ALREADY_PROCESSED = "already_processed"
    REJECTED_POLICY = "rejected_policy"
    REJECTED_EXPIRED = "rejected_expired"
    WRITE_FAILED = "write_failed"


@dataclass(frozen=True, slots=True)
class ClipboardEvent:
    """Versioned plain-text clipboard synchronization event."""

    event_id: str
    origin_device_id: str
    origin_device_name: str
    lamport_clock: int
    origin_seq: int
    created_at_ms: int
    ttl_seconds: int
    content_type: str
    text: str
    content_sha256: str
    byte_length: int

    @classmethod
    def create_text(
        cls,
        *,
        origin_device_id: str,
        origin_device_name: str,
        lamport_clock: int,
        origin_seq: int,
        text: str,
        ttl_seconds: int,
    ) -> "ClipboardEvent":
        raw = text.encode("utf-8")
        return cls(
            event_id=uuid.uuid4().hex,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            lamport_clock=lamport_clock,
            origin_seq=origin_seq,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=ttl_seconds,
            content_type="text/plain;charset=utf-8",
            text=text,
            content_sha256=hashlib.sha256(raw).hexdigest(),
            byte_length=len(raw),
        )

    def to_payload_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "origin_device_id": self.origin_device_id,
            "origin_device_name": self.origin_device_name,
            "lamport_clock": self.lamport_clock,
            "origin_seq": self.origin_seq,
            "created_at_ms": self.created_at_ms,
            "ttl_seconds": self.ttl_seconds,
            "content_type": self.content_type,
            "text": self.text,
            "content_sha256": self.content_sha256,
            "byte_length": self.byte_length,
        }

    @classmethod
    def from_payload_dict(cls, data: dict[str, object]) -> "ClipboardEvent":
        text = data.get("text")
        if not isinstance(text, str):
            raise ValueError("ClipboardEvent payload missing string 'text'")
        raw = text.encode("utf-8")
        computed_sha = hashlib.sha256(raw).hexdigest()
        declared_sha = data.get("content_sha256")
        if declared_sha != computed_sha:
            raise ValueError("ClipboardEvent content_sha256 mismatch")
        declared_len = data.get("byte_length")
        if declared_len != len(raw):
            raise ValueError("ClipboardEvent byte_length mismatch")
        return cls(
            event_id=str(data["event_id"]),
            origin_device_id=str(data["origin_device_id"]),
            origin_device_name=str(data.get("origin_device_name", ""))[:64],
            lamport_clock=int(data["lamport_clock"]),  # type: ignore[arg-type]
            origin_seq=int(data["origin_seq"]),  # type: ignore[arg-type]
            created_at_ms=int(data["created_at_ms"]),  # type: ignore[arg-type]
            ttl_seconds=int(data["ttl_seconds"]),  # type: ignore[arg-type]
            content_type=str(data["content_type"]),
            text=text,
            content_sha256=computed_sha,
            byte_length=len(raw),
        )


@dataclass(frozen=True, slots=True)
class SyncReceipt:
    """Explicit peer acknowledgment distinguishing acceptance, OS write, and holding."""

    event_id: str
    responder_device_id: str
    outcome: EventOutcome
    applied_to_os: bool
    responder_lamport_clock: int
    reason: str = ""

    def to_payload_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "responder_device_id": self.responder_device_id,
            "outcome": self.outcome.value,
            "applied_to_os": self.applied_to_os,
            "responder_lamport_clock": self.responder_lamport_clock,
            "reason": self.reason,
        }

    @classmethod
    def from_payload_dict(cls, data: dict[str, object]) -> "SyncReceipt":
        return cls(
            event_id=str(data["event_id"]),
            responder_device_id=str(data["responder_device_id"]),
            outcome=EventOutcome(str(data["outcome"])),
            applied_to_os=bool(data["applied_to_os"]),
            responder_lamport_clock=int(data["responder_lamport_clock"]),  # type: ignore[arg-type]
            reason=str(data.get("reason", ""))[:200],
        )


@dataclass(slots=True)
class InboxItem:
    """Received item tracked locally (applied automatically or held for manual apply)."""

    event: ClipboardEvent
    outcome: EventOutcome
    reason: str
    received_monotonic: float = field(default_factory=time.monotonic)
    applied_manually: bool = False
