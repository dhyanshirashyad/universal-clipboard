"""Synchronization data models, receipts, inbox items, and metrics."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import time
import uuid
import zlib

from uclip.clipboard.base import (
    ClipboardFormatKind,
    ClipboardRepresentation,
    compute_bundle_sha256,
)
from uclip.clipboard.image_codec import ImageCodecError, inspect_png
from uclip.clipboard.rich_text import RichTextFormatError, normalize_cf_html, validate_rtf

BUNDLE_CONTENT_TYPE = "application/x-uclip-bundle;v=3"
TEXT_CONTENT_TYPE = "text/plain;charset=utf-8"
_MAX_FORMATS_PER_BUNDLE = 8


class EventOutcome(str, Enum):
    """Explicit semantic milestones (never conflating delivery with OS paste)."""

    APPLIED_TO_OS = "applied_to_os"
    HELD_IN_INBOX = "held_in_inbox"
    ALREADY_PROCESSED = "already_processed"
    REJECTED_POLICY = "rejected_policy"
    REJECTED_EXPIRED = "rejected_expired"
    WRITE_FAILED = "write_failed"


def _describe_representations(reps: tuple[ClipboardRepresentation, ...]) -> str:
    ids = {r.format_id for r in reps}
    for rep in reps:
        if rep.format_id == ClipboardFormatKind.IMAGE_PNG.value:
            dims = f" {rep.width}x{rep.height}" if rep.width and rep.height else ""
            alpha = " RGBA" if rep.has_alpha else ""
            if ClipboardFormatKind.HTML.value in ids or ClipboardFormatKind.PLAIN_TEXT.value in ids:
                return f"Image ({dims.strip()}{alpha}) + Text"
            return f"Image ({dims.strip() or 'PNG'}{alpha})"
    tags: list[str] = []
    if ClipboardFormatKind.HTML.value in ids:
        tags.append("HTML")
    if ClipboardFormatKind.RTF.value in ids:
        tags.append("RTF")
    if ClipboardFormatKind.PLAIN_TEXT.value in ids:
        tags.append("Text")
    if len(tags) > 1 or (tags and tags[0] != "Text"):
        return f"Rich Text ({', '.join(tags)})"
    return "Plain Text"


@dataclass(frozen=True, slots=True)
class ClipboardEvent:
    """Versioned plain-text or multi-format clipboard synchronization event."""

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
    representations: tuple[ClipboardRepresentation, ...] = ()
    summary_label: str = ""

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
        rep = ClipboardRepresentation(format_id=ClipboardFormatKind.PLAIN_TEXT.value, data=raw)
        return cls(
            event_id=uuid.uuid4().hex,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            lamport_clock=lamport_clock,
            origin_seq=origin_seq,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=ttl_seconds,
            content_type=TEXT_CONTENT_TYPE,
            text=text,
            content_sha256=hashlib.sha256(raw).hexdigest(),
            byte_length=len(raw),
            representations=(rep,),
            summary_label="Plain Text",
        )

    @classmethod
    def create_bundle(
        cls,
        *,
        origin_device_id: str,
        origin_device_name: str,
        lamport_clock: int,
        origin_seq: int,
        representations: tuple[ClipboardRepresentation, ...],
        ttl_seconds: int,
    ) -> "ClipboardEvent":
        if not representations:
            raise ValueError("ClipboardEvent bundle requires at least one representation")
        if len(representations) == 1 and representations[0].format_id == ClipboardFormatKind.PLAIN_TEXT.value:
            return cls.create_text(
                origin_device_id=origin_device_id,
                origin_device_name=origin_device_name,
                lamport_clock=lamport_clock,
                origin_seq=origin_seq,
                text=representations[0].data.decode("utf-8", errors="replace"),
                ttl_seconds=ttl_seconds,
            )

        plain = ""
        for rep in representations:
            if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                plain = rep.data.decode("utf-8", errors="replace")
                break
        total_bytes = sum(len(rep.data) for rep in representations)
        bundle_hash = compute_bundle_sha256(representations)
        return cls(
            event_id=uuid.uuid4().hex,
            origin_device_id=origin_device_id,
            origin_device_name=origin_device_name,
            lamport_clock=lamport_clock,
            origin_seq=origin_seq,
            created_at_ms=int(time.time() * 1000),
            ttl_seconds=ttl_seconds,
            content_type=BUNDLE_CONTENT_TYPE,
            text=plain,
            content_sha256=bundle_hash,
            byte_length=total_bytes,
            representations=representations,
            summary_label=_describe_representations(representations),
        )

    def effective_representations(self) -> tuple[ClipboardRepresentation, ...]:
        if self.representations:
            return self.representations
        if self.text != "":
            return (
                ClipboardRepresentation(
                    format_id=ClipboardFormatKind.PLAIN_TEXT.value,
                    data=self.text.encode("utf-8"),
                ),
            )
        return ()

    def format_ids(self) -> tuple[str, ...]:
        return tuple(rep.format_id for rep in self.effective_representations())

    def display_summary(self) -> str:
        if self.summary_label:
            return self.summary_label
        reps = self.effective_representations()
        return _describe_representations(reps) if reps else "Clipboard Item"

    def to_payload_dict(self, *, enable_compression: bool = True) -> dict[str, object]:
        base: dict[str, object] = {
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
        reps = self.effective_representations()
        is_plain_only = self.content_type == TEXT_CONTENT_TYPE and len(reps) <= 1
        if is_plain_only:
            # Optionally attach lossless zlib compression only when plain text is large (>8 KiB).
            if enable_compression and len(self.text) > 8192:
                raw_t = self.text.encode("utf-8")
                comp_t = zlib.compress(raw_t, level=6)
                if len(comp_t) + 64 < len(raw_t):
                    base["text"] = ""
                    base["formats"] = [
                        {
                            "format_id": ClipboardFormatKind.PLAIN_TEXT.value,
                            "encoding": "zlib+b64",
                            "raw_bytes": len(raw_t),
                            "sha256": hashlib.sha256(raw_t).hexdigest(),
                            "data_b64": base64.b64encode(comp_t).decode("ascii"),
                        }
                    ]
            return base

        serialized_formats: list[dict[str, object]] = []
        for rep in reps:
            raw = rep.data
            rep_sha = hashlib.sha256(raw).hexdigest()
            encoding = "raw+b64"
            wire_bytes = raw
            if enable_compression and rep.format_id != ClipboardFormatKind.IMAGE_PNG.value and len(raw) > 512:
                comp = zlib.compress(raw, level=6)
                if len(comp) < len(raw):
                    encoding = "zlib+b64"
                    wire_bytes = comp
            item: dict[str, object] = {
                "format_id": rep.format_id,
                "encoding": encoding,
                "raw_bytes": len(raw),
                "sha256": rep_sha,
                "data_b64": base64.b64encode(wire_bytes).decode("ascii"),
            }
            if rep.width or rep.height or rep.has_alpha:
                item["width"] = rep.width
                item["height"] = rep.height
                item["has_alpha"] = rep.has_alpha
            serialized_formats.append(item)
        base["formats"] = serialized_formats
        return base

    @classmethod
    def from_payload_dict(
        cls,
        data: dict[str, object],
        *,
        max_payload_bytes: int = 16_777_216,
    ) -> "ClipboardEvent":
        content_type = str(data.get("content_type", ""))
        declared_sha = str(data.get("content_sha256", ""))
        declared_len = data.get("byte_length")
        if not isinstance(declared_len, int) or declared_len <= 0 or declared_len > max_payload_bytes:
            raise ValueError(f"ClipboardEvent byte_length {declared_len!r} out of allowed bounds")

        raw_formats = data.get("formats")
        if raw_formats is None:
            text = data.get("text")
            if not isinstance(text, str):
                raise ValueError("ClipboardEvent payload missing string 'text'")
            raw = text.encode("utf-8")
            if len(raw) != declared_len:
                raise ValueError("ClipboardEvent byte_length mismatch")
            computed_sha = hashlib.sha256(raw).hexdigest()
            if declared_sha != computed_sha:
                raise ValueError("ClipboardEvent content_sha256 mismatch")
            rep = ClipboardRepresentation(format_id=ClipboardFormatKind.PLAIN_TEXT.value, data=raw)
            return cls(
                event_id=str(data["event_id"]),
                origin_device_id=str(data["origin_device_id"]),
                origin_device_name=str(data.get("origin_device_name", ""))[:64],
                lamport_clock=int(data["lamport_clock"]),  # type: ignore[arg-type]
                origin_seq=int(data["origin_seq"]),  # type: ignore[arg-type]
                created_at_ms=int(data["created_at_ms"]),  # type: ignore[arg-type]
                ttl_seconds=int(data["ttl_seconds"]),  # type: ignore[arg-type]
                content_type=content_type,
                text=text,
                content_sha256=computed_sha,
                byte_length=len(raw),
                representations=(rep,),
                summary_label="Plain Text",
            )

        if not isinstance(raw_formats, list) or not raw_formats or len(raw_formats) > _MAX_FORMATS_PER_BUNDLE:
            raise ValueError("ClipboardEvent 'formats' list empty or exceeds format cap")

        allowed_ids = {f.value for f in ClipboardFormatKind}
        reps: list[ClipboardRepresentation] = []
        seen_ids: set[str] = set()
        total_decoded = 0
        plain_text = str(data.get("text", "")) if isinstance(data.get("text"), str) else ""

        for entry in raw_formats:
            if not isinstance(entry, dict):
                raise ValueError("Malformed clipboard format entry")
            fmt_id = str(entry.get("format_id", ""))
            if fmt_id not in allowed_ids or fmt_id in seen_ids:
                raise ValueError(f"Invalid or duplicate clipboard format_id {fmt_id!r}")
            seen_ids.add(fmt_id)

            enc = str(entry.get("encoding", ""))
            raw_bytes_decl = entry.get("raw_bytes")
            sha_decl = str(entry.get("sha256", ""))
            b64_str = entry.get("data_b64")
            if not isinstance(raw_bytes_decl, int) or raw_bytes_decl <= 0 or raw_bytes_decl > max_payload_bytes:
                raise ValueError(f"Representation raw_bytes {raw_bytes_decl!r} out of bounds")
            if not isinstance(b64_str, str):
                raise ValueError("Missing data_b64 in representation")
            try:
                wire = base64.b64decode(b64_str.encode("ascii"), validate=True)
            except Exception as exc:
                raise ValueError("Malformed base64 data in representation") from exc

            if enc == "raw+b64":
                decoded_bytes = wire
            elif enc == "zlib+b64":
                if len(wire) > max_payload_bytes:
                    raise ValueError("Compressed payload exceeds max_payload_bytes")
                decomp = zlib.decompressobj()
                try:
                    decoded_bytes = decomp.decompress(wire, max_length=raw_bytes_decl + 1)
                    if len(decoded_bytes) > raw_bytes_decl or decomp.unconsumed_tail:
                        raise ValueError("Decompressed representation exceeds declared raw_bytes")
                    decoded_bytes += decomp.flush()
                except zlib.error as exc:
                    raise ValueError(f"Corrupt zlib stream in {fmt_id}: {exc}") from exc
            else:
                raise ValueError(f"Unsupported representation encoding {enc!r}")

            if len(decoded_bytes) != raw_bytes_decl:
                raise ValueError(f"Length mismatch in {fmt_id}")
            if hashlib.sha256(decoded_bytes).hexdigest() != sha_decl:
                raise ValueError(f"SHA-256 mismatch in {fmt_id}")

            total_decoded += len(decoded_bytes)
            if total_decoded > max_payload_bytes:
                raise ValueError("Total decoded multi-format payload exceeds max_payload_bytes")

            # Format-specific structural validation & defense-in-depth BEFORE SyncEngine/clipboard
            w_val, h_val, alpha_val = 0, 0, False
            if fmt_id == ClipboardFormatKind.PLAIN_TEXT.value:
                plain_text = decoded_bytes.decode("utf-8", errors="replace")
            elif fmt_id == ClipboardFormatKind.HTML.value:
                try:
                    _ = normalize_cf_html(decoded_bytes, max_bytes=max_payload_bytes)
                except RichTextFormatError as exc:
                    raise ValueError(f"Invalid incoming CF_HTML: {exc}") from exc
            elif fmt_id == ClipboardFormatKind.RTF.value:
                try:
                    _ = validate_rtf(decoded_bytes, max_bytes=max_payload_bytes)
                except RichTextFormatError as exc:
                    raise ValueError(f"Invalid incoming RTF: {exc}") from exc
            elif fmt_id == ClipboardFormatKind.IMAGE_PNG.value:
                try:
                    info = inspect_png(decoded_bytes, max_bytes=max_payload_bytes)
                except ImageCodecError as exc:
                    raise ValueError(f"Invalid incoming PNG: {exc}") from exc
                w_val, h_val, alpha_val = info.width, info.height, info.has_alpha

            reps.append(
                ClipboardRepresentation(
                    format_id=fmt_id,
                    data=decoded_bytes,
                    width=w_val,
                    height=h_val,
                    has_alpha=alpha_val,
                )
            )

        if total_decoded != declared_len:
            raise ValueError("ClipboardEvent total decoded byte_length mismatch")
        reps_tuple = tuple(reps)
        computed_bundle_sha = compute_bundle_sha256(reps_tuple)
        if computed_bundle_sha != declared_sha:
            raise ValueError("ClipboardEvent content_sha256 bundle mismatch")

        return cls(
            event_id=str(data["event_id"]),
            origin_device_id=str(data["origin_device_id"]),
            origin_device_name=str(data.get("origin_device_name", ""))[:64],
            lamport_clock=int(data["lamport_clock"]),  # type: ignore[arg-type]
            origin_seq=int(data["origin_seq"]),  # type: ignore[arg-type]
            created_at_ms=int(data["created_at_ms"]),  # type: ignore[arg-type]
            ttl_seconds=int(data["ttl_seconds"]),  # type: ignore[arg-type]
            content_type=content_type,
            text=plain_text,
            content_sha256=computed_bundle_sha,
            byte_length=total_decoded,
            representations=reps_tuple,
            summary_label=_describe_representations(reps_tuple),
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
