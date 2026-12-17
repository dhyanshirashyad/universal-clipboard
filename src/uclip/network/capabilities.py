"""Authenticated clipboard profiles advertised inside the v1 sync_ready proof."""

from __future__ import annotations

import hashlib
import html as _html
import re

from uclip.clipboard.base import ClipboardFormatKind, ClipboardRepresentation
from uclip.clipboard.rich_text import extract_html_payload, sanitize_html_fragment
from uclip.sync.models import TEXT_CONTENT_TYPE, ClipboardEvent

TEXT_PROFILE = "clipboard_text_v1"
TEXT_ONLY = "clipboard_text_only_v1"
PULL_PROFILE = "clipboard_pull_v1"
HTML_PROFILE = "clipboard_html_v1"
IMAGE_PROFILE = "clipboard_image_v1"
FILES_PROFILE = "clipboard_files_v1"
TEXT_PROFILE_MAX_BYTES = 96 * 1024

_RE_HTML_TAGS = re.compile(r"<[^>]+>")


def html_to_plain_text(html_payload: bytes | str) -> str:
    """Convert sanitized HTML clipboard content into clean plain text."""
    raw_bytes = html_payload if isinstance(html_payload, bytes) else html_payload.encode("utf-8", errors="replace")
    try:
        cleaned = sanitize_html_fragment(extract_html_payload(raw_bytes))
    except Exception:
        cleaned = sanitize_html_fragment(raw_bytes.decode("utf-8", errors="replace"))
    stripped = _RE_HTML_TAGS.sub("", cleaned)
    return _html.unescape(stripped).strip()


def fits_text_profile(event: ClipboardEvent, frame_limit: int) -> bool:
    # A UTF-8 byte can expand into six JSON bytes, then eight after base64.
    # Reserve space for framing metadata, the device name, and the AEAD tag.
    limit = min(TEXT_PROFILE_MAX_BYTES, (frame_limit - 4096) // 8)
    return (
        event.content_type == TEXT_CONTENT_TYPE
        and 0 < event.byte_length <= limit
        and event.format_ids() == ("text/plain",)
        and "\0" not in event.text
    )


def convert_event_for_peer(
    event: ClipboardEvent,
    peer_features: frozenset[str] | set[str],
    *,
    frame_limit: int,
) -> ClipboardEvent | None:
    """Adapt a multi-format event to a peer's advertised capabilities without misrepresenting binary types."""
    if TEXT_ONLY not in peer_features:
        return event

    if fits_text_profile(event, frame_limit):
        return event

    # Extract plain text from multi-format rich text (text/plain + text/html) or HTML-only
    plain: str | None = None
    for rep in event.representations:
        if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
            plain = rep.data.decode("utf-8", errors="replace")
            break
    if plain is None:
        for rep in event.representations:
            if rep.format_id == ClipboardFormatKind.HTML.value:
                extracted = html_to_plain_text(rep.data)
                if extracted:
                    plain = extracted
                break
    if not plain or "\0" in plain:
        return None
    raw = plain.encode("utf-8")
    limit = min(TEXT_PROFILE_MAX_BYTES, (frame_limit - 4096) // 8)
    if len(raw) == 0 or len(raw) > limit:
        return None
    rep = ClipboardRepresentation(format_id=ClipboardFormatKind.PLAIN_TEXT.value, data=raw)
    return ClipboardEvent(
        event_id=event.event_id,
        origin_device_id=event.origin_device_id,
        origin_device_name=event.origin_device_name,
        lamport_clock=event.lamport_clock,
        origin_seq=event.origin_seq,
        created_at_ms=event.created_at_ms,
        ttl_seconds=event.ttl_seconds,
        content_type=TEXT_CONTENT_TYPE,
        text=plain,
        content_sha256=hashlib.sha256(raw).hexdigest(),
        byte_length=len(raw),
        representations=(rep,),
        summary_label="Plain Text",
    )
