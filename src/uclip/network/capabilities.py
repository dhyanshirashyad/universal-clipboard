"""Authenticated clipboard profiles advertised inside the v1 sync_ready proof."""

from uclip.sync.models import TEXT_CONTENT_TYPE, ClipboardEvent

TEXT_PROFILE = "clipboard_text_v1"
TEXT_ONLY = "clipboard_text_only_v1"
PULL_PROFILE = "clipboard_pull_v1"
TEXT_PROFILE_MAX_BYTES = 96 * 1024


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
