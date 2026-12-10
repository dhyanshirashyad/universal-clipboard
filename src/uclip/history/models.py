"""Data models for Universal Clipboard persistent history, search queries, collections, and stats."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class HistoryContentType(str, Enum):
    PLAIN_TEXT = "plain_text"
    RICH_TEXT = "rich_text"
    HTML = "html"
    LINK = "link"
    IMAGE = "image"
    FILE = "file"
    FILES = "files"
    FOLDER = "folder"


class HistoryAvailability(str, Enum):
    AVAILABLE = "available"
    METADATA_ONLY = "metadata_only"
    EXPIRED = "expired"
    UNAVAILABLE_FILES = "unavailable_files"


class HistorySyncState(str, Enum):
    LOCAL_ONLY = "local_only"
    PRIVATE = "private"
    SYNCED = "synced"
    REMOTE = "remote"
    PENDING_SYNC = "pending_sync"


@dataclass(frozen=True, slots=True)
class HistoryBlobRef:
    """Reference to one content-addressed encrypted representation payload."""

    format_id: str
    blob_sha256: str
    byte_length: int
    encrypted_bytes: int = 0


@dataclass(slots=True)
class HistoryEntry:
    """Decrypted application-level representation of one clipboard history record."""

    item_id: str
    content_sha256: str
    content_type: HistoryContentType
    availability: HistoryAvailability
    sync_state: HistorySyncState
    created_at_ms: int
    updated_at_ms: int
    byte_length: int
    origin_device_id: str
    origin_device_name: str
    source_app: str = ""
    custom_title: str = ""
    preview_text: str = ""
    domain: str = ""
    format_ids: tuple[str, ...] = ()
    blob_refs: tuple[HistoryBlobRef, ...] = ()
    thumbnail_sha256: str = ""
    image_width: int = 0
    image_height: int = 0
    file_paths: tuple[str, ...] = ()
    file_names: tuple[str, ...] = ()
    is_pinned: bool = False
    is_favorite: bool = False
    is_snippet: bool = False
    tags: tuple[str, ...] = ()
    collection_id: str = ""
    use_count: int = 0
    transfer_state: str = ""
    expires_at_ms: int | None = None
    meta_clock: int = 0
    deleted: bool = False

    def display_title(self) -> str:
        if self.custom_title:
            return self.custom_title
        if self.content_type in (HistoryContentType.FILE, HistoryContentType.FILES, HistoryContentType.FOLDER):
            if self.file_names:
                lead = self.file_names[0]
                return lead if len(self.file_names) == 1 else f"{lead} (+{len(self.file_names) - 1} more)"
            return "File Selection"
        if self.content_type == HistoryContentType.IMAGE:
            if self.image_width > 0 and self.image_height > 0:
                return f"Image ({self.image_width}×{self.image_height})"
            return "Clipboard Image"
        text = " ".join((self.preview_text or "").split())
        if len(text) > 72:
            return text[:69] + "…"
        return text or "Clipboard Item"

    def to_sync_dict(self) -> dict[str, object]:
        """Serialize metadata safely for explicit opt-in multi-device history metadata sync."""
        return {
            "item_id": self.item_id,
            "content_sha256": self.content_sha256,
            "content_type": self.content_type.value,
            "availability": self.availability.value,
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
            "byte_length": self.byte_length,
            "origin_device_id": self.origin_device_id,
            "origin_device_name": self.origin_device_name,
            "source_app": self.source_app,
            "custom_title": self.custom_title,
            "preview_text": self.preview_text,
            "domain": self.domain,
            "format_ids": list(self.format_ids),
            "image_width": self.image_width,
            "image_height": self.image_height,
            "file_names": list(self.file_names),
            "is_pinned": self.is_pinned,
            "is_favorite": self.is_favorite,
            "is_snippet": self.is_snippet,
            "tags": list(self.tags),
            "collection_id": self.collection_id,
            "meta_clock": self.meta_clock,
            "deleted": self.deleted,
        }


@dataclass(frozen=True, slots=True)
class HistoryCollection:
    """User-defined named collection / folder for organizing clips & reusable snippets."""

    collection_id: str
    name: str
    color_token: str = "accent"
    created_at_ms: int = 0
    updated_at_ms: int = 0
    item_count: int = 0
    deleted: bool = False


@dataclass(frozen=True, slots=True)
class HistorySearchQuery:
    """Composable search & faceted filter specification."""

    text: str = ""
    content_type: str = ""  # "", "plain_text", "rich_text", "html", "link", "image", "files", "folder"
    origin_device_id: str = ""
    source_app: str = ""
    tag: str = ""
    collection_id: str = ""
    pinned_only: bool = False
    favorites_only: bool = False
    snippets_only: bool = False
    sync_state: str = ""  # "", "local_only", "synced", "remote"
    created_after_ms: int | None = None
    created_before_ms: int | None = None
    sort_by: str = "recent"  # recent | oldest | size | most_used | title
    limit: int = 200
    offset: int = 0


@dataclass(frozen=True, slots=True)
class HistoryStats:
    """Aggregate storage, category, retention, and security posture telemetry."""

    total_items: int = 0
    pinned_count: int = 0
    favorite_count: int = 0
    snippet_count: int = 0
    collection_count: int = 0
    db_bytes: int = 0
    blob_bytes: int = 0
    thumb_bytes: int = 0
    total_bytes: int = 0
    category_counts: dict[str, int] = field(default_factory=dict)
    category_bytes: dict[str, int] = field(default_factory=dict)
    encryption_enabled: bool = True
    encryption_level: str = "chacha20_poly1305"
