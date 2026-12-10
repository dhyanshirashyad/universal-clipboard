"""Loop prevention, duplicate suppression, and idempotent event deduplication.

Grounded in Research Part II.4 ("Feedback loop" and "Retry after lost receipt")
and our empirical Windows 11 finding on `GetClipboardSequenceNumber()`:
- Naive sleep-based suppression ("ignore changes for 500 ms") can swallow genuine
  rapid local copies (`A` remote -> user quickly copies `B` locally).
- Instead, we combine:
  1. `begin_own_write(sha256)` BEFORE calling `write_text` (handles asynchronous
     callbacks firing before `write_text` returns).
  2. `finish_own_write(seq_after, sha256)` AFTER `write_text` returns.
  3. Echo matching on `(observed_seq, sha256)` — plus a tight tolerance window if
     Windows Clipboard History bumps the sequence by a small delta right after
     our write AND the clipboard `content_sha256` still matches our written hash!
  4. Bounded LRU deduplication of `(origin_device_id, event_id)` -> `SyncReceipt`
     so retried deliveries remain idempotent without rewriting the OS clipboard.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import threading
import time

from uclip.sync.models import SyncReceipt


@dataclass(frozen=True, slots=True)
class OwnWriteRecord:
    seq_after: int
    content_sha256: str
    written_monotonic: float


class LoopGuard:
    """Prevents infinite echo loops and deduplicates retried/rapid identical events."""

    def __init__(
        self,
        *,
        duplicate_debounce_seconds: float = 1.5,
        dedup_cache_size: int = 1000,
    ) -> None:
        self._duplicate_debounce_s = duplicate_debounce_seconds
        self._dedup_cache_size = dedup_cache_size
        self._lock = threading.Lock()

        self._in_flight_hashes: dict[str, int] = {}
        self._own_writes: deque[OwnWriteRecord] = deque(maxlen=64)

        self._last_local_hash: str | None = None
        self._last_local_ts: float = 0.0

        self._processed_events: OrderedDict[tuple[str, str], SyncReceipt] = OrderedDict()

    def begin_own_write(self, content_sha256: str) -> None:
        with self._lock:
            self._in_flight_hashes[content_sha256] = self._in_flight_hashes.get(content_sha256, 0) + 1

    def finish_own_write(self, seq_after: int | None, content_sha256: str, *, success: bool) -> None:
        now = time.monotonic()
        with self._lock:
            count = self._in_flight_hashes.get(content_sha256, 0)
            if count <= 1:
                self._in_flight_hashes.pop(content_sha256, None)
            else:
                self._in_flight_hashes[content_sha256] = count - 1
            if success and seq_after is not None:
                self._own_writes.append(
                    OwnWriteRecord(
                        seq_after=seq_after,
                        content_sha256=content_sha256,
                        written_monotonic=now,
                    )
                )

    def is_own_write_echo(self, observed_seq: int, content_sha256: str) -> bool:
        """Return True if an OS clipboard read matches a write this instance performed."""
        now = time.monotonic()
        with self._lock:
            if content_sha256 in self._in_flight_hashes:
                return True
            for rec in reversed(self._own_writes):
                # Exact OS sequence number match within 1.0s is strictly our own write even if
                # downstream OS clipboard synthesis alters secondary formats before read_bundle completes.
                if rec.seq_after == observed_seq and (now - rec.written_monotonic) <= 1.0:
                    return True
                if rec.content_sha256 != content_sha256:
                    continue
                if rec.seq_after == observed_seq:
                    return True
                # Some OS clipboard history services bump sequence shortly after CloseClipboard().
                if (
                    0 <= observed_seq - rec.seq_after <= 4
                    and (now - rec.written_monotonic) <= 1.0
                ):
                    return True
        return False

    def should_suppress_duplicate_capture(self, content_sha256: str) -> bool:
        """Suppress back-to-back identical local copies within the debounce window."""
        now = time.monotonic()
        with self._lock:
            is_dup = (
                self._last_local_hash == content_sha256
                and (now - self._last_local_ts) < self._duplicate_debounce_s
            )
            self._last_local_hash = content_sha256
            self._last_local_ts = now
            return is_dup

    def get_processed_receipt(self, origin_device_id: str, event_id: str) -> SyncReceipt | None:
        key = (origin_device_id, event_id)
        with self._lock:
            receipt = self._processed_events.get(key)
            if receipt is not None:
                self._processed_events.move_to_end(key)
            return receipt

    def record_processed_receipt(self, origin_device_id: str, receipt: SyncReceipt) -> None:
        key = (origin_device_id, receipt.event_id)
        with self._lock:
            self._processed_events[key] = receipt
            self._processed_events.move_to_end(key)
            while len(self._processed_events) > self._dedup_cache_size:
                self._processed_events.popitem(last=False)
