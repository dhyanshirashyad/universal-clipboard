"""Sharing, validation, TTL, and sensitive-content policy evaluation.

Grounded in Research Part II.5 & Part V Stage 4:
- Evaluates outgoing copies (consent, size limit, non-empty, heuristic sensitive
  pattern suppression) and incoming items (content type, size bound, expiry TTL).
- Explicitly acknowledges that regex/heuristic checks have false positives and
  false negatives (an arbitrary password or 6-digit code cannot be reliably
  classified from text alone); OS exclusion formats + user pause/inbox controls
  are complementary layers.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import time

from uclip.clipboard.base import ClipboardBundleReadResult, ClipboardFormatKind
from uclip.clipboard.rich_text import extract_policy_inspection_text
from uclip.config import AppConfig
from uclip.sync.models import BUNDLE_CONTENT_TYPE, TEXT_CONTENT_TYPE, ClipboardEvent


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason: str = "ok"


_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
    (
        "github_pat",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    (
        "api_secret_key",
        re.compile(
            r"(?:"
            r"\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}\b|"
            r"\bAIza[0-9A-Za-z_-]{20,}\b|"
            r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{12,}\b|"
            r"\bwhsec_[0-9A-Za-z]{16,}\b|"
            r"\b(?:xox[baprs]-[A-Za-z0-9-]{14,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b|"
            r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"
            r")"
        ),
    ),
    (
        "auth_header",
        re.compile(r"(?i)\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token|ApiKey)\s+[A-Za-z0-9._~+/=-]{12,}"),
    ),
    (
        "labeled_api_credential",
        re.compile(
            r"(?i)\b(?:api[-_]?key|x-api-key|secret[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|client[-_]?secret|aws_secret_access_key|private[-_]?key)\b"
            r"\s*(?:=|:)\s*['\"]?(?=[A-Za-z0-9._~+/=-]*[0-9+/_=-])[A-Za-z0-9._~+/=-]{12,}['\"]?(?!\s*\()"
        ),
    ),
    ("url_embedded_credential", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://[^\s:/?#]+:[^\s/@]{6,}@[^\s/]+")),
    ("webhook_secret_url", re.compile(r"https://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/[A-Za-z0-9/_-]{16,}")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)


class SharingPolicy:
    """Evaluates outgoing captures and incoming remote clipboard events."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config

    @staticmethod
    def sensitive_reason(text: str) -> str | None:
        """Return heuristic sensitive-pattern label if text matches a recognizable secret."""
        if not text:
            return None
        for label, pattern in _SENSITIVE_PATTERNS:
            if pattern.search(text):
                return f"sensitive_heuristic:{label}"
        return None

    def evaluate_outgoing(self, text: str) -> PolicyDecision:
        if not self._config.sync_enabled:
            return PolicyDecision(False, "sync_paused")
        if not self._config.send_enabled:
            return PolicyDecision(False, "send_disabled")
        if text == "":
            return PolicyDecision(False, "empty_text")
        byte_len = len(text.encode("utf-8"))
        if byte_len > self._config.max_text_bytes:
            return PolicyDecision(
                False,
                f"exceeds_max_text_bytes ({byte_len} > {self._config.max_text_bytes})",
            )
        if self._config.sensitive_pattern_filter:
            reason = self.sensitive_reason(text)
            if reason is not None:
                return PolicyDecision(False, reason)
        return PolicyDecision(True, "ok")

    def evaluate_outgoing_bundle(self, bundle: ClipboardBundleReadResult) -> PolicyDecision:
        if not self._config.sync_enabled:
            return PolicyDecision(False, "sync_paused")
        if not self._config.send_enabled:
            return PolicyDecision(False, "send_disabled")
        if not bundle.representations:
            return PolicyDecision(False, "empty_clipboard")

        total_bytes = sum(len(rep.data) for rep in bundle.representations)
        if total_bytes <= 0:
            return PolicyDecision(False, "empty_clipboard")

        # Preserve strict max_text_bytes when clipboard contains only plain text;
        # use max_clipboard_payload_bytes for rich-text and image payloads.
        if (
            len(bundle.representations) == 1
            and bundle.representations[0].format_id == ClipboardFormatKind.PLAIN_TEXT.value
        ):
            if total_bytes > self._config.max_text_bytes:
                return PolicyDecision(
                    False,
                    f"exceeds_max_text_bytes ({total_bytes} > {self._config.max_text_bytes})",
                )
        elif total_bytes > self._config.max_clipboard_payload_bytes:
            return PolicyDecision(
                False,
                f"exceeds_max_clipboard_payload_bytes ({total_bytes} > {self._config.max_clipboard_payload_bytes})",
            )

        if self._config.sensitive_pattern_filter:
            plain_t: str | None = None
            html_b: bytes | None = None
            rtf_b: bytes | None = None
            for rep in bundle.representations:
                if rep.format_id == ClipboardFormatKind.PLAIN_TEXT.value:
                    plain_t = rep.data.decode("utf-8", errors="replace")
                elif rep.format_id == ClipboardFormatKind.HTML.value:
                    html_b = rep.data
                elif rep.format_id == ClipboardFormatKind.RTF.value:
                    rtf_b = rep.data
            inspectable = extract_policy_inspection_text(
                plain_text=plain_t,
                cf_html_bytes=html_b,
                rtf_bytes=rtf_b,
            )
            if inspectable:
                reason = self.sensitive_reason(inspectable)
                if reason is not None:
                    return PolicyDecision(False, reason)
        return PolicyDecision(True, "ok")

    def evaluate_incoming(
        self,
        event: ClipboardEvent,
        *,
        now_ms: int | None = None,
    ) -> PolicyDecision:
        if not self._config.sync_enabled:
            return PolicyDecision(False, "sync_paused")
        if not self._config.receive_enabled:
            return PolicyDecision(False, "receive_disabled")
        if event.content_type == TEXT_CONTENT_TYPE:
            max_allowed = self._config.max_text_bytes
        elif event.content_type == BUNDLE_CONTENT_TYPE:
            max_allowed = self._config.max_clipboard_payload_bytes
        else:
            return PolicyDecision(False, f"unsupported_content_type:{event.content_type}")
        if event.byte_length <= 0 or event.byte_length > max_allowed:
            return PolicyDecision(False, f"invalid_byte_length:{event.byte_length}")

        current_ms = int(time.time() * 1000) if now_ms is None else now_ms
        skew_ms = self._config.clock_skew_allowance_seconds * 1000
        ttl_ms = event.ttl_seconds * 1000

        if current_ms - event.created_at_ms > ttl_ms + skew_ms:
            return PolicyDecision(False, "expired_ttl")
        if event.created_at_ms - current_ms > skew_ms:
            return PolicyDecision(False, "created_too_far_in_future")
        return PolicyDecision(True, "ok")
