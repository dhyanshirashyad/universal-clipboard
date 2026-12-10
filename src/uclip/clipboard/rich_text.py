"""Win32 `HTML Format` (CF_HTML) & `Rich Text Format` (RTF) validation, sanitization, and framing.

Design notes (V0.3 Section 2 & Section 7):
- Windows apps (Chrome, Edge, Word, Excel, PowerPoint, Google Docs, Outlook) publish
  `HTML Format` with 10-digit ASCII UTF-8 byte offsets (`StartHTML`, `EndHTML`,
  `StartFragment`, `EndFragment`). Always rebuilding exact offsets from clean HTML
  prevents byte-offset misalignment bugs when copying across applications.
- Strips executable `<script>`, `<iframe>`, `<object>`, `<embed>`, inline `on*=`, and
  `javascript:`/`vbscript:` scheme attributes while preserving formatting styles, tables,
  lists, colors, spans, and benign hyperlinks.
- Validates RTF header (`{\\rtf`) and brace balance without executing external parsers.
"""

from __future__ import annotations

import html
import re


class RichTextFormatError(ValueError):
    """Raised on malformed, truncated, or unsafe HTML/RTF clipboard payloads."""


_RE_SCRIPT_BLOCK = re.compile(r"<\s*(script|iframe|object|embed|applet)\b[^>]*>.*?<\s*/\s*\1\s*>", re.IGNORECASE | re.DOTALL)
_RE_SELF_CLOSING_UNSAFE = re.compile(r"<\s*(script|iframe|object|embed|applet)\b[^>]*/?\s*>", re.IGNORECASE)
_RE_EVENT_HANDLER = re.compile(r"\s+on[a-z]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)
_RE_UNSAFE_URI = re.compile(r"""(\b(?:href|src|action|data)\s*=\s*["'])\s*(?:javascript|vbscript|data:text/html)\s*:""", re.IGNORECASE)
_RE_FRAGMENT_MARKERS = re.compile(r"<!--\s*StartFragment\s*-->(.*?)<!--\s*EndFragment\s*-->", re.IGNORECASE | re.DOTALL)
_RE_START_HTML = re.compile(rb"StartHTML:(\d+)")
_RE_END_HTML = re.compile(rb"EndHTML:(\d+)")
_RE_START_FRAG = re.compile(rb"StartFragment:(\d+)")
_RE_END_FRAG = re.compile(rb"EndFragment:(\d+)")
_RE_TAGS = re.compile(r"<[^>]+>")
_RE_RTF_GROUP_CHARS = re.compile(rb"\\'|\\[a-zA-Z]+-?\d*\s?|\\[^a-zA-Z\r\n]|[{}]|[^\\{}]+")


def sanitize_html_fragment(html_text: str) -> str:
    """Strip active script/object blocks and event attributes while preserving rich formatting."""
    cleaned = _RE_SCRIPT_BLOCK.sub("", html_text)
    cleaned = _RE_SELF_CLOSING_UNSAFE.sub("", cleaned)
    cleaned = _RE_EVENT_HANDLER.sub("", cleaned)
    cleaned = _RE_UNSAFE_URI.sub(r"\1#", cleaned)
    return cleaned


def extract_html_payload(raw_cf_html: bytes) -> str:
    """Extract clean HTML document/fragment from Win32 `HTML Format` or raw UTF-8 HTML."""
    raw = raw_cf_html.split(b"\x00", 1)[0]
    if not raw.strip():
        raise RichTextFormatError("Empty HTML clipboard payload")

    m_start_frag = _RE_START_FRAG.search(raw[:512])
    m_end_frag = _RE_END_FRAG.search(raw[:512])
    m_start_html = _RE_START_HTML.search(raw[:512])
    m_end_html = _RE_END_HTML.search(raw[:512])

    text_slice: bytes
    if m_start_html and m_end_html:
        sh = int(m_start_html.group(1))
        eh = int(m_end_html.group(1))
        if 0 <= sh < eh <= len(raw):
            text_slice = raw[sh:eh]
        elif m_start_frag and m_end_frag:
            sf = int(m_start_frag.group(1))
            ef = int(m_end_frag.group(1))
            if 0 <= sf < ef <= len(raw):
                text_slice = raw[sf:ef]
            else:
                raise RichTextFormatError("Invalid CF_HTML byte offsets")
        else:
            # Handle malformed trailing offset headers gracefully by finding `<html` / `<!DOCTYPE`
            idx = raw.lower().find(b"<html")
            if idx == -1:
                idx = raw.lower().find(b"<!doctype")
            text_slice = raw[idx:] if idx != -1 else raw
    else:
        text_slice = raw

    decoded = text_slice.decode("utf-8", errors="replace")
    return sanitize_html_fragment(decoded)


def build_cf_html(html_doc_or_fragment: str) -> bytes:
    """Wrap sanitized HTML with exact Win32 `HTML Format` 10-digit UTF-8 byte offsets."""
    sanitized = sanitize_html_fragment(html_doc_or_fragment).replace("\x00", "")
    lower = sanitized.lower()

    if "<!--startfragment-->" in lower and "<!--endfragment-->" in lower and "<html" in lower:
        body_bytes = sanitized.encode("utf-8")
    elif "<html" in lower and "<body" in lower:
        # Inject fragment markers around inner <body> content if absent
        m_body_open = re.search(r"<body\b[^>]*>", sanitized, re.IGNORECASE)
        m_body_close = re.search(r"</body\s*>", sanitized, re.IGNORECASE)
        if m_body_open and m_body_close and m_body_open.end() <= m_body_close.start():
            doc = (
                sanitized[: m_body_open.end()]
                + "<!--StartFragment-->"
                + sanitized[m_body_open.end() : m_body_close.start()]
                + "<!--EndFragment-->"
                + sanitized[m_body_close.start() :]
            )
            body_bytes = doc.encode("utf-8")
        else:
            body_bytes = (
                "<!DOCTYPE html><html><body><!--StartFragment-->"
                + sanitized
                + "<!--EndFragment--></body></html>"
            ).encode("utf-8")
    else:
        body_bytes = (
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head>"
            "<body><!--StartFragment-->"
            + sanitized
            + "<!--EndFragment--></body></html>"
        ).encode("utf-8")

    # Compute exact StartFragment / EndFragment offsets relative to body_bytes
    start_marker = b"<!--StartFragment-->"
    end_marker = b"<!--EndFragment-->"
    sf_rel = body_bytes.find(start_marker)
    ef_rel = body_bytes.find(end_marker)
    if sf_rel == -1 or ef_rel == -1 or ef_rel < sf_rel:
        sf_rel = 0
        ef_rel = len(body_bytes)
    else:
        sf_rel += len(start_marker)

    template = (
        "Version:0.9\r\n"
        "StartHTML:{sh:010d}\r\n"
        "EndHTML:{eh:010d}\r\n"
        "StartFragment:{sf:010d}\r\n"
        "EndFragment:{ef:010d}\r\n"
    )
    header_len = len(template.format(sh=0, eh=0, sf=0, ef=0).encode("ascii"))
    header = template.format(
        sh=header_len,
        eh=header_len + len(body_bytes),
        sf=header_len + sf_rel,
        ef=header_len + ef_rel,
    ).encode("ascii")
    return header + body_bytes


def normalize_cf_html(raw_cf_html: bytes, *, max_bytes: int) -> bytes:
    """Validate, sanitize, and re-frame Win32 `HTML Format` bytes within `max_bytes`."""
    if len(raw_cf_html) > max_bytes:
        raise RichTextFormatError(f"HTML payload {len(raw_cf_html)} exceeds cap {max_bytes}")
    doc = extract_html_payload(raw_cf_html)
    rebuilt = build_cf_html(doc)
    if len(rebuilt) > max_bytes:
        raise RichTextFormatError(f"Normalized CF_HTML {len(rebuilt)} exceeds cap {max_bytes}")
    return rebuilt


def validate_rtf(raw_rtf: bytes, *, max_bytes: int) -> bytes:
    """Validate an incoming/outgoing `Rich Text Format` stream without NUL traps or brace imbalance."""
    cleaned = raw_rtf.split(b"\x00", 1)[0].strip()
    if len(cleaned) == 0:
        raise RichTextFormatError("Empty RTF payload")
    if len(cleaned) > max_bytes:
        raise RichTextFormatError(f"RTF payload {len(cleaned)} exceeds cap {max_bytes}")
    if not cleaned.startswith(b"{\\rtf"):
        raise RichTextFormatError("RTF payload missing {\\rtf header")

    depth = 0
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == 0x5C:  # backslash escape
            if i + 1 < n and cleaned[i + 1] in (0x5C, 0x7B, 0x7D):
                i += 2
                continue
            i += 1
            continue
        if ch == 0x7B:  # '{'
            depth += 1
            if depth > 512:
                raise RichTextFormatError("RTF nesting depth exceeds 512")
        elif ch == 0x7D:  # '}'
            depth -= 1
            if depth < 0:
                raise RichTextFormatError("RTF unmatched closing brace")
        i += 1
    if depth != 0:
        raise RichTextFormatError("RTF unclosed brace group")
    return cleaned


def html_fragment_to_plain_text(html_payload: str) -> str:
    """Safely extract plain visible text from an HTML or CF_HTML string (never executes scripts)."""
    m = _RE_FRAGMENT_MARKERS.search(html_payload)
    frag = m.group(1) if m else html_payload
    return " ".join(html.unescape(_RE_TAGS.sub(" ", frag)).split())


def extract_policy_inspection_text(
    *,
    plain_text: str | None = None,
    cf_html_bytes: bytes | None = None,
    rtf_bytes: bytes | None = None,
) -> str:
    """Extract concatenated readable text from all text/rich formats for sensitive-pattern checks."""
    parts: list[str] = []
    if plain_text:
        parts.append(plain_text)
    if cf_html_bytes:
        try:
            body = extract_html_payload(cf_html_bytes)
            stripped = html_fragment_to_plain_text(body)
            if stripped:
                parts.append(stripped)
        except Exception:
            pass
    if rtf_bytes:
        try:
            tokens: list[str] = []
            for m in _RE_RTF_GROUP_CHARS.finditer(rtf_bytes):
                tok = m.group(0)
                if not tok.startswith(b"\\") and tok not in (b"{", b"}"):
                    tokens.append(tok.decode("cp1252", errors="ignore"))
            txt = " ".join(tokens)
            if txt.strip():
                parts.append(txt)
        except Exception:
            pass
    return "\n".join(parts)
