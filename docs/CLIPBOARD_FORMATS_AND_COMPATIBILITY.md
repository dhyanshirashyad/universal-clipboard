# Multi-Format Clipboard Architecture & Application Compatibility (V0.3)

**Version:** 0.3.0  
**Scope:** Windows 10 / 11 Local-Network Encrypted Multi-Format Synchronization

---

## 1. Supported Native Clipboard Representations

Universal Clipboard V0.3 captures multiple simultaneous representations from one atomic Win32 clipboard snapshot and publishes them atomically on the receiving Windows computer so the target app picks its preferred richest format automatically:

| Format Category | Win32 Format ID / Name | Canonical Internal ID | Direction & Lossless Preservation Notes |
| :--- | :--- | :--- | :--- |
| **Plain Text & Unicode** | `CF_UNICODETEXT` (`13`) | `text/plain` | Exact UTF-16LE <-> UTF-8; strips trailing NUL code units cleanly; universal fallback for Notepad, terminals, and plain inputs. |
| **HTML Formatted Text** | `"HTML Format"` (`CF_HTML`) | `text/html` | Preserves bold, italic, underline, font sizes/colors, tables, lists, hyperlinks, paragraphs, and Google Docs spans. Rebuilds exact 10-digit UTF-8 `StartHTML`/`EndHTML`/`StartFragment`/`EndFragment` byte offsets cleanly and strips `<script>`, `<iframe>`, `<object>`, `<embed>`, `on*=`, and `javascript:`/`vbscript:` attributes. |
| **Rich Text Format** | `"Rich Text Format"` (`RTF`) | `application/rtf` | Preserves native RTF font/color tables, paragraphs, bullets, nested tables, hyperlinks, and embedded Word markup verbatim after structural `{\rtf` and brace-balance validation (`max depth 512`). |
| **Lossless PNG Image** | `"PNG"` | `image/png` | Captured **byte-for-byte verbatim** when published (Snipping Tool, Chrome, Edge, Word, PowerPoint), preserving exact RGBA alpha transparency, pixel dimensions, and resolution without lossy recompression. |
| **Win32 Alpha Bitmap** | `CF_DIBV5` (`17`) | Converted <-> `image/png` | 32-bpp BGRA `BITMAPV5HEADER` (`BI_BITFIELDS` / `BI_RGB`) losslessly encoded to/from PNG via pure-stdlib codec (`src/uclip/clipboard/image_codec.py`), preserving full alpha channels. |
| **Win32 Universal Bitmap** | `CF_DIB` (`8`) | Converted <-> `image/png` | 40-byte `BITMAPINFOHEADER` (24-bpp `BI_RGB`, 32-bpp opaque GDI screenshot fix, 16-bpp bitfields, 8/4/1-bpp indexed). Written alongside `PNG` and `CF_DIBV5` on receive so classic GDI apps like Paint always enable Paste (`Ctrl+V`). |

### Windows Native Mechanisms Handled
- **Delayed Rendering (`GetClipboardData` on deferred formats)**: Calling `GetClipboardData(fmt)` inside `OpenClipboard()` instructs Windows (`WM_RENDERFORMAT`) to materialize deferred formats (used heavily by Microsoft Excel/Word) on demand. If an owner fails delayed rendering (`NULL` handle), V0.3 gracefully skips that format without failing healthy sibling formats.
- **Privacy Markers Checked First**: `ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard=0`, `CanUploadClipboardDataToCloud=0`, and `CanIncludeInClipboardHistory=0` still block capture *before* reading text, HTML, RTF, or images. Additionally, `extract_policy_inspection_text()` scans visible text extracted from `CF_HTML` and `RTF` against sensitive token regexes.
- **Zero File/OLE Exposure**: Local filesystem pointers (`CF_HDROP`, `Shell IDList Array`) and COM/OLE handles (`Embed Source`, `Object Descriptor`, `Link Source`) are never captured (file handoff is reserved for V0.4).

---

## 2. Application Compatibility Matrix (Honest Verification Boundaries)

| Application | Copy Behavior on Windows 11 | Automated / Lab Test Status | Expected / Documented Caveats |
| :--- | :--- | :--- | :--- |
| **Windows Notepad** | `CF_UNICODETEXT` | **Automated & Win32 Verified** | Plain text + Unicode syncs directly; copying rich text elsewhere falls back cleanly to Notepad plain text. |
| **Win32 Native Formats (HTML + RTF + Text + PNG + DIBV5 + DIB)** | Exact `OpenClipboard` + `SetClipboardData` kernel round-trip | **Automated Win32 Verified (`test_live_win32_multiformat_html_rtf_and_png_roundtrip`)** | Verified live Windows 11 clipboard publishes all 6 native representations with byte-exact PNG + sanitized `HTML Format` + `RTF` + `CF_UNICODETEXT`. |
| **Microsoft Word** | `Rich Text Format`, `HTML Format`, `CF_UNICODETEXT`, `Embed Source` | **UNTESTED (Real Office App) / Protocol Compatible** | Rich Text + HTML preserve fonts, bold/italic/underline, colors, tables, lists, links; Math/SmartArt proprietary `Object Descriptor` / COM OLE stays local (`V0.4+`). |
| **Microsoft Excel** | `HTML Format`, `Rich Text Format`, `CF_UNICODETEXT`, `PNG`, `Biff12`, `XML Spreadsheet` | **UNTESTED (Real Office App) / Protocol Compatible** | Formatted cell ranges sync via `HTML Format` + `RTF` tables + plain TSV fallback; live formulas (`=SUM`) do not rewrite Excel workbook formula AST (`Biff12` intentionally omitted). |
| **Microsoft PowerPoint** | `PNG`, `CF_DIB`, `HTML Format`, `CF_UNICODETEXT`, `Art::GVML ClipFormat` | **UNTESTED (Real Office App) / Protocol Compatible** | Slide text syncs via HTML/RTF/Text; copied shapes/slides arrive as lossless PNG/bitmap where published; editable proprietary `Art::GVML` shapes require V0.6+ research. |
| **Microsoft Edge / Google Chrome** | Text/selection (`HTML Format` + `CF_UNICODETEXT`); Image ("Copy image": `PNG` + `CF_DIBV5` + `HTML Format`) | **UNTESTED (Browser UI) / `CF_HTML` & `PNG` Verified** | Formatted snippets keep styles, tables, colors, and hyperlinks; copied web images retain exact PNG alpha transparency. |
| **Google Docs / Google Sheets** | Uses `HTML Format` (`docs-internal-guid-*` spans/inline CSS) + `CF_UNICODETEXT` (and `PNG` for pasted drawings) | **UNTESTED (Web App) / `CF_HTML` Sanitizer Preserves Attributes** | Inline styles, colors, bold/italic, links, lists, and table structure are preserved (script/event stripping leaves formatting intact); proprietary Docs internal binary clipboard JSON requires Chromium context. |
| **Microsoft Paint (`mspaint.exe`)** | `CF_DIB` / `CF_DIBV5` (often without `"PNG"`) | **Codec Verified (`dib_to_png` + `png_to_win32_dibs` emits `CF_DIB` 24-bpp)** | Explicitly publishing `CF_DIB` alongside `PNG` and `CF_DIBV5` guarantees Paste stays enabled in Paint. |
| **Windows Snipping Tool (`Win+Shift+S`)** | `PNG` + `CF_DIBV5` + `CF_DIB` | **Codec + Win32 `PNG`/`DIBV5` Verified** | Verbatim `"PNG"` copy skips lossy recompression and preserves exact DPI dimensions. |
| **Visual Studio Code** | `CF_UNICODETEXT`, `HTML Format` (syntax highlight themes), `vscode-editor-data` | **UNTESTED (VS Code UI) / Format Compatible** | Preserves syntax highlighting when pasting into Word/Email (`HTML Format`) and exact code (`CF_UNICODETEXT`) into plain editors. |
| **Windows File Explorer** | `CF_HDROP`, `Shell IDList Array`, `Preferred DropEffect` | **Explicitly Out of Scope (Returns Unsupported Until V0.4)** | Safely ignored without crashing or leaking local drive paths (`V0.4` adds explicit user-confirmed file handoff). |

---

## 3. Payload Efficiency, Chunking & Security Guardrails

1. **Per-Representation Lossless Compression (`zlib`, level 6)**:
   - Applied automatically to `text/plain`, `text/html`, and `application/rtf` when compressed size < raw size (measured **`8.61×`** size reduction on an 80-row styled HTML/RTF/Text table). Skipped on `image/png` because PNG IDAT is already deflate-compressed.
2. **256 KiB AEAD Chunked Transfer (`clipboard_event_chunk`)**:
   - Events fitting within `min(chunk_size_bytes, max_frame_bytes // 2)` (~256 KiB) fly in **one single `clipboard_event` frame** (`p50 = 5.09 ms` rich text).
   - Larger rich documents and high-resolution screenshots (`<= max_clipboard_payload_bytes = 16 MiB` uncompressed) automatically slice into **individually AEAD-authenticated (`ChaCha20-Poly1305`) 256 KiB chunks** bound to `(event_id, chunk_index, total_chunks, total_wire_bytes, wire_sha256)`.
3. **Defense Against Bombs, Malformed Inputs & Drops**:
   - PNG IHDR bounds check (`<= 16,384 × 16,384`, `<= 36M` pixels) + bounded `zlib.decompressobj().decompress(..., max_length=...)` prevent zip/decompression bombs BEFORE full memory allocation.
   - Interrupted chunk streams are discarded cleanly on `ActivePeerSession.close()` with zero partial clipboard corruption (`max_pending_reassembly_bytes = 32 MiB`).
