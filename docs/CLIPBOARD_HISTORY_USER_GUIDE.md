# Universal Clipboard V0.7.0 — Clipboard History User Guide

Universal Clipboard **V0.7.0** adds an encrypted, searchable local **Clipboard History & Content Management** vault alongside live multi-device synchronization.

---

## 1. Quick Overview

- **Automatic Local Capture**: Plain text, HTML, RTF, web links (with extracted domain), images/screenshots (with encrypted PNG thumbnails), and copied file/folder selections are recorded automatically to `%LOCALAPPDATA%\UniversalClipboard\history\`.
- **Encrypted at Rest**: All history payloads, thumbnails, and metadata rows are encrypted with **ChaCha20-Poly1305** using a per-user master key sealed in Windows DPAPI (`SecretStore`). Blinded `HMAC-SHA256` tokens enable instant search with **zero plaintext** stored in SQLite tables.
- **Quick Clipboard History Hotkey**: Press **`Ctrl+Alt+V`** from anywhere (or right-click the Windows system tray icon -> **Quick Clipboard History...**) to open the floating quick picker without overriding Windows' built-in `Win+V` shortcut.

---

## 2. Finding, Filtering & Reusing History

Inside the **History** tab (`Ctrl+H` / `Ctrl+6`):

- **Instant Search (`Ctrl+F`)**: Search partial words, multiple terms, domains (`github.com`), filenames, `#tags`, or source app names (`notepad.exe`, `msedge.exe`, `Code.exe`).
- **Category & Facet Filters**: Filter by **All**, **Text**, **Rich/HTML**, **Links**, **Images**, or **Files**, plus **Device**, **Collection**, **Pinned**, **Favorites**, and **Snippets**.
- **Sorting**: Switch between **Most Recent**, **Oldest First**, **Most Used**, and **Largest**.
- **Script-Safe Inspector**: Click any item to inspect metadata, decoded image thumbnails, or toggle between extracted plain text and raw HTML without ever executing HTML or JavaScript.
- **Recall**: Double-click any item, press `Enter`, or click **Copy to Clipboard** (or **Copy Plain Text** to strip rich formatting) without generating a duplicate history loop.
- **Unavailable Files**: If a tracked file or folder was moved or deleted on disk, Universal Clipboard marks it **Files Missing** and refuses stale copy operations safely.

---

## 3. Organization, Pinning, Tags, Collections & Snippets

- **Pin / Favorite**: Keep critical items visible and protected against automatic age/count retention pruning.
- **Rename Safely**: Add a custom label via **Rename** without changing the underlying clipboard bytes or SHA-256 content hash.
- **Tags & Collections**: Organize clips with comma-separated tags and custom named folders/collections (**+ Folder** / **Move**).
- **Reusable Snippets**: Click **New Snippet** (or mark an existing clip as a **Snippet**) to keep reusable templates cleanly accessible.

---

## 4. Privacy, Exclusions & Opt-In Multi-Device History Sync

Open **Settings -> Clipboard History, Privacy & Retention**:

- **Pause / Disable History**: Temporarily pause recording new items or turn persistent history off completely.
- **Excluded Applications**: Add comma-separated `.exe` names (e.g., `keepass.exe, 1password.exe, bitwarden.exe`) whose clipboard copies will never be recorded into history.
- **Sensitive-Content & OS Privacy Markers**: Respects Windows clipboard exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`) and blocks recognizable API keys, private keys, tokens, and `Authorization` headers across text, HTML, and RTF. *(Note: Heuristic detection cannot catch every possible password or secret — avoid saving credentials in reusable snippets or disable history during sensitive work.)*
- **Opt-In History Sync (OFF by Default)**: Enabling *Opt-in incremental history sync with trusted peers* shares **newly copied** history items, metadata edits (pin/rename/tags), and deletions over TLS 1.3 + ChaCha20-Poly1305:
  - Pairing **never dumps your pre-existing local history archive** onto newly paired devices.
  - Synced remote history items appear in your **History** list and **never silently overwrite your active Windows clipboard**.
  - Revoking a trusted device automatically purges unpinned remote history entries from that device.
- **Retention & Cleanup**: Configurable max entries (`500`–`50,000`), max disk budget (`256 MiB` default), age limits (`30d` text / `14d` images & files), **Clear Category**, **Clear Non-Pinned**, and **Wipe All History**.
  - *Honest SSD limitation*: Deleting records executes `DELETE` + blob `unlink()` and SQLite index updates, which removes filesystem references normally but cannot override physical SSD wear-leveling blocks on flash media.
