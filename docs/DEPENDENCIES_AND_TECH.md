# Dependencies and Technology Overview

This document inventories every language runtime, library, OS API, and protocol used by **Universal Clipboard v0.1**, including licenses, roles, and why each was chosen.

---

## 1. Runtime & Language

| Component | Version / Standard | License | Purpose |
| :--- | :--- | :--- | :--- |
| **Python** | `3.13.17` (requires `>=3.11`) | PSF License (open source) | Primary application language for core sync engine, TLS 1.3 transport, cryptography orchestration, Win32 `ctypes` bindings, CLI, and Tkinter UI. |
| **`asyncio` (stdlib)** | Python 3.13 stdlib | PSF License | Asynchronous TCP server/client I/O, heartbeats, reconnect supervisors, and `AsyncZeroconf` coordination. |
| **`ssl` (stdlib / OpenSSL 3.5.9)** | TLS 1.3 (RFC 8446) | PSF / Apache-2.0 | Transport encryption and server/peer X.509 certificate extraction (`getpeercert(binary_form=True)`). |
| **`ctypes` (stdlib)** | Python 3.13 stdlib | PSF License | Direct educational Win32 API bindings (`user32.dll`, `kernel32.dll`, `crypt32.dll`) without opaque wrapper binaries. |
| **`tkinter` (stdlib / Tk 8.6)** | Python 3.13 stdlib | PSF License | Lightweight cross-platform desktop UI window for sync toggles, pairing, peer control, inbox, and redacted pipeline logs. |
| **`sqlite3` / `json` / `hashlib` / `hmac` / `secrets`** | Python 3.13 stdlib | PSF License | Canonical JSON framing, SHA-256 content fingerprints, constant-time HMAC verification, and CSPRNG 6-digit pairing PINs. |

---

## 2. Third-Party Python Dependencies (`requirements.txt`)

| Package | Installed Version | License | Purpose & Why Selected |
| :--- | :--- | :--- | :--- |
| **`cryptography`** (PyCA) | `51.0.1` | Dual: `Apache-2.0 OR BSD-3-Clause` | Industry-standard audited Python cryptographic library wrapping OpenSSL/Rust primitives. Provides **Ed25519** signatures, **X25519** ECDH key agreement, **HKDF-SHA256**, **ChaCha20-Poly1305** AEAD, and **X.509** certificate generation/parsing. |
| **`zeroconf`** (`python-zeroconf`) | `0.154.1` | `LGPL-2.1-or-later` | Pure-Python mDNS / DNS-SD (RFC 6762) implementation with `AsyncZeroconf` / `AsyncServiceBrowser` for zero-configuration LAN peer discovery (`_uclip._tcp.local.`). *(Note LGPL-2.1-or-later obligation: modifications to `zeroconf` itself must remain LGPL, while using it as an unmodified library in MIT/proprietary apps requires maintaining dynamic/replaceable library separation per LGPL terms.)* |
| **`pytest`** | `9.2.0` | `MIT` | Automated unit, security, multi-process, and Windows adapter test runner. |
| **`pytest-asyncio`** | `1.5.0` | `Apache-2.0` | Async test harness for TLS 1.3 transport, reconnection, malformed frame handling, and latency benchmarks. |

Transitive packages installed with `cryptography`, `zeroconf`, and `pytest`: `cffi` (MIT), `pycparser` (BSD-3-Clause), `ifaddr` (MIT), `pluggy` (MIT), `iniconfig` (MIT), `packaging` (Apache-2.0/BSD-2-Clause), `pygments` (BSD-2-Clause), `colorama` (BSD-3-Clause).

---

## 3. Native Operating System APIs Used (Windows v0.1)

| OS Library | Functions / Formats Used | Purpose |
| :--- | :--- | :--- |
| **`user32.dll`** | `RegisterClassExW`, `CreateWindowExW(..., HWND_MESSAGE, ...)`, `AddClipboardFormatListener`, `RemoveClipboardFormatListener`, `GetMessageW`, `WM_CLIPBOARDUPDATE` (`0x031D`), `GetClipboardSequenceNumber`, `OpenClipboard`, `CloseClipboard`, `EmptyClipboard`, `GetClipboardData`, `SetClipboardData`, `IsClipboardFormatAvailable`, `EnumClipboardFormats`, `RegisterClipboardFormatW` | Zero-polling clipboard change notifications and `CF_UNICODETEXT` read/write in an interactive user session (`[W1]`, `[W2]`). |
| **`kernel32.dll`** | `GetModuleHandleW`, `GlobalAlloc`, `GlobalFree`, `GlobalLock`, `GlobalUnlock`, `GlobalSize`, `LocalFree` | Win32 clipboard global memory management (`GMEM_MOVEABLE`) and DPAPI buffer deallocation (`LocalFree`). |
| **`crypt32.dll`** | `CryptProtectData`, `CryptUnprotectData` (`CRYPTPROTECT_UI_FORBIDDEN`) | Windows Data Protection API (DPAPI) encrypting the Ed25519 private key and paired-peer root secrets bound to the current Windows user account (`[S10]`). |
| **Win32 Exclusion Formats** | `ExcludeClipboardContentFromMonitorProcessing`, `CanUploadToCloudClipboard`, `CanUploadClipboardDataToCloud`, `CanIncludeInClipboardHistory` | Honors Windows Clipboard History / Cloud Clipboard opt-out markers when present (`[W3]`). |

---

## 4. Network & Cryptographic Protocols

1. **Discovery**: mDNS / DNS-SD (`_uclip._tcp.local.`, UDP port `5353`) with safe metadata TXT keys (`v=1`, `id`, `name`). Direct `host:port` connection acts as an immediate fallback when multicast is blocked.
2. **Wire Framing**: 4-byte big-endian `uint32` length prefix + UTF-8 JSON (`max_frame_bytes = 2 MiB`).
3. **Transport**: **TLS 1.3** (`ssl.TLSVersion.TLSv1_3`) with per-device **Ed25519** self-signed X.509 v3 certificates (`device_id = SHA-256(ed25519_pub)`), verified via pinned certificate fingerprint + RFC 5929-style `tls-server-end-point` channel binding.
4. **Pairing**: Ephemeral **X25519** ECDH + **Ed25519** signatures + **HKDF-SHA256** + 6-digit one-time PIN-bound **HMAC-SHA256** (`TTL = 120s`, max `3` failed attempts) + 6-digit Short Authentication String (SAS).
5. **End-to-End Content Encryption**: **ChaCha20-Poly1305** AEAD (RFC 5116) with per-session **X25519** forward-secret subkeys (`HKDF-SHA256`), directional send/receive subkeys, unique 96-bit nonces (`4B prefix || 8B monotonic counter`), and canonical metadata AAD.
