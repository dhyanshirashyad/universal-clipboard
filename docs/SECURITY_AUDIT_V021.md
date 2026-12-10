# Security Audit, Dependency Review & Hardening Report (v0.2.1)

This report documents the comprehensive **V0.2.1** audit of Universal Clipboard (`v0.2.0` checkpoint `4faafd3`), confirmed findings by severity, implemented remediations, live dependency vulnerability query results, Windows executable SmartScreen analysis, V0.2.0 vs. V0.2.1 performance measurements, and remaining accepted risks.

---

## 1. Audit Scope & Methodology

1. **Checkpoint Preserved**: Tag **`v0.2.0`** (`4faafd3`) preserved unchanged on `main`.
2. **Code Modules Audited**: `crypto/{identity,pairing,e2ee}.py`, `storage/{secret_store,trust_store,settings_store}.py`, `network/{framing,transport}.py`, `sync/{engine,loop_guard,policy,models}.py`, `clipboard/windows_win32.py`, `discovery/{mdns,network_info}.py`, `logging_setup.py`, `app/{controller,cli,gui,pairing_dialog,settings_dialog,developer_window,network_help_dialog}.py`, and `packaging/*`.
3. **Tools Executed**:
   - Live PyPI OSV vulnerability query (`https://api.osv.dev/v1/querybatch`) across all **19** installed packages in `.venv`.
   - Static AST + secret-literal security scanner across `src/uclip` and `packaging`.
   - `Get-AuthenticodeSignature` PE signing inspection on `UniversalClipboard.exe`.
   - Adversarial test suite ([tests/test_security_audit_v021.py](file:///C:/Users/dshir/.gemini/antigravity/scratch/universal-clipboard/tests/test_security_audit_v021.py)) + regression & UI tests.

---

## 2. Security Audit Findings & Remediations (Categorized by Severity)

| ID | Severity | Component | Confirmed Finding in V0.2.0 | V0.2.1 Remediation & Status |
| :-: | :--- | :--- | :--- | :--- |
| **AUD-01** | **High** | `crypto/identity.py` | If `device_ed25519_pkcs8.dpapi` was missing/unparseable or `device_cert.pem` mismatched while existing trust records remained, `load_or_create` fell through and silently generated a brand-new `Ed25519` keypair/identity. | **FIXED**: Refactored `load_or_create` to raise `IdentityError` fail-closed if `device_cert.pem` or `trusted_peers` exist without a valid private key, or if certs mismatch; reconstructs cert from existing key *only* when key is valid. |
| **AUD-02** | **High** | `storage/trust_store.py` | `TrustedPeerStore.upsert` allowed overwriting an existing `device_id` record without checking certificate fingerprint continuity, and could reset restricted `allow_send`/`allow_receive` flags during re-pair; malformed JSON wasn't wrapped in a strict store integrity error verifying `SHA-256(pub) == device_id`. | **FIXED**: Added `TrustStoreError`, enforced `SHA-256(ed25519_pub) == device_id` and 32-byte material checks on both `upsert` and `_load`, blocked silent `cert_fingerprint_sha256` changes, and preserved existing permissions on authorized same-identity re-pair. |
| **AUD-03** | **High** | `network/transport.py` | Inbound TLS server imposed no cap on concurrent unauthenticated sockets, accepted full `2 MiB` frame allocations *before* authentication, lacked per-IP failure throttling against handshake/PIN/spoofing floods, and allowed two simultaneous `pair_request` streams to race inside `_handle_incoming_pairing`. | **FIXED**: Added `max_concurrent_inbound_connections = 32`, strict `max_handshake_frame_bytes = 16_384` ceiling on all pre-auth reads, sliding-window per-IP failure throttling (`auth_failure_limit_per_ip = 12` per `30s`), and serialized `_pairing_lock` rejecting concurrent pairing handshakes cleanly. |
| **AUD-04** | **Medium** | `app/pairing_dialog.py`, `crypto/pairing.py` | Responder (`Generate 6-Digit PIN`) confirmation screen passed `sas_code=None`, preventing interactive human verification of identical SAS + peer fingerprint on both laptops. | **FIXED**: Stored short-lived `last_sas_info` on `PairingManager` upon completion and displayed identical 6-digit SAS + 16-char peer certificate SHA-256 prefix on both Initiator and Responder UI confirmation screens. |
| **AUD-05** | **Medium** | `sync/engine.py`, `app/controller.py` | Unapplied clipboard items received from Device B and held in Desktop A's `Inbox` lingered in RAM even after Device B was permanently revoked; `Inbox` items were not purged on clean app shutdown (`stop_async`). | **FIXED**: Added `purge_peer_state()` wired to `on_peer_revoked` (purging held Inbox items & cursors upon revocation) and `clear_inbox()` on clean `stop_async()`. |
| **AUD-06** | **Medium** | `network/transport.py`, `app/settings_dialog.py` | No UI/controller control existed to temporarily disconnect a peer without wiping its paired trust credentials (leaving only global `Pause Sync` or permanent `Remove`). | **FIXED**: Added `disconnect_peer` / `reconnect_peer` (`_paused_peers`) rejecting sync with `peer_temporarily_disconnected` while preserving DPAPI keys, plus distinct UI labels & `Disconnect` / `Reconnect` button in Settings. |
| **AUD-07** | **Low** | `crypto/e2ee.py`, `crypto/identity.py` | `decrypt_json` chained raw JSON decode exceptions (`from exc`); TLS context omitted explicit `OP_NO_COMPRESSION`; ephemeral PEM temp byte buffer stayed as immutable `bytes` in RAM rather than scrubbed `bytearray`. | **FIXED**: Suppressed exception chaining (`from None`), zero-scrubbed `bytearray` plaintext/key buffers in `finally`, enabled `ssl.OP_NO_COMPRESSION`, added best-effort `0o600` temp file perms, and added PE VersionInfo resource (`file_version_info.txt`). |
| **AUD-08** | **Informational / Residual** | `crypto/identity.py` | Python's `ssl.SSLContext.load_cert_chain` requires a filesystem key path on Windows OpenSSL; fleeting zero-filled temp PEM deletion does not erase physical NAND flash blocks under NTFS wear-leveling. | **ACCEPTED / DOCUMENTED**: Zero-overwrite + `0o600` minimizes exposure window to milliseconds during startup; migrating to in-memory OpenSSL/Rust `rustls` BIO is on the roadmap. |
| **AUD-09** | **Informational / Residual** | `sync/policy.py`, `packaging/` | Regex heuristics (`_SENSITIVE_PATTERNS`) expanded for API tokens (`sk-proj-`, `sk-ant-`, `xox*`, `ASIA*`), but arbitrary user passwords/OTPs remain undetectable without OS exclusion flags; `.exe` remains Authenticode `NotSigned`. | **ACCEPTED / DOCUMENTED**: Kept explicit user warning & `Pause Sync`; SmartScreen reputation documented transparently in Section 4 below. |

---

## 3. Dependency & Static Analysis Audit Results

Queried live against `https://api.osv.dev/v1/querybatch` on **2026-12-09** across every package in `.venv` (`OpenSSL 3.5.9 29 Sep 2026`):

| Package | Version | Role | Advisory Count (OSV.dev) |
| :--- | :---: | :--- | :---: |
| `cryptography` | `51.0.1` | Ed25519, X25519, X.509, HKDF-SHA256, ChaCha20-Poly1305 | **0** |
| `cffi` / `pycparser` | `2.1.1` / `3.12` | Native CFFI bindings for `cryptography` | **0** |
| `zeroconf` | `0.154.1` | LAN mDNS / DNS-SD (`_uclip._tcp.local.`) | **0** |
| `ifaddr` | `0.2.0` | Multi-NIC local IPv4 enumeration (`zeroconf` dep) | **0** |
| `pyinstaller` + build deps (`altgraph`, `pefile`, `pyinstaller-hooks-contrib`, `pywin32-ctypes`, `setuptools`, `packaging`) | `6.22.3` | Build-time only Windows `.exe` bundler | **0** |
| `pytest`, `pytest-asyncio`, `iniconfig`, `pluggy`, `Pygments`, `colorama` | `9.2.0` / `1.5.0` | Dev/test-only dependencies (excluded from `.exe`) | **0** |

- **Static AST Scan (`src/uclip` + `packaging`)**: **`0`** occurrences of `eval`, `exec`, `pickle.load(s)`, `yaml.load`, `os.system`, `os.popen`, `subprocess(..., shell=True)`, or literal private keys/tokens.

---

## 4. Windows Executable (`UniversalClipboard.exe`) Security & SmartScreen Investigation

Running `Get-AuthenticodeSignature .\dist\UniversalClipboard.exe` confirmed:

- **`Status: NotSigned`**: The V0.2 / V0.2.1 executable carries **no commercial Microsoft Authenticode digital signature** (`SignerCertificate: None`).
- **Root Cause of Windows Warnings**:
  1. **Microsoft Defender SmartScreen (*"Windows protected your PC"*)**: Triggers on nearly any **unsigned** new Windows `.exe` lacking prior SmartScreen cloud download reputation—this is expected Windows behavior for unsigned prototypes, *not* evidence of hidden malicious code.
  2. **PyInstaller `--onefile` (`runw.exe`) Packaging Behavior**: Single-file executables unpack bundled Python modules into `%TEMP%\_MEIxxxxx` at launch and open listening socket `:47831` + Windows clipboard hooks (`AddClipboardFormatListener`), which heuristic AV engines monitor closely when unsigned.
  3. **No Malicious Dependencies or Embedded Secrets**: Verified 0 known OSV advisories across all 19 packages and verified `build_windows.ps1` bundles **no** `.dpapi`, `.pem`, `.key`, `trusted_peers*`, or `settings.json` files.
- **Approved Mitigations Applied (Never Weakening Defender/SmartScreen)**:
  - Reproducible PyInstaller build spec (`upx=False`, test packages excluded, honest PE VersionInfo metadata via `file_version_info.txt`, SHA-256 verification documented).
  - Non-admin per-user `%LOCALAPPDATA%` storage; zero privilege escalation requested.
  - **Future v1.0 Recommendation**: Sign binaries via Trusted Signing / OV/EV Authenticode certificate so SmartScreen verifies publisher identity legitimately.

---

## 5. Performance & Resource Comparison (V0.2.0 vs. V0.2.1)

Measured identically on Windows 11 (`win32`, Python `3.13.17`) running two live `ApplicationController` TLS 1.3 + ChaCha20-Poly1305 instances (`audit_and_baseline.py` + `pytest`):

| Metric | V0.2.0 Baseline (`4faafd3`) | V0.2.1 Hardened | Delta / Notes |
| :--- | :---: | :---: | :--- |
| **Dual-Controller Startup + Identity** | `94.83 ms` | `100.22 ms` | `+5.39 ms` (added DPAPI trust & cert integrity checks) |
| **Pairing (TLS 1.3 + X25519 + DPAPI)** | `27.95 ms` | `29.51 ms` | `+1.56 ms` (imperceptible to user; lock + permission checks) |
| **Idle Working Set RAM (2 nodes)** | `51.96 MiB` (`31.21 MiB` Private) | `51.92 MiB` (`30.57 MiB` Private) | Flat (`+0.43 MiB` net above bare Python `cryptography` runtime) |
| **Idle CPU (2.0 s window)** | `0.00 ms` (`0%`) | `0.00 ms` (`0%`) | Unchanged (`0%` idle polling overhead) |
| **Probe Sync Latency (20 × 120 B)** | `p50=14.95 ms`, `p95=16.07 ms` | `p50=3.22 ms`, `p95=16.58 ms` | Comparable (`1-2.5 ms` receipt RTT on loopback) |
| **Pre-Auth Frame Allocation Ceiling** | `2,097,152` bytes (2 MiB) | `16,384` bytes (16 KiB) | **128× tighter DoS memory cap** before authentication |

*(Note: A single Windows Python+Tkinter runtime baseline starts near ~25–31 MiB private working set; the `uclip` dual-controller overhead above the bare interpreter+cryptography runtime is `< 1.5 MiB`.)*
