# V0.9 Advanced Privacy and Security

Universal Clipboard syncs between authorized devices on the local network using TLS 1.3 and authenticated encryption. Privacy rules run on your PC. The application sends no clipboard material to a classification service.

## Privacy controls

| Control | Behavior |
| --- | --- |
| Next copy is private | The tray action or `Ctrl+Alt+X` keeps the next captured copy local. Recording is off unless you enable private history. Those private entries stay on this PC even if history sync is enabled. |
| Private Copy Mode | Suspends clipboard and history traffic and cancels active file transfers. Timer expiry or manual resume establishes a new clipboard baseline so private material is not replayed. |
| Sensitive content | Recognizable credentials and payment card patterns are checked locally. Choose block, require approval, or warn and allow. Sensitive copies in warning mode are excluded from automatic history. Pending approvals expire with the clipboard TTL and have memory and count limits. |
| Application rules | Set a network exclusion list, network allowlist, additional file-sharing rules, and separate history exclusions. An allowlist blocks sharing when attribution is unavailable. Strict attribution also blocks sharing when no verified clipboard owner can be obtained. |
| Device permissions | Send and receive permissions are independent. Each clipboard bundle must satisfy permissions for all its included formats. File and folder rules apply to manifests. An incoming approval requirement disables automatic history replication from that peer. |
| Temporary trust | After expiry, traffic is denied and the maintenance loop removes trust and closes the session. Further communication requires pairing again. |
| QR-assisted pairing | The QR contains a short-lived URI. The receiver verifies the advertised device ID and certificate fingerprint prefixes before the PIN exchange. Compare the SAS on both devices. Manual address and PIN entry remains available. |
| Privacy Lock | When enabled, the app starts locked and relocks on a Windows session lock. Choose which views to protect and whether to suspend sync. Backup export, passcode changes, and security log export require an unlocked app. |
| Privacy activity | The encrypted log retains up to 1,000 events and applies the configured age limit. The JSON export contains action metadata, limited device identifiers, and executable basenames where applicable. |

The Windows Hello prompt uses the desktop `IUserConsentVerifierInterop` API and unlocks only on a verified result. That desktop API is supported from Windows build 22000. Use an app passcode on earlier builds or if Hello is unavailable. The app stores a salted scrypt verifier and receives no Windows PIN, password, or biometric template. [Microsoft Learn](https://learn.microsoft.com/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync)

## Data handling and limits

1. Windows clipboard privacy markers are checked before capture. For app rules, Windows identifies the clipboard owner and the app checks that the clipboard sequence stayed the same. Windows can return an intermediary, provide no owner, or deny access to its executable path.
2. Private captures are dropped before live sharing. If saved locally, a private history entry cannot send content or metadata changes through archive replication. A source excluded from networking can still be saved if the independent history rules permit it.
3. Live and optional history traffic goes directly to authorized peers. Clipboard contents or files already delivered remain under the recipient's control. The app holds active and received files in the staging directory in ordinary filesystem format after decryption.
4. The history vault encrypts stored payloads, thumbnails, and search terms using the existing DPAPI-backed keys. SQLite exposes limited operational metadata such as timestamps and sizes. Privacy activity is separately encrypted. Windows account and disk protection still matter.
5. Portable backups use an independent user passphrase, random salt and nonce, scrypt, and ChaCha20-Poly1305. The archive is authenticated before import. A restored file entry may refer to a path that does not exist on the target PC. Exports exceeding 256 MiB fail with an error.

Heuristics can miss unlabeled passwords, tokens, and secrets in images. Windows clipboard managers and processes running as the same user can still access clipboard data and user files. Privacy Lock gates app interfaces and protected actions. It does not provide an additional operating-system isolation boundary. Deletion cannot establish forensic erasure on SSDs, backups, or other devices.

## Verification

The V0.9 tests exercise TLS loopback peers, QR certificate matching, device permissions and trust expiry, private history isolation, lock state, and encrypted backup restoration. Earlier suites exercise authorization, replay and tamper defenses, malformed frame handling, encrypted storage, and staging cleanup.

The Windows suite collected 89 tests on December 10, 2026. It recorded 82 passes, three skips, and four failures. All eight V0.9 tests passed. All four failures reproduced on the unchanged V0.8.0 source and packaged executable in the same environment. The startup test failed with access denied on the Windows Run registry key. Two native clipboard tests failed with access denied on `SetClipboardData`. The packaged file-transfer test completed encrypted delivery and could not verify the final `CF_HDROP` clipboard publication on either build. The packaged `demo-sync` command exited successfully. The QR encoder matched the independent `qrcode` 8.2 implementation module-for-module for byte-mode test payloads at versions 1 through 8.

### Physical two-PC checklist

- Pair with PIN and QR on a private LAN. Compare SAS values, confirm each configured direction, and test re-pairing after rotation and restart.
- Send text, rich text, PNG, files, and folders. Change a device rule during a transfer and inspect the receiving staging directory for incomplete files.
- Test both private-copy controls with optional history sync on. Confirm no replay on resume and no replication of private history edits.
- Test known and unknown clipboard owners with strict attribution. Exercise the file-specific and history exclusion settings independently.
- Verify Windows Hello on an enrolled PC. Test cancel, unavailable enrollment, passcode fallback, Windows session lock, restart, backup export and restore under another account.
- Expire a guest on an idle connection and during a transfer. Confirm that the session closes and requires fresh pairing.

### Independent review checklist

- Review certificate pinning, pairing transcript and SAS, session keys, replay protection, and JSON/binary protocol negotiation.
- Trace privacy gates across queued clipboard copies, history messages, file chunks, staging, expiry, and changes made during a session.
- Review DPAPI, SQLite WAL, thumbnails, backup restore, clipboard-owner limits, and the Windows Hello boundary.
- Measure frame assembly and disk resource bounds on supported Windows hardware. Inspect signed-release and update requirements, the packaged artifact, pinned dependencies, and platform runtimes.

## Build and supply chain

Use Windows x64 with CPython 3.13.17 and install `packaging/windows-build-lock.txt` into the project virtual environment. Run `packaging/build_windows.ps1`. The script emits the executable, portable ZIP, a CycloneDX inventory of the pinned Python build distributions, and SHA-256 checksums. It scans the build and staging directories for app identity and history material. The checksums identify the resulting artifacts. Bit-for-bit reproduction across independent hosts has not been established.

`pip check` reported no dependency conflicts. The Open Source Vulnerabilities API batch query returned zero advisory IDs for the pinned Python distributions on December 10, 2026. The scan did not cover every native library in the executable. Authenticode, a managed installer, signed updates, and downgrade prevention remain Professional Distribution work. Independent assessment and physical two-PC verification remain open.
