# Windows Installation, Transfer, and Removal Guide (v0.7.0)

This guide explains how to run **Universal Clipboard** on two physical Windows 10 or Windows 11 computers **without installing Python, Git, or developer tools**.

---

## 1. Obtaining the Application

1. Download or locate either:
   - **`UniversalClipboard.exe`** (standalone single-file application), or
   - **`UniversalClipboard-v0.7.0-win64-portable.zip`** (contains `UniversalClipboard.exe` + clipboard history user guide, file transfer, format compatibility, security & reliability guides).
2. Extract the `.zip` file if you downloaded the archive, then copy **`UniversalClipboard.exe`** to both of your Windows computers (for example via a USB flash drive, OneDrive, or local shared folder).
3. Recommended folder on each PC:
   - Create a simple folder such as `C:\Users\<YourName>\Apps\UniversalClipboard\` (or keep `UniversalClipboard.exe` on your Desktop or Downloads folder).

> **Zero Secrets Bundled**: `UniversalClipboard.exe` is completely clean — it contains **no** encryption keys, device IDs, paired-device lists, or clipboard data. Each computer generates its own unique cryptographic identity the first time you launch it.

---

## 2. Launching for the First Time

1. Double-click **`UniversalClipboard.exe`** on Computer 1, and double-click **`UniversalClipboard.exe`** on Computer 2.
2. **If Windows Defender SmartScreen appears** (*"Windows protected your PC"*):
   - Because this prototype `.exe` is not signed with a commercial Microsoft Authenticode certificate, SmartScreen may warn on unsigned executables.
   - Click **More info** -> **Run anyway** (only if you built or downloaded it directly from this trusted project).
3. **If Windows Defender Firewall prompts** (*"Windows Defender Firewall has blocked some features of this app"*):
   - Check **Private networks** (home or work Wi-Fi/Ethernet).
   - Leave **Public networks** unchecked unless you explicitly understand that public coffee-shop Wi-Fi exposes port `47831` to neighbors on that Wi-Fi.
   - Click **Allow access**.
4. Wait 1–2 seconds for the desktop window to appear. It automatically listens on TCP port **`47831`** (or an alternate port if `47831` is already occupied on the same PC).

---

## 3. Where Your Settings & Keys Are Stored (Persistence)

Universal Clipboard stores all per-computer files strictly inside your Windows user profile:

```text
%LOCALAPPDATA%\UniversalClipboard\default\
├── device_cert.pem                     # Public self-signed X.509 certificate (unique to this PC)
├── settings.json                       # UI theme, sync & history preferences (contains NO secrets)
├── history\
│   ├── history.db                      # SQLite WAL index (AEAD-encrypted rows & blinded search HMACs)
│   ├── blobs\                          # Deduplicated ChaCha20-Poly1305 payload files (.uclipenc)
│   └── thumbs\                         # Encrypted PNG image thumbnails (.uclipenc)
├── staging\
│   ├── .incomplete\                    # Temporary partial transfer chunks (auto-cleaned on startup/cancel)
│   └── ready\                          # Verified received files & folders referenced by Explorer Ctrl+V
└── secrets\
    ├── device_ed25519_pkcs8.dpapi      # Private device key (locked to your Windows account via DPAPI)
    ├── history_master_key_v1.dpapi     # 256-bit clipboard history vault key (locked via DPAPI)
    └── trusted_peers.dpapi             # Paired devices, blocklist & shared secrets (locked via DPAPI)
```

Because keys and secrets are protected by Windows **DPAPI** (`CryptProtectData`), copying this folder to another user account or another PC cannot decrypt the private keys.

---

## 4. Rebuilding the Executable from Source (Optional)

Developers who want to rebuild `UniversalClipboard.exe` cleanly from source:

```powershell
.\.venv\Scripts\python.exe -m pip install -r .\packaging\windows-build-lock.txt
powershell -ExecutionPolicy Bypass -File .\packaging\build_windows.ps1
```

The script builds the standalone executable and versioned portable ZIP in `dist/`, scans for app secrets and partial transfers, and writes SHA-256 checksums and a build dependency inventory.

---

## 5. Updating Both Physical PCs to V0.7.0 & Compatibility

- **Backward Compatibility with Existing Pairings**: V0.7.0 preserves all real V0.2.0 – V0.6.0 Ed25519 identities, DPAPI secrets, `trusted_peers.dpapi` pairing & blocklist records, and `settings.json` toggles seamlessly. No re-pairing is required unless DPAPI data was corrupted or cleared.
- **Persistent Encrypted History & Quick Hotkey (`V0.7.0`)**: Local clipboard history is stored encrypted under `%LOCALAPPDATA%\UniversalClipboard\default\history\`; opt-in incremental history sync across devices stays **OFF by default** until toggled in **Settings -> Clipboard History, Privacy & Retention**. Press **`Ctrl+Alt+V`** from anywhere (or open the system tray menu) for Quick History recall without overriding Windows' `Win+V`. See [CLIPBOARD_HISTORY_USER_GUIDE.md](CLIPBOARD_HISTORY_USER_GUIDE.md).
- **File, Folder, Rich Text & Image Transfers**: Both laptops should run **V0.4.0+** to exchange files and folders seamlessly (`Ctrl+C` -> `Ctrl+V` in Windows File Explorer, default `512 MiB` limit configurable in **`⚙ Settings`**). Plain-text, rich-text, and image synchronization remain backward compatible. See [FILE_TRANSFER_ARCHITECTURE.md](FILE_TRANSFER_ARCHITECTURE.md) and [CLIPBOARD_FORMATS_AND_COMPATIBILITY.md](CLIPBOARD_FORMATS_AND_COMPATIBILITY.md).
- **System Tray, Revocation & Optional Startup Behavior**:
  - Closing the window (`X`) hides Universal Clipboard to the Windows system tray by default so clipboard sync and transfers continue in the background. Right-click the tray icon -> **Exit Universal Clipboard** (or click **Exit App** in the footer) to quit completely.
  - Each paired device on the main screen shows **Disconnect** / **Reconnect** and **Revoke Trust** buttons (also accessible in **`⚙ Settings`** with mouse-wheel scroll support).
  - You can wipe staged incoming files anytime via **`⚙ Settings` -> Clear Staged Files**.
  - Automatic Windows startup on sign-in is **disabled by default**; you can opt in inside **`⚙ Settings` -> System Tray, Startup & Notifications** (writes a non-admin per-user Run entry under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` using `--background`).
- **How to Update Safely**:
  1. Right-click any running tray icon and choose **Exit Universal Clipboard** on **Computer A** and **Computer B**.
  2. Replace the old `UniversalClipboard.exe` with the V0.4.0 `UniversalClipboard.exe` on both machines.
  3. Optionally verify the file hash before launching: `(Get-FileHash .\UniversalClipboard.exe -Algorithm SHA256).Hash`.
  4. Re-open both instances — previously paired devices, saved settings, and permissions load automatically.

---

## 6. Clean Removal / Uninstallation

Universal Clipboard requires no administrator privileges:

1. In **`⚙ Settings`**, uncheck **Start automatically when I sign in to Windows** (if you enabled it) to remove the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` `UniversalClipboard` entry cleanly.
2. Right-click the system tray icon -> **Exit Universal Clipboard** (or click **Exit App**).
3. Delete **`UniversalClipboard.exe`** (and any shortcut you created).
4. Optionally delete `%LOCALAPPDATA%\UniversalClipboard` and remove the `UniversalClipboard` entry from Windows Firewall.
