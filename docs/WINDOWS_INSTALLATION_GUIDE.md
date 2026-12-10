# Windows Installation, Transfer, and Removal Guide (v0.2.2)

This guide explains how to run **Universal Clipboard** on two physical Windows 10 or Windows 11 computers **without installing Python, Git, or developer tools**.

---

## 1. Obtaining the Application

1. Download or locate either:
   - **`UniversalClipboard.exe`** (standalone single-file application), or
   - **`UniversalClipboard-v0.2.2-win64-portable.zip`** (contains `UniversalClipboard.exe` + user, security & reliability guides).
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
├── settings.json                       # UI theme & toggle preferences (contains NO secrets)
└── secrets\
    ├── device_ed25519_pkcs8.dpapi      # Private device key (locked to your Windows account via DPAPI)
    └── trusted_peers.dpapi             # Paired devices & shared secrets (locked via DPAPI)
```

Because keys and secrets are protected by Windows **DPAPI** (`CryptProtectData`), copying this folder to another user account or another PC cannot decrypt the private keys.

---

## 4. Rebuilding the Executable from Source (Optional)

Developers who want to rebuild `UniversalClipboard.exe` cleanly from source:

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\build_windows.ps1
```

This script generates `packaging/assets/uclip.ico`, compiles `dist/UniversalClipboard.exe` with PyInstaller, verifies zero secret files exist in `build/` or `dist/`, and builds `dist/UniversalClipboard-v0.2.2-win64-portable.zip`.

---

## 5. Updating Both Physical PCs to V0.2.2 & Compatibility

- **Backward Compatibility with Existing Pairings**: V0.2.2 preserves all real V0.2.0 and V0.2.1 Ed25519 identities, DPAPI secrets, `trusted_peers.dpapi` pairing records, and `settings.json` toggles seamlessly. No re-pairing is required unless DPAPI data was corrupted or cleared.
- **How to Update Safely**:
  1. Close Universal Clipboard on **Computer A** and **Computer B**.
  2. Replace the old `UniversalClipboard.exe` with the new V0.2.2 `UniversalClipboard.exe` on both machines.
  3. Optionally verify the file hash before launching: `(Get-FileHash .\UniversalClipboard.exe -Algorithm SHA256).Hash`.
  4. Re-open both instances — previously paired devices, saved settings, and permissions load automatically (with V0.2.2 adding single-instance focus protection, sleep/wake recovery, and screen-lock sync pause by default).

---

## 6. Clean Removal / Uninstallation

Universal Clipboard makes no registry modifications and runs no hidden background Windows service:

1. Close the **Universal Clipboard** window on the computer (which stops listening immediately).
2. Delete **`UniversalClipboard.exe`** (and any shortcut you created).
3. Optionally delete all local identities, paired device records, and saved settings by removing:
   ```text
   %LOCALAPPDATA%\UniversalClipboard
   ```
   *(Press `Win+R`, type `%LOCALAPPDATA%`, press Enter, and delete the `UniversalClipboard` folder.)*
4. Optionally open **Windows Security -> Firewall & network protection -> Allow an app through firewall** and remove the `UniversalClipboard` entry.
