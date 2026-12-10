# Physical Device Pairing, Sync, and Troubleshooting Guide (v0.2.1)

This beginner-friendly guide walks through connecting **two separate Windows computers** on the same Wi-Fi or home Ethernet network using **Universal Clipboard**.

---

## 1. Step-by-Step Pairing Between Two Windows Computers

### Before You Start
- Connect **Computer A** and **Computer B** to the **same home or office Wi-Fi router**.
- Launch **`UniversalClipboard.exe`** on both computers (see [WINDOWS_INSTALLATION_GUIDE.md](WINDOWS_INSTALLATION_GUIDE.md)).

### Pair Computer B to Computer A
1. **On Computer A** (displays the code):
   - Click **`+ Add Device`**.
   - Click **`Generate 6-Digit PIN`** (*"Show a pairing PIN on this device"*).
   - You will see a large 6-digit PIN (valid for 2 minutes) and **`Manual Fallback Address`** (for example, `192.168.4.177:47831`).
2. **On Computer B** (connects to Computer A):
   - Click **`+ Add Device`**.
   - Click **`Find Nearby Devices ->`** (*"Connect to another device"*).
   - Select **Computer A** from the **Nearby Devices** list and click **`Next: Enter PIN ->`**.
     - *(If Computer A does not appear within 5 seconds, click **▸ Advanced: Enter IP Address & Port Manually** and type the IP and Port shown on Computer A's PIN screen — e.g. `192.168.4.177` and `47831`.)*
   - Type the 6-digit PIN from Computer A and click **`Verify & Pair`**.
3. **Confirm Success**:
   - Both computers display **`Device Connected & Encrypted`** along with a matching 6-digit Security Verification Code (SAS).
   - Click **`Done`** on both windows.
   - The main screen on both computers should now show **`● Sync Active`** and **`🔒 End-to-End Encrypted`**.

---

## 2. Normal Copy & Paste Workflow

Once paired:
1. Copy text normally on **Computer A** (`Ctrl+C` in Notepad, Chrome, Edge, Word, etc.).
2. Switch to **Computer B** and press `Ctrl+V` — the copied text arrives automatically without clicking anything.
3. Copy text normally on **Computer B** (`Ctrl+C`), then paste (`Ctrl+V`) on **Computer A**.

### Privacy Reminders
- Click **`Pause Sync`** on the main screen before copying passwords, recovery codes, or sensitive banking details.
- Sensitive-content protection is **on by default** in **`⚙ Settings`**, but automatic pattern detection cannot catch every password or PIN.
- If you want to review incoming items before they overwrite your local clipboard, turn **off** *Automatically apply incoming content* in **`⚙ Settings`** — incoming clips will wait in the **Clipboard Inbox** until you click **`Apply to Clipboard`**.

---

## 3. Troubleshooting Common Two-Computer Issues

### Problem 1: "No nearby mDNS devices found" (or Manual Connection Times Out)
Check these four items (also built into the in-app **`Network Help`** button):

1. **Windows Network Profile Is Set to "Public" (Most Common Cause)**
   - Windows treats unfamiliar Wi-Fi networks as **Public** by default, which causes Windows Firewall to block mDNS discovery (`UDP 5353`) and incoming connections (`TCP 47831`).
   - Fix on **both** PCs:
     - Open **Windows Settings -> Network & internet -> Wi-Fi -> \<Your Wi-Fi Name\>**.
     - Change **Network profile type** from *Public network* to **Private network (Recommended)**.
   - Click **`Network Help` -> `Refresh & Retry Connections`** inside Universal Clipboard.

2. **Windows Firewall Blocked Incoming Access**
   - If you dismissed the firewall prompt earlier:
     - Open **Windows Security -> Firewall & network protection -> Allow an app through firewall**.
     - Click **Change settings**, locate **`UniversalClipboard`**, and verify **Private** is checked on both PCs.

3. **Full-Tunnel VPN Is Active on One or Both Computers**
   - Corporate or consumer VPNs often route all traffic through a remote tunnel, isolating the laptop from local LAN devices (`192.168.x.x`).
   - Disconnect the VPN (or enable *Allow local LAN access / Split tunneling* in your VPN client) and click **`Network Help` -> `Refresh & Retry Connections`**.

4. **Guest / Hotel / Campus Wi-Fi Client Isolation**
   - Many campus, enterprise, or router "Guest" Wi-Fi networks enable **AP / Client Isolation**, which forbids laptops on the same Wi-Fi from talking directly to one another.
   - Use a trusted private home Wi-Fi, Ethernet switch, or a phone mobile hotspot test if your primary router isolates clients.

### Problem 2: Connection Drops After Laptop Sleep / Wake
- When a laptop wakes from Sleep, Wi-Fi takes a few seconds to re-associate and may receive a new IP address.
- Universal Clipboard automatically checks for wake/IP changes and runs exponential-backoff reconnection. To reconnect immediately without waiting, click **`Network Help` -> `Refresh & Retry Connections`**.

### Problem 3: Windows Defender SmartScreen Prompt
- Unsigned prototype binaries trigger SmartScreen on first launch. Click **More info -> Run anyway** after verifying the file came directly from your build/download.

---

## 4. Physical Device Testing Checklist (For Two Windows Computers)

Use this checklist when validating `UniversalClipboard.exe` across your own two physical Windows PCs:

| Check | Procedure | Expected Result | Pass / Fail |
| :-: | :--- | :--- | :-: |
| **1. Clean Launch** | Launch `UniversalClipboard.exe` on PC #1 and PC #2 (no Python/Git installed on PC #2). | Both windows open without error and display distinct device names. | [ ] |
| **2. Discovery** | On PC #1 click `+ Add Device -> Generate 6-Digit PIN`. On PC #2 click `+ Add Device -> Find Nearby Devices ->`. | PC #1 appears in PC #2's *Nearby Devices* list with `[Physical]` label (or connects via Manual IP:Port). | [ ] |
| **3. Secure Pairing & SAS** | Enter wrong PIN once -> verify rejection; enter correct 6-digit PIN; check **both** confirmation screens. | Wrong PIN decrements attempts; valid PIN completes with **identical 6-digit SAS + matching Cert SHA-256 prefix on both PCs** and green `End-to-End Encrypted` banner. | [ ] |
| **4. Sync PC #1 -> PC #2** | Press `Ctrl+C` on synthetic text (`Test PC1 -> PC2 café ✓`) on PC #1; press `Ctrl+V` on PC #2. | Pastes exact Unicode text within ~10–100 ms; no infinite ping-pong loop. | [ ] |
| **5. Sync PC #2 -> PC #1** | Press `Ctrl+C` on synthetic multiline text on PC #2; press `Ctrl+V` on PC #1. | Pastes exact multiline text on PC #1 automatically. | [ ] |
| **6. Conflict / Inbox** | Enable *Inbox manual mode* (or copy within 1s on both PCs). | Remote item waits safely in **Clipboard Inbox**; clicking **Apply to Clipboard** applies without echoing back. | [ ] |
| **7. Restart Persistence** | Close and reopen `UniversalClipboard.exe` on PC #2. | PC #2 retains paired status & theme, reconnects automatically on port `47831`, and first copy syncs (not marked stale). | [ ] |
| **8. Sleep / Wake** | Put PC #2 to Sleep for 20s, wake it, wait ~10s (or click *Refresh & Retry*), then copy text. | Connection recovers automatically and clipboard sync resumes. | [ ] |
| **9. Pause & Privacy** | Click `Pause Sync` on PC #1 and copy `"PAUSE_TEST"`; resume and copy `"-----BEGIN PRIVATE KEY-----..."`. | Neither item is transmitted to PC #2 while paused or caught by sensitive filter. | [ ] |
| **10. Temp Disconnect vs. Revoke** | In `⚙ Settings`, click **Disconnect** for PC #2 -> verify sync stops while PC #2 stays paired -> click **Reconnect** -> hold an item in Inbox -> click **Remove**. | **Disconnect/Reconnect** resumes without re-pairing; **Remove** closes session immediately, wipes held Inbox items from PC #2, and requires a brand-new PIN to re-pair. | [ ] |
| **11. V0.2 -> V0.2.1 Upgrade** | Close V0.2.0 `.exe`, replace with V0.2.1 `.exe` on both PCs, and relaunch. | Both PCs retain existing identities/pairings cleanly without needing to re-pair. | [ ] |
