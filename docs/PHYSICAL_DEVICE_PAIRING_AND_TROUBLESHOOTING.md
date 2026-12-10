# Physical Device Pairing, Sync, and Troubleshooting Guide (v0.7.0)

This beginner-friendly guide walks through connecting **two or more separate Windows computers** on the same Wi-Fi or home Ethernet network using **Universal Clipboard**.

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
1. Copy text, rich text, or images normally on **Computer A** (`Ctrl+C`), then paste (`Ctrl+V`) on **Computer B** (and vice versa).
2. **Copy & Paste Files and Folders (`V0.4.0`)**:
   - Select one or more files and/or folders in **Windows File Explorer** on **Computer A** and press `Ctrl+C` (even if you pressed `Ctrl+X`, originals on Computer A are always preserved safely).
   - Switch to **Computer B**, open any destination folder in File Explorer, and press `Ctrl+V`.
   - For larger transfers, watch real-time progress, speed, and ETA inside **File & Folder Transfers** on the main screen (you can click **Cancel**, **Open Folder**, or **Copy to Clipboard** anytime; if auto-accept is turned off in **`⚙ Settings`**, click **Accept** or **Decline** first).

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

### Problem 2: Connection Drops After Laptop Sleep / Wake or Screen Lock
- **Sleep / Wake**: V0.2.2 listens directly to native Windows `WM_POWERBROADCAST` events, cleanly closes sockets on sleep (`System Entering Sleep`), restores the Win32 clipboard hook after wake, refreshes mDNS immediately and again after `+2.5s` for DHCP/Wi-Fi settling, and reconnects automatically without re-pairing.
- **Screen Lock**: While locked, Universal Clipboard pauses local capture (`Paused (Screen Locked)`) and holds incoming updates safely in **Clipboard Inbox** until you unlock Windows (configurable in **`⚙ Settings`**).
- If Wi-Fi takes longer than ~10 seconds to stabilize on a slow network, you can always click **`Network Help` -> `Refresh & Retry Connections`** for immediate retry.

### Problem 3: Windows Defender SmartScreen Prompt
- Unsigned prototype binaries trigger SmartScreen on first launch. Click **More info -> Run anyway** after verifying the file came directly from your build/download.

### Problem 4: Adding a 3rd+ PC, Managing Slow ("Degraded") Links, or Suspending/Blocking a Peer (`V0.6.0`)
- **Multi-PC Mesh**: Pair PC C cleanly with both PC A and PC B (`+ Pair New Device`). Because Universal Clipboard enforces strict zero-transitive-trust, pairing A<->B and B<->C never relays A's copies through B to C unless A and C are explicitly paired.
- **Degraded Status Badge**: If one laptop on congested Wi-Fi queues outbound updates or exceeds latency thresholds, it switches to **Degraded** (`Queue N`) while healthy PCs continue syncing unaffected. Check its signal strength or click **Disconnect** -> **Reconnect** once Wi-Fi settles.
- **Pause/Suspend One Device vs. Blocking Permanently**: Use **Suspend sync** on a single device card in **Devices** to temporarily stop sharing with just that PC without deleting trust keys (offline copies made while suspended do not replay on resume). Use **Block -> Confirm Block** to immediately drop its TLS session and refuse future reconnection or PIN pairing until explicitly unblocked under **Blocked Devices**.

---

## 4. Physical Device Validation Checklist (19 Checks — Two Windows Laptops)

Use only **synthetic, non-sensitive text** (e.g., `clip-test-01`, `café ✓ 🎯`).

| Check | Procedure | Expected Result | Pass / Fail |
| :-: | :--- | :--- | :-: |
| **1. Install Executable** | Copy V0.2.2 `UniversalClipboard.exe` to both laptops (allow Private Wi-Fi Firewall prompt on first run). | Application opens cleanly without Python/Git/Antigravity installed. | [ ] |
| **2. Existing Trust Upgrade** | Launch V0.2.2 on laptops previously paired on V0.2.0 / V0.2.1. | Paired devices remain listed without re-pairing; connects automatically (`● Connected`). | [ ] |
| **3. Bidirectional Sync** | Copy `"sync-A-to-B ✓"` on Laptop 1 (`Ctrl+C`) -> paste on Laptop 2 (`Ctrl+V`), then copy `"sync-B-to-A 🎯"` on Laptop 2 -> paste on Laptop 1. | Both directions arrive accurately with `● End-to-End Encrypted` banner. | [ ] |
| **4. Rapid Successive Copies** | Copy 5 distinct lines 0.3s apart (`item-1` through `item-5`) on Laptop 1. | Final paste on Laptop 2 equals `item-5` with zero infinite loop or crash. | [ ] |
| **5. Repeated Identical Copy** | Copy `"repeat-item"`, overwrite Laptop 2 clipboard with `"other"`, wait 2s, copy `"repeat-item"` again on Laptop 1. | Second copy re-syncs cleanly after debounce window expires. | [ ] |
| **6. Duplicate Launches** | While running on Laptop 1, double-click `UniversalClipboard.exe` 2–3 more times. | Existing window comes forward/restores; Task Manager shows only **one** running instance/profile engine. | [ ] |
| **7. Lock & Unlock Windows** | Press `Win+L` on Laptop 1; copy `"test-while-locked"` on Laptop 2; unlock Laptop 1. | While locked, Laptop 1 holds incoming item in Inbox (`Held while Windows screen was locked`) instead of applying blindly; after unlock, local copies resume normally. | [ ] |
| **8. Sleep & Wake Recovery** | Close lid / Sleep Laptop 2 for 20s, open lid & unlock, wait ~5–10s, then copy on both laptops. | Status recovers to `● Connected` automatically and bidirectional sync resumes **without restarting or re-pairing**. | [ ] |
| **9. Wi-Fi Disconnect / Reconnect** | Disable Wi-Fi on Laptop 2 for 15s (watch badge show `Reconnecting...` -> `Peer Unavailable`), then re-enable Wi-Fi. | Reconnects automatically within bounded backoff without restarting app. | [ ] |
| **10. App Restart Independence** | Quit `UniversalClipboard.exe` on Laptop 1, wait 5s, relaunch Laptop 1; repeat on Laptop 2. | Running peer moves to `Reconnecting...` / `Unavailable` cleanly, then returns to `● Connected` automatically on relaunch. | [ ] |
| **11. Computer Reboot Persistence** | Reboot Laptop 1 independently and launch `UniversalClipboard.exe` after signing in. | Identity & trusted peers persist via DPAPI; reconnects automatically to Laptop 2. | [ ] |
| **12. Temporary Disconnect** | Open `⚙ Settings` on Laptop 1 -> click **Disconnect** for Laptop 2 -> sleep/wake Wi-Fi -> click **Reconnect**. | Status stays `⏸ Disconnected (Temporary)` and does **not** auto-reconnect until clicking **Reconnect**. | [ ] |
| **13. Global Pause Sync** | Click **Pause Sync** on Laptop 1; copy `"PRIVATE_SKIP_123"` on Laptop 1; toggle Wi-Fi; click **Resume Sync**. | Nothing sends while paused and pending offline clipboard text is **not** retroactively leaked on Resume. | [ ] |
| **14. Permanent Revocation** | In `⚙ Settings`, click **Remove** for Laptop 2. | Active session closes immediately, held Inbox items from Laptop 2 vanish, and re-pairing PIN is required to reconnect. | [ ] |
| **15. Simultaneous Competing Edits** | Within ~1 second, copy `"from-L1"` on Laptop 1 and `"from-L2"` on Laptop 2. | Conflict guard holds competing item safely in Inbox instead of blindly clobbering active copy (`fresh_local_copy_protected`). | [ ] |
| **16. Stale Clipboard Check After Offline** | With Wi-Fi off on Laptop 2, copy `"offline-secret"` on Laptop 1; 10s later reconnect Wi-Fi on Laptop 2 without copying again. | `"offline-secret"` is **not** silently pushed after reconnection (privacy-first offline discard). | [ ] |
| **17. RAM & CPU Monitoring** | Open Windows Task Manager -> **Details / Processes** -> inspect `UniversalClipboard.exe` over 2 minutes idle & light copying. | Steady-state CPU ~0% idle (`<0.5%`); zero unbounded RAM creep. | [ ] |
| **18. Physical Sync Latency (Skew-Free)** | Open `>_ Dev` mode (`Testing & Simulator` -> check `Last Receipt RTT`) OR perform round-trip manual ping-pong (copy on L1, trigger immediate copy on L2, halve RTT/2) over 10 trials. | Eliminates wall-clock skew between laptops; verify real LAN round-trip / 2 latency (aspirational LAN target <50 ms median). | [ ] |
| **19. Zero-Intervention Normal Recovery** | Confirm across Checks #8–#10 that normal sync recovers automatically without re-pairing or restarting the `.exe`. | Zero manual restarts or new PIN pairings needed across Wi-Fi toggle, sleep/wake, or single-app restart. | [ ] |
| **20. Hide-to-Tray Background Sync (V0.2.3)** | Click `X` on Laptop 1's window -> copy text on both Laptop 1 & Laptop 2 -> double-click notification-area tray icon. | Clipboard syncs bidirectionally while window is hidden; reopening window shows intact active session without reconnecting; tray menu shows Connected status. | [ ] |
| **21. Explicit Tray Exit vs. Duplicate Restore (V0.2.3)** | While hidden in tray, launch `UniversalClipboard.exe` again -> verify existing window pops back without a second process -> right-click tray -> **Exit Universal Clipboard**. | Only one instance runs; **Exit Universal Clipboard** cleanly removes tray icon and stops sync. | [ ] |
| **22. Opt-In Sign-In Autostart (V0.2.3)** | Enable *Start automatically when I sign in to Windows* in `⚙ Settings`, sign out/reboot Laptop 1, wait 5s after login, then copy on Laptop 2 and double-click tray icon. | Starts silently in tray (`--background`), auto-connects to Laptop 2, and receives copies cleanly with zero duplicate instance. | [ ] |
| **23. Formatted Rich Text Across Apps (V0.3.0)** | Copy bold/italic/colored text + hyperlinks + table/list from **Chrome/Edge** or **Microsoft Word**, then paste (`Ctrl+V`) on Laptop 2 into **Word**, **Outlook**, **Google Docs**, **VS Code**, and **Notepad**. | Word/Outlook/Docs preserve bold/color/links/table formatting via `HTML Format`/`Rich Text Format`; Notepad and VS Code gracefully receive plain UTF-8 fallback (`CF_UNICODETEXT`). | [ ] |
| **24. Lossless Screenshots & Transparent PNGs (V0.3.0)** | Take a screenshot in **Windows Snipping Tool** or copy a transparent image from **Chrome/Edge/Paint** on Laptop 1 -> paste into **Microsoft Paint**, **Word**, **PowerPoint**, and **Snipping Tool** on Laptop 2. | High-resolution bitmap and alpha transparency paste without distortion or noticeable blur (`PNG` + `CF_DIBV5` + `CF_DIB` compatibility); Developer Mode counters increment `Img` TX/RX. | [ ] |
| **25. Safe Handling of File Copy & Oversized Payloads (V0.3.0)** | Copy a file in **Windows File Explorer** (`Ctrl+C`), and separately test an oversized image (`>16 MiB` raw payload). | Both skip safely with clear status/trace (`UNSUPPORTED_FORMAT` / payload size bound) without crashing, hanging, or corrupting the existing clipboard on Laptop 2. | [ ] |
| **26. V0.3.1 Background Sync After Clicking `X` & Offline No-Replay** | Click `X` on Laptop 1's window -> copy 3 different snippets (`Before`/`After`) from Notepad/Browser -> verify Laptop 2 receives all 3 immediately; then click **Disconnect** (or disable Wi-Fi) on Laptop 2 -> copy `"Offline_Synth_No_Replay"` on Laptop 1 -> reconnect -> verify Laptop 2 does **NOT** receive `"Offline_Synth_No_Replay"`, while a fresh post-reconnect copy syncs immediately. | Clicking `X` hides to tray with uninterrupted Win32 sync; offline copy never replays on reconnect, and newly copied items sync normally. | [ ] |
| **27. V0.3.1 Synthetic Dummy API Key Protection** | Copy a synthetic dummy key such as `sk-dummyOpenAIStyleKey1234567890` or `api_key=dummy_api_key_987654` on Laptop 1 (plain text and browser/HTML selection). | Blocked locally before transmission (`Policy Block` counter increments in `>_ Dev`); Laptop 2's clipboard remains unchanged and zero key plaintext appears in logs. | [ ] |
| **28. V0.3.1 Direct Trust Revocation From Main Screen & Settings** | Click **Revoke Trust** directly on Laptop 2's row inside Laptop 1's **Paired Devices** card -> copy text on Laptop 2 -> reopen Laptop 1. | Active encrypted session drops immediately, subsequent copies/reconnects fail until explicitly re-paired via PIN, and revocation persists across app restarts. | [ ] |
| **29. File & Multi-File Copy/Paste (`V0.4.0`)** | Select 2+ test files in File Explorer on Laptop 1 -> `Ctrl+C` -> open a test folder on Laptop 2 -> `Ctrl+V` (and verify SHA-256 / content match + non-overwrite when pasting a second time). | Both files paste cleanly with exact contents; original files on Laptop 1 remain untouched; staged files coexist safely without silent overwrites. | [ ] |
| **30. Nested & Empty Folders, Unicode & Zero-Byte Files (`V0.4.0`)** | Copy a folder containing nested subdirectories, an empty folder, a 0-byte file, and Unicode filenames (`café 🚀.txt`) from Laptop 1 -> `Ctrl+V` on Laptop 2. | Entire folder tree, empty subdirectory, 0-byte file, and Unicode names arrive intact. | [ ] |
| **31. Large File Streaming + Mid-Stream Text Preemption (`V0.4.0`)** | Start copying a large file (`50–250 MiB`, exceeding the 16 MiB clipboard limit) from Laptop 1; while the **File & Folder Transfers** bar is streaming, copy plain text `"mid-stream-hello"` on Laptop 1 -> paste in Notepad on Laptop 2 -> then let the file finish and `Ctrl+V` into Explorer. | Plain text arrives within milliseconds without waiting for the large file; File Transfers card shows live MB/s & ETA; once `Ready to paste (Ctrl+V)`, File Explorer pastes the complete large file without corruption. | [ ] |
| **32. Explorer `Ctrl+X` Safety & Symlink Rejection (`V0.4.0`)** | Press `Ctrl+X` on a synthetic test file on Laptop 1 -> paste on Laptop 2; separately attempt copying a folder with a directory junction/symlink if desired. | Source file on Laptop 1 is **never** deleted (`DROPEFFECT_COPY` published on Laptop 2); symlinks/junctions are rejected safely. | [ ] |
| **33. Manual File Approval & Mid-Stream Cancel (`V0.4.0`)** | In **`⚙ Settings`** on Laptop 2, uncheck *Automatically accept incoming files*; copy a file on Laptop 1 -> click **Accept** (and repeat with **Decline** or **Cancel** mid-transfer). | Transfer waits in `Waiting your approval`, stages on **Accept**, and aborts cleanly with zero partial files left when declined/cancelled. | [ ] |
| **34. Offline File Copy No-Replay (`V0.4.0`)** | Temporarily **Disconnect** Laptop 2, select & copy a synthetic file on Laptop 1 (`Ctrl+C`), wait 5s, click **Reconnect** on Laptop 1/2. | Offline file selection does **NOT** transmit retroactively upon reconnect; a fresh `Ctrl+C` afterwards syncs normally. | [ ] |
| **35. Multi-Device 3+ PC Mesh Sync & Non-Forwarding (`V0.6.0`)** | Launch packaged V0.6.0 `UniversalClipboard.exe` on **Laptops A, B, and C** (`A<->B`, `A<->C`, `B<->C` all paired); copy `"mesh-v06-test"` on A -> paste on B & C; then keep a 4th laptop D paired **only** with A (`A<->D`) and copy on B. | Copies on A reach both B and C cleanly; copies on B reach A only and never forward/leak to D. | [ ] |
| **36. Per-Device Suspend / Resume Isolation (`V0.6.0`)** | On Laptop A (**Devices**), toggle **Suspend sync** ON for Laptop C -> copy `"while-c-suspended"` on A -> paste on B -> toggle **Suspend sync** OFF for C -> copy `"after-c-resumed"` on A. | Laptop B receives both items immediately; Laptop C never receives `"while-c-suspended"` (even after resume) and receives `"after-c-resumed"` normally. | [ ] |
| **37. Persistent Device Block & Unblock Re-Pair (`V0.6.0`)** | On Laptop A (**Devices**), click **Block -> Confirm Block** on Laptop C -> try reconnecting or initiating PIN pairing from C -> restart A -> click **Unblock** on A -> pair again with PIN. | Active session terminates immediately, reconnects/pairings fail while blocked across restarts, and unblocking requires explicit fresh PIN pairing before sync resumes. | [ ] |
| **38. Multi-Peer Shared File Transfer + Partial Cancel (`V0.6.0`)** | With A paired to B and C (C set to manual approval or cancelling mid-transfer), copy a large file (`50–100 MiB`) in Explorer on A and click **Decline**/**Cancel** on C while letting B finish. | Laptop B completes with matching file content (`Ctrl+V` into Explorer) unaffected by C declining/cancelling mid-transfer. | [ ] |
| **39. History Capture, Search & Image/Rich Recall (`V0.7.0`)** | Copy text, a URL (`https://example.org`), formatted HTML from a browser, and a screenshot (`Win+Shift+S`) on Laptop 1; open **History (`Ctrl+H`)**, filter by **Images** / **Links**, preview thumbnail & plain-text extract, pin/tag one snippet, and double-click to copy back. | All item types appear with correct app/source labels & image thumbnails, double-clicking updates clipboard cleanly without creating duplicate loops, and items survive restarting `UniversalClipboard.exe`. | [ ] |
| **40. Global Quick History Picker `Ctrl+Alt+V` (`V0.7.0`)** | Focus **Notepad** on Laptop 1, press **`Ctrl+Alt+V`**, type a partial keyword, press **Enter**, then press `Ctrl+V` in Notepad; also confirm **`Win+V`** still opens native Windows clipboard history. | Floating picker opens near cursor, `Enter` copies item & returns focus to Notepad without hijacking native `Win+V`. | [ ] |
| **41. App & Privacy History Exclusions (`V0.7.0`)** | Add `notepad.exe` (or KeePass/1Password) to **Settings -> Excluded apps (.exe)** and click **Save Exclusions**; copy `"excluded-test-99"` in Notepad and also copy a dummy `sk-dummyOpenAIStyleKey1234567890`; restart and inspect **History**. | Neither item appears in Clipboard History or raw files under `%LOCALAPPDATA%\UniversalClipboard\default\history\`. | [ ] |
| **42. Opt-In History Sync & Live Clipboard Safety (`V0.7.0`)** | Confirm Laptop 1 already has older history (`"OldPreSyncItem"`), copy `"LiveTargetB"` onto Laptop 2's clipboard, then enable *Opt-in incremental history sync* in Settings on both laptops and copy `"NewDeltaItem"` on Laptop 1. | `"OldPreSyncItem"` is NOT bulk-dumped onto Laptop 2, `"LiveTargetB"` remains on Laptop 2's clipboard until pasted, and `"NewDeltaItem"` appears in Laptop 2's **History** with Laptop 1 attribution. | [ ] |
| **43. History Clear & Device Revocation Cleanup (`V0.7.0`)** | Revoke Laptop 1 on Laptop 2 (**Devices -> Revoke Trust**), then test **Clear Category** and **Clear Non-Pinned** in **Settings -> Clipboard History**. | Unpinned remote items from Laptop 1 are purged cleanly on revocation, pinned snippets survive **Clear Non-Pinned**, and category clear deletes only matching items. | [ ] |
