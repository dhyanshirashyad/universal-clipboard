# Universal Clipboard V0.5 — Design System & Frontend Architecture

This document records the frontend technology evaluation, original visual design language, design tokens, reusable UI components, and presentation architecture introduced in **Universal Clipboard V0.5.0**.

---

## 1. Frontend Framework Evaluation

Before redesigning the UI, V0.5 evaluated the existing Tkinter implementation alongside modern Windows desktop frameworks against visual capability, native Windows 10/11 integration, smooth animation, high-DPI scaling (100%–200%), MSAA/UIA accessibility, packaging footprint, licensing, and future cross-platform portability (macOS/Linux):

| Criterion | Existing Tkinter / ttk | **PySide6 (Qt 6.12 Widgets + QPainter + SVG)** | WinUI 3 / Windows App SDK | WPF (.NET 8) | Tauri v2 (Rust + WebView2) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Visual Fidelity & Elevation** | Flat 1px rectangles, aliased edges, limited QSS/alpha | **Anti-aliased custom painting, vector SVG, crisp cards/badges, DWM titlebar** | Native Mica/Acrylic & fluent controls | Rich templates/vectors | Full Chromium CSS |
| **HiDPI Scaling (100%–200%)** | Blurry Tk bitmaps & inconsistent Tk widget metrics | **First-class `PassThrough` DPI scaling + multi-DPR vector pixmaps** | Native Win11 DPI | Native Win11 DPI | WebView DPI |
| **Animations & Micro-Interactions** | Manual `after()` frame timers, visible flicker | **`QPropertyAnimation` / `QVariantAnimation` (`OutCubic`), respects OS reduced-motion** | Composition animations | Storyboards | CSS/WAAPI |
| **Accessibility (UIA / Keyboard)** | Minimal focus rings & weak ttk screen-reader metadata | **Native Win32 UIA bridge, explicit `accessibleName`, `StrongFocus` tab order** | Full Win32 UIA | Full UIA | ARIA via WebView |
| **Python Backend Compatibility** | Native in-process | **Native in-process (`Signal`/`QueuedConnection` bridge to `ApplicationController`)** | Requires Python/.NET IPC bridge | Requires CLR/IPC bridge | Requires Rust core or localhost RPC |
| **Build Toolchain Availability** | Built-in | **Pure `pip install PySide6`; zero C#/Rust compiler needed** | Unavailable (`dotnet` absent) | Unavailable (`dotnet` absent) | Unavailable (`rustc`/`cargo` absent) |
| **Cross-Platform Future (V0.9+)** | Poor macOS visuals, X11 issues | **Windows, macOS (`NSWindow`), Linux (Wayland/X11) with shared codebase** | Windows-only | Windows-only | Desktop cross-platform |
| **Licensing & Control** | PSF | **LGPLv3 + original QSS/widget code (explicitly avoided GPL `PySide6-Fluent-Widgets`)** | MIT | MIT | MIT/Apache-2.0 |

### Decision
Universal Clipboard V0.5 migrates the desktop frontend from **Tkinter** to **PySide6 (`Qt 6.12 Widgets + QtSvg`)** paired with an **original, zero-GPL-dependency Design System (`src/uclip/ui/`)**. Unused heavy Qt modules (`QtWebEngine*`, `QtPdf*`, `QtQuick*`, `QtQml*`, `QtMultimedia*`, `Qt3D*`, `QtCharts`, `QtSql`, `QtNetwork`) and `tkinter`/`tcl`/`tk` are excluded at package time in [`packaging/universal_clipboard.spec`](../packaging/universal_clipboard.spec), while [`WindowsSystemTray`](../src/uclip/app/tray_icon.py) remains pure Win32 `Shell_NotifyIconW` for zero-overhead background residency and instant `HWND` wake recovery.

---

## 2. Original Brand Identity ("Clipboard Continuity")

- **Geometric Emblem**: Rounded cobalt-to-teal tile (`#1D4ED8` -> `#0F766E`) framing a translucent back continuity card and opaque foreground sheet with dark slate clasp (`#0F172A`) and emerald-teal continuity seal (`#14B8A6`).
- **Unified Asset Surfaces**: Rendered in-memory via vector SVG ([`src/uclip/ui/icons.py`](../src/uclip/ui/icons.py)) for window chrome and sidebars, synchronized via matching RGBA rasterizers for Windows `.ico` ([`packaging/make_icon.py`](../packaging/make_icon.py)) and live state tray badges ([`render_tray_icon_png`](../src/uclip/app/tray_icon.py)).

---

## 3. Centralized Design System Tokens

All tokens live centrally in [`src/uclip/ui/tokens.py`](../src/uclip/ui/tokens.py) and compile dynamically into Qt Style Sheets (`DesignSystem.compile_stylesheet()`).

### Color Themes (`Light`, `Dark`, and Automatic `System`)
- `ThemeMode.SYSTEM` reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize` (`AppsUseLightTheme`) at launch, defaulting fresh installations to Windows' active Light or Dark appearance.
- Both `LIGHT_COLORS` and `DARK_COLORS` are verified by automated WCAG 2.1 AA contrast assertions in [`tests/test_ui_v050.py`](../tests/test_ui_v050.py):
  - `text_primary` vs `canvas_bg` / `card_bg` >= `7.0:1`
  - `text_secondary` & `text_muted` vs `card_bg` >= `4.5:1`
  - Primary button text (`#FFFFFF`) vs `accent` (`#2563EB`) >= `4.5:1` in both themes
  - Semantic status pills (`success`, `danger`) vs their tinted pill backgrounds >= `4.5:1`
- Native Windows 10/11 window frame chrome uses `dwmapi.dll` (`DWMWA_USE_IMMERSIVE_DARK_MODE` + `DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`) on the main window and every modal dialog.

### Typography, 4px Grid Spacing, Radii & Motion
- **UI Font Stack**: `Segoe UI Variable, Segoe UI, Arial, sans-serif` (`20px` display, `15px` headings, `13px` body, `11px` small metadata)
- **Monospace Stack**: `Cascadia Mono, Consolas, Courier New, monospace` (pairing PINs, LAN IPs, fingerprints, telemetry counters)
- **Spacing Grid**: `4 / 8 / 12 / 16 / 20 / 24 px`
- **Corner Radii**: `6px` small inputs/badges, `8px` controls/pills, `12px` surface cards
- **Reduced Motion**: Probes `SPI_GETCLIENTAREAANIMATION` (`0x1042`). When Windows animations are disabled, view cross-fades and `ToggleSwitch` transitions complete cleanly in `0 ms`.

---

## 4. Reusable Component Library & MVVM Boundaries

### Separation of Concerns
- **`src/uclip/ui/viewmodels.py`**: Pure-Python projection layer converting immutable `AppStatusSnapshot` records into `DashboardVM`, `DeviceItemVM`, `ActivityItemVM`, `TransferItemVM`, and `SettingsVM` with zero Qt imports.
- **`src/uclip/ui/components.py`**:
  - `SurfaceCard` / `SubCard`: Two-tier elevated containers cleanly separating content blocks from background canvas.
  - `SectionHeader`: Consistent page title, muted subtitle, and right-aligned action strip.
  - `StatusPill`: Icon + text semantic chip (`Connected`, `Paused`, `Locked`, `Security Rejected`, etc.) — never communicates state by color alone.
  - `ActionButton`: Four consistent variants (`primary`, `secondary`, `ghost`, `danger`) with automatic ampersand escaping (`&` -> `&&`) and dynamic theme-matched SVG icons.
  - `ToggleSwitch`: Smooth animated pill switch with accessible names and keyboard `StrongFocus` indicator ring.
  - `SidebarNavButton`: Left-rail navigation tab with `3px` active indicator bar, vector icon, shortcut tooltip, and live count badge.
  - `AnimatedProgressBar`, `EmptyStatePanel`, `ErrorBanner`, `ToastManager`.

---

## 5. Information Architecture & Keyboard Shortcuts

| Surface | Path / Class | Core Role & Key Actions |
| :--- | :--- | :--- |
| **Main Window Shell** | `UniversalClipboardWindow` | `218px` left navigation rail, live status footer pill, tray close/hide parity (`780x540` min responsive width). |
| **Overview (`Ctrl+1`)** | `DashboardView` | Hero status & security posture (`TLS 1.3 + DPAPI`), Pause/Resume (`Ctrl+P`), Pair/Send Files quick actions, 3-metric strip, responsive Paired Devices + Recent Activity cards. |
| **Devices (`Ctrl+2`)** | `DevicesView` | Explicit cryptographic trust banner, peer cards (Windows PC vs Simulated badge), send/receive toggles, Disconnect/Reconnect, inline-confirmed **Revoke Trust**. |
| **Activity & Inbox (`Ctrl+3`)** | `ActivityView` | `All` / `Pending Approval` / `Applied` filter pills, format chips (`Text`, `HTML`, `RTF`, `PNG`), safe plaintext preview (zero script execution), Apply/Dismiss controls. |
| **File Transfers (`Ctrl+4`)** | `TransfersView` | V0.4 streaming queue (`128 KiB` chunks), direction & peer badges, MB/s, MiB, ETA, Accept/Decline/Cancel, Copy to Clipboard, Open Staging Folder, Clear Staged cache. |
| **Settings (`Ctrl+5`, `Ctrl+,`)** | `SettingsView` | Categorized Appearance (`Light` / `Dark` / `System`), Sync rules, File caps, Privacy & Security (with honest heuristic limitation note), Tray/Autostart, Notifications, Device Identity. |
| **Pairing Wizard** | `GuidedPairingDialog` | Stepper (`1 Mode` -> `2 Locate` -> `3 Verify PIN` -> `4 Connected`), mDNS list + collapsible manual IP/port, timer bar, mutual 6-digit SAS + TLS cert fingerprint verification. |
| **Developer Console (`Ctrl+D`)** | `DeveloperDialog` | Non-modal Telemetry & Connections, Synthetic/Virtual Clipboard runner, filterable redacted security trace logs. |
| **Network Diagnostics** | `NetworkHelpDialog` | Ranked NIC IPs, Public/Private Firewall badge, actionable checklist, Refresh & Retry trigger. |
