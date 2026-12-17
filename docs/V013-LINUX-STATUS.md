# V0.13 · Native Linux Integration

Branch `v0.13-linux`.

## Architecture & Backends

Universal Clipboard on Linux runs as an independent, peer-symmetric Python agent (`uclip daemon --headless` or `uclip gui --background`) using the shared TLS 1.3 + Ed25519 + ChaCha20-Poly1305 transport, Lamport clock ordering, LoopGuard, and privacy filtering.

- **X11 ([linux_x11.py](../src/uclip/clipboard/linux_x11.py)):** Event-driven `XFixes` selection change notifications (`libX11` + `libXfixes` via `ctypes`, zero idle polling) with `xclip`/`xsel` fallback, fail-closed `TARGETS` privacy checks (before and after read to mitigate TOCTOU races), `x-kde-passwordManagerHint` / `ConcealedType` / `TransientType` exclusion, and own-write echo suppression.
- **Wayland ([linux_wayland.py](../src/uclip/clipboard/linux_wayland.py)):** Event-driven `wl-paste --watch` monitoring on compositors verified to expose `ext-data-control-v1` or `wlr-data-control-unstable-v1` (via `wayland-info` registry globals when available plus compositor/protocol checks), fail-closed pre/post-read type enumeration, and explicit rejection of unsupported compositors like GNOME Mutter.
- **Autostart, Headless Pairing, & Secrets:** [LinuxStartupManager](../src/uclip/app/startup.py) writes standard-user XDG Autostart (`~/.config/autostart/universal-clipboard.desktop`) and `systemd --user` (`~/.config/systemd/user/universal-clipboard.service`) units. [LinuxSecretServiceStore](../src/uclip/storage/secret_store.py) fails closed on `secret-tool` errors (never silently downgrading to unencrypted files), while `PosixFileSecretStore` creates `0o600` temp files atomically in `0o700` directories when explicitly selected without an OS keyring. [SingleInstanceGuard](../src/uclip/app/single_instance.py) uses `fcntl.flock` on POSIX, and `uclip daemon --pair-pin` prints the full `uclip-pair://v2` invitation URI.

## Linux Environment Compatibility Matrix

| Environment | Protocol / Mechanism | Native Level | Notes |
| --- | --- | --- | --- |
| **X11** (any DE/WM) | `XFixes` + `xclip` / `xsel` | **Level 4** | Full automatic background sync. |
| **KDE Plasma (KWin 6.7+)** | `ext-data-control-v1` (`wl-clipboard` 2.3+) | **Level 4** | Full automatic background sync. |
| **Sway / Hyprland / wlroots** | `ext-data-control-v1` / `wlr-data-control` | **Level 4** | Full automatic background sync. |
| **GNOME (Mutter Wayland)** | None (no data-control protocol) | **Level 1** | Explicitly reported as restricted; background capture disabled without root/bypasses. |
| **Headless / SSH / Container** | No `DISPLAY` / `WAYLAND_DISPLAY` | **Level 0** | Reported as `linux_unavailable`. |

## Installation & Testing on Linux

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
# Wayland (KDE/Sway/Hyprland): install wl-clipboard (>= 2.3.0 for KWin ext-data-control-v1)
# X11: install xclip (or xsel)
# Optional Secret Service: install libsecret-tools (`secret-tool`)

uclip daemon --headless
```

To test on a real Linux desktop or VM:
1. Run `pytest tests/test_linux_v013.py` (and with `Xvfb :99` + `DISPLAY=:99` or a Sway/KWin Wayland session to exercise live `xclip`/`wl-paste`).
2. Pair with Windows or another Linux host (`uclip daemon --pair-pin 123456`) and verify ordinary copy/paste in both directions, password-manager `x-kde-passwordManagerHint` exclusion, and `revoke`.
