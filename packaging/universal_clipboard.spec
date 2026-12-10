# -*- mode: python ; coding: utf-8 -*-
"""Reproducible PyInstaller build spec for Universal Clipboard v0.2 (Windows x64)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parent
SRC_DIR = ROOT / "src"
ICON_PATH = ROOT / "packaging" / "assets" / "uclip.ico"

hidden = []
hidden += collect_submodules("uclip")
hidden += collect_submodules("zeroconf")
hidden += collect_submodules("ifaddr")
hidden += ["cryptography.hazmat.bindings._rust", "_cffi_backend"]

a = Analysis(
    [str(ROOT / "packaging" / "win_entry.py")],
    pathex=[str(SRC_DIR)],
    binaries=[],
    datas=[
        (str(ICON_PATH), "."),
    ],
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # Never pull test frameworks or runtime data folders into the packaged executable.
    excludes=["pytest", "_pytest", "unittest", "pip", "setuptools"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="UniversalClipboard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH),
    version=str(ROOT / "packaging" / "file_version_info.txt"),
)
