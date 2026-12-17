#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PKG_DIR="$ROOT_DIR/macos/UniversalClipboardMac"
OUT_APP="$ROOT_DIR/dist/UniversalClipboard.app"

swift build --package-path "$PKG_DIR" -c release
BIN_PATH="$(swift build --package-path "$PKG_DIR" -c release --show-bin-path)/UniversalClipboardMac"

rm -rf "$OUT_APP"
mkdir -p "$OUT_APP/Contents/MacOS" "$OUT_APP/Contents/Resources"
cp "$BIN_PATH" "$OUT_APP/Contents/MacOS/UniversalClipboardMac"
cp "$PKG_DIR/Resources/Info.plist" "$OUT_APP/Contents/Info.plist"
chmod +x "$OUT_APP/Contents/MacOS/UniversalClipboardMac"

echo "Built macOS menu bar agent bundle at: $OUT_APP"
