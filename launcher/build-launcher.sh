#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT/.build/flowwatch-v2/launcher}"
VERSION="$(tr -d '[:space:]' < "$ROOT/gateway/VERSION")"
BUILD_NUMBER="$(tr -d '[:space:]' < "$ROOT/gateway/BUILD_NUMBER")"
APP="$OUT_DIR/FlowWatch.app"
ICONSET="$OUT_DIR/FlowWatch.iconset"
LOGO_PNG="$ROOT/docs/assets/logo.png"

[[ "$(uname -sm)" == "Darwin arm64" ]] || { echo "launcher build requires macOS arm64" >&2; exit 1; }
[[ -f "$LOGO_PNG" ]] || { echo "missing logo PNG at $LOGO_PNG" >&2; exit 1; }
command -v swiftc >/dev/null 2>&1 || { echo "swiftc not found" >&2; exit 1; }

rm -rf "$APP" "$ICONSET"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$ICONSET"

for sz in 16 32 128 256 512; do
  /usr/bin/sips -z "$sz" "$sz" "$LOGO_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sz2=$((sz * 2))
  /usr/bin/sips -z "$sz2" "$sz2" "$LOGO_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
/usr/bin/iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/FlowWatch.icns"
rm -rf "$ICONSET"

/usr/bin/sed -e "s|__VERSION__|$VERSION|g" -e "s|__BUILD_NUMBER__|$BUILD_NUMBER|g" "$ROOT/launcher/Info.plist" > "$APP/Contents/Info.plist"

/usr/bin/swiftc \
  -O \
  -target arm64-apple-macos12.0 \
  -framework AppKit \
  -framework Foundation \
  "$ROOT/launcher/main.swift" \
  -o "$APP/Contents/MacOS/FlowWatch"

if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  /usr/bin/codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$APP" >/dev/null
else
  /usr/bin/codesign --force --sign - "$APP" >/dev/null
fi
/usr/bin/codesign --verify --strict --deep "$APP"
/usr/bin/lipo -verify_arch arm64 "$APP/Contents/MacOS/FlowWatch"
echo "launcher_app=$APP"
