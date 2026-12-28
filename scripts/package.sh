#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE="$ROOT/gateway"
WEB_DIR="$ENGINE/web"
[[ "$(uname -sm)" == "Darwin arm64" ]] || exit 1
"$ROOT/scripts/assets.sh"
ASSETS_ROOT="$ROOT/runtime-assets"
BUILD_DIR="$ROOT/.build/flowwatch-v2"
PAYLOAD_DIR="$BUILD_DIR/payload"
PKG_STAGE="$(mktemp -d /tmp/flowwatch-v2-pkg.XXXXXX)"
trap 'rm -rf "$PKG_STAGE"' EXIT
PKG_ROOT="$PKG_STAGE/pkg-root"
PKG_SCRIPTS="$PKG_STAGE/pkg-scripts"
export COPYFILE_DISABLE=1

export PATH="${NODE_DIR:+$NODE_DIR:}${PNPM_DIR:+$PNPM_DIR:}$PATH"
GO_BIN="${GO_BIN:-$(command -v go || true)}"
NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
PNPM_BIN="${PNPM_BIN:-$(command -v pnpm || true)}"

[[ -x "$GO_BIN" ]] || { echo "Go toolchain not found" >&2; exit 1; }
if [[ -z "$PNPM_BIN" && ( -z "$NODE_BIN" || ! -f "$WEB_DIR/node_modules/vite/bin/vite.js" ) ]]; then
  echo "pnpm or node + web/node_modules/vite not found" >&2
  exit 1
fi
[[ -x "$ASSETS_ROOT/bin/mihomo" ]] || { echo "mihomo binary missing at $ASSETS_ROOT/bin/mihomo" >&2; exit 1; }
[[ -f "$ASSETS_ROOT/geo/geoip.dat" && -f "$ASSETS_ROOT/geo/geosite.dat" ]] || {
  echo "GEO assets missing under $ASSETS_ROOT/geo" >&2
  exit 1
}

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  arm64) GO_ARCH=arm64 ;;
  x86_64) GO_ARCH=amd64 ;;
  *) echo "unsupported arch: $ARCH_RAW" >&2; exit 1 ;;
esac

GIT_SHA="$(cd "$ROOT" && git rev-parse HEAD 2>/dev/null || echo dev)"
[[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "Build from a Git checkout"; exit 1; }
VERSION_FILE="$ENGINE/VERSION"
VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
[[ "$VERSION" =~ ^[0-9]+[.][0-9]+[.][0-9]+(-rc[.][0-9]+)?$ ]] || exit 1
BUILD_NUMBER="$(tr -d '[:space:]' < "$ENGINE/BUILD_NUMBER")"
[[ "$BUILD_NUMBER" =~ ^[0-9]+$ ]] || { echo "Invalid BUILD_NUMBER: $BUILD_NUMBER" >&2; exit 1; }
/usr/bin/lipo -verify_arch "$ARCH_RAW" "$ASSETS_ROOT/bin/mihomo" || {
  echo "mihomo does not support $ARCH_RAW" >&2
  exit 1
}

echo "[1/4] Building Web UI bundle (version=$VERSION)..."
(
  cd "$WEB_DIR"
  export FLOWWATCH_V2_VERSION="$VERSION"
  if [[ -n "$PNPM_BIN" ]]; then
    "$PNPM_BIN" install --frozen-lockfile
    "$PNPM_BIN" run build
  else
    "$NODE_BIN" ./node_modules/vite/bin/vite.js build
  fi
)

rm -rf "$BUILD_DIR"
mkdir -p "$PAYLOAD_DIR/bin" "$PAYLOAD_DIR/geo" "$PAYLOAD_DIR/launchd" "$PAYLOAD_DIR/installer"
mkdir -p "$PKG_ROOT/Library/Application Support/FlowWatch/bin" \
         "$PKG_ROOT/Library/Application Support/FlowWatch/geo" \
         "$PKG_ROOT/Library/Application Support/FlowWatch/launchd" \
         "$PKG_ROOT/Library/Application Support/FlowWatch/installer" \
         "$PKG_ROOT/Applications" \
         "$PKG_SCRIPTS"

export GOCACHE="${GOCACHE:-/private/tmp/flowwatch-v2-gocache}"
echo "[2/4] Building Go binaries ($GO_ARCH)..."
(
  cd "$ENGINE"
  GOOS=darwin GOARCH="$GO_ARCH" CGO_ENABLED=0 "$GO_BIN" build -trimpath -buildvcs=false \
    -ldflags "-X main.buildVersion=$VERSION -X main.buildCommit=$GIT_SHA" \
    -o "$PAYLOAD_DIR/bin/opensurge-control" ./cmd/opensurge-control
  GOOS=darwin GOARCH="$GO_ARCH" CGO_ENABLED=0 "$GO_BIN" build -trimpath -buildvcs=false \
    -o "$PAYLOAD_DIR/bin/opensurge-helper" ./cmd/opensurge-helper
)

echo "[3/4] Staging runtime payload & assets..."
/bin/bash "$ROOT/launcher/build-launcher.sh" "$BUILD_DIR/launcher"
COPYFILE_DISABLE=1 /usr/bin/ditto --norsrc --noextattr "$BUILD_DIR/launcher/FlowWatch.app" "$PKG_ROOT/Applications/FlowWatch.app"
/usr/bin/install -m 0755 "$ASSETS_ROOT/bin/mihomo" "$PAYLOAD_DIR/bin/mihomo"
/usr/bin/install -m 0644 "$ASSETS_ROOT/geo/geoip.dat" "$PAYLOAD_DIR/geo/geoip.dat"
/usr/bin/install -m 0644 "$ASSETS_ROOT/geo/geosite.dat" "$PAYLOAD_DIR/geo/geosite.dat"
/usr/bin/install -m 0644 "$ENGINE/packaging/launchd/com.flowwatch.gateway-helper.plist" "$PAYLOAD_DIR/launchd/"
/usr/bin/install -m 0644 "$ENGINE/packaging/launchd/com.flowwatch.web-control.plist" "$PAYLOAD_DIR/launchd/"
/usr/bin/install -m 0755 "$ROOT/installer/install-flowwatch-v2.sh" "$PAYLOAD_DIR/installer/install-flowwatch-v2.sh"
/usr/bin/install -m 0755 "$ROOT/installer/uninstall-flowwatch-v2.sh" "$PAYLOAD_DIR/installer/uninstall-flowwatch-v2.sh"

for bin in opensurge-control opensurge-helper mihomo; do
  chmod 0755 "$PAYLOAD_DIR/bin/$bin"
  if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
    /usr/bin/codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$PAYLOAD_DIR/bin/$bin" >/dev/null
  else
    /usr/bin/codesign --force --sign - "$PAYLOAD_DIR/bin/$bin" >/dev/null
  fi
  /usr/bin/codesign --verify --strict "$PAYLOAD_DIR/bin/$bin"
done
(
  cd "$PAYLOAD_DIR/bin"
  shasum -a 256 opensurge-control opensurge-helper mihomo > "$PAYLOAD_DIR/installer/EXPECTED_SHA256.txt"
  chmod 0644 "$PAYLOAD_DIR/installer/EXPECTED_SHA256.txt"
)

mkdir -p "$PAYLOAD_DIR/licenses/third_party/licenses"
cp "$ROOT"/third_party/licenses/* "$PAYLOAD_DIR/licenses/third_party/licenses/"
cp "$ROOT"/third_party/{dependencies.md,SBOM.json} "$PAYLOAD_DIR/licenses/third_party/"
mkdir -p "$PAYLOAD_DIR/licenses/scripts"
cp "$ROOT/scripts/assets.sh" "$PAYLOAD_DIR/licenses/scripts/"
chmod 0644 "$PAYLOAD_DIR/licenses/scripts/assets.sh"
cp "$ROOT/THIRD_PARTY_NOTICES.md" "$ROOT/LICENSE" "$ROOT/TRADEMARKS.md" "$PAYLOAD_DIR/licenses/"
# Populate .pkg staging tree cleanly without AppleDouble files.
COPYFILE_DISABLE=1 /usr/bin/ditto --norsrc --noextattr "$PAYLOAD_DIR" "$PKG_ROOT/Library/Application Support/FlowWatch"
/usr/bin/find "$PKG_ROOT" -name '._*' -delete
cat > "$PKG_SCRIPTS/preinstall" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${3:-}" == / ]] || { echo 'FlowWatch must be installed on the current macOS volume' >&2; exit 1; }
root='/Library/Application Support/FlowWatch'
socket='/var/run/flowwatch/helper.sock'
if [[ -e "$root/runtime/v2-runtime-state.json" && -S "$socket" ]]; then
  reply="$(printf '%s\n' '{"action":"v2-stop","config_path":"/Library/Application Support/FlowWatch/config.yaml"}' | /usr/bin/nc -U -w 30 "$socket")"
  [[ "$(printf '%s' "$reply" | /usr/bin/plutil -extract ok raw -o - -)" == true ]] || {
    echo 'RECOVERY_REQUIRED: existing FlowWatch gateway did not stop' >&2
    exit 1
  }
fi
for journal in state.json runtime-recovery.json sysctl-snapshot.json v2-runtime-state.json; do
  [[ ! -e "$root/runtime/$journal" ]] || {
    echo "RECOVERY_REQUIRED: existing FlowWatch recovery artifact $journal remains" >&2
    exit 1
  }
done
filter_rules="$(/sbin/pfctl -sr 2>/dev/null)"
nat_rules="$(/sbin/pfctl -sn 2>/dev/null)"
child_filter="$(/sbin/pfctl -a com.flowwatch.owner -sr 2>/dev/null)"
child_nat="$(/sbin/pfctl -a com.flowwatch.owner -sn 2>/dev/null)"
if [[ -n "$child_filter" || -n "$child_nat" ]] || /usr/bin/grep -Fq 'anchor "com.flowwatch.owner' <<< "$filter_rules"$'\n'"$nat_rules"; then
  echo 'RECOVERY_REQUIRED: existing FlowWatch PF rules remain' >&2
  exit 1
fi
EOF
cat > "$PKG_SCRIPTS/postinstall" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "/Library/Application Support/FlowWatch/installer/install-flowwatch-v2.sh" \
  --payload-root "/Library/Application Support/FlowWatch" \
  --yes
EOF
chmod 0755 "$PKG_SCRIPTS/preinstall" "$PKG_SCRIPTS/postinstall"

mkdir -p "$ROOT/releases"
PKG_TMP="$PKG_STAGE/FlowWatch-${VERSION}-macOS-arm64.pkg"
PKG_OUT="$ROOT/releases/FlowWatch-${VERSION}-macOS-arm64.pkg"
echo "[4/4] Building macOS installer package -> $PKG_OUT..."
/usr/bin/find "$PKG_ROOT" "$PKG_SCRIPTS" -name '._*' -delete
# macOS pkgbuild on certain beta/recent OS releases emits 4 harmless
# "write: Permission denied" lines to stderr even for a 1-file payload.
# Capture stderr, filter only that exact line, and preserve real errors/exit code.
pkg_stderr="$PKG_STAGE/pkgbuild.stderr"
if ! COPYFILE_DISABLE=1 /usr/bin/pkgbuild \
  --root "$PKG_ROOT" \
  --scripts "$PKG_SCRIPTS" \
  --identifier "com.flowwatch.gateway" \
  --version "$VERSION" \
  --install-location "/" \
  ${INSTALLER_IDENTITY:+--sign "$INSTALLER_IDENTITY" --timestamp} \
  "$PKG_TMP" 2>"$pkg_stderr"; then
  cat "$pkg_stderr" >&2
  exit 1
fi
grep -vx 'write: Permission denied' "$pkg_stderr" >&2 || true
[[ ! -e "$PKG_OUT" ]] || { echo "Refusing overwrite"; exit 1; }
cp "$PKG_TMP" "$PKG_OUT"

shasum -a 256 "$PAYLOAD_DIR/bin/opensurge-control" "$PAYLOAD_DIR/bin/opensurge-helper" "$PAYLOAD_DIR/bin/mihomo" "$PKG_OUT" > "$BUILD_DIR/ARTIFACT_SHA256.txt"
/usr/bin/codesign --verify --strict "$PAYLOAD_DIR/bin/opensurge-control" "$PAYLOAD_DIR/bin/opensurge-helper" "$PAYLOAD_DIR/bin/mihomo"
echo "build_status=PASS"
echo "payload_dir=$PAYLOAD_DIR"
echo "pkg_path=$PKG_OUT"
(cd "$ROOT/releases" && shasum -a 256 *.pkg > SHA256SUMS.txt)
for bin in "$PAYLOAD_DIR"/bin/*; do lipo -verify_arch arm64 "$bin"; done
lipo -verify_arch arm64 "$PKG_ROOT/Applications/FlowWatch.app/Contents/MacOS/FlowWatch"
/usr/bin/codesign --verify --strict "$PKG_ROOT/Applications/FlowWatch.app"
pkgutil --expand "$PKG_OUT" "$PKG_STAGE/inspect"
[[ "$(xmllint --xpath 'string(/pkg-info/@version)' "$PKG_STAGE/inspect/PackageInfo")" == "$VERSION" ]]
