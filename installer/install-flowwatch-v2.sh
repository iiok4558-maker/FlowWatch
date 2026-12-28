#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PAYLOAD_ROOT="$ROOT/.build/flowwatch-v2/payload"
YES="no"
CONTROL_PORT="8080"
TARGET_USER=""

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --yes) YES="yes"; shift ;;
    --payload-root)
      PAYLOAD_ROOT="${2:-}"
      shift 2
      ;;
    --payload-root=*)
      PAYLOAD_ROOT="${1#*=}"
      shift
      ;;
    --port)
      CONTROL_PORT="${2:-8080}"
      shift 2
      ;;
    --user)
      TARGET_USER="${2:-}"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 64
      ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "flowwatch v2 installer requires root" >&2; exit 1; }
[[ "$YES" == "yes" ]] || { echo "explicit --yes is required" >&2; exit 64; }

[[ "$CONTROL_PORT" =~ ^[1-9][0-9]{0,4}$ && "$CONTROL_PORT" -le 65535 ]] || exit 64
HELPER_SRC="$PAYLOAD_ROOT/bin/opensurge-helper"
CONTROL_SRC="$PAYLOAD_ROOT/bin/opensurge-control"
MIHOMO_SRC="$PAYLOAD_ROOT/bin/mihomo"
GEOIP_SRC="$PAYLOAD_ROOT/geo/geoip.dat"
GEOSITE_SRC="$PAYLOAD_ROOT/geo/geosite.dat"
HELPER_PLIST_SRC="$PAYLOAD_ROOT/launchd/com.flowwatch.gateway-helper.plist"
CONTROL_PLIST_SRC="$PAYLOAD_ROOT/launchd/com.flowwatch.web-control.plist"

for req in "$HELPER_SRC" "$CONTROL_SRC" "$MIHOMO_SRC" "$GEOIP_SRC" "$GEOSITE_SRC" "$HELPER_PLIST_SRC" "$CONTROL_PLIST_SRC"; do
  [[ -e "$req" ]] || { echo "missing payload file: $req" >&2; exit 1; }
done

if [[ -z "$TARGET_USER" ]]; then
  TARGET_USER="$(/usr/bin/stat -f '%Su' /dev/console)"
fi
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" || "$TARGET_USER" == "loginwindow" ]]; then
  TARGET_USER="${SUDO_USER:-}"
fi
[[ -n "$TARGET_USER" && "$TARGET_USER" != "root" && "$TARGET_USER" != "loginwindow" ]] || {
  echo "could not determine logged-in console user; pass --user <username>" >&2
  exit 1
}
TARGET_UID="$(/usr/bin/id -u "$TARGET_USER")"
USER_HOME="$(/usr/bin/dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | /usr/bin/sed 's/^NFSHomeDirectory: //')"
case "$USER_HOME" in
  ""|"/"|"/Users") echo "unsafe user home: $USER_HOME" >&2; exit 1 ;;
esac

# Verify target user is in admin group so Unix socket PeerCred check succeeds.
if ! /usr/bin/id -Gn "$TARGET_USER" | /usr/bin/tr ' ' '\n' | /usr/bin/grep -qx "admin"; then
  echo "target user $TARGET_USER must belong to the admin group" >&2
  exit 1
fi

discover_lan_iface() {
  local iface cand
  iface="$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/interface:/{print $2; exit}' || true)"
  local candidates
  candidates="$(/usr/sbin/networksetup -listnetworkserviceorder | /usr/bin/awk -F'Device: ' 'NF==2 {sub(/\).*/, "", $2); print $2}')"
  for cand in "${FLOWWATCH_LAN_INTERFACE:-$iface}" $candidates; do
    [[ -z "${FLOWWATCH_LAN_INTERFACE:-}" || "$cand" == "$FLOWWATCH_LAN_INTERFACE" ]] || continue
    [[ "$cand" =~ ^(en|bridge)[0-9]+$ ]] || continue
    [[ -n "$(/usr/sbin/ipconfig getifaddr "$cand" 2>/dev/null || true)" ]] || continue
    if /sbin/route -n get -ifscope "$cand" default 2>/dev/null | /usr/bin/awk -v dev="$cand" '/interface:/ {ok=($2==dev)} END {exit !ok}'; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

LAN_IFACE="$(discover_lan_iface)" || { echo "failed to discover active IPv4 LAN interface" >&2; exit 1; }
LAN_IP="$(/usr/sbin/ipconfig getifaddr "$LAN_IFACE")"
[[ -n "$LAN_IP" ]] || { echo "failed to discover IPv4 address for $LAN_IFACE" >&2; exit 1; }

FLOWWATCH_ROOT="/Library/Application Support/FlowWatch"
FLOWWATCH_BIN="$FLOWWATCH_ROOT/bin"
FLOWWATCH_GEO="$FLOWWATCH_ROOT/geo"
FLOWWATCH_RUNTIME="$FLOWWATCH_ROOT/runtime"
FLOWWATCH_LOGS="/Library/Logs/FlowWatch"
FLOWWATCH_RUN="/var/run/flowwatch"
HELPER_PLIST_DST="/Library/LaunchDaemons/com.flowwatch.gateway-helper.plist"

USER_APP_ROOT="$USER_HOME/Library/Application Support/FlowWatch"
USER_STORE_DIR="$USER_APP_ROOT/store"
USER_LOG_DIR="$USER_APP_ROOT/logs"
CONTROL_PLIST_DST="$USER_HOME/Library/LaunchAgents/com.flowwatch.web-control.plist"

control_loaded="no"
if /bin/launchctl print "gui/$TARGET_UID/com.flowwatch.web-control" >/dev/null 2>&1; then
  control_loaded="yes"
fi
is_upgrade="no"
if [[ "$control_loaded" == "yes" || -f "$CONTROL_PLIST_DST" || -f "$USER_STORE_DIR/admin-passcode" || -f "$USER_STORE_DIR/admin-passcode-hash" ]]; then
  is_upgrade="yes"
fi
if [[ "$control_loaded" != "yes" ]] && /usr/sbin/lsof -nP -iTCP:"$CONTROL_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port $CONTROL_PORT is already in use by another process" >&2
  exit 1
fi

# Cleanly stop existing FlowWatch services before replacing binaries.
bootout_and_wait() {
  local domain_target="$1"
  if /bin/launchctl print "$domain_target" >/dev/null 2>&1; then
    /bin/launchctl bootout "$domain_target" >/dev/null 2>&1 || true
    for _ in $(seq 1 50); do
      if ! /bin/launchctl print "$domain_target" >/dev/null 2>&1; then
        break
      fi
      sleep 0.2
    done
  fi
}
if [[ "$control_loaded" == "yes" ]]; then
  bootout_and_wait "gui/$TARGET_UID/com.flowwatch.web-control"
fi
bootout_and_wait "system/com.flowwatch.gateway-helper"

/usr/bin/install -d -o root -g wheel -m 0755 "$FLOWWATCH_ROOT" "$FLOWWATCH_BIN" "$FLOWWATCH_GEO" "$FLOWWATCH_ROOT/launchd" "$FLOWWATCH_LOGS" "$FLOWWATCH_RUN"
/usr/bin/install -d -o root -g wheel -m 0700 "$FLOWWATCH_RUNTIME" "$FLOWWATCH_RUNTIME/logs"
/usr/bin/install -d -o "$TARGET_USER" -g staff -m 0700 "$USER_APP_ROOT" "$USER_STORE_DIR" "$USER_LOG_DIR" "$USER_HOME/Library/LaunchAgents"
/usr/bin/find "$FLOWWATCH_ROOT" -name '._*' -delete 2>/dev/null || true

# Avoid overwriting source if PAYLOAD_ROOT is already FLOWWATCH_ROOT (e.g., .pkg postinstall).
if [[ "$(cd "$PAYLOAD_ROOT" && pwd -P)" != "$(cd "$FLOWWATCH_ROOT" && pwd -P)" ]]; then
  /usr/bin/install -o root -g wheel -m 0755 "$HELPER_SRC" "$FLOWWATCH_BIN/opensurge-helper"
  /usr/bin/install -o root -g wheel -m 0755 "$CONTROL_SRC" "$FLOWWATCH_BIN/opensurge-control"
  /usr/bin/install -o root -g wheel -m 0755 "$MIHOMO_SRC" "$FLOWWATCH_BIN/mihomo"
  /usr/bin/install -o root -g wheel -m 0644 "$GEOIP_SRC" "$FLOWWATCH_GEO/geoip.dat"
  /usr/bin/install -o root -g wheel -m 0644 "$GEOSITE_SRC" "$FLOWWATCH_GEO/geosite.dat"
  /usr/bin/install -o root -g wheel -m 0644 "$HELPER_PLIST_SRC" "$FLOWWATCH_ROOT/launchd/com.flowwatch.gateway-helper.plist"
  /usr/bin/install -o root -g wheel -m 0644 "$CONTROL_PLIST_SRC" "$FLOWWATCH_ROOT/launchd/com.flowwatch.web-control.plist"
fi

# Fail closed if any pre-signed payload binary fails codesign verification or
# drifts from the build-time EXPECTED_SHA256.txt manifest (never silently re-sign).
for bin_name in opensurge-helper opensurge-control mihomo; do
  bin_path="$FLOWWATCH_BIN/$bin_name"
  /usr/bin/codesign --verify --strict "$bin_path" || {
    echo "INTEGRITY_ERROR: $bin_name failed codesign --verify --strict" >&2
    exit 1
  }
done
expected_manifest="$FLOWWATCH_ROOT/installer/EXPECTED_SHA256.txt"
[[ -f "$expected_manifest" ]] || {
  echo "INTEGRITY_ERROR: missing required manifest $expected_manifest" >&2
  exit 1
}
checked_control=0
checked_helper=0
checked_mihomo=0
while IFS= read -r manifest_line || [[ -n "$manifest_line" ]]; do
  read -r expected_hash expected_name extra <<< "$manifest_line"
  [[ -n "$expected_hash" || -n "$expected_name" || -n "$extra" ]] || continue
  [[ -z "$extra" && "$expected_hash" =~ ^[0-9a-f]{64}$ ]] || {
    echo "INTEGRITY_ERROR: malformed manifest line in $expected_manifest" >&2
    exit 1
  }
  case "$expected_name" in
    opensurge-control) ((checked_control == 0)) || { echo "INTEGRITY_ERROR: duplicate $expected_name" >&2; exit 1; }; checked_control=1 ;;
    opensurge-helper) ((checked_helper == 0)) || { echo "INTEGRITY_ERROR: duplicate $expected_name" >&2; exit 1; }; checked_helper=1 ;;
    mihomo) ((checked_mihomo == 0)) || { echo "INTEGRITY_ERROR: duplicate $expected_name" >&2; exit 1; }; checked_mihomo=1 ;;
    *) echo "INTEGRITY_ERROR: unexpected entry $expected_name in $expected_manifest" >&2; exit 1 ;;
  esac
  actual_hash="$(/usr/bin/shasum -a 256 "$FLOWWATCH_BIN/$expected_name" | /usr/bin/awk '{print $1}')"
  if [[ "$actual_hash" != "$expected_hash" ]]; then
    echo "INTEGRITY_ERROR: $expected_name SHA-256 mismatch (actual=$actual_hash expected=$expected_hash)" >&2
    exit 1
  fi
done < "$expected_manifest"
if ((checked_control != 1 || checked_helper != 1 || checked_mihomo != 1)); then
  echo "INTEGRITY_ERROR: manifest $expected_manifest does not cover all three required binaries" >&2
  exit 1
fi
/usr/bin/install -d -o root -g wheel -m 0755 "$FLOWWATCH_ROOT/installer"
/usr/bin/shasum -a 256 "$FLOWWATCH_BIN/opensurge-control" "$FLOWWATCH_BIN/opensurge-helper" "$FLOWWATCH_BIN/mihomo" > "$FLOWWATCH_ROOT/installer/INSTALLED_SHA256.txt"
chmod 0644 "$FLOWWATCH_ROOT/installer/INSTALLED_SHA256.txt"

# Write non-secret, machine-discovered gateway configuration.
tmp_cfg="$(/usr/bin/mktemp -t flowwatch-cfg.XXXXXX)"
tmp_ctrl_plist="$(/usr/bin/mktemp -t flowwatch-ctrl-plist.XXXXXX)"
trap 'rm -f "$tmp_cfg" "$tmp_ctrl_plist"' EXIT

cat > "$tmp_cfg" <<EOF
gateway:
  mode: same_lan_selective_l2
  interface: $LAN_IFACE
  upstream_interface: $LAN_IFACE
  lan_ip: $LAN_IP
dhcp:
  enabled: false
dns:
  enabled: true
  listen: 0.0.0.0
  port: 1053
  upstream: 127.0.0.1#1053
mihomo:
  binary: /Library/Application Support/FlowWatch/bin/mihomo
  config: /Library/Application Support/FlowWatch/runtime/mihomo.yaml
  profile_mode: managed
  mixed_port: 17890
  redir_port: 0
  api_addr: 127.0.0.1:19090
pf:
  anchor_name: com.flowwatch.owner
  redirect_tcp_to: 0
transparent:
  mode: tun
  tun_device: ""
  tun_stack: gvisor
  tun_auto_route: false
  tun_auto_detect_interface: false
  tun_strict_route: false
upstream_proxy:
  enabled: true
  source: provider
  mode: cn_split
  name: generic-vpn-provider
  type: socks5
  server: 127.0.0.1
  port: 0
l2_takeover:
  enabled: false
runtime:
  dir: /Library/Application Support/FlowWatch/runtime
EOF
/usr/bin/install -o root -g wheel -m 0644 "$tmp_cfg" "$FLOWWATCH_ROOT/config.yaml"

/usr/bin/install -o root -g wheel -m 0644 "$FLOWWATCH_ROOT/launchd/com.flowwatch.gateway-helper.plist" "$HELPER_PLIST_DST"
/usr/bin/sed \
  -e "s|127.0.0.1:8080|127.0.0.1:$CONTROL_PORT|g" \
  -e "s|__FLOWWATCH_USER_STORE__|$USER_STORE_DIR|g" \
  -e "s|__FLOWWATCH_USER_LOG_DIR__|$USER_LOG_DIR|g" \
  "$FLOWWATCH_ROOT/launchd/com.flowwatch.web-control.plist" > "$tmp_ctrl_plist"
/usr/bin/install -o "$TARGET_USER" -g staff -m 0644 "$tmp_ctrl_plist" "$CONTROL_PLIST_DST"

# Touch log files so Web UI Logs page always has readable targets.
/usr/bin/touch "$FLOWWATCH_LOGS/helper.log" "$FLOWWATCH_LOGS/helper-error.log"
/usr/sbin/chown root:admin "$FLOWWATCH_LOGS/helper.log" "$FLOWWATCH_LOGS/helper-error.log"
/bin/chmod 0640 "$FLOWWATCH_LOGS/helper.log" "$FLOWWATCH_LOGS/helper-error.log"

bootstrap_service() {
  local domain="$1" plist="$2" label="$3"
  local attempt
  for attempt in 1 2 3; do
    if /bin/launchctl bootstrap "$domain" "$plist"; then
      return 0
    fi
    if [[ "$attempt" -lt 3 ]]; then
      /bin/launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
      sleep 1
    fi
  done
  return 1
}

bootstrap_service system "$HELPER_PLIST_DST" "com.flowwatch.gateway-helper"
for _ in $(seq 1 30); do
  if [[ -S "$FLOWWATCH_RUN/helper.sock" ]]; then
    break
  fi
  sleep 0.5
done
[[ -S "$FLOWWATCH_RUN/helper.sock" ]] || { echo "helper socket did not appear at $FLOWWATCH_RUN/helper.sock" >&2; exit 1; }

bootstrap_service "gui/$TARGET_UID" "$CONTROL_PLIST_DST" "com.flowwatch.web-control"
for _ in $(seq 1 30); do
  if /usr/bin/curl -sf "http://127.0.0.1:$CONTROL_PORT/api/v1/auth/session" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
/usr/bin/curl -sf "http://127.0.0.1:$CONTROL_PORT/api/v1/auth/session" >/dev/null 2>&1 || {
  echo "flowwatch web control did not respond on http://127.0.0.1:$CONTROL_PORT" >&2
  exit 1
}

setup_mode="first_run_web"
if [[ -f "$USER_STORE_DIR/admin-passcode-hash" || -f "$USER_STORE_DIR/admin-passcode" ]]; then
  setup_mode="existing_preserved"
fi

console_user="$(/usr/bin/stat -f '%Su' /dev/console || true)"
has_gui_session="no"
if [[ "$console_user" == "$TARGET_USER" ]] && /bin/launchctl print "gui/$TARGET_UID" >/dev/null 2>&1; then
  has_gui_session="yes"
fi

auto_opened="no"
if [[ "$is_upgrade" == "no" && "$setup_mode" == "first_run_web" && "$has_gui_session" == "yes" && "${FLOWWATCH_SKIP_AUTO_OPEN:-no}" != "yes" && -d "/Applications/FlowWatch.app" ]]; then
  if /bin/launchctl asuser "$TARGET_UID" /usr/bin/sudo -u "$TARGET_USER" /usr/bin/open -a "/Applications/FlowWatch.app" >/dev/null 2>&1; then
    auto_opened="yes"
  fi
fi

echo "flowwatch_v2_installed=yes"
echo "lan_interface=$LAN_IFACE"
echo "lan_ip=$LAN_IP"
echo "control_user=$TARGET_USER"
echo "helper_socket=$FLOWWATCH_RUN/helper.sock"
echo "web_url=http://127.0.0.1:$CONTROL_PORT"
echo "app_path=/Applications/FlowWatch.app"
echo "setup_mode=$setup_mode"
echo "auto_opened=$auto_opened"
