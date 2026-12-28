#!/usr/bin/env bash
set -euo pipefail

YES="no"
TARGET_USER=""
PURGE_STATE="no"

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --yes) YES="yes"; shift ;;
    --purge-data) PURGE_STATE="yes"; shift ;;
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

[[ "$(id -u)" -eq 0 ]] || { echo "flowwatch v2 uninstaller requires root" >&2; exit 1; }
[[ "$YES" == "yes" ]] || { echo "explicit --yes is required" >&2; exit 64; }

if [[ -z "$TARGET_USER" ]]; then
  TARGET_USER="$(/usr/bin/stat -f '%Su' /dev/console)"
fi
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" || "$TARGET_USER" == "loginwindow" ]]; then
  TARGET_USER="${SUDO_USER:-}"
fi

[[ -n "$TARGET_USER" && "$TARGET_USER" != loginwindow && "$TARGET_USER" != root ]] || exit 64
TARGET_UID="$(/usr/bin/id -u "$TARGET_USER")"
USER_HOME="$(/usr/bin/dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory | /usr/bin/sed 's/^NFSHomeDirectory: //')"
[[ "$TARGET_UID" -gt 0 && "$USER_HOME" == /* && "$USER_HOME" != / && "$USER_HOME" != /Users ]] || exit 64
STORE="$USER_HOME/Library/Application Support/FlowWatch/store"
require_restored() {
  echo "RECOVERY_REQUIRED: restore DHCP, drain clients and stop Gateway before uninstalling ($1)" >&2
  exit 1
}
record_field() {
  /usr/bin/plutil -extract "$2" raw -o - "$1" 2>/dev/null ||
    /usr/bin/plutil -extract "$3" raw -o - "$1" 2>/dev/null
}
snapshot="$STORE/v2-deployment-snapshot.json"
record="$STORE/deployment.json"
system_record="/Library/Application Support/FlowWatch/deployment.json"
[[ ! -e "$snapshot" ]] || require_restored "$snapshot"
if [[ -e "$record" ]]; then
  [[ "$(record_field "$record" Phase phase)" == restored ]] || require_restored "$record"
fi
# A user-owned completion record supersedes only the matching R5 deployment.
if [[ -e "$system_record" && "$(record_field "$system_record" Phase phase)" != restored ]]; then
  at="$(record_field "$system_record" At at || true)"
  [[ -n "$at" && -f "$record" && "$(record_field "$record" RestoredR5At restored_r5_at)" == "$at" ]] ||
    require_restored "$system_record"
fi
if [[ "$PURGE_STATE" == yes ]]; then
  echo "Permanently delete $TARGET_USER's FlowWatch data? Type PURGE to confirm." >&2
  read -r answer </dev/tty && [[ "$answer" == PURGE ]] || exit 64
fi

# Preserve the recovery journal and installation if the helper cannot confirm stop.
HELPER_LABEL="system/com.flowwatch.gateway-helper"
HELPER_SOCKET="/var/run/flowwatch/helper.sock"
FLOWWATCH_RUNTIME="/Library/Application Support/FlowWatch/runtime"
if [[ -e "$FLOWWATCH_RUNTIME/v2-runtime-state.json" || -e "$FLOWWATCH_RUNTIME/state.json" ]]; then
  echo "RECOVERY_REQUIRED: gateway may have active clients. Drain clients and stop Gateway first." >&2
  exit 1
fi
if [[ -S "$HELPER_SOCKET" ]]; then
  status="$(printf '{"action":"v2-status","config_path":"/Library/Application Support/FlowWatch/config.yaml"}\n' |
    /usr/bin/nc -U -w 30 "$HELPER_SOCKET")" || require_restored "helper unavailable"
  state="$(printf '%s' "$status" | /usr/bin/plutil -extract payload raw -o - - |
    /usr/bin/base64 -D | /usr/bin/plutil -extract gateway_state raw -o - -)" ||
    require_restored "unknown helper state"
  [[ "$state" == stopped ]] || require_restored "$state"
  if ! reply="$(printf '{"action":"v2-stop","config_path":"/Library/Application Support/FlowWatch/config.yaml"}\n' |
    /usr/bin/nc -U -w 30 "$HELPER_SOCKET")" ||
    [[ "$(printf '%s' "$reply" | /usr/bin/plutil -extract ok raw -o - - 2>/dev/null)" != "true" ]]; then
    echo "RECOVERY_REQUIRED: FlowWatch helper did not confirm gateway stop" >&2
    exit 1
  fi
fi
for journal in state.json runtime-recovery.json sysctl-snapshot.json v2-runtime-state.json; do
  if [[ -e "$FLOWWATCH_RUNTIME/$journal" ]]; then
    echo "RECOVERY_REQUIRED: FlowWatch recovery artifact $journal remains" >&2
    exit 1
  fi
done
root_rules="$(/sbin/pfctl -sr 2>/dev/null)"
root_nat="$(/sbin/pfctl -sn 2>/dev/null)"
filter_rules="$(/sbin/pfctl -a com.flowwatch.owner -sr 2>/dev/null)"
nat_rules="$(/sbin/pfctl -a com.flowwatch.owner -sn 2>/dev/null)"
if [[ -n "$filter_rules" || -n "$nat_rules" ]] || /usr/bin/grep -Fq 'anchor "com.flowwatch.owner' <<< "$root_rules"$'\n'"$root_nat"; then
  echo "RECOVERY_REQUIRED: FlowWatch PF rules remain" >&2
  exit 1
fi
if /bin/launchctl print "$HELPER_LABEL" >/dev/null 2>&1; then
  /bin/launchctl bootout "$HELPER_LABEL"
fi

if /bin/launchctl print "gui/$TARGET_UID/com.flowwatch.web-control" >/dev/null 2>&1; then
  /bin/launchctl bootout "gui/$TARGET_UID/com.flowwatch.web-control"
fi
/usr/bin/sudo -u "$TARGET_USER" /bin/rm -f "$USER_HOME/Library/LaunchAgents/com.flowwatch.web-control.plist"
if [[ "$PURGE_STATE" == "yes" ]]; then
  /usr/bin/sudo -u "$TARGET_USER" /bin/rm -rf "$USER_HOME/Library/Application Support/FlowWatch"
fi

/bin/rm -f "/Library/LaunchDaemons/com.flowwatch.gateway-helper.plist"
/bin/rm -rf "/Applications/FlowWatch.app"
/bin/rm -rf "/var/run/flowwatch"
if [[ "$PURGE_STATE" == "yes" ]]; then
  /bin/rm -rf "/Library/Application Support/FlowWatch" "/Library/Logs/FlowWatch"
else
  /bin/rm -rf "/Library/Application Support/FlowWatch/bin" \
    "/Library/Application Support/FlowWatch/geo" \
    "/Library/Application Support/FlowWatch/launchd"
fi
for pkg_id in com.flowwatch.gateway com.flowwatch.v2.gateway; do
  if /usr/sbin/pkgutil --pkg-info "$pkg_id" >/dev/null 2>&1; then
    /usr/sbin/pkgutil --forget "$pkg_id" >/dev/null 2>&1 || true
  fi
done

echo "flowwatch_v2_uninstalled=yes"
