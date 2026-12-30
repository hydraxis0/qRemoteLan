#!/bin/sh
# Generic helper to launch frida-server on an already-rooted PS Portal over ADB,
# with optional RAM-only iptables rules for OTA updater blocking and Qmaster LAN-only isolation.
# Works with standard root ADB or `su -c` (no custom exploit loop required).
#
# Usage:
#   ./portal/start_portal_frida.sh <portal-ip> [path/to/frida-server-android-arm64] [--block-updater] [--lan-only] [--listen-lan]
#   ./portal/start_portal_frida.sh <portal-ip> --unblock-net
set -eu

if [ $# -lt 1 ]; then
  echo "Usage:" >&2
  echo "  $0 <portal-ip> [path/to/frida-server-android-arm64] [--block-updater] [--lan-only] [--listen-lan]" >&2
  echo "  $0 <portal-ip> --unblock-net" >&2
  exit 1
fi

PORTAL_IP="$1"
shift
FRIDA_BIN=""
BLOCK_UPDATER=0
LAN_ONLY=0
UNBLOCK_NET=0
LISTEN_LAN=0
PORTAL_ADB_PORT="${PORTAL_ADB_PORT:-5555}"
PORTAL_FRIDA_PORT="${PORTAL_FRIDA_PORT:-27045}"

for arg in "$@"; do
  case "$arg" in
    --block-updater) BLOCK_UPDATER=1 ;;
    --lan-only)      LAN_ONLY=1 ;;
    --unblock-net)   UNBLOCK_NET=1 ;;
    --listen-lan)    LISTEN_LAN=1 ;;
    --help|-h)
      echo "Usage:"
      echo "  $0 <portal-ip> [path/to/frida-server-android-arm64] [--block-updater] [--lan-only] [--listen-lan]"
      echo "  $0 <portal-ip> --unblock-net"
      exit 0
      ;;
    *) FRIDA_BIN="$arg" ;;
  esac
done

TARGET="${PORTAL_IP}:${PORTAL_ADB_PORT}"
adb connect "$TARGET" >/dev/null

# Detect root execution path:
#   1. adbd already running as uid=0
#   2. auto-elevate via `adb root` + reconnect (works when ro.debuggable=1 is set in RAM)
#   3. fallback to `su` binary if present
ROOT_MODE=""
CUR_UID="$(adb -s "$TARGET" shell "id -u" 2>/dev/null | tr -d '\r\n ' || true)"
if [ "$CUR_UID" = "0" ]; then
  ROOT_MODE="adbd"
else
  echo "[*] ADB shell is uid=${CUR_UID:-unknown}; attempting 'adb root'..."
  adb -s "$TARGET" root >/dev/null 2>&1 || true
  sleep 1
  adb connect "$TARGET" >/dev/null 2>&1 || true
  CUR_UID="$(adb -s "$TARGET" shell "id -u" 2>/dev/null | tr -d '\r\n ' || true)"
  if [ "$CUR_UID" = "0" ]; then
    ROOT_MODE="adbd"
    echo "[OK] adbd elevated to uid=0 via 'adb root'."
  else
    SU_UID="$(printf 'id -u\n' | adb -s "$TARGET" shell "su" 2>/dev/null | tr -d '\r\n ' || true)"
    if [ "$SU_UID" = "0" ]; then
      ROOT_MODE="su"
      echo "[OK] Using 'su' root shell."
    else
      echo "ERROR: ADB connected as non-root (uid=${CUR_UID:-unknown}) and neither 'adb root' nor 'su' succeeded." >&2
      echo "       On Portal 6.0.0-7.3.0 temporary roots without a 'su' binary (e.g. 7_3_0_WIP)," >&2
      echo "       ensure 'ro.debuggable=1' is patched in RAM during rc.sh so 'adb root' works (see README.md)." >&2
      exit 1
    fi
  fi
fi

# Pipe commands over stdin to avoid nested quoting breakage across sh/su
RUN_ROOT() {
  if [ "$ROOT_MODE" = "adbd" ]; then
    printf '%s\n' "$1" | adb -s "$TARGET" shell "sh"
  else
    printf '%s\n' "$1" | adb -s "$TARGET" shell "su"
  fi
}

if [ "$UNBLOCK_NET" -eq 1 ]; then
  echo "[*] Removing RAM iptables/ip6tables rules (PORTAL_DWC_LAN + updater)..."
  QM_UID="$(RUN_ROOT "stat -c %u /data/data/com.playstation.qlite.qmaster 2>/dev/null || (echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; dumpsys package com.playstation.qlite.qmaster 2>/dev/null | grep -m1 'userId=' | sed 's/.*userId=\([0-9]*\).*/\1/')" | tr -d '\r\n ' || true)"
  UPD_UID="$(RUN_ROOT "stat -c %u /data/data/com.playstation.qlite.updater 2>/dev/null || (echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; dumpsys package com.playstation.qlite.updater 2>/dev/null | grep -m1 'userId=' | sed 's/.*userId=\([0-9]*\).*/\1/')" | tr -d '\r\n ' || true)"
  case "$QM_UID" in ''|*[!0-9]*) QM_UID="" ;; esac
  case "$UPD_UID" in ''|*[!0-9]*) UPD_UID="10053" ;; esac
  if [ -z "$QM_UID" ]; then
    echo "[!] Warning: could not resolve Qmaster UID; attempting rule removal by chain reference..." >&2
  fi
  CLEAN_OUT="$(RUN_ROOT "for bin in iptables ip6tables; do \
  if [ -n \"$QM_UID\" ]; then \
    while \$bin -D OUTPUT -m owner --uid-owner \"$QM_UID\" -j PORTAL_DWC_LAN 2>/dev/null; do :; done; \
  fi; \
  \$bin -S OUTPUT 2>/dev/null | grep ' -j PORTAL_DWC_LAN' | while read -r rule; do \
    del=\$(printf '%s' \"\$rule\" | sed 's/^-A /-D /'); \
    \$bin \$del 2>/dev/null || true; \
  done; \
  \$bin -F PORTAL_DWC_LAN 2>/dev/null || true; \
  \$bin -X PORTAL_DWC_LAN 2>/dev/null || true; \
  for u in \"$UPD_UID\" 10053; do \
    while \$bin -D OUTPUT -m owner --uid-owner \"\$u\" -j REJECT 2>/dev/null; do :; done; \
  done; \
done; \
if iptables -L PORTAL_DWC_LAN >/dev/null 2>&1 || ip6tables -L PORTAL_DWC_LAN >/dev/null 2>&1; then \
  echo STILL_PRESENT; \
else \
  echo CLEAN_OK; \
fi" | tr -d '\r')"
  if ! printf '%s\n' "$CLEAN_OUT" | grep -q '^CLEAN_OK$'; then
    echo "ERROR: failed to remove PORTAL_DWC_LAN iptables chain cleanly." >&2
    exit 1
  fi
  echo "[OK] Network filter rules removed."
  exit 0
fi

if [ -n "$FRIDA_BIN" ]; then
  if [ ! -f "$FRIDA_BIN" ]; then
    echo "ERROR: frida-server binary not found at $FRIDA_BIN" >&2
    exit 1
  fi
  echo "[*] Pushing frida-server to /data/local/tmp/frida-server ..."
  adb -s "$TARGET" push "$FRIDA_BIN" /data/local/tmp/frida-server
  RUN_ROOT "chmod 755 /data/local/tmp/frida-server"
fi

if [ "$BLOCK_UPDATER" -eq 1 ]; then
  UPD_UID="$(RUN_ROOT "stat -c %u /data/data/com.playstation.qlite.updater 2>/dev/null || echo 10053" | tr -d '\r\n ')"
  case "$UPD_UID" in
    ''|*[!0-9]*) UPD_UID="10053" ;;
  esac
  echo "[*] Blocking updater outbound traffic (uid $UPD_UID) and clearing OTA cache..."
  RUN_ROOT "rm -f /data/ota_package/info.json /data/ota_package/betainfo.json /data/ota_package/ota_update.zip /data/ota_package/ota_update.zip.enc /data/ota_package/ota_update.zip.enc.*; iptables -C OUTPUT -m owner --uid-owner $UPD_UID -j REJECT 2>/dev/null || iptables -I OUTPUT -m owner --uid-owner $UPD_UID -j REJECT 2>/dev/null || true; ip6tables -C OUTPUT -m owner --uid-owner $UPD_UID -j REJECT 2>/dev/null || ip6tables -I OUTPUT -m owner --uid-owner $UPD_UID -j REJECT 2>/dev/null || true; (echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; am force-stop com.playstation.qlite.updater 2>/dev/null || true)"
fi

if [ "$LAN_ONLY" -eq 1 ]; then
  echo "[*] Restricting Qmaster UID to LAN/private subnets only (PORTAL_DWC_LAN chain in RAM)..."
  QM_UID="$(RUN_ROOT "stat -c %u /data/data/com.playstation.qlite.qmaster 2>/dev/null || (echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; dumpsys package com.playstation.qlite.qmaster 2>/dev/null | grep -m1 'userId=' | sed 's/.*userId=\([0-9]*\).*/\1/')" | tr -d '\r\n ')"
  case "$QM_UID" in
    ''|*[!0-9]*)
      echo "ERROR: could not resolve numeric UID for com.playstation.qlite.qmaster (got: '$QM_UID')" >&2
      exit 1
      ;;
  esac
  RUN_ROOT "iptables -N PORTAL_DWC_LAN 2>/dev/null || iptables -F PORTAL_DWC_LAN; \
for net in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255/32; do \
  iptables -A PORTAL_DWC_LAN -d \"\$net\" -j RETURN; \
done; \
iptables -A PORTAL_DWC_LAN -j REJECT; \
iptables -C OUTPUT -m owner --uid-owner $QM_UID -j PORTAL_DWC_LAN 2>/dev/null || iptables -I OUTPUT -m owner --uid-owner $QM_UID -j PORTAL_DWC_LAN; \
ip6tables -N PORTAL_DWC_LAN 2>/dev/null || ip6tables -F PORTAL_DWC_LAN; \
for net6 in ::1/128 fe80::/10 fc00::/7 ff00::/8; do \
  ip6tables -A PORTAL_DWC_LAN -d \"\$net6\" -j RETURN; \
done; \
ip6tables -A PORTAL_DWC_LAN -j REJECT; \
ip6tables -C OUTPUT -m owner --uid-owner $QM_UID -j PORTAL_DWC_LAN 2>/dev/null || ip6tables -I OUTPUT -m owner --uid-owner $QM_UID -j PORTAL_DWC_LAN"
  echo "[OK] Qmaster (uid $QM_UID) isolated to LAN subnets (no WAN packets can leave)."
fi

if [ "$LISTEN_LAN" -eq 1 ]; then
  FRIDA_BIND="0.0.0.0"
  CLIENT_ADDR="${PORTAL_IP}:${PORTAL_FRIDA_PORT}"
else
  FRIDA_BIND="127.0.0.1"
  CLIENT_ADDR="127.0.0.1:${PORTAL_FRIDA_PORT}"
fi

EXISTING_FRIDA="$(RUN_ROOT "pidof frida-server 2>/dev/null | tr ' ' '\n' | head -1 || true" | tr -d '\r\n')"
if [ -n "$EXISTING_FRIDA" ]; then
  FRIDA_CTX="$(RUN_ROOT "cat /proc/$EXISTING_FRIDA/attr/current 2>/dev/null || true" | tr -d '\r\n\0 ')"
  case "$FRIDA_CTX" in
    *u:r:su:*)
      echo "[*] Restarting frida-server (pid $EXISTING_FRIDA, context $FRIDA_CTX) in u:r:shell:s0 for PackageManager access..."
      RUN_ROOT "kill -9 $EXISTING_FRIDA 2>/dev/null || true"
      sleep 1
      EXISTING_FRIDA=""
      ;;
  esac
fi
if [ -n "$EXISTING_FRIDA" ]; then
  if [ "$LISTEN_LAN" -eq 0 ]; then
    adb forward --remove "tcp:${PORTAL_FRIDA_PORT}" >/dev/null 2>&1 || true
    adb -s "$TARGET" forward "tcp:${PORTAL_FRIDA_PORT}" "tcp:${PORTAL_FRIDA_PORT}" >/dev/null
  fi
  echo "[OK] frida-server is already running (pid $EXISTING_FRIDA). Verify with: frida-ps -H ${CLIENT_ADDR}"
  exit 0
fi

if ! RUN_ROOT "test -x /data/local/tmp/frida-server && echo YES" | tr -d '\r' | grep -q '^YES$'; then
  echo "ERROR: /data/local/tmp/frida-server not found or not executable on Portal." >&2
  echo "       Pass the local path to frida-server-17.32.3-android-arm64 on the first run." >&2
  exit 1
fi

QM_PID="$(RUN_ROOT "pidof com.playstation.qlite.qmaster 2>/dev/null | tr ' ' '\n' | head -1" | tr -d '\r\n ')"
if [ -z "$QM_PID" ]; then
  echo "ERROR: com.playstation.qlite.qmaster is not running on the Portal; open Qmaster first." >&2
  exit 1
fi

echo "[*] Launching frida-server on ${FRIDA_BIND}:${PORTAL_FRIDA_PORT} with Qmaster ART/BOOTCLASSPATH (pid $QM_PID)..."
LAUNCH_CMD="BP=\$(tr '\0' '\n' < /proc/$QM_PID/environ 2>/dev/null | grep '^BOOTCLASSPATH=' | cut -d= -f2-); \
unset CLASSPATH LD_PRELOAD LD_LIBRARY_PATH; \
export BOOTCLASSPATH=\$BP; \
export ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_ART_ROOT=/apex/com.android.art ANDROID_I18N_ROOT=/apex/com.android.i18n ANDROID_TZDATA_ROOT=/apex/com.android.tzdata ANDROID_ASSETS=/system/app; \
echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; \
nohup /data/local/tmp/frida-server -l ${FRIDA_BIND}:${PORTAL_FRIDA_PORT} </dev/null >/data/local/tmp/frida_server.log 2>&1 &"

RUN_ROOT "$LAUNCH_CMD"
if [ "$LISTEN_LAN" -eq 0 ]; then
  adb forward --remove "tcp:${PORTAL_FRIDA_PORT}" >/dev/null 2>&1 || true
  adb -s "$TARGET" forward "tcp:${PORTAL_FRIDA_PORT}" "tcp:${PORTAL_FRIDA_PORT}" >/dev/null
  echo "[OK] Launch command sent (loopback-only + ADB forwarded to ${CLIENT_ADDR})."
else
  echo "[OK] Launch command sent (listening on LAN ${CLIENT_ADDR})."
fi
echo "     Verify connectivity with: frida-ps -H ${CLIENT_ADDR}"
