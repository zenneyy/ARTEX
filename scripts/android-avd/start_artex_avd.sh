#!/usr/bin/env bash
# ARTEX Host Android AOSP AVD Launcher & Docker Bridge (Linux / Kali KVM)
# Starts the AOSP AVD, exposes ADB cleanly on TCP :5037 for Docker (host.docker.internal:5037),
# launches stealth frida-server inside the AVD, forwards Frida (:27042), and sets MITM proxy reverse (:8788).
set -euo pipefail

AVD_NAME="${AVD_NAME:-artex_aosp_api34}"
SNAPSHOT_NAME="${SNAPSHOT_NAME:-clean_rooted_base}"
SERIAL="${SERIAL:-emulator-5554}"
ADB_LISTEN_HOST="${ADB_LISTEN_HOST:-127.0.0.1}"
ADB_PORT="${ADB_PORT:-5037}"
FRIDA_BIN_NAME="${FRIDA_BIN_NAME:-fsrv}"
FRIDA_PORT="${FRIDA_PORT:-27042}"
PROXY_PORT="${PROXY_PORT:-8788}"
GPU_MODE="${GPU_MODE:-swiftshader_indirect}"
GUI_MODE=0
PERSIST_SNAPSHOT=0
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) AVD_NAME="$2"; shift 2 ;;
    --snapshot) SNAPSHOT_NAME="$2"; shift 2 ;;
    --serial) SERIAL="$2"; shift 2 ;;
    --adb-port) ADB_PORT="$2"; shift 2 ;;
    --adb-listen-host) ADB_LISTEN_HOST="$2"; shift 2 ;;
    --frida-name) FRIDA_BIN_NAME="$2"; shift 2 ;;
    --frida-port) FRIDA_PORT="$2"; shift 2 ;;
    --proxy-port) PROXY_PORT="$2"; shift 2 ;;
    --gpu) GPU_MODE="$2"; shift 2 ;;
    --gui) GUI_MODE=1; shift ;;
    --persist) PERSIST_SNAPSHOT=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

export ANDROID_SDK_ROOT ANDROID_HOME="$ANDROID_SDK_ROOT"
export PATH="$ANDROID_SDK_ROOT/platform-tools:$ANDROID_SDK_ROOT/emulator:$PATH"

echo "[ARTEX AVD] Starting host ADB server listening on ${ADB_LISTEN_HOST}:${ADB_PORT} for Docker bridge..."
adb kill-server >/dev/null 2>&1 || true
if [[ "${ADB_LISTEN_HOST}" == "0.0.0.0" ]]; then
  nohup adb -a -P "${ADB_PORT}" nodaemon server start > /tmp/artex_adb_server.log 2>&1 &
else
  nohup adb -P "${ADB_PORT}" nodaemon server start > /tmp/artex_adb_server.log 2>&1 &
fi
sleep 1

EMU_ARGS=(-avd "${AVD_NAME}" -gpu "${GPU_MODE}" -no-audio -no-boot-anim)
if [[ "$GUI_MODE" -eq 0 ]]; then
  EMU_ARGS+=(-no-window)
fi
if [[ -n "$SNAPSHOT_NAME" ]]; then
  EMU_ARGS+=(-snapshot "${SNAPSHOT_NAME}")
  if [[ "$PERSIST_SNAPSHOT" -eq 0 ]]; then
    EMU_ARGS+=(-no-snapshot-save)
  fi
fi

if ! adb -s "${SERIAL}" get-state >/dev/null 2>&1; then
  echo "[ARTEX AVD] Launching emulator ${AVD_NAME} (${EMU_ARGS[*]})..."
  nohup emulator "${EMU_ARGS[@]}" > /tmp/artex_avd_${AVD_NAME}.log 2>&1 &
fi

echo "[ARTEX AVD] Waiting for ${SERIAL} boot completion..."
adb -s "${SERIAL}" wait-for-device
for _ in $(seq 1 90); do
  if [[ "$(adb -s "${SERIAL}" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == "1" ]]; then
    break
  fi
  sleep 2
done

echo "[ARTEX AVD] Starting frida-server (${FRIDA_BIN_NAME} :${FRIDA_PORT}) if installed..."
adb -s "${SERIAL}" shell "su -c 'if [ -x /data/local/tmp/${FRIDA_BIN_NAME} ] && ! pidof ${FRIDA_BIN_NAME} >/dev/null 2>&1; then nohup /data/local/tmp/${FRIDA_BIN_NAME} -l 127.0.0.1:${FRIDA_PORT} >/dev/null 2>&1 & fi'" || true

echo "[ARTEX AVD] Wiring Frida forward (tcp:${FRIDA_PORT}) and ARTEX MITM proxy reverse (tcp:${PROXY_PORT})..."
adb -s "${SERIAL}" forward "tcp:${FRIDA_PORT}" "tcp:${FRIDA_PORT}" || true
adb -s "${SERIAL}" reverse "tcp:${PROXY_PORT}" "tcp:${PROXY_PORT}" || true

ABIS="$(adb -s "${SERIAL}" shell getprop ro.product.cpu.abilist | tr -d '\r')"
API="$(adb -s "${SERIAL}" shell getprop ro.build.version.sdk | tr -d '\r')"
echo "[ARTEX AVD] Ready! serial=${SERIAL} api=${API} abis=${ABIS}"
echo "[ARTEX AVD] In ARTEX Settings -> Android Lab Card set:"
echo "  ADB Socket: tcp:host.docker.internal:${ADB_PORT}"
echo "  Serial:     ${SERIAL}"
echo "  Frida Addr: host.docker.internal:${FRIDA_PORT}"
