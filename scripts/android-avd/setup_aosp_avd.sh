#!/usr/bin/env bash
# ARTEX Host Android AOSP x86_64 AVD Provisioning Script (Linux / Kali KVM)
# Creates an accelerated Google AOSP x86_64 AVD (default: google_apis_playstore for Play Store +
# official Google libndk_translation ARM64/ARMv7 support), prepares Magisk root via rootAVD,
# deploys frida-server (x86_64), optionally stages ARTEX/Burp CA cert, and saves clean_rooted_base.
set -euo pipefail

AVD_NAME="${AVD_NAME:-artex_aosp_api34}"
API_LEVEL="${API_LEVEL:-34}"
FLAVOR="${FLAVOR:-google_apis_playstore}" # google_apis_playstore (Play Store + rootAVD) | google_apis (userdebug)
DEVICE_PROFILE="${DEVICE_PROFILE:-pixel_7}"
RAM_MB="${RAM_MB:-4096}"
CORES="${CORES:-4}"
DATA_PARTITION="${DATA_PARTITION:-8192M}"
FRIDA_VERSION="${FRIDA_VERSION:-16.5.9}"
FRIDA_BIN_NAME="${FRIDA_BIN_NAME:-fsrv}"
FRIDA_PORT="${FRIDA_PORT:-27042}"
CA_CERT_PEM="${CA_CERT_PEM:-}"
SNAPSHOT_NAME="${SNAPSHOT_NAME:-clean_rooted_base}"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
ROOTAVD_DIR="${ROOTAVD_DIR:-$HOME/Android/rootAVD}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) AVD_NAME="$2"; shift 2 ;;
    --api) API_LEVEL="$2"; shift 2 ;;
    --flavor) FLAVOR="$2"; shift 2 ;;
    --ram) RAM_MB="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --frida-version) FRIDA_VERSION="$2"; shift 2 ;;
    --frida-name) FRIDA_BIN_NAME="$2"; shift 2 ;;
    --frida-port) FRIDA_PORT="$2"; shift 2 ;;
    --ca-cert) CA_CERT_PEM="$2"; shift 2 ;;
    --snapshot) SNAPSHOT_NAME="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

export ANDROID_SDK_ROOT ANDROID_HOME="$ANDROID_SDK_ROOT"
export PATH="$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$ANDROID_SDK_ROOT/platform-tools:$ANDROID_SDK_ROOT/emulator:$PATH"

echo "[ARTEX AVD] Checking KVM acceleration..."
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  echo "WARNING: /dev/kvm is not read/write for user $(whoami). Run: sudo usermod -aG kvm $(whoami) && newgrp kvm" >&2
fi

if ! command -v sdkmanager >/dev/null 2>&1; then
  echo "[ARTEX AVD] Android cmdline-tools not found under $ANDROID_SDK_ROOT."
  echo "Installing latest Linux commandlinetools into $ANDROID_SDK_ROOT/cmdline-tools/latest ..."
  mkdir -p "$ANDROID_SDK_ROOT/cmdline-tools"
  TMP_ZIP="$(mktemp /tmp/cmdline-tools-XXXX.zip)"
  curl -fL "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip" -o "$TMP_ZIP"
  TMP_DIR="$(mktemp -d /tmp/cmdline-unpack-XXXX)"
  unzip -q "$TMP_ZIP" -d "$TMP_DIR"
  rm -rf "$ANDROID_SDK_ROOT/cmdline-tools/latest"
  mv "$TMP_DIR/cmdline-tools" "$ANDROID_SDK_ROOT/cmdline-tools/latest"
  rm -rf "$TMP_ZIP" "$TMP_DIR"
fi

SYSIMG_PKG="system-images;android-${API_LEVEL};${FLAVOR};x86_64"
echo "[ARTEX AVD] Accepting licenses and installing platform-tools, emulator, and ${SYSIMG_PKG}..."
yes | sdkmanager --licenses >/dev/null 2>&1 || true
sdkmanager "platform-tools" "emulator" "platforms;android-${API_LEVEL}" "${SYSIMG_PKG}"

if avdmanager list avd -c | grep -Fxq "$AVD_NAME"; then
  echo "[ARTEX AVD] AVD '$AVD_NAME' already exists; preserving existing userdata."
else
  echo "[ARTEX AVD] Creating AVD '$AVD_NAME' (${SYSIMG_PKG}, profile=${DEVICE_PROFILE})..."
  echo "no" | avdmanager create avd -n "$AVD_NAME" -k "$SYSIMG_PKG" -d "$DEVICE_PROFILE" --force
fi

AVD_CFG="$HOME/.android/avd/${AVD_NAME}.avd/config.ini"
if [[ -f "$AVD_CFG" ]]; then
  grep -q '^hw.ramSize=' "$AVD_CFG" && sed -i "s/^hw.ramSize=.*/hw.ramSize=${RAM_MB}/" "$AVD_CFG" || echo "hw.ramSize=${RAM_MB}" >> "$AVD_CFG"
  grep -q '^hw.cpu.ncore=' "$AVD_CFG" && sed -i "s/^hw.cpu.ncore=.*/hw.cpu.ncore=${CORES}/" "$AVD_CFG" || echo "hw.cpu.ncore=${CORES}" >> "$AVD_CFG"
  grep -q '^disk.dataPartition.size=' "$AVD_CFG" && sed -i "s/^disk.dataPartition.size=.*/disk.dataPartition.size=${DATA_PARTITION}/" "$AVD_CFG" || echo "disk.dataPartition.size=${DATA_PARTITION}" >> "$AVD_CFG"
  grep -q '^hw.keyboard=' "$AVD_CFG" && sed -i "s/^hw.keyboard=.*/hw.keyboard=yes/" "$AVD_CFG" || echo "hw.keyboard=yes" >> "$AVD_CFG"
fi

echo "[ARTEX AVD] Preparing rootAVD helper for Magisk + Zygisk patching..."
if [[ ! -d "$ROOTAVD_DIR/.git" ]]; then
  git clone --depth 1 https://gitlab.com/newbit/rootAVD.git "$ROOTAVD_DIR" || echo "Note: clone rootAVD manually if offline."
fi

FRIDA_CACHE_DIR="$HOME/.android/artex-frida"
mkdir -p "$FRIDA_CACHE_DIR"
FRIDA_BIN_LOCAL="$FRIDA_CACHE_DIR/frida-server-${FRIDA_VERSION}-android-x86_64"
if [[ ! -f "$FRIDA_BIN_LOCAL" ]]; then
  echo "[ARTEX AVD] Downloading frida-server ${FRIDA_VERSION} (android-x86_64)..."
  FRIDA_XZ="${FRIDA_BIN_LOCAL}.xz"
  curl -fL "https://github.com/frida/frida/releases/download/${FRIDA_VERSION}/frida-server-${FRIDA_VERSION}-android-x86_64.xz" -o "$FRIDA_XZ"
  xz -df "$FRIDA_XZ"
  chmod +x "$FRIDA_BIN_LOCAL"
fi

RAMDISK_REL="system-images/android-${API_LEVEL}/${FLAVOR}/x86_64/ramdisk.img"
cat <<EOF

========================================================================
[ARTEX AVD] Base AVD '${AVD_NAME}' created (${SYSIMG_PKG}).
Next one-time hardening steps (run once before saving '${SNAPSHOT_NAME}'):

1. Boot AVD (cold boot once) and patch ramdisk with Magisk via rootAVD:
   emulator -avd ${AVD_NAME} -no-snapshot-load -gpu swiftshader_indirect &
   adb wait-for-device
   cd "${ROOTAVD_DIR}" && ./rootAVD.sh "${RAMDISK_REL}"
   # Wait for AVD shutdown, then cold-boot once to finish Magisk setup.

2. Deploy stealth frida-server (${FRIDA_BIN_NAME} on :${FRIDA_PORT}) & Magisk service.d hook:
   adb push "${FRIDA_BIN_LOCAL}" /data/local/tmp/${FRIDA_BIN_NAME}
   adb shell "su -c 'chmod 755 /data/local/tmp/${FRIDA_BIN_NAME} && mkdir -p /data/adb/service.d'"
   adb shell "su -c 'printf \"#!/system/bin/sh\n/data/local/tmp/${FRIDA_BIN_NAME} -l 127.0.0.1:${FRIDA_PORT} -D &\n\" > /data/adb/service.d/99-artex-frida.sh && chmod 755 /data/adb/service.d/99-artex-frida.sh && /data/adb/service.d/99-artex-frida.sh'"

3. (Recommended) Install Magisk modules Zygisk + Shamiko + AlwaysTrustUserCerts
   and push ARTEX/Burp CA cert (${CA_CERT_PEM:-<path-to-ca.pem>}) so Android 14 APEX trusts MITM traffic.

4. (Play Store) Open ARTEX -> /function/android-lab -> click 'Open Play Store' + 'Take Control',
   sign into a dedicated TEST Google account once, then click 'Save Snapshot (${SNAPSHOT_NAME})'
   or run: adb emu avd snapshot save ${SNAPSHOT_NAME}

5. Daily start for ARTEX Docker stack:
   bash scripts/android-avd/start_artex_avd.sh --name ${AVD_NAME} --snapshot ${SNAPSHOT_NAME}
========================================================================
EOF
