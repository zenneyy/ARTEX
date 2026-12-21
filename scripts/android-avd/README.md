# ARTEX Host Android AOSP `x86_64` AVD Setup

This toolkit provisions a host-accelerated **Google AOSP `x86_64` AVD (`google_apis_playstore` + `rootAVD`/Magisk + `libndk_translation` + `frida-server` + snapshots)** and bridges it cleanly into the rootless ARTEX Docker stack via `ADB_SERVER_SOCKET=tcp:host.docker.internal:5037`.

## Why This Stack
- **`google_apis_playstore;x86_64`** includes official **Google Play Store** and **`libndk_translation`** (runs `arm64-v8a` and `armeabi-v7a` native JNI `.so` libraries transparently on x86_64).
- **`rootAVD` + Magisk + Zygisk + Shamiko + `AlwaysTrustUserCerts`** provides root (`su`), root-detection hardening, and Android 14 APEX system CA trust for ARTEX/Burp HTTPS interception.
- **Snapshots (`clean_rooted_base`)** let ARTEX reset the phone to a clean, rooted, Play-Store-logged-in state in ~2 seconds via `adb emu avd snapshot load clean_rooted_base`.

## Quick Start

### Linux / Kali Host (KVM)
```bash
bash scripts/android-avd/setup_aosp_avd.sh
# Follow the one-time rootAVD + frida-server steps printed at the end, then:
bash scripts/android-avd/start_artex_avd.sh
```

### Windows Host (WHPX / Hyper-V)
```powershell
.\scripts\android-avd\setup_aosp_avd.ps1
# Follow the one-time rootAVD + frida-server steps printed at the end, then:
.\scripts\android-avd\start_artex_avd.ps1
```

## One-Time Play Store Login & Snapshot Save
1. Open ARTEX → **System Settings → Android AVD Lab** and enter:
   - **ADB Server Socket:** `tcp:host.docker.internal:5037`
   - **Device Serial:** `emulator-5554`
   - **Frida Address:** `host.docker.internal:27042`
   - Click **Test AVD** to verify ADB, `arm64-v8a`, Magisk root, and Frida.
2. Open **Android 靶机实验室** (`/function/android-lab`), click **Open Play Store** → **Take Control**, sign into a dedicated **test Google account** manually, and click **Save Snapshot (`clean_rooted_base`)**.
3. On any future task, simply pass a Play Store URL (`https://play.google.com/store/apps/details?id=...`), a scoped APK URL, or upload `.apk`/`.xapk`/`.aab` files directly.
