---
name: android-mastg-deep-audit
description: "Full-depth OWASP MASTG & ARTEX Android AOSP AVD auditing: static manifest/DEX/native/SDK analysis (mobile_apk_audit, apk-reverse), live interactive AVD Playwright/ADB/Frida control (mobile_device_manage, mobile_frida_hook, mobile_dynamic_crawl_and_fuzz), Intent/DeepLink/FileProvider/WebView exploitation, SSL pinning/root bypass, and backend API chaining."
license: MIT
tags:
  cwe: [CWE-926, CWE-927, CWE-749, CWE-295, CWE-312, CWE-532, CWE-22, CWE-79, CWE-601]
  attack: [T1628, T1636, T1409, T1517, T1557]
  class: [android, mastg, apk, frida, webview, intent, deeplink, adb, avd, mobile]
---

# Android OWASP MASTG Deep Audit & Live AVD Testing

Pair ARTEX's static decompilation (`mobile_apk_audit`, `Skill("apk-reverse")`) with live AOSP AVD instrumentation (`mobile_device_manage`, `mobile_frida_hook`, `mobile_dynamic_crawl_and_fuzz`) to test both client-side MASTG flaws AND the live backend APIs exercised inside the emulator.

## End-to-End Deep Mobile Workflow

1. **Acquire & Unpack Target (APK / Play Store URL / Bundle)**:
   - Check `WorkDir` / `${ARTEX_DATA_DIR}/tasks` or `ARTEX_ANDROID_*` for `.apk`/`.xapk`/`.aab`, OR check if Play Store URL / package ID was supplied (`mobile_device_manage(action="status")` -> verify user-authenticated Play Store login on live AVD if online download/Play Store is requested).
   - Run `mobile_apk_audit` first to decode `AndroidManifest.xml`, permissions, exported components (`android:exported="true"` or `<intent-filter>`), `network_security_config.xml`, custom schemes (`scheme://`), hardcoded secrets, Firebase/BaaS URLs, and native `.so` JNI symbols.
2. **Static -> Live Component & IPC Verification (MASTG-PLATFORM)**:
   - Test every exported Activity, Service, BroadcastReceiver, and ContentProvider with `adb shell am start` / `am broadcast` / `content query` via `mobile_dynamic_crawl_and_fuzz` or `mobile_device_manage`.
   - Hunt: **Intent Redirection** (`getParcelableExtra` passed to `startActivity`), **WebView Universal/File Access & JS Bridges** (`@JavascriptInterface`, broken `shouldOverrideUrlLoading`), **`FileProvider` / `ContentProvider` Path Traversal** (`openFile` missing canonical path verification), **Fragment Injection**, and **PendingIntent Mutability**.
3. **Runtime Instrumentation & Burp MITM (`mobile_frida_hook` + `mobile_device_manage(proxy)`)**:
   - Configure AVD HTTP proxy -> ARTEX Burp/MITM proxy so ALL app API calls flow into `web_burp_proxy_history` / `traffic`!
   - Load Frida SSL-pinning + root/emulator detection bypass scripts via `mobile_frida_hook` when pinning blocks TLS capture.
   - Hook `KeyStore`, `Cipher.doFinal`, `EncryptedSharedPreferences`, SQLCipher open/key derivation, and custom request-signing JNI/Java methods to recover ephemeral tokens/HMAC logic and feed them straight into Web/API BOLA/IDOR testing!
4. **Always Chain Client + Backend**:
   - An exported debug WebView or leaked API key in DEX becomes dramatically higher impact when chained with Web/API/Firebase/Cloud impact (`mobile-firebase-and-backend-audit`).

## References

- [mastg-component-and-ipc.md](references/mastg-component-and-ipc.md)
- [webview-storage-and-frida-hooks.md](references/webview-storage-and-frida-hooks.md)
