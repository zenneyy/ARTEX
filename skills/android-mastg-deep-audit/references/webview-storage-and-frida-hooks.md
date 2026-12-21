# Android WebView, Local Storage & Frida Runtime Hooking

## 1. WebView Deep Checks (MASTG-PLATFORM-2)

Audit all subclasses/callers of `android.webkit.WebView` in decompiled Java/Kotlin:
- `getSettings().setJavaScriptEnabled(true)` + untrusted URL/deep-link parameter passed directly into `loadUrl()` / `postUrl()` / `loadDataWithBaseURL()`.
- `addJavascriptInterface(obj, "Bridge")`: inspect `@JavascriptInterface` methods for token exposure, arbitrary file/pref read, `startActivity`, or OAuth code access; test host allowlist bypasses (`url.contains("target.com")`, `endsWith(".target.com")` without anchor, `http://` downgrade).
- `setAllowFileAccess(true)` / `setAllowUniversalAccessFromFileURLs(true)` / `setAllowFileAccessFromFileURLs(true)`: test `file:///data/data/<pkg>/shared_prefs/*.xml` exfiltration via symlink/local HTML or WebView race.
- `onReceivedSslError`: check for `handler.proceed()` ignoring invalid TLS certs (MITM trivial!).
- `shouldOverrideUrlLoading`: check whether returning `false` lets attacker redirect internal WebView cookies/headers to `https://evil.example`!

## 2. Cryptographic & Local Storage Checks (MASTG-STORAGE & MASTG-CRYPTO)

- Check Android Backup (`android:allowBackup="true"` without `fullBackupContent` / `dataExtractionRules`), logging secrets (`Log.d` / `println`), World-Readable files, unencrypted SQLite DBs / `SharedPreferences` storing session/refresh tokens.
- Verify cryptographic misuse: hardcoded AES keys/static IVs, ECB mode (`AES/ECB/PKCS5Padding`), `Random()` instead of `SecureRandom()`, storing raw symmetric keys outside Android KeyStore.

## 3. Practical Frida Instrumentation Recipes (`mobile_frida_hook`)

1. **Universal SSL Pinning + TrustManager Bypass**: Hook `TrustManagerImpl.verifyChain`, `OkHttp3 CertificatePinner.check`, `WebViewClient.onReceivedSslError`, and native `SSL_CTX_set_custom_verify` (Flutter `libflutter.so` / BoringSSL!).
2. **Root / Frida / Emulator Detection Bypass**: Hook `Build.FINGERPRINT`, `File.exists("/system/xbin/su")`, `PackageManager`, `Debug.isDebuggerConnected()` only cleanly inside AVD lab.
3. **Crypto & Request Signing Tracer**: Hook `javax.crypto.Cipher.init` / `doFinal`, `Mac.doFinal`, and OkHttp `Interceptor.intercept` to inspect plaintext requests, bearer tokens, HMAC salts, and hidden mobile-only API endpoints before routing live requests into Burp/API FuzzBrain!
4. **Live AVD Workflow with ARTEX**:
   - Ensure target APK is installed & running in the attached AOSP AVD (`mobile_device_manage`).
   - Route AVD HTTP proxy through ARTEX recorder / Burp (`mobile_device_manage(action="proxy")`).
   - Run `mobile_dynamic_crawl_and_fuzz` to exercise Activities/UI views, then inspect captured API requests in `web_burp_proxy_history` and run full API/BOLA/injection attacks against the discovered endpoints!
