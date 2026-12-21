# OWASP MASTG Component, IPC, Intent & Provider Exploitation

## 1. Exported Component Attack Surface Checklist

Inspect decoded `AndroidManifest.xml`:
- Components with `android:exported="true"` OR `<intent-filter>` on SDK < 31 without strong `android:permission` (`signature`/`signatureOrSystem`).
- Check **Deep Links & App Links** (`android:scheme`, `android:host`, `android:pathPrefix`):
  - Test custom schemes (`app://...`) from arbitrary third-party apps / Chrome intent URLs (`intent://...#Intent;scheme=...;end`).
  - Test `autoVerify="true"` AssetLinks (`/.well-known/assetlinks.json`) misconfiguration and host regex bypass (`trusted.com.evil.com`, subdomain takeover, `file://`/`content://` scheme handling).

## 2. High-Impact IPC Vulnerability Patterns

| Pattern | How to Spot in jadx / DEX | Safe ADB / PoC Trigger |
|---|---|---|
| **Intent Redirection (Proxy Access to Unexported Components)** | Exported Activity calls `(Intent) getIntent().getParcelableExtra("next")` -> `startActivity(nested)` | Launch exported Activity passing nested `Intent` targeting unexported `WebViewActivity` or privileged `ContentProvider` URI with `FLAG_GRANT_READ_URI_PERMISSION`! |
| **ContentProvider Path Traversal (`openFile`)** | Custom `ContentProvider` overrides `openFile(Uri uri, String mode)` calling `new File(root, uri.getLastPathSegment())` or raw `uri.getPath()` without `getCanonicalPath().startsWith(...)` | Query `content://pkg.provider/%2e%2e%2fshared_prefs%2fauth.xml` via `adb shell content read --uri ...` |
| **ContentProvider SQL Injection** | `rawQuery` / `SQLiteQueryBuilder` concatenating `projection` or `selection` without `strict` mode | `adb shell content query --uri content://pkg.provider/items --projection "* FROM sqlite_master--"` |
| **Mutable PendingIntent Hijack** | `PendingIntent.getActivity/getBroadcast(..., PendingIntent.FLAG_MUTABLE)` wrapping implicit `Intent` (`new Intent()` or action without `setPackage`) | Intercept broadcast/empty base Intent and fill sensitive target component/data |
| **Tapjacking / Overlay** | Sensitive auth/consent Activity missing `filterTouchesWhenObscured="true"` or `FLAG_SECURE` | Document flag absence + confirm sensitive transaction Activity renders without overlay guard |

## 3. Verification Proof Requirements

Never report `"exported component exists"` alone as Medium/High! Demonstrate the actual privilege boundary crossed: unauthorized protected-component launch, internal file read, SQLite table dump, token leak via deep-link/WebView, or intent redirection bypassing auth/PIN screen.
