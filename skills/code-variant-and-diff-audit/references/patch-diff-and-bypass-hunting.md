# Patch-Diff Auditing & Incomplete Fix Hunting

## 1. The 5 Classic Incomplete Fix Patterns (1-Day -> 0-Day Pipeline)

1. **Sibling Variable / Sibling Endpoint Miss (Partial Fix)**:
   - Upstream commits often wrap one parameter (`HtmlUtil.escape(viewEntryURL)`) while leaving another parameter in the exact same JSP/template (`coverImageURL`) or a mobile/v2 API route raw.
   - Always inspect every expression `<%= ... %>`, `dangerouslySetInnerHTML`, `{!! ... !!}`, `|safe`, and SQL string interpolation inside the patched file AND sibling files in the same module.
2. **Validation-Before-Normalization TOCTOU**:
   - WAF/filter checks `url` or `path` *before* URL-decoding, lowercase folding, semicolon parameter stripping (`;jsessionid=`), path normalization (`..;/`), or Unicode NFKC normalization!
   - Compare exact byte string checked by validator vs exact string received by sink/filesystem/HTTP client.
3. **Blocklist Expansion Lag**:
   - Fixes blocking `Runtime.exec`, `__import__`, `script`, or `169.254.169.254` invite bypass via alternate APIs (`ProcessBuilder`, `ScriptEngine`, `details/onbeforeshow`, IPv6-mapped IPv4 `::ffff:169.254.169.254`, octal/decimal/hex IP).
4. **Default-Deny Exception Leaks**:
   - Fixes adding an auth check inside `beforeAction` or servlet filters often exclude prefixes (`/api/public/`, `/o/*`, `*.css`, `OPTIONS`, webhook callbacks) or honor `X-Original-URL` / `X-Rewrite-URL` / semicolon matrix params.
5. **Deserialization & Allowlist Subclasses**:
   - Fixes adding a `resolveClass` denylist invite alternate JDK/Spring/Jackson/Hessian gadgets not yet listed in the patch commit.

## 2. Live Before-vs-After Verification Checklist

When `target_version_recon` detects a running plugin/CMS/framework:
1. Resolve upstream repo/tag via `patch_resolve_upstream_diff`.
2. Diff consecutive minor/patch tags around the detected version to identify security backports.
3. Also fetch the *exact* upstream source tree for the detected version (even when version is patched!) and run invariant/variant checks across sibling endpoints.
4. Probe live target with non-destructive canary inputs (`http_request`) comparing patch behavior before declaring patched or vulnerable.
