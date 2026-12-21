# Cache Poisoning/Deception, Request Smuggling, Single-Packet Race & OAuth/SAML

## 1. Safe Web Cache Poisoning & Web Cache Deception (Non-Destructive Rule)

**Mandatory safety rule**: Always append an unshared cache-buster query/header (e.g. `?artex_cb=<random_uuid>`) while probing cache poisoning so other users never receive altered responses.

- **Web Cache Poisoning checks**:
  1. Confirm caching layer headers (`X-Cache: HIT/MISS`, `CF-Cache-Status`, `Age`, `Via`, `X-Varnish`, `Cache-Control`).
  2. Probe unkeyed headers: `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Port`, `Forwarded: host=...`.
  3. Probe fat-GET (parameters in `GET` body while query is empty/keyed) and parameter cloaking (`?utm_content=x;callback=evil` on Rails/Ruby/CDN delimiters).
  4. Verify by resending the **clean cache-buster request without the poisoned header** and asserting the injected reflection/redirect persists from cache!
- **Web Cache Deception checks** (authenticated session A + unauthenticated fetch):
  1. Request `/api/account;style.css`, `/api/account/..%2fassets/x.js`, `/api/account/.css`, `/api/account%0a.png` using **User A's cookies**.
  2. Fetch the exact same URL **without any Cookie/Authorization header** — if sensitive User A PII returns with `Cache: HIT` / `200`, Web Cache Deception is proven!

## 2. HTTP Request Smuggling & H2 Desync

- Test H1.1 `CL.TE`, `TE.CL`, `TE.TE` (obfuscated `Transfer-Encoding: xchunked`, `Transfer-Encoding : chunked`, `Transfer-Encoding: chunked\r\nTransfer-Encoding: identity`), and **H2 -> H1.1 downgrade** (`H2.CL`, `H2.TE`, CRLF inside H2 `:path` / header values).
- **Safe time/reflection oracle**: Use two requests in sequence — first smuggles a benign prefix targeting a known 404 or distinct response path (or `Content-Length` discrepancy timeout), second measures whether your *own* follow-up request on the same connection gets the smuggled response (prefix confusion), or test H2C (`Upgrade: h2c`, `HTTP2-Settings`) against internal routing!

## 3. Single-Packet Race Condition Methodology

Look for state transitions that perform read -> check -> async work -> write without atomic DB locks / `SELECT FOR UPDATE` / idempotency keys:
- MFA/OTP 4-6 digit code verification bypass / rate-limit bypass
- Wallet/balance/points transfer, coupon/promo code single-use redemption, subscription seat limit
- OAuth state / password reset / invite token redemption simultaneously
- Account verification + email change race (verify Email A token while simultaneously updating pending email to Email B!)
- Use `web_test_race_condition` (or Python asyncio H2 single-packet / synchronized TLS record flush with 20–30 concurrent identical requests) and report exact before/after resource counts!

## 4. OAuth2 / OIDC & SAML Exploitation Checklist

- **OAuth2 / OIDC**:
  - `redirect_uri` parser tricks: `https://app.com.evil.com`, `https://app.com/callback/../evil`, backslash `https://evil.com\@app.com`, encoded CRLF/fragment `#`, `localhost` port tolerance, loose prefix match.
  - Missing/static `state` -> Login CSRF linking attacker's OAuth identity to victim session!
  - `response_type=token` / implicit flow + Open Redirect on same domain -> token leakage via URL fragment persistence!
  - Mix-up attacks across multi-IdP tenant endpoints, `scope` elevation (`openid profile` -> `admin`), PKCE downgrade (`code_challenge` stripped from `/token` exchange).
- **SAML 2.0**:
  - Signature stripping (remove `<ds:Signature>` entirely and submit modified `<NameID>`)
  - XSW (XML Signature Wrapping 1–8): clone valid signed `<Assertion>` inside `<Extensions>` / `<StatusDetail>` and place unsigned attacker `<Assertion>` first/last depending on verifier vs consumer DOM selection!
  - XML canonicalization comment trick: `<saml:NameID>admin@corp.com<!--x--></saml:NameID>` or whitespace splits where signature verifies whole node text while app extracts first text node (`admin`).
