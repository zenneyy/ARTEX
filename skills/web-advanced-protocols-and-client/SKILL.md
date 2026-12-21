---
name: web-advanced-protocols-and-client
description: >
  Advanced Web protocol, client-side, and architectural attack methodology: Prototype Pollution
  (client + Node gadgets), DOM Clobbering, mXSS/sanitizer bypasses, Web Cache Poisoning & Deception,
  HTTP Request Smuggling (H1/H2/H2C), HTTP/2 Single-Packet Race Conditions, and OAuth2/OIDC/SAML flaws.
  Use for high-impact P1/P2 Web findings beyond surface CRUD probes.
license: MIT
tags:
  cwe: [CWE-1321, CWE-79, CWE-444, CWE-441, CWE-362, CWE-525, CWE-601, CWE-287, CWE-347]
  attack: [T1190, T1189, T1557, T1550]
  class: [prototype-pollution, dom-clobbering, cache-poisoning, smuggling, race-condition, oauth, saml]
---

# Advanced Web Protocols & Client-Side Exploitation

Use this playbook when standard reflection/SQLi scans hit modern SPAs, CDNs, reverse proxies, SSO logins, or microservice gateways. These bug classes frequently unlock P1/P2 account takeover, cache-wide wormable XSS, or RCE.

## Execution Priorities

1. **Client-Side Prototype Pollution & DOM Clobbering**:
   - Inspect SPA bundles (`js_audit` + `web_crawl_spa` + Playwright runtime).
   - Check query string / hash / `postMessage` JSON sinks merged recursively (`merge`, `extend`, `defaultsDeep`, `qs.parse`, custom config loaders): test `?__proto__[artexProbe]=1`, `?constructor[prototype][artexProbe]=1`, and verify `Object.prototype.artexProbe` via Playwright JS eval!
   - Escalate with DOM Clobbering (`<form id=...><input name=...>` / `<a id=x name=y href=...>`) when strict CSP blocks inline scripts or `script-src 'self'` only trusts existing gadgets.
2. **Server-Side Prototype Pollution (Node.js / Express / Fastify / Next.js)**:
   - Detect silently via JSON spaces indent delta, `status`/`exposedHeaders` header reflection, charset override, or `shell`/`NODE_OPTIONS` in child_process/EJS/Pug/Handlebars render gadgets without crashing production!
3. **Cache Poisoning / Deception & Request Smuggling**:
   - Probe unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Host`, `Forwarded`), unkeyed cookies, fat GET (`GET` with body), and semicolon/dot path normalization mismatches (`/api/me;x.css`, `/api/me%2f..%2fstatic.js`) ONLY with cache-buster parameters (`?cb=artex_unique_123`) so public users are never poisoned!
   - Test HTTP/2 -> H1.1 downgrade smuggling (`H2.CL`, `H2.TE`, `H2C` cleartext upgrade) via raw TLS/H2 socket scripts or `web_audit_protocol`.
4. **Single-Packet Race Conditions & OAuth/SAML SSO Flaws**:
   - Pair `web_test_race_condition` (HTTP/2 last-byte sync) on OTP validation, coupon redemption, quota/balance transfer, MFA verification, email change + confirmation token minting.
   - Audit OAuth/OIDC flows (`redirect_uri` suffix/path/subdomain/parser confusion, missing `state`, PKCE downgrade, token leakage via Referer/open redirect, `id_token` alg/issuer/aud mismatch) and SAML assertions (XML comments `ad<!---->min`, XSW signature wrapping).

## Reference Playbooks

- [prototype-pollution-and-dom-clobbering.md](references/prototype-pollution-and-dom-clobbering.md)
- [cache-smuggling-race-and-oauth.md](references/cache-smuggling-race-and-oauth.md)
