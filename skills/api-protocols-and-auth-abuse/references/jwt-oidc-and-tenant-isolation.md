# JWT, OIDC, BOLA/BFLA & Multi-Tenant Isolation

## 1. Systematic JWT & Token Attack Matrix

1. **Signature & Header Attacks**:
   - `alg: none` (try `"none"`, `"None"`, `"NONE"` with stripped signature dot preserved: `hdr.payload.`).
   - Asymmetric -> Symmetric Confusion: fetch public key from `/jwks.json`, `/.well-known/openid-configuration`, or TLS leaf cert; re-sign with HMAC `HS256` using PEM/PKCS#8 bytes.
   - `jwk` header injection: embed attacker-generated RSA public key in `"jwk": {...}` and sign with matching private key.
   - `jku` / `x5u` SSRF: point `"jku"` to attacker OAST-hosted `jwks.json` (also try allowlist bypass `https://target.com@oast/...` or open redirect chain!).
   - `kid` injection: SQLi (`' UNION SELECT 'secret'--`), path traversal (`../../../../dev/null` paired with empty secret `""`), command injection on custom verification wrappers.
2. **Claim & Lifecycle Attacks**:
   - Strip `exp`, tamper `sub`/`user_id`/`email`/`role`/`tenant_id`/`org_id`.
   - Cross-service / Cross-tenant replay: take valid JWT issued for Tenant A or Dev/Staging client and replay against Tenant B / Prod resource server when `aud` or `iss` isn't validated strictly.
   - Weak HMAC brute-force ONLY offline via `hashcat`/`john`/Python against leaked JWT using standard secrets lists (`Payload Lab` / PATT JWT wordlist).

## 2. REST Method, Routing & Mass-Assignment Escalation

- **Method Override & Verb Tampering**: Try `POST` -> `PUT` -> `PATCH` -> `DELETE` -> `HEAD` -> `GET` on auth-gated endpoints, plus `X-HTTP-Method-Override`, `X-Method-Override`, `?_method=DELETE`.
- **Content-Type Auth Middleware Bypass**: Some gateways parse body params as JSON while auth checks `form-urlencoded`, or enforce rate limits only on `application/json` (try `application/problem+json`, `application/vnd.api+json`).
- **UUIDv4 Non-Iterable IDOR Upgrade Rule**:
  - Whenever an endpoint is vulnerable to cross-account BOLA (`PutDatablock`, `DeleteOrder`, etc.) guarded only by UUIDv4:
    1. Search EVERY API/GraphQL/HTML/JS/error/audit-log/export/share-link endpoint for leakage of *any* UUID belonging to another user.
    2. Search sequential/numeric secondary IDs (`document_number`, `userName`, `email` lookup endpoints returning internal `id` UUID!).
    3. Search predictable UUIDv1 (timestamp/MAC) vs true UUIDv4, or partial UUID prefix search filters (`?q=140c46`).
    4. Finding the leak path promotes a non-iterable P4 UUID IDOR into an iterable **P1/P2 full account/data takeover**!
