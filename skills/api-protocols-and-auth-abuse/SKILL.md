---
name: api-protocols-and-auth-abuse
description: >
  Deep API exploitation methodology covering REST, GraphQL, gRPC, WebSockets, JWT/JWE/OIDC,
  BOLA/BFLA, mass assignment, and multi-tenant isolation bypasses. Use whenever testing modern API
  backends, single-page app XHR traffic, GraphQL endpoints, gRPC services, or dual-account
  authorization matrices.
license: MIT
tags:
  cwe: [CWE-639, CWE-287, CWE-862, CWE-863, CWE-915, CWE-347, CWE-1385]
  attack: [T1190, T1550, T1078]
  class: [api, graphql, grpc, websocket, jwt, bola, bfla, idor, mass-assignment, multi-tenant]
---

# Deep API Protocol & Authorization Abuse

Surface scans only find `200 /swagger.json`. High-value API bounties hide in protocol semantics, schema differentials, JWT/OIDC verification quirks, mass assignment, and multi-account BOLA/BFLA chains.

## Core Execution Workflow

1. **Reconstruct Complete API Surface**:
   - Harvest routes from JS bundles (`js_audit`, `api_recon_harvest_static`), OpenAPI/Swagger, Burp Proxy History (`web_burp_proxy_history`, `web_burp_get_sitemap`), and Android APK bytecode (`mobile_apk_audit`).
   - Run `api_ingest_surface` + `api_fuzz_start_daemon` for schema-aware negative/boundary fuzzing.
2. **Test Dual-Account BOLA / BFLA / Tenant Isolation**:
   - Always test across: Unauthenticated, User A (low priv), User B (peer tenant), and Admin (if available) via `web_test_auth_matrix` and `auth_request`.
   - Swap IDs inside path (`/api/v1/users/{B}`), query (`?account_id=`), body (`{"owner_id": ...}`), nested GraphQL inputs, WebSocket JSON frames (`web_burp_send_websocket`), and batch endpoints!
   - Remember **IDOR chaining**: when an endpoint uses UUIDv4 (`Complex Object Identifiers`), proactively search every user directory, webhook log, share link, invitation response, GraphQL node query, JS state hydration (`window.DATABLOCKS` / Next.js `__NEXT_DATA__`), and email/support preview endpoint to find UUID leaks that upgrade a P4 non-iterable IDOR into an iterable P1/P2 takeover!
3. **GraphQL, gRPC & WebSocket Deep Checks**:
   - GraphQL: test disabled introspection recovery (field suggestions), alias batching for OTP/rate-limit bypass, nested relationship loops (`user -> org -> members -> user`), mutations lacking object-level auth, and GraphQL-over-WebSocket auth persistence.
   - gRPC: check `grpc.reflection.v1alpha.ServerReflection`, unauthenticated TLS vs plaintext h2c, protobuf unknown field injection, and field-level authz mismatch vs REST gateway.
   - WebSockets: check Cross-Site WebSocket Hijacking (`Origin` not checked + cookie auth) and per-message `authz` after upgrade.
4. **JWT & Mass Assignment**:
   - Run `web_audit_jwt` / `web_burp_audit_jwt`: `alg:none`, `kid` traversal/SQLi, `jku`/`x5u` SSRF, embedded `jwk`, key confusion (`RS256` -> `HS256`), missing `aud`/`iss`/`exp`/revocation checks.
   - Mass Assignment: append role/privilege/credit fields (`role`, `isAdmin`, `permissions`, `plan`, `verified`, `email_verified`, `balance`, `ownerId`, `tenantId`) discovered in `GET` responses or JS models to `POST`/`PUT`/`PATCH` payloads!

## References

- [graphql-grpc-websocket.md](references/graphql-grpc-websocket.md)
- [jwt-oidc-and-tenant-isolation.md](references/jwt-oidc-and-tenant-isolation.md)
