# GraphQL, gRPC & WebSocket Exploitation

## 1. GraphQL Deep Audit Checklist

1. **Discovery**: Probe `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, `/playground`, `/graphiql`, `GET` vs `POST` JSON vs `POST application/graphql` vs `multipart/form-data`.
2. **Schema Recovery When Introspection Disabled**:
   - Try `__schema` via `GET`, newline/comment variants (`query{\n__schema\n{...}}`), `__type(name:"User"){fields{name}}`.
   - Harvest validation errors ("Did you mean ...") or reconstruct full queries/mutations directly from frontend Apollo/Relay/urql persisted-query AST in JS bundles (`js_audit`).
3. **Authorization & Business Logic Flaws**:
   - Run A/B cross-account swap on EVERY `Query` node (`node(id: ...)`, `user(id: ...)`, Relay base64 global IDs `VXNlcjo0Mg==`) and EVERY `Mutation`.
   - **Alias Batching**: Pack 100 OTP/password/voucher attempts into 1 HTTP request (`a0: verifyOtp(code:"0000") { ok } a1: verifyOtp(...)`) to bypass HTTP-layer rate limiting!
   - **Field-Level Bypass**: Public `User.email` masked in REST but leaked via nested GraphQL path `post { author { email resetToken } }`.
   - **SQLi / NoSQLi / SSRF inside GraphQL arguments**: Test `orderBy`, `filter`, `where`, `limit`, and webhook URLs inside mutations.
4. **GraphQL Subscriptions over WebSocket**:
   - Connect via `web_burp_send_websocket` (`graphql-ws` / `subscriptions-transport-ws`), omit `connection_init` payload or swap auth after handshake, subscribe to another tenant's channel ID!

## 2. gRPC Deep Audit Checklist

1. Check Server Reflection (`grpcurl -plaintext` / TLS): list all services, methods, and `.proto` message schemas.
2. When reflection is off, extract protobuf descriptors directly from mobile APKs (`apk-reverse` / `mobile_apk_audit`), Flutter/Go binaries, or Web gRPC-web JS client stubs (`*.pb.js`).
3. Test metadata header injection (`x-user-id`, `x-forwarded-user`, `authorization` stripping on internal gRPC microservices exposed behind Envoy/gRPC-Gateway), HTTP-to-gRPC transcoding mismatches (Envoy path normalization), and negative/boundary protobuf ints.

## 3. WebSocket Deep Audit Checklist

1. **CSWSH (Cross-Site WebSocket Hijacking)**:
   - Replay WS handshake with `Origin: https://evil.example` and victim cookies. If `101 Switching Protocols` succeeds and server pushes sensitive frames or executes privileged commands without CSRF token inside handshake, verify in headless browser!
2. **Per-Frame BOLA & State Smuggling**:
   - Many backends verify session on `HTTP UPGRADE`, then trust `userId` / `roomId` inside subsequent JSON messages (`{"action":"read_history","roomId":B}`). Test every frame type across User A / User B!
3. **XSS / SQLi inside WS Messages**:
   - Inject payloads inside chat/collab/telemetry frames and inspect web UI DOM or secondary HTTP endpoints receiving persisted WS data.
