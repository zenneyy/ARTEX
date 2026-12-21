# Mobile API Extraction, Pinning Bypass & Cross-Plane Chaining

## 1. Extracting Hidden Mobile APIs Across All App Stacks

| Mobile Framework | Where Endpoints, Schemas & Keys Hide | Extraction Tooling |
|---|---|---|
| **Native Java / Kotlin** | Retrofit `@GET/@POST/@PUT` interfaces, OkHttp URL builders, `BuildConfig`, `res/values/strings.xml` | `mobile_apk_audit`, `jadx`, `Grep` over decompiled tree |
| **Native C/C++ (JNI / NDK)** | `lib/*.so` strings, hardcoded URLs, HMAC signing functions (`Java_..._signRequest`) | `strings`, `objdump` / `radare2` / `ghidra`, Frida `Interceptor.attach` on JNI args |
| **Flutter (Dart AOT)** | `lib/<arch>/libapp.so` snapshot strings & Dart pools (`reFlutter` / `blutter` / string carving) | Extract `https://`, GraphQL queries, `.proto` descriptors; Frida on `libflutter.so` BoringSSL verify |
| **React Native / Hermes** | `assets/index.android.bundle` (source JS or Hermes `.hbc` disassembled via `hermes-dec`) | `js_audit` + endpoint harvester! |
| **Xamarin / MAUI (.NET)** | `assemblies/*.dll` (IL code, REST controllers, BaseAddresses) | `ilspycmd` / strings + Frida Mono hook |

## 2. Mobile -> Web / API Kill-Chain Upgrades

When a mobile client reveals an internal endpoint, do NOT test it only on mobile:
1. Replay it with **Web User A & Web User B session cookies/JWTs** via `http_request` / `web_test_auth_matrix`: backends often reuse the same microservice without realizing web roles shouldn't access mobile-only endpoints (or mobile lacks anti-CSRF/HMAC gates enforced on web!).
2. Extract **mobile-only ID formats**: if the mobile feed/notification endpoint leaks another user's `userId` / `datablockId` UUIDv4, chain that leaked UUID into web/API `PUT`/`DELETE` IDORs to turn a P4 Non-Iterable IDOR into an iterable P1/P2 mass takeover!
3. Replay GraphQL persisted query IDs / Apollo queries recovered from APK against web `/graphql` where introspection was disabled!
