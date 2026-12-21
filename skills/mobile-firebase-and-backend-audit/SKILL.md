---
name: mobile-firebase-and-backend-audit
description: >
  Deep audit methodology connecting Mobile/APK/iOS client artifacts to cloud backends: Firebase
  (RTDB, Firestore, Cloud Storage, Remote Config, Cloud Functions), AWS Cognito/Amplify, Supabase,
  Appwrite, GraphQL/gRPC mobile APIs, hardcoded API keys/OAuth secrets, and mobile-to-web BOLA/IDOR
  chaining. Use alongside `android-mastg-deep-audit` and `api-protocols-and-auth-abuse`.
license: MIT
tags:
  cwe: [CWE-284, CWE-798, CWE-862, CWE-200, CWE-639, CWE-918]
  attack: [T1530, T1552, T1190, T1078]
  class: [mobile, firebase, firestore, baas, cognito, supabase, apk, api, chaining]
---

# Mobile Backend-as-a-Service (BaaS) & API Chaining Playbook

Mobile apps frequently expose privileged endpoints, Firebase/Supabase/Cognito backends, feature flags, and legacy API versions that never appear on the main website — and developers routinely assume APK obfuscation hides them.

## Core Execution Workflow

1. **Harvest Backend Configuration & Secrets from Client Artifacts**:
   - From `mobile_apk_audit`, `strings.xml`, `google-services.json`, BuildConfig, JS bundles (React Native `index.android.bundle`, Capacitor/Cordova, Flutter `libapp.so`), extract:
     - Firebase: `firebase_url`, `google_app_id`, `google_api_key`, `project_id`, `storageBucket`
     - AWS: Cognito `IdentityPoolId` / `UserPoolId`, Amplify config, AppSync GraphQL keys
     - Supabase / Hasura / Appwrite / Parse: URL, `anon` JWT, `X-Hasura-*`, project ID
     - Hidden base URLs (`staging-api`, `mobile-api`, gRPC endpoints, GraphQL routes, S3 buckets)
2. **Verify Real Misconfiguration (Never Flag Public Client Keys as Vulnerabilities)**:
   - Remember: Google/Firebase `google_api_key` and Supabase `anon` keys are **intentionally client-public identifiers**! NEVER report a public `google_api_key` alone!
   - Instead, **test the actual backend permissions safely (read-only)**:
     - Firebase RTDB: `/.json?shallow=true`
     - Firestore: read public collections / test unauthenticated vs User-A authenticated REST/SDK queries
     - Firebase Storage / S3 / GCS: list objects (`?o` / XML listing)
     - Cognito `GetId` + `GetCredentialsForIdentity` -> check whether unauth IAM identity holds excessive permissions (`secretsmanager`, `s3:ListBucket`, `dynamodb`)
     - Supabase: query `/rest/v1/<table>?select=*` using `anon` key and User A JWT to test Row-Level Security (RLS) bypass or missing policies!
3. **Chain Mobile Endpoints into Web / Multi-Account API BOLA/IDOR**:
   - Replay mobile-discovered REST/GraphQL/gRPC routes using dual web/mobile test sessions (`User A` vs `User B`), check whether mobile endpoints omit rate limits, CSRF, signature validation, or object ownership checks (`besitzerId`), or leak UUIDv4 identifiers used by web endpoints!

## References

- [firebase-and-baas-abuse.md](references/firebase-and-baas-abuse.md)
- [cert-pinning-graphql-and-api-extraction.md](references/cert-pinning-graphql-and-api-extraction.md)
