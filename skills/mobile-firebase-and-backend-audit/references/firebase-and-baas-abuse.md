# Firebase, Cognito, Supabase & Mobile BaaS Audit Playbook

## 1. Strict Rule: Public Client Config Is NOT a Bug — Weak Rules Are!

- Do **NOT** report `AIza...` Firebase API keys, `firebaseConfig`, or Supabase `anon` keys as vulnerabilities unless you verify an actual unrestricted backend action or paid quota/auth abuse!
- Use non-destructive `GET` probes with minimal `limit=1` / `?shallow=true` so tests remain fast, clean, and reversible.

## 2. Firebase Verification Matrix

1. **Realtime Database (`*.firebaseio.com` or `*.firebasedatabase.app`)**:
   - Read-only check: `GET https://<db>.firebaseio.com/.json?shallow=true` (returns top-level keys only without pulling gigabytes!).
   - Also check sub-paths discovered in APK (`users.json?limitToFirst=1`, `config.json`, `admins.json`).
   - **Authenticated bypass**: Register User A (`identitytoolkit.googleapis.com/v1/accounts:signUp?key=<apiKey>` if open signup allowed in scope!) and test whether any authenticated token (`auth!=null`) can read OTHER users' PII trees!
   - **Write check**: Align `.write` / write-rule checks with `exploitation_mode` and `task_scope` (`non_destructive` verifies rule misconfiguration via read-only / preflight probes or skips destructive mutations; when `task_scope` and `exploitation_mode` authorize write verification, write a harmless unique canary key, read it back, and delete/restore it immediately).
2. **Cloud Firestore (`firestore.googleapis.com`)**:
   - Query `GET https://firestore.googleapis.com/v1/projects/<proj>/databases/(default)/documents/<collection>?pageSize=1` with anonymous or User A Bearer token for every collection referenced in DEX/JS!
3. **Firebase Storage (`firebasestorage.googleapis.com`)**:
   - Test `GET https://firebasestorage.googleapis.com/v0/b/<bucket>/o?maxResults=5` -> check if sensitive uploads are globally listable.
4. **Remote Config (`firebaseremoteconfig.googleapis.com`) & Cloud Functions (`cloudfunctions.net`)**:
   - Fetch Remote Config templates for hidden endpoints, admin feature flags, or leaked staging secrets; test Cloud Functions for missing Firebase App Check / `context.auth` checks.

## 3. AWS Cognito, Supabase & GraphQL Mobile Backends

- **AWS Cognito**: If `IdentityPoolId` (`<region>:<uuid>`) is present:
  - Test `aws cognito-identity get-id` + `get-credentials-for-identity` -> `sts get-caller-identity` (read-only verification of attached unauth IAM role!).
  - Test `SignUp` / `AdminGetUser` / custom attribute tampering (`custom:role`).
- **Supabase**:
  - Check OpenAPI schema at `GET https://<proj>.supabase.co/rest/v1/?apikey=<anon>` (lists every exposed table & RPC function!).
  - Probe sensitive tables with `limit=1` (`Prefer: count=exact`) using `anon` key and User A JWT to detect missing RLS (`ENABLE ROW LEVEL SECURITY`) or permissive `USING (true)` policies!
  - Audit PostgreSQL RPC endpoints (`/rest/v1/rpc/<fn>`) for `SECURITY DEFINER` SQLi or missing `auth.uid()` checks!
