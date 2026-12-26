# Differential Bypass, Constraint Synthesis & Multi-Hop Chaining Playbook

## 1. Closed-Loop Differential Isolation (WAF / Parser / Filter)

When probing an endpoint, never escalate payload complexity blindly:

1. **Token Decomposition (`bypass_probe_oracle`)**:
   - Wave 0 tests benign baseline, syntax delimiters (`'`, `"`, `<`, `>`, `(`, `)`, `{`, `}`), common blocked keywords (`<script>`, `onload`, `onerror`, `UNION SELECT`, `../`), alternate HTML5 triggers (`<details open ontoggle=...>`, `<svg><animate onbegin=...>`, `popovertarget`/`onbeforetoggle`, backtick paren-less calls), path normalization (`..;/`, `%2e%2e%2f`), HTTP Parameter Pollution (`?p=1&p=PAYLOAD`), and header/method overrides (`X-HTTP-Method-Override`, `POST application/json`).
   - Any blocked probe is recorded in Blackboard `SuppressedVectors` (`blocked_token:...`); every passing differential transport or syntax trigger is recorded as a `WinningBypass`.
2. **Constraint-First Payload Synthesis (`payload_craft_adaptive`)**:
   - Automatically inherits host `BlockedTokens` and `WinningBypass` metadata from Blackboard `HostIntelligence`.
   - Applies each `WinningBypass` independently (never concatenating incompatible encodings from unrelated bypasses into one corrupted payload) and filters/demotes candidates containing known blocked tokens.
   - Available encodings in `payload_transform_pipeline`:
     - Web / JS / CSS: `json_unicode`, `js_unicode`, `js_fromcharcode`, `js_octal`, `css_hex`, `html_entity`, `unicode`
     - SQL: `sql_versioned`, `sql_hex`, `sql_char`, `whitespace_tab_nl`, `comment_split`, `case_flip`
     - Path / HTTP / Charset: `url`, `double_url`, `url_full_hex`, `overlong_utf8`, `utf16be_bom`, `path_semicolon`

## 2. Multi-Hop P4 -> P3 -> P2 -> P1 Chaining (`forge_verify_chain_pov`)

Even when P4/Low findings are quarantined from standalone final report export, register every actionable primitive (`record_primitive` / `report_finding`):

- **Session / OAuth / Redirect Pivot Chain**:
  1. Step 1 extracts `Set-Cookie` value via `cookie:session_id` or JSON field via `json:data.token` or redirect Location token via `regex:code=([^&]+)`.
  2. Step 2 replays the token across origin/privilege boundaries using `{{step1.tok}}` or safely URL-encoded `{{urlencode:step1.tok}}` inside headers, URLs, or POST JSON bodies.
- **SSRF -> Cloud IAM / Internal Service -> PrivEsc**:
  1. Step 1 fetches IMDSv2 PUT session token (`X-aws-ec2-metadata-token-ttl-seconds: 21600`) or internal service banner.
  2. Step 2 queries IAM security credentials or internal admin RPC with inherited `WinningBypass` headers (`Host`, `X-Original-URL`, `Content-Type`), confirming non-destructive read oracle (`oracle.body_contains` / `expect_status`).
- **Android IPC / WebView -> Backend BOLA / Token Reuse**:
  1. Unpack APK (`mobile_apk_audit`) or extract exported component/DeepLink/Firebase token + Frida bypass (`mobile_frida_hook`, `vuln_class=android_frida`).
  2. Feed extracted API bearer/cookie/key straight into `forge_verify_chain_pov` to prove cross-user/admin impact at P1/P2!
