---
name: web-hunter
description: Autonomous Single-Page Application (SPA) state-space crawler, Burp Suite Pro MCP integration, dual-role authorization matrix, microsecond concurrency, and cloud metadata SSRF pivot suite.
mcps: burp
tags:
  cwe: [CWE-79, CWE-89, CWE-639, CWE-362, CWE-918, CWE-352]
  attack: [T1190, T1078, T1550]
  class: [web, spa, crawler, burp, auth-matrix, race, ssrf]
---

# Skill: web-hunter

## Purpose
The `web-hunter` skill provides autonomous Single-Page Application (SPA) dynamic route and DOM discovery using headless Chromium via Playwright, coupled with deep integration into PortSwigger's Burp Suite Pro ecosystem via the Model Context Protocol (MCP), and automated business-logic auditing via Dual-Role Authorization Matrix and Microsecond-Synchronized Concurrency engines. It bridges client-side JavaScript execution with professional proxy inspection, automated vulnerability scanning, active request manipulation, IDOR/BOLA detection, and race condition weaponization.

## Capabilities

### 1. Autonomous SPA Crawler (`spa_crawler.py`)
- **Engine:** Playwright Chromium headless automation with automatic fallback to system Chrome/Edge.
- **Client-Side SPA Traversal:**
  - Navigates modern React, Vue, Angular, and Next.js DOM trees.
  - Waits for `networkidle`, dynamic route hydration, and shadow DOM elements.
  - Enumerates interactive elements: `<a>`, `<button>`, `<input>`, `<select>`, `<textarea>`, `<form>`.
  - Dispatches click events on navigational and interactive elements to trigger dynamic client-side route changes without page reloads.
  - Intercepts and logs all asynchronous client-side HTTP traffic (`fetch`, `XMLHttpRequest`, WebSockets) including request methods, URL query parameters, headers, and payloads.
  - Extracts authenticated state: `document.cookie`, `localStorage`, `sessionStorage`, and in-flight Bearer tokens.
  - Routes 100% of network traffic through an upstream HTTP proxy (`--proxy`, e.g., `$BURP_PROXY_URL`) to capture every client request in Burp Suite.
  - Emits structured `crawl_manifest.json` detailing endpoints, parameters, forms, and token discoveries.
  - Companion engines: `state_graph_crawler.py` (stateful interaction graph), `playwright_form_login.py` / `playwright_session_bridge.py` (authenticated browser session bridging), `intruder_engine.py` (multi-mode fuzzing), `api_protocol_suite.py` (JWT/GraphQL/WS auditing), and `cloud_ssrf_pivot.py` (IMDS/cloud SSRF pivots).

### 2. Burp Suite Pro MCP Server (`burp_mcp_server.py`) & BCheck v2 Scripts (`bchecks/`)
- **Protocol:** Model Context Protocol (MCP) JSON-RPC 2.0 over `stdio` plus `--call` / `--args-stdin` CLI mode.
- **Burp Suite Pro Dual-Backend Ecosystem Bridge:**
  - Interfaces concurrently with **Official PortSwigger Burp MCP Server** (`BURP_MCP_URL`, `/sse` or Streamable HTTP `/mcp`), **Burp Suite Pro REST API** (`BURP_REST_URL`, `/v0.1/*` with scan task tracking & `issue_events`), and **Burp Proxy MITM** (`BURP_PROXY_URL`).
  - Curated PortSwigger BCheck v2 scanner scripts under `bchecks/` (`base64_path_json_probe.bcheck`, `cache_poisoning_unkeyed_headers.bcheck`, `cors_trust_bypass.bcheck`, `graphql_introspection_probe.bcheck`, `ssrf_oast_headers.bcheck`).
  - Docker/Kali host auto-discovery: honors `BURP_HOST`, `BURP_PROXY_URL`, `BURP_REST_URL`, `BURP_MCP_URL` (auto-probing `127.0.0.1` and `host.docker.internal`) while passing `BURP_API_KEY` safely over stdin rather than process argv/env.
  - Graceful fallback: handles offline or partial Burp configurations with clear pre-flight diagnostics (`burp_status`).
- **Exposed MCP Tools:**
  - `burp_status`: Health and capability probe across configured Proxy, REST API, and Official Burp MCP endpoints.
  - `burp_sync_scope`: Synchronizes ARTEX authorized scope rules (including `*.domain.com` wildcards) into Burp Project Target Scope.
  - `burp_get_proxy_history`: Queries, filters, and searches Burp proxy traffic history (via Official Burp MCP or REST API) with regex, method, status, and in-scope filtering.
  - `burp_get_websocket_history`: Retrieves captured WebSocket messages via Official Burp MCP Server.
  - `burp_send_repeater`: Replays HTTP/1.1 or HTTP/2 requests through Official Burp MCP or configured Burp Proxy and optionally opens a live Repeater tab (`create_tab=true`).
  - `burp_send_intruder`: Dispatches parameterized raw HTTP requests directly to a named Burp Intruder tab.
  - `burp_active_scan`: Launches Burp Active Scanner tasks with configurable scan presets (`fast`, `balanced`, `deep`, `critical`, `all_safe`, `passive`), multi-URL seeds, scope include/exclude filters, and form logins.
  - `burp_scan_status`: Polls scan progress, request metrics, and issue counts for tracked `task_id`s.
  - `burp_get_scan_issues`: Retrieves identified security findings across stock REST scan tasks (`issue_events`), Official MCP `get_scanner_issues`, and `/v0.1/scan/issues` with decoded request/response evidence.
  - `burp_generate_collaborator` & `burp_poll_collaborator`: Generates and polls Burp Collaborator OAST payloads for asynchronous DNS/HTTP/SMTP callbacks.
  - `burp_get_sitemap`: Retrieves the hierarchical application sitemap from REST or synthesizes it from live MCP proxy history.

### 3. Dual-Role Authorization Matrix Engine (`auth_matrix.py`)
- **Engine:** Multi-principal combinatorial RBAC/ABAC evaluator.
- **Vulnerability Targets:**
  - Broken Object-Level Authorization (BOLA / IDOR).
  - Broken Function-Level Authorization (BFLA) & Missing Authentication.
  - Cross-tenant data leakage.
- **Matrix Permutations:**
  - Swaps security principals: Owner (`user_a`), Attacker (`user_b`), Privileged (`admin`), and `unauthenticated`.
  - Resolves parameterized resource templates (`/api/v1/users/{id}`, `?doc_id=...`, JSON body fields).
  - Evaluates differential response status codes, structural JSON schemas, and Levenshtein similarity ratios.
  - Detects owner sensitive identifier reflection in attacker response payloads.
  - Emits `auth_matrix_report.json` with reproduction cURL commands.

### 4. Microsecond-Synchronized Concurrency & Race Engine (`race_engine.py`)
- **Engine:** Raw socket Last-Byte Synchronization & HTTP/2 stream multiplexing.
- **Vulnerability Targets:**
  - Time-of-Check to Time-of-Use (TOCTOU) race conditions.
  - Concurrency limit overruns (double-spending, multi-coupon redemption, one-time token exhaustion, balance overdraft).
- **Zero-Jitter Synchronization:**
  - Pre-buffers headers and data minus one byte across $N$ connections.
  - Employs thread synchronization barrier (`threading.Barrier`) to prime connections on the wire.
  - Releases final byte simultaneously across all connections, compressing server arrival delta to $<1.5\text{ms}$.
  - Computes status code distributions, timing spread, and response body clusters.
  - Emits `race_condition_report.json`.

### 5. CRS Go Tool Integrations
- `web_crawl_spa`: Headless Playwright crawler with proxy forwarding.
- `web_burp_status`: Pre-flight health & capability probe across Proxy, REST API, and Official Burp MCP.
- `web_burp_sync_scope`: Synchronizes ARTEX authorized scope (including `*.domain` wildcards) into Burp Target Scope.
- `web_burp_proxy_history`: HTTP proxy history query with optional `ingest_assets` sync into PostgreSQL assets.
- `web_burp_websocket_history`: WebSocket frame history query via Official Burp MCP.
- `web_burp_send_repeater`: HTTP/1.1 & HTTP/2 raw request replay + optional Burp Repeater GUI tab creation.
- `web_burp_send_intruder`: Dispatch request template to a Burp Intruder tab.
- `web_burp_active_scan`: Configurable Burp Scanner task dispatch (presets, multi-URL, scope, logins).
- `web_burp_scan_status`: Live Burp scan progress & metrics polling.
- `web_burp_generate_collaborator` & `web_burp_poll_collaborator`: OAST interaction generation & verification.
- `web_burp_get_issues`: Burp Scanner finding harvesting (`task_id` / MCP / REST + evidence).
- `web_burp_decode_encode`: Smart recursive Decoder/Encoder & Base64-JSON path/JWT claim mutator.
- `web_burp_intruder_run`: Multi-mode automated Intruder engine (`sniper`, `battering_ram`, `pitchfork`, `cluster_bomb`) via Burp Proxy with response clustering.
- `web_burp_organizer`: Burp Organizer reader & ARTEX manual investigation queue (`push_to_burp` opens Repeater tabs).
- `web_burp_proxy_intercept`: Burp Proxy Intercept toggle and Match & Replace rule automation via Official MCP.
- `web_burp_compare`: Comparer-style differential response/request analyzer (status, length, headers, timing, JSON keys, line diff).
- `web_burp_analyze_tokens`: Sequencer-style entropy, collision, and sequential predictability analyzer.
- `web_burp_list_bchecks`: Lists ARTEX's curated PortSwigger BCheck v2 scanner scripts under `skills/web-hunter/bchecks/`.
- `web_burp_verify_issue`: Manual validation gate verifying CORS, SQLi, XSS, SSTI, SSRF, Cache Poisoning, IDOR, or Open Redirect against a clean baseline via Repeater, promoting/downgrading `PrimitiveGraph` confidence, and archiving confirmed HTTP transcripts to ARTEX `traffic_refs`.
- `web_burp_extract_principals`: Harvests live sessions (JWT Bearer, Cookies, API keys) and candidate object IDs from Burp Proxy History to generate `roles_config.json` for `web_test_auth_matrix`.
- `web_burp_audit_jwt`: JWT weak-HMAC dictionary check, `alg=none`/`kid`/`jku` attack generation, and live verification replay.
- `web_burp_audit_graphql_ws`: GraphQL schema/suggestion/alias-batching auditor & RFC 6455 WebSocket CSWSH (arbitrary/null `Origin`) tester.
- `web_burp_coverage_sync`: Computes OpenAPI + asset vs Burp Sitemap/History coverage delta and upserts valid in-scope endpoints.
- `web_test_auth_matrix`: Dual-role authorization matrix evaluation with automatic `ClassAuthBypass` primitive generation.
- `web_test_race_condition`: Microsecond-synchronized concurrency race evaluation with automatic `ClassAuthBypass` primitive generation.
- `web_audit_endpoint_access`: Fast single-endpoint multi-session differential validation.
