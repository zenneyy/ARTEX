---
name: web-hunter
description: Autonomous Single-Page Application (SPA) state-space crawler, Burp Suite Pro MCP integration, dual-role authorization matrix, microsecond concurrency, and cloud metadata SSRF pivot suite.
tags:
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
  - Routes 100% of network traffic through an upstream HTTP proxy (`--proxy=http://127.0.0.1:8080`) to capture every client request in Burp Suite.
  - Emits structured `crawl_manifest.json` detailing endpoints, parameters, forms, and token discoveries.

### 2. Burp Suite Pro MCP Server (`burp_mcp_server.py`)
- **Protocol:** Model Context Protocol (MCP) JSON-RPC 2.0 over `stdio`.
- **Burp Suite Pro Ecosystem Bridge:**
  - Interfaces with Burp Suite Pro's REST API (`http://127.0.0.1:1337`) or Burp Proxy / Montoya extension endpoints.
  - Graceful fallback: handles instances where Burp Suite Pro is offline with clear diagnostic responses rather than unhandled exceptions.
- **Exposed MCP Tools:**
  - `burp_get_proxy_history`: Queries, filters, and searches Burp proxy traffic history by URL regex, HTTP method, and response status codes.
  - `burp_send_repeater`: Replays raw HTTP requests through Burp's engine with automated cookie jar management and connection keep-alive.
  - `burp_active_scan`: Initiates Burp Active Scanner audits against specified endpoints and insertion points.
  - `burp_get_scan_issues`: Retrieves identified security findings (SQLi, XSS, SSRF, IDOR, CORS misconfigurations) with HTTP evidence.
  - `burp_poll_collaborator`: Polls Burp Collaborator out-of-band interaction servers for DNS, HTTP, and SMTP callbacks triggered by injected payloads.
  - `burp_get_sitemap`: Retrieves the complete hierarchical application sitemap recorded by Burp Suite.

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
- `web_burp_proxy_history`: HTTP proxy history query.
- `web_burp_send_repeater`: Raw HTTP request replay.
- `web_burp_active_scan`: Burp Scanner task dispatch.
- `web_burp_poll_collaborator`: OAST interaction verification.
- `web_burp_get_issues`: Burp Scanner finding harvesting.
- `web_test_auth_matrix`: Dual-role authorization matrix evaluation with automatic `ClassAuthBypass` primitive generation.
- `web_test_race_condition`: Microsecond-synchronized concurrency race evaluation with automatic `ClassAuthBypass` primitive generation.
- `web_audit_endpoint_access`: Fast single-endpoint multi-session differential validation.
