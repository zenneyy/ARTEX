---
name: payload-craft-and-waf-bypass
description: "Deep payload adaptation, WAF evasion, and parser-differential engineering across SQLi, XSS, SSTI, CMDi, SSRF, XXE, and Deserialization. Use WHENEVER a WAF/gateway returns 403/406 or an application filter strips/encodes standard payloads, BEFORE reporting a partial/blocked bug as final."
license: MIT
tags:
  cwe: [CWE-79, CWE-89, CWE-94, CWE-1336, CWE-78, CWE-918, CWE-611, CWE-502, CWE-436, CWE-444]
  attack: [T1190, T1027, T1059, T1562]
  class: [waf-bypass, payload-craft, parser-differential, encoding, smuggling, xss, sqli, ssti, ssrf, xxe, deserialization]
---

# Payload Craft, Parser Differentials & WAF Evasion

When a sink is confirmed (for example, unescaped reflection or SQL syntax disruption) and a gateway WAF or sanitizer blocks naïve keywords (`<script>`, `onload=`, `onerror=`, `UNION SELECT`, `{{7*7}}`), **never accept a blocked probe as the end of testing**. Treat the block itself as an oracle.

## 4-Step Systematic Bypass Loop

1. **Isolate the Exact Trigger Token**:
   - Inspect Blackboard `HostIntelligence` (`WinningBypass` + `SuppressedVectors`) first so you never repeat blocked vectors.
   - Send controlled canary decomposition probes via `bypass_probe_oracle`: benign tag `"><b>1</b>`, bare attribute `" onmouseover="x`, non-standard event `<details open ontoggle=...>`, `<svg><animate onbegin=...>`, paren-less template literal ``onerror=alert`1` ``, HPP duplicates, path normalization `..;/`, and JSON/form/multipart switches.
   - Compare status code, body length, `x-*-request-id`, and response time to map the exact WAF signature rule (keyword vs regex vs structural rule).
2. **Constraint-Aware Adaptive Synthesis & Independent Replay**:
   - Feed isolated `blocked_tokens` / `surviving_chars` straight into `payload_craft_adaptive` so payloads containing blocked characters/keywords are filtered/demoted.
   - Never merge incompatible historical `WinningBypass` encodings into one mangled string; replay each independent `WinningBypass` (`Encoding`, `ContentType`, `HeaderTrick`) cleanly.
   - Try HTTP/2 vs HTTP/1.1 downgrades (`--http1.1`), chunked transfer padding, JSON unicode escapes `\u003c`, charset shifts (`utf-16be_bom` / `overlong_utf8`), `css_hex`, `js_fromcharcode`, `sql_hex`, `sql_char`, `url_full_hex`, and `path_semicolon`.
3. **Pull Target-Specific Vectors from PayloadsAllTheThings**:
   - Call `payload_corpus_search(query="<vuln> bypass <waf_or_stack>")` to fetch polyglots, lesser-known event handlers (`onfocus`/`autofocus`, `oncontentvisibilityautostatechange`, `ontoggle`, popover `onbeforetoggle`), SQL function aliases, and SSTI class-hierarchy chains.
4. **Verify Real Execution — Never Fake Pass**:
   - XSS must prove DOM/JS execution in headless browser or real sink execution (`HAS_MARKER: 1`).
   - SQLi must prove boolean/time/union/error data delta, not generic 500s.
   - SSRF/XXE/CMDi/multi-step escalations must prove OOB DNS/HTTP telemetry, verifiable internal output, or deterministic `forge_verify_chain_pov` (`cookie:`, `json:`, `regex:`, `{{urlencode:...}}`) execution.

## Reference Playbooks

- [chain-stitching-and-differential-bypass.md](references/chain-stitching-and-differential-bypass.md) — Closed-loop differential isolation (`bypass_probe_oracle` -> `payload_craft_adaptive`) and multi-hop `P4 -> P1` chaining via `forge_verify_chain_pov`.
- [waf-evasion-parsers.md](references/waf-evasion-parsers.md) — Request smuggling, parser differentials, oversize inspection limits, JSON/XML/multipart bypasses, charset tricks.
- [xss-sqli-ssti-cmdi-polyglots.md](references/xss-sqli-ssti-cmdi-polyglots.md) — Tag/event-handler alternatives without `script`/`onload`/`onerror`, SQL dialect bypasses, SSTI MRO/filterless chains, CMDi without spaces/slashes.
- [deserialization-xxe-ssrf.md](references/deserialization-xxe-ssrf.md) — Java/PHP/.NET/Python deserialization families, XXE UTF-16/XInclude/SVG/XLSX, SSRF IP/DNS-rebind/parser-confusion chains.
