---
name: payloads-all-the-things
description: "Synced local corpus retrieval for swisskyrepo/PayloadsAllTheThings (MIT). Use WHENEVER hunting, bypassing filters/WAFs, fuzzing parameters, or building custom PoCs across Web, API, Cloud, Serialization, Injection, Smuggling, and Client-Side classes instead of guessing payloads from stale memory. Pairs native payload_corpus_search / payload_corpus_get / payload_corpus_wordlists tools and scripts/patt_query.py with Intruder wordlists and exploit PoC chaining."
license: MIT
tags:
  cwe: [CWE-79, CWE-89, CWE-94, CWE-918, CWE-502, CWE-611, CWE-22, CWE-1336]
  attack: [T1190, T1059, T1552]
  class: [payloads, waf-bypass, fuzzing, sqli, xss, ssrf, ssti, deserialization, cmdi, xxe]
---

# PayloadsAllTheThings Deep Corpus Playbook

Swissky's `PayloadsAllTheThings` is synced locally under `$ARTEX_PATT_DIR`
(defaulting to `/app/data/payloadsallthethings` when unset) via shallow clone (`--depth 1`, containing every payload guide and Intruder wordlist). Do **not** dump large raw markdown files into your
context window; query selectively and chain results straight into active testing.

## Fast Tool Workflow

1. **Search techniques & bypasses first**:
   - Call `payload_corpus_search(query="svg xss waf", category="XSS Injection", limit=8)` (or any attack query like `"ssti jinja2"`, `"gopher redis"`, `"jackson gadget"`, `"h2c smuggling"`).
   - Never rely on generic `<script>alert(1)</script>` alone when a WAF or parser is in front of the sink.
2. **Pull exact exploit sections cleanly**:
   - Call `payload_corpus_get(rel_path="XSS Injection/README.md", start_line=120, limit_lines=160)` to read only the exact section and bypass table.
3. **Pull Intruder / Intruders wordlists into fuzzers**:
   - Call `payload_corpus_wordlists(category="SQL Injection", query="error", limit=15)` to discover `.txt` wordlists inside `Intruder/` / `Intruders/`.
   - Pass resolved file paths (`$ARTEX_PATT_DIR/...`, returned by `payload_corpus_wordlists`) to `ffuf`, `web_burp_intruder_run`, custom Python scripts (`save_script`/`run_script`), or `cli_run_adapted`.
4. **Offline CLI helper (works in runner bash/Python too)**:
   - Run `python3 <skill_dir>/scripts/patt_query.py --query "deserialization php" --limit 10` or `--wordlists --category "Path Traversal"`.

## Deep Offensive Rules (Zero Shallow Guessing)

- **Combine with target context**: Never fire raw unadapted wordlists blindly. Identify the tech stack, database dialect, template engine, parser, Content-Type, CSP, and WAF signature first (`http_probe`, `service_fingerprint`, `target_version_recon`).
- **Compare failures before mutating**: If `403`, `406`, `422`, or parser errors block a probe, inspect the exact blocked token (e.g., `script` vs `onload` vs `<svg`), switch to PATT parser/encoding variants (`payload-craft-and-waf-bypass`), and re-test via Burp Repeater / Playwright / curl.
- **Keep scope & mode strict**: Honor task allowlists/denylists and `exploitation_mode` (`non_destructive` uses read/sleep/canary/OOB proofs; `maximum_destructive` only when authorized in task settings).

## References

- [methodology-map.md](references/methodology-map.md) — Exact chapter taxonomy, Intruder wordlist directory layout, and multi-tool fuzzing integration recipes.
- Pair with `Skill("payload-craft-and-waf-bypass")` when WAFs, parsers, or strict CSP block initial probes.
