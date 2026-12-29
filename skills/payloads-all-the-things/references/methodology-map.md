# PayloadsAllTheThings Corpus Map & Integration Guide

## Directory Taxonomy

Upstream `swisskyrepo/PayloadsAllTheThings` organizes ~67 top-level topics plus `_template_vuln` and `Methodology and Resources`:

- **Injection**: `SQL Injection` (+ `Intruder/`), `NoSQL Injection`, `Command Injection`, `Server Side Template Injection`, `LDAP Injection`, `XSLT Injection`, `XPath Injection`, `CRLF Injection`, `LaTeX Injection`, `CSV Injection`
- **Client / XSS / DOM**: `XSS Injection` (+ `Intruders/`), `Cross-Site Request Forgery`, `CORS Misconfiguration`, `DOM Clobbering`, `Clickjacking`, `PostMessage`, `Web Sockets`
- **Access Control & Auth**: `Insecure Direct Object References`, `OAuth`, `JSON Web Token`, `SAML Injection`, `2FA Bypass`, `Account Takeover`
- **Server-Side & Parser Flaws**: `Server Side Request Forgery`, `XXE Injection`, `Insecure Deserialization`, `Request Smuggling`, `HTTP Parameter Pollution`, `Upload Insecure Files`, `Directory Traversal`, `File Inclusion`, `Race Condition`, `GraphQL Injection`, `Dependency Confusion`, `Type Juggling`
- **Cloud & Post-Exploitation Methodology** (in `Methodology and Resources/`): Linux/Windows PrivEsc, Active Directory, Docker/Kubernetes breakout, Reverse Shell Cheatsheet, Network Pivoting.

Note that some PATT directories spell the fuzz folder `Intruder/` (e.g., `SQL Injection/Intruder/`) while others use `Intruders/` (e.g., `XSS Injection/Intruders/`). ARTEX's `payload_corpus_wordlists` indexes **both**.

## Integrating PATT Wordlists with Active Fuzzers & Burp

1. Discover paths using `payload_corpus_wordlists(category="XSS Injection", query="filter")`.
2. Verify resolved root via `payload_corpus_wordlists` output (`root_dir` + `rel_path`).
3. Feed wordlists directly to:
   - `web_burp_intruder_run` (pass extracted payload array to Sniper / Pitchfork positions)
   - `cli_run_adapted` / `ffuf` (`-w "${ARTEX_PATT_DIR:-/app/data/payloadsallthethings}/<rel_path>"`)
   - `save_script` / `run_script` (Python async fuzzing, encoding matrices, header/parser mutation loops)
   - `api_fuzz_inject_seed` (custom grammar/mutation seeds)

## Avoiding Naive Signature Hits

Do NOT stop at line 1 of an Intruder list. Combine PATT raw vectors with:
1. Context detection (inside HTML text vs attribute vs quoted JS string vs URL vs JSON vs SQL ORDER BY).
2. Filter oracle probing: identify *which exact token or header* triggers 403/WAF vs app sanitization before mutating.
3. End-to-end execution oracle (`web_rscan` / Chromium DOM marker for XSS, OOB callback via `oast_token` for SSRF/XXE/blind RCE, deterministic SQL diff/timing oracle for SQLi).
