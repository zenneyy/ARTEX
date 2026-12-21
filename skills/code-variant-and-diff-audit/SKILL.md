---
name: code-variant-and-diff-audit
description: >
  Deep zero-day, patch-diff, and variant-hunting methodology modeled after Trail of Bits,
  Theori, Team Atlanta, and Cairn research workflows. Use when source code, decompiled binaries/APKs,
  upstream patch diffs (Patch Watch / target_version_recon / patch_resolve_upstream_diff), or an
  existing bug pattern is found and you want to uncover unpatched sibling variants, incomplete fixes,
  and multi-hop taint chains.
license: Apache-2.0
tags:
  cwe: [CWE-20, CWE-79, CWE-89, CWE-287, CWE-502, CWE-639, CWE-862, CWE-918, CWE-22]
  attack: [T1190, T1588]
  class: [variant-analysis, patch-diff, zero-day, cpg, taint, sast, regression]
---

# Code Variant Analysis & Patch-Diff Hunting

A single patched CVE rarely fixes every copy of a sink or every edge case of an input validator. Treat every security advisory, `target_version_recon` fingerprint, and `patch_resolve_upstream_diff` commit as a seed for systematic variant discovery.

## High-Yield Workflow

1. **Extract the Vulnerability Signature (Source -> Transform -> Sink)**:
   - Inspect upstream fix commits via `patch_semantic_diff` / `patch_resolve_upstream_diff`.
   - Identify: (a) what sink was patched (e.g., `HtmlUtil.escape(viewEntryURL)`), (b) which sibling variable/JSP/controller escaped the patch (e.g., `coverImageURL` in the same file!), (c) whether normalization happens *after* validation.
2. **Hunt All Sibling Call Sites & Missing Middleware**:
   - Use `repo_map`, `cpg_scan_taint_paths`, `cpg_find_interprocedural_taint`, and `cpg_extract_semantic_slice` (or AST/regex `Grep` + `sast_scan`) to enumerate every caller of the same template, helper, ORM method, auth decorator, or router group.
   - Check routes/controllers that opt out of global auth filters, CSRF middleware, or tenant isolation guards.
3. **Inspect Fix Regressions & Edge Cases**:
   - Look for newly introduced regex allowlists lacking anchors (`^...$`) or case flags, incomplete blocklists (`script` blocked while `details/ontoggle` allowed), integer width truncation before bounds checks, or proxy header trust bypasses (`X-Forwarded-For` spoofing rate limits).
4. **Live Confirmation & Chaining**:
   - Draft minimal safe PoCs via `patch_draft_exploits` and test against the live target via `patch_execute_loop` / `http_request` / `forge_verify_chain_pov` to promote partial flaws into confirmed P1/P2 findings.

## References

- [patch-diff-and-bypass-hunting.md](references/patch-diff-and-bypass-hunting.md)
- [variant-taint-queries.md](references/variant-taint-queries.md)
