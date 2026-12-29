---
name: patch-watch
description: Continuous patch monitoring, pre-vs-post semantic AST/schema/IAM/K8s/Android diffing, Draft A (unpatched/incomplete-fix) & Draft B (+-line regression) dual synthesis, tri-state version recon (unpatched/patched/unknown), and closed-loop verification across Web/Plugins/JS, API, Cloud/K8s, and Android.
tags:
  cwe: [CWE-20, CWE-284, CWE-862, CWE-79, CWE-89]
  attack: [T1190, T1588]
  class: [patch-watch, patch-diff, regression, n-day, variant-analysis]
---

# Patch Watch & Regression Discovery Workflow

1. **Stage 1 — Immutable Watch & Pre-vs-Post Semantic Diff (`patch_watch_manage`, `patch_semantic_diff`)**:
   - Monitor upstream Git tags/commits, JS chunks/sourcemaps, OpenAPI/GraphQL schemas, Cloud IAM/IaC/K8s manifests, or Android APK releases across `v_{n-1}` vs `v_n`.
   - Classify EVERY hunk into `added_guard`, `weakened_check`, `removed_guard`, `new_sink_regression`, `schema_drift`, `iam_widening`, `manifest_exposure`, and `caller_callee_1_2_hop`.
2. **Stage 2 — Dual-Draft Exploit Synthesis (`patch_draft_exploits`, `poc_scaffold`, `remediation_differential_fuzz`)**:
   - Always generate both **Draft A** (unpatched N-day / weakened guard bypass) and **Draft B** (newly introduced `+`-line regression / widened schema / new exported component), pushing seeds directly into `TaskBlackboard`, `validate_finding`, and `APIFuzzManager`.
3. **Stage 3 — Authorized Tri-State Version Recon & Auto-Loop (`target_version_recon`, `patch_execute_loop`)**:
   - Classify targets into `unpatched` / `patched` / `unknown` (preserving backport caution and masked banners) via `vulnintel.Store` and active behavioral checks. Route Draft A -> `unpatched` and Draft B -> `patched`/`unknown`.
4. **Stage 4 — Redirect/Syntax Feedback & Scope-Gated Post-Ex (`post_exploit_handoff`)**:
   - Feed `3xx` redirect hops and SQL/SSTI/GraphQL/Cloud-IAM/K8s/Android error telemetry back into retry mutations, and enforce strict `BountySafeProof` vs `FullPostEx` RoE boundaries.
