---
name: api-fuzz-brain
description: Stateful, feedback-driven API fuzzing brain & closed-loop viable harness synthesizer for HTTP/REST/GraphQL/RPC targets (Producer->Consumer DAG, 401/415/422 validation repair, CMP-style validation constraint solving, AST response bucketing, and 7 automated security oracles). Use when hunting logic bugs, IDOR/BOLA, mass assignment, auth bypass, or deep 0-day injection chains across APIs.
---

# API FuzzBrain (Stateful API Cyber Reasoning Engine)

Autonomous multi-step API fuzzing engine mirroring ARTEX's binary `fuzz-brain` / `build-engine` CRS loop for authenticated HTTP/REST/GraphQL/RPC targets.

## Autonomous Workflow

1. **Ingest Attack Surface & Build Producer–Consumer DAG (`api_ingest_surface`)**:
   - Fuse OpenAPI 2.0/3.x (resolving `$ref`, `requestBody`, security schemes), GraphQL introspection schemas, Postman collections, live captured MITM HTTP traffic, or discovered SPA endpoints.
   - Extract producer -> consumer resource dependencies (e.g., `POST /items` -> yields `id` -> feeds `GET/PATCH/DELETE /items/{id}`), auth barriers, and high-risk sinks (`id`, `role`, `url`, `query`, `cmd`, `file`).

2. **Synthesize Closed-Loop Viable Harness (`api_synthesize_viable_harness`)**:
   - Synthesize stateful auth setup, primary/secondary identity cookie jars (`session_a`, `session_b`), CSRF/nonce bindings, and CRUD setup/teardown recipes.
   - Execute up to 5 live calibration repair rounds resolving `401/403/415/422` validation errors (`Content-Type`, missing fields, enum/regex hints) until target endpoints clear shallow validation gates and emit a reproducible harness + Python PoV template.

3. **Launch Continuous Stateful API Fuzz Daemon (`api_fuzz_start_daemon`)**:
   - Runs the schema/AST/validation-constraint brain in `artex-runner` (`StartStream` NDJSON) while Go's `APIFuzzManager` executes all HTTP traffic under `authorizeWebTarget`, `SSRFProtectedDialContext`, per-host RPS limits, `login_breaker`, Netscape cookie jars, `port_oast` callbacks, and MITM traffic capture.
   - Monitor live metrics with `api_fuzz_status_daemon` / `api_fuzz_list_sessions`, break coverage plateaus mid-run with `api_fuzz_inject_seed`, and terminate cleanly with `api_fuzz_stop_daemon`.

4. **Triage, Deduplicate & Chain Primitives (`api_fuzz_dedup_anomalies`, `api_fuzz_triage_anomaly`)**:
   - Deduplicate raw hits by `(method, normalized_path, oracle_type, error_signature)`, verify `2/2` clean replays, bind MITM traffic evidence IDs, and promote confirmed BOLA/IDOR, BFLA, Mass Assignment, SSRF, SQLi/SSTI/RCE, and timing anomalies directly into CRS `Primitives` for multi-stage exploit chaining.
