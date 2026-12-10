---
name: reporting
description: Production-grade vulnerability export, standards-compliant OASIS SARIF v2.1.0 reporting, CVSS v3.1 scoring, and DARPA AIxCC audit bundle packaging.
tags:
  class: [reporting, sarif, cvss, aixcc, audit]
---

# Skill: reporting

## Purpose
The `reporting` skill provides production-grade vulnerability export, standards-compliant SARIF reporting, CVSS scoring, and complete audit bundle packaging for the ARTEX Cyber Reasoning System (CRS). It fulfills DARPA AIxCC and industrial security benchmark reporting requirements by translating discovered vulnerability primitives, concolic execution findings, CPG taint paths, verified PoVs, and synthesized AST remediation patches into interoperable machine-readable and executive human-readable artifacts.

---

## Capabilities

### 1. OASIS SARIF 2.1.0 Exporter (`sarif_exporter.py`)
- **Schema Compliance:** Strict adherence to OASIS SARIF v2.1.0 (`https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json`).
- **Comprehensive Rules Taxonomy:**
  - `ARTEX-CWE-787`: Out-of-bounds Write / Memory Corruption
  - `ARTEX-CWE-416`: Use After Free (UAF)
  - `ARTEX-CWE-122`: Heap-based Buffer Overflow
  - `ARTEX-CWE-89`: SQL Injection (SQLi)
  - `ARTEX-CWE-78`: OS Command Injection
  - `ARTEX-CWE-639`: Authorization Bypass Through User-Controlled Key (IDOR / BOLA)
  - `ARTEX-CWE-362`: Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)
  - `ARTEX-CWE-918`: Server-Side Request Forgery (SSRF)
  - `ARTEX-CWE-200`: Information Exposure / Memory Leak
- **Advanced SARIF Features:**
  - Multi-hop `codeFlows`: Encodes end-to-end source-to-sink taint flows with line-by-line thread steps.
  - Automated `fixes`: Embeds synthesized unified AST patches directly into findings for one-click IDE or CI/CD application.
  - Rich invocation metadata: Tool telemetry, semantic versions, execution timestamps, and rule descriptions.

### 2. Autonomous Audit Package & Report Builder (`audit_reporter.py`)
- **CVSS v3.1 & v4.0 Calculation Engine:**
  - Exact implementation of the FIRST / NVD CVSS v3.1 specification.
  - Evaluates Attack Vector (AV), Attack Complexity (AC), Privileges Required (PR), User Interaction (UI), Scope (S), Confidentiality (C), Integrity (I), and Availability (A).
  - Generates standard vector strings (e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) and base scores ($0.0 \dots 10.0$).
- **Executive & Technical Audit Report Generation (`AUDIT_REPORT.md`):**
  - **Executive Summary:** Overall risk posture calculation (`CRITICAL RISK`, `HIGH RISK`, `MODERATE RISK`), vulnerability count breakdown, and high-level assessment overview.
  - **Findings Matrix:** Tabular index of all vulnerabilities with IDs, summaries, CWEs, CVSS scores, PoV verification badges, and patch synthesis status.
  - **Deep Dive Findings:** Technical root cause, vulnerable code snippets, interprocedural taint flow call trace, executable PoV reproduction steps, and synthesized remediation diffs.
- **Audit Package Assembler (`assemble_audit_package`):**
  - Consolidates all CRS deliverables into `.artex_build/audit_package/`:
    - `AUDIT_REPORT.md`: Comprehensive Markdown report.
    - `sarif_report.sarif.json`: Full OASIS SARIF 2.1.0 document.
    - `povs/`: Standalone, reproducible Python PoV trigger scripts.
    - `patches/`: Synthesized unified git diff patches.
    - `receipts/`: SHA-256 cryptographic receipts validating benign passing and PoV neutralization.
    - `manifest.json`: Cryptographic manifest indexing all package artifacts.

---

## Go CRS Tools Integration (`agent/tools_reporting.go`)

The reporting skill is exposed to the ARTEX CRS Swarm and Planner via three Go primitives:

1. `report_generate_sarif`:
   - Arguments: `out_path` (string, optional), `asset_id` (string, optional).
   - Generates and saves an OASIS SARIF 2.1.0 JSON file from active task primitives or supplied findings.
2. `report_generate_audit_package`:
   - Arguments: `out_dir` (string, optional), `task_id` (string, optional), `target_name` (string, optional).
   - Assembles the complete audit bundle with Markdown report, SARIF, PoVs, patches, receipts, and manifest.
3. `report_calculate_cvss`:
   - Arguments: `vuln_class` (string), `network_accessible` (bool), `requires_auth` (bool), `user_interaction` (bool), `impact` (string).
   - Computes standard CVSS v3.1 metrics, base score, severity rating, and vector string.
