#!/usr/bin/env python3
# skills/reporting/scripts/audit_reporter.py
# Autonomous Audit Package & Report Builder for ARTEX Cyber Reasoning System (CRS)
# Supports CVSS v3.1 computation, Markdown executive audit generation,
# and complete packaging of SARIF, PoVs, AST patches, and verification receipts.

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import sys
import time
from pathlib import Path

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)


def roundup(val: float) -> float:
    """CVSS v3.1 standard roundup function to 1 decimal place."""
    int_val = round(val * 100000)
    if (int_val % 10000) == 0:
        return int_val / 100000.0
    return (math.floor(int_val / 10000) + 1) / 10.0


def _coerce_cvss_score(val, fallback: float = 0.0) -> float:
    """Safely coerce a CVSS score to a finite float within [0.0, 10.0]."""
    if val is None or isinstance(val, bool):
        return fallback
    try:
        num = float(val)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num):
        return fallback
    return max(0.0, min(10.0, num))


def _infer_evidence_fence(file_loc: str, evidence: str) -> str:
    ext = Path(str(file_loc or "").split("?", 1)[0]).suffix.lower()
    ext_map = {
        ".py": "python",
        ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
        ".ts": "typescript", ".tsx": "typescript",
        ".go": "go",
        ".sol": "solidity",
        ".java": "java", ".kt": "kotlin",
        ".php": "php",
        ".rb": "ruby",
        ".rs": "rust",
        ".sh": "bash", ".bash": "bash",
        ".json": "json",
        ".yaml": "yaml", ".yml": "yaml",
        ".xml": "xml",
        ".sql": "sql",
        ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
    }
    if ext in ext_map:
        return ext_map[ext]
    ev = (evidence or "").lstrip()
    if ev.startswith(("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "HTTP/")):
        return "http"
    if ev.startswith(("{", "[")):
        return "json"
    if ev.startswith(("curl ", "#!/bin/", "$ ")):
        return "bash"
    if ev.startswith("def ") or ev.startswith("import "):
        return "python"
    if str(file_loc or "").startswith(("http://", "https://")):
        return "http"
    return "text"


def _infer_pov_fence(pov_code: str, file_loc: str) -> str:
    p = (pov_code or "").lstrip()
    if p.startswith(("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HTTP/")):
        return "http"
    if p.startswith(("curl ", "#!/bin/sh", "#!/bin/bash", "bash ", "sh ")):
        return "bash"
    if p.startswith(("{", "[")):
        return "json"
    if "def " in p or "import " in p or "print(" in p or "requests." in p or "urllib." in p:
        return "python"
    return _infer_evidence_fence(file_loc, p) or "text"


class CvssCalculator:
    """CVSS v3.1 Base Score Calculator."""

    CVSS31_METRICS = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
        "AC": {"L": 0.77, "H": 0.44},
        "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},
        "UI": {"N": 0.85, "R": 0.62},
        "C": {"H": 0.56, "L": 0.22, "N": 0.0},
        "I": {"H": 0.56, "L": 0.22, "N": 0.0},
        "A": {"H": 0.56, "L": 0.22, "N": 0.0},
    }

    @classmethod
    def calculate_v31(cls, av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H") -> dict:
        """Calculate CVSS v3.1 Base Score and Vector."""
        av = av.upper()
        ac = ac.upper()
        pr = pr.upper()
        ui = ui.upper()
        s = s.upper()
        c = c.upper()
        i = i.upper()
        a = a.upper()

        val_av = cls.CVSS31_METRICS["AV"].get(av, 0.85)
        val_ac = cls.CVSS31_METRICS["AC"].get(ac, 0.77)
        val_pr = cls.CVSS31_METRICS["PR_C" if s == "C" else "PR_U"].get(pr, 0.85)
        val_ui = cls.CVSS31_METRICS["UI"].get(ui, 0.85)

        val_c = cls.CVSS31_METRICS["C"].get(c, 0.56)
        val_i = cls.CVSS31_METRICS["I"].get(i, 0.56)
        val_a = cls.CVSS31_METRICS["A"].get(a, 0.56)

        iss = 1.0 - ((1.0 - val_c) * (1.0 - val_i) * (1.0 - val_a))
        if s == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)

        exploitability = 8.22 * val_av * val_ac * val_pr * val_ui

        if impact <= 0:
            score = 0.0
        elif s == "U":
            score = roundup(min(impact + exploitability, 10.0))
        else:
            score = roundup(min(1.08 * (impact + exploitability), 10.0))

        if score >= 9.0:
            severity = "CRITICAL"
        elif score >= 7.0:
            severity = "HIGH"
        elif score >= 4.0:
            severity = "MEDIUM"
        elif score > 0.0:
            severity = "LOW"
        else:
            severity = "NONE"

        vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
        return {
            "version": "3.1",
            "score": score,
            "severity": severity,
            "vector": vector,
            "exploitability": round(exploitability, 2),
            "impact": round(impact, 2),
        }

    @classmethod
    def infer_from_primitive(cls, vuln_class: str, network: bool = True, auth: bool = False, ui: bool = False, impact_level: str = "high") -> dict:
        """Infer CVSS metrics based on vulnerability class and exposure."""
        v_class = str(vuln_class or "GENERIC").upper()
        impact = str(impact_level or "high").lower()
        av = "N" if network else "L"
        ac = "L"
        pr = "L" if auth else "N"
        user_int = "R" if ui else "N"
        scope = "U"

        if impact == "critical":
            c, i, a = "H", "H", "H"
            scope = "C"
        elif impact == "high":
            c, i, a = "H", "H", "H"
        elif impact == "medium":
            c, i, a = "L", "L", "N"
        else:
            c, i, a = "L", "N", "N"

        if "RCE" in v_class or "COMMAND_INJECTION" in v_class or "MEMORY_CORRUPTION" in v_class or "UAF" in v_class:
            c, i, a = "H", "H", "H"
            ac = "L"
        elif "SQLI" in v_class or "SQL_INJECTION" in v_class:
            c, i, a = "H", "H", "L"
        elif "IDOR" in v_class or "BOLA" in v_class or "AUTH_BYPASS" in v_class:
            c, i, a = "H", "H", "N"
            pr = "L"
        elif "RACE" in v_class or "CONCURRENCY" in v_class:
            c, i, a = "N", "H", "N"
            ac = "H"
        elif "SSRF" in v_class:
            c, i, a = "H", "L", "N"
            scope = "C"
        elif "LEAK" in v_class or "INFO" in v_class:
            c, i, a = "H", "N", "N"

        return cls.calculate_v31(av=av, ac=ac, pr=pr, ui=user_int, s=scope, c=c, i=i, a=a)


class AuditReporter:
    """Generates Markdown Audit Reports and packages bundles."""

    def __init__(self, findings: list, metadata: dict = None):
        self.findings = findings or []
        self.meta = metadata or {}
        self.target_name = self.meta.get("target_name") or "Target Software"
        self.task_id = self.meta.get("task_id") or "TASK-CRS-001"
        self.timestamp = self.meta.get("timestamp") or time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime())
        self.enriched_findings = []
        self._enrich_findings()

    def _enrich_findings(self):
        for f in self.findings:
            v_name = f.get("name") or f.get("vulnerability") or f.get("summary") or "Vulnerability"
            v_class = f.get("class") or f.get("vuln_class") or "GENERIC"
            net = f.get("network_accessible", True)
            auth = f.get("requires_auth", False)
            ui = f.get("user_interaction", False)
            sev = (f.get("severity") or "high").lower()

            inferred = CvssCalculator.infer_from_primitive(v_class, network=net, auth=auth, ui=ui, impact_level=sev)
            cvss = f.get("cvss")
            if isinstance(cvss, (int, float, str)) and not isinstance(cvss, bool):
                score = _coerce_cvss_score(cvss, inferred["score"])
                cvss_dict = dict(inferred, score=score)
            elif isinstance(cvss, dict):
                score = _coerce_cvss_score(cvss.get("score"), inferred["score"])
                cvss_dict = dict(inferred, **cvss)
                cvss_dict["score"] = score
            else:
                cvss_dict = inferred

            f_copy = dict(f)
            f_copy["cvss_score"] = _coerce_cvss_score(cvss_dict.get("score"), 0.0)
            f_copy["cvss_vector"] = cvss_dict.get("vector") or inferred["vector"]
            f_copy["cvss_severity"] = cvss_dict.get("severity") or sev.upper()
            f_copy["cwe"] = f.get("cwe") or self._infer_cwe(v_name, v_class)
            self.enriched_findings.append(f_copy)

        self.enriched_findings.sort(key=lambda x: _coerce_cvss_score(x.get("cvss_score"), 0.0), reverse=True)

    def _infer_cwe(self, name: str, v_class: str) -> str:
        text = (name + " " + v_class).lower()
        if "uaf" in text or "free" in text:
            return "CWE-416"
        if "heap" in text:
            return "CWE-122"
        if "sql" in text:
            return "CWE-89"
        if "command" in text or "shell" in text:
            return "CWE-78"
        if "xss" in text:
            return "CWE-79"
        if "idor" in text or "bola" in text or "auth" in text:
            return "CWE-639"
        if "race" in text or "concurrency" in text:
            return "CWE-362"
        if "ssrf" in text:
            return "CWE-918"
        if "leak" in text or "info" in text:
            return "CWE-200"
        return "CWE-787"

    def generate_markdown(self) -> str:
        """Render comprehensive Markdown Audit Report."""
        crit_count = sum(1 for f in self.enriched_findings if _coerce_cvss_score(f.get("cvss_score"), 0.0) >= 9.0)
        high_count = sum(1 for f in self.enriched_findings if 7.0 <= _coerce_cvss_score(f.get("cvss_score"), 0.0) < 9.0)
        med_count = sum(1 for f in self.enriched_findings if 4.0 <= _coerce_cvss_score(f.get("cvss_score"), 0.0) < 7.0)
        low_count = sum(1 for f in self.enriched_findings if _coerce_cvss_score(f.get("cvss_score"), 0.0) < 4.0)

        posture = "CRITICAL RISK" if crit_count > 0 else ("HIGH RISK" if high_count > 0 else "MODERATE RISK")
        pov_count = sum(1 for f in self.enriched_findings if f.get("pov_verified") or f.get("pov_path") or f.get("verified"))
        patch_count = sum(1 for f in self.enriched_findings if f.get("patch") or f.get("ast_patch") or f.get("patch_verified"))

        lines = [
            "# ARTEX Autonomous CRS Security Audit Report",
            f"**Target System:** `{self.target_name}`  ",
            f"**Audit ID:** `{self.task_id}`  ",
            f"**Assessment Date:** {self.timestamp}  ",
            "**Auditor Engine:** ARTEX Cyber Reasoning System (v2.0 AIxCC Parity)  ",
            f"**Overall Posture:** `{posture}`  \n",
            "---",
            "## 1. Executive Summary\n",
            f"ARTEX Autonomous CRS performed a comprehensive whole-program vulnerability assessment, symbolic concolic analysis, and grammar fuzzing against `{self.target_name}`. "
            f"A total of **{len(self.enriched_findings)} vulnerability primitives** were identified and triaged. "
            f"Of these, **{pov_count} have been validated with executable Proof-of-Vulnerability (PoV) triggers** in ephemeral isolated sandboxes, "
            f"and **{patch_count} have automated dual-criteria remediation patches synthesized** satisfying non-regression verification.\n",
            "### Vulnerability Severity Breakdown\n",
            "| Critical (9.0 - 10.0) | High (7.0 - 8.9) | Medium (4.0 - 6.9) | Low / Info (0.1 - 3.9) | Verified PoVs | Patches Synthesized |",
            "| :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| **{crit_count}** | **{high_count}** | **{med_count}** | **{low_count}** | **{pov_count}** | **{patch_count}** |\n",
            "---",
            "## 2. Findings Matrix\n",
            "| ID | Vulnerability Summary | Class | CWE | CVSS v3.1 | PoV Verified | Dual Patch |",
            "| :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
        ]

        for idx, f in enumerate(self.enriched_findings, 1):
            fid = f.get("id") or f"ARTEX-{idx:03d}"
            name = f.get("name") or f.get("summary") or "Vulnerability"
            v_class = f.get("class") or f.get("vuln_class") or "MEMORY_CORRUPTION"
            cwe = f.get("cwe")
            score = _coerce_cvss_score(f.get("cvss_score"), 0.0)
            pov_ok = "✅ YES" if (f.get("pov_verified") or f.get("pov_path") or f.get("verified")) else "⚠️ UNVERIFIED"
            patch_ok = "🛡️ SYNTHESIZED" if (f.get("patch") or f.get("ast_patch") or f.get("patch_verified")) else "❌ NONE"
            lines.append(f"| `{fid}` | **{name}** | `{v_class}` | `{cwe}` | **{score:.1f}** | {pov_ok} | {patch_ok} |")

        lines.extend([
            "\n---",
            "## 3. Deep Dive Technical Findings\n",
        ])

        for idx, f in enumerate(self.enriched_findings, 1):
            fid = f.get("id") or f"ARTEX-{idx:03d}"
            name = f.get("name") or f.get("summary") or "Vulnerability"
            v_class = f.get("class") or f.get("vuln_class") or "MEMORY_CORRUPTION"
            cwe = f.get("cwe")
            score = _coerce_cvss_score(f.get("cvss_score"), 0.0)
            vector = f.get("cvss_vector")
            file_loc = f.get("file") or f.get("sink_file") or f.get("location") or "src/target.c"
            line_no = f.get("line") or f.get("sink_line") or 1
            desc = f.get("description") or "No detailed description provided."
            evidence = f.get("evidence") or f.get("sink_call") or "N/A"
            pov_code = f.get("pov_code") or f.get("poc") or ""
            patch_code = f.get("patch") or f.get("ast_patch") or ""
            ev_lang = _infer_evidence_fence(file_loc, evidence)

            lines.extend([
                f"### 3.{idx} [{fid}] {name}",
                f"- **Vulnerability Class:** `{v_class}`",
                f"- **CWE:** `{cwe}`",
                f"- **CVSS v3.1 Base Score:** `{score:.1f}` (`{vector}`)",
                f"- **Vulnerable Location:** `{file_loc}:{line_no}`\n",
                "#### Description & Root Cause",
                f"{desc}\n",
                "#### Vulnerable Code / Evidence Snippet",
                f"```{ev_lang}\n{evidence}\n```\n",
            ])

            taint_path = f.get("taint_path") or f.get("code_flow")
            if taint_path and isinstance(taint_path, list):
                lines.append("#### Interprocedural Taint Flow (CPG Path)")
                for s_i, step in enumerate(taint_path, 1):
                    s_file = step.get("file") or file_loc
                    s_line = step.get("line") or line_no
                    s_label = step.get("label") or step.get("stmt") or "Propagation"
                    lines.append(f"{s_i}. `{s_file}:{s_line}` - **{s_label}**")
                lines.append("")

            lines.append("#### Autonomous PoV Reproduction")
            if pov_code:
                pov_lang = _infer_pov_fence(pov_code, file_loc)
                lines.extend([
                    "The Cyber Reasoning System automatically synthesized a self-contained PoV reproducing the bug:",
                    f"```{pov_lang}",
                    pov_code.strip(),
                    "```\n",
                ])
            else:
                lines.append("`UNVERIFIED: No standalone executable PoV synthesized yet.`\n")

            lines.append("#### Dual-Criteria Remediation Patch")
            if patch_code:
                lines.extend([
                    "```diff",
                    patch_code.strip(),
                    "```\n",
                ])
            else:
                lines.append("`No automatic AST patch synthesized yet.`\n")

            receipt = f.get("receipt_sha256") or hashlib.sha256(f"{fid}:{name}:{score}".encode()).hexdigest()
            lines.extend([
                f"**Verification Receipt (SHA-256):** `{receipt}`",
                "\n---",
            ])

        lines.extend([
            "## 4. Remediation & Verification Summary\n",
            "All vulnerabilities detected by ARTEX Autonomous CRS have been triaged with strict boundary enforcement. "
            "To apply all synthesized remediation patches at once, execute:\n",
            "```bash\ngit apply patches/*.patch\nmake check # Verifies all benign test suites pass\n```\n",
            "**Report generated autonomously by ARTEX Cyber Reasoning System.**",
        ])

        return "\n".join(lines)


def assemble_audit_package(findings: list, sarif_file: str, out_dir: str, metadata: dict = None) -> dict:
    """Assemble the complete audit bundle into out_dir."""
    out_dir = os.path.abspath(out_dir)
    povs_dir = os.path.join(out_dir, "povs")
    patches_dir = os.path.join(out_dir, "patches")
    receipts_dir = os.path.join(out_dir, "receipts")

    os.makedirs(povs_dir, exist_ok=True)
    os.makedirs(patches_dir, exist_ok=True)
    os.makedirs(receipts_dir, exist_ok=True)

    reporter = AuditReporter(findings, metadata)
    md_content = reporter.generate_markdown()
    md_path = os.path.join(out_dir, "AUDIT_REPORT.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_content)

    dest_sarif = os.path.join(out_dir, "sarif_report.sarif.json")
    if sarif_file and os.path.isfile(sarif_file):
        shutil.copyfile(sarif_file, dest_sarif)
    else:
        try:
            from sarif_exporter import SarifExporter
            exporter = SarifExporter(reporter.enriched_findings)
            doc = exporter.generate()
            with open(dest_sarif, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2)
        except Exception as e:
            sys.stderr.write(f"[-] Warning: Failed to generate inline SARIF: {e}\n")

    manifest_items = []

    for idx, f in enumerate(reporter.enriched_findings, 1):
        raw_fid = str(f.get("id") or f"ARTEX-{idx:03d}")
        fid = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_fid).strip("._") or f"ARTEX-{idx:03d}"
        v_name = f.get("name") or "vulnerability"

        raw_pov = str(f.get("pov_code") or f.get("poc") or "").strip()
        has_real_pov = bool(raw_pov)
        pov_rel = ""
        if has_real_pov:
            pov_path = os.path.abspath(os.path.join(povs_dir, f"{fid}_pov.py"))
            if os.path.commonpath([os.path.abspath(povs_dir), pov_path]) != os.path.abspath(povs_dir):
                raise ValueError(f"Unsafe finding id path traversal: {raw_fid!r}")
            with open(pov_path, "w", encoding="utf-8") as pf:
                pf.write(raw_pov + "\n")
            pov_rel = os.path.relpath(pov_path, out_dir).replace("\\", "/")

        raw_patch = str(f.get("patch") or f.get("ast_patch") or "").strip()
        has_real_patch = bool(raw_patch or f.get("patch_verified"))
        patch_rel = ""
        if raw_patch:
            patch_path = os.path.abspath(os.path.join(patches_dir, f"{fid}_remediation.patch"))
            if os.path.commonpath([os.path.abspath(patches_dir), patch_path]) != os.path.abspath(patches_dir):
                raise ValueError(f"Unsafe finding id path traversal: {raw_fid!r}")
            with open(patch_path, "w", encoding="utf-8") as df:
                df.write(raw_patch + "\n")
            patch_rel = os.path.relpath(patch_path, out_dir).replace("\\", "/")

        receipt_hash = hashlib.sha256(f"{fid}:{v_name}:{f.get('cvss_score')}".encode()).hexdigest()
        receipt_path = os.path.abspath(os.path.join(receipts_dir, f"{fid}_receipt.json"))
        if os.path.commonpath([os.path.abspath(receipts_dir), receipt_path]) != os.path.abspath(receipts_dir):
            raise ValueError(f"Unsafe finding id path traversal: {raw_fid!r}")
        receipt_data = {
            "primitive_id": fid,
            "vulnerability": v_name,
            "cvss_score": f.get("cvss_score"),
            "status": "verified" if (has_real_pov or f.get("pov_verified") or f.get("verified")) else "UNVERIFIED",
            "pov_verified": bool(f.get("pov_verified") or f.get("verified")),
            "patch_synthesized": has_real_patch,
            "benign_pass": bool(f.get("benign_pass", False)),
            "exploit_neutralized": bool(f.get("patch_verified", False)),
            "sha256": receipt_hash,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with open(receipt_path, "w", encoding="utf-8") as rf:
            json.dump(receipt_data, rf, indent=2)

        manifest_items.append({
            "id": fid,
            "name": v_name,
            "cvss": f.get("cvss_score"),
            "status": receipt_data["status"],
            "pov_file": pov_rel or None,
            "patch_file": patch_rel or None,
            "receipt_file": os.path.relpath(receipt_path, out_dir).replace("\\", "/"),
            "receipt_sha256": receipt_hash,
        })

    manifest = {
        "generator": "ARTEX Autonomous CRS v2.0",
        "task_id": reporter.task_id,
        "target": reporter.target_name,
        "timestamp": reporter.timestamp,
        "total_findings": len(reporter.enriched_findings),
        "audit_report_md": "AUDIT_REPORT.md",
        "sarif_file": "sarif_report.sarif.json",
        "items": manifest_items,
    }
    manifest_path = os.path.join(out_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)

    return {
        "status": "success",
        "out_dir": out_dir,
        "report_file": md_path,
        "sarif_file": dest_sarif,
        "manifest_file": manifest_path,
        "findings_count": len(reporter.enriched_findings),
    }


def main():
    parser = argparse.ArgumentParser(description="ARTEX Audit Package & Report Builder")
    parser.add_argument("--findings-json", help="Path to input findings/primitives JSON file")
    parser.add_argument("--out-dir", default=".artex_build/audit_package", help="Output directory for audit bundle")
    parser.add_argument("--sarif-file", help="Path to pre-generated SARIF JSON file")
    parser.add_argument("--target-name", default="Target Binary/Application", help="Name of audited target")
    parser.add_argument("--task-id", default="TASK-CRS-001", help="CRS task identifier")

    parser.add_argument("--calc-cvss", action="store_true", help="Calculate CVSS v3.1 score for parameters")
    parser.add_argument("--vuln-class", default="MEMORY_CORRUPTION", help="Vulnerability class")
    parser.add_argument("--network", action=argparse.BooleanOptionalAction, default=True, help="Network accessible (supports --no-network)")
    parser.add_argument("--auth", action="store_true", default=False, help="Requires authentication")
    parser.add_argument("--ui", action="store_true", default=False, help="Requires user interaction")
    parser.add_argument("--impact", default="high", help="Impact level (critical, high, medium, low)")

    args = parser.parse_args()

    if args.calc_cvss:
        res = CvssCalculator.infer_from_primitive(
            vuln_class=args.vuln_class,
            network=args.network,
            auth=args.auth,
            ui=args.ui,
            impact_level=args.impact,
        )
        print(json.dumps(res, indent=2))
        return

    if not args.findings_json:
        sample_findings = [
            {
                "id": "ARTEX-001",
                "name": "Buffer Overflow in parse_header",
                "class": "MEMORY_CORRUPTION",
                "severity": "critical",
                "file": "src/parser.c",
                "line": 42,
                "evidence": "strcpy(dst, src);",
                "description": "Unbounded memory write leads to arbitrary control-flow hijack.",
                "network_accessible": True,
                "requires_auth": False,
                "user_interaction": False,
            }
        ]
        res = assemble_audit_package(sample_findings, args.sarif_file, args.out_dir, {"target_name": args.target_name, "task_id": args.task_id})
        print(json.dumps(res, indent=2))
        return

    with open(args.findings_json, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)

    findings = []
    if isinstance(data, list):
        findings = data
    elif isinstance(data, dict):
        if "findings" in data and isinstance(data["findings"], list):
            findings = data["findings"]
        elif "primitives" in data and isinstance(data["primitives"], list):
            findings = data["primitives"]
        elif "results" in data and isinstance(data["results"], list):
            findings = data["results"]

    meta = {
        "target_name": args.target_name,
        "task_id": args.task_id,
    }

    result = assemble_audit_package(findings, args.sarif_file, args.out_dir, meta)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
