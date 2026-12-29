#!/usr/bin/env python3
# skills/reporting/scripts/sarif_exporter.py
# OASIS SARIF v2.1.0 Compliant Exporter for ARTEX Cyber Reasoning System (CRS)
# Schema: https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json

import argparse
import json
import os
import re
import sys
import time

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

RULES_CATALOG = {
    "ARTEX-CWE-787": {
        "id": "ARTEX-CWE-787",
        "name": "OutOfBoundsWrite",
        "shortDescription": {"text": "Out-of-bounds Write / Memory Corruption"},
        "fullDescription": {"text": "The software writes data past the end, or before the beginning, of the intended buffer, leading to arbitrary memory corruption or code execution."},
        "defaultLevel": "error",
        "cwe": "CWE-787",
        "remediation": "Validate array indices, use safe buffer allocation with bound checks, or apply synthesized AST patch.",
    },
    "ARTEX-CWE-416": {
        "id": "ARTEX-CWE-416",
        "name": "UseAfterFree",
        "shortDescription": {"text": "Use After Free"},
        "fullDescription": {"text": "Referencing memory after it has been freed can cause a program to crash, use unexpected values, or execute arbitrary code."},
        "defaultLevel": "error",
        "cwe": "CWE-416",
        "remediation": "Nullify pointers immediately after free or implement reference-counting smart pointers.",
    },
    "ARTEX-CWE-122": {
        "id": "ARTEX-CWE-122",
        "name": "HeapBufferOverflow",
        "shortDescription": {"text": "Heap-based Buffer Overflow"},
        "fullDescription": {"text": "A heap-based buffer overflow can corrupt neighboring chunks, tcache forward pointers, or function pointers."},
        "defaultLevel": "error",
        "cwe": "CWE-122",
        "remediation": "Ensure heap buffer allocations match the maximum input length and avoid unsafe memory copy operations.",
    },
    "ARTEX-CWE-89": {
        "id": "ARTEX-CWE-89",
        "name": "SqlInjection",
        "shortDescription": {"text": "Improper Neutralization of Special Elements used in an SQL Command (SQLi)"},
        "fullDescription": {"text": "Untrusted data concatenated into an SQL query allows an attacker to execute arbitrary database commands."},
        "defaultLevel": "error",
        "cwe": "CWE-89",
        "remediation": "Use parameterized queries or prepared statements across all database interactions.",
    },
    "ARTEX-CWE-78": {
        "id": "ARTEX-CWE-78",
        "name": "CommandInjection",
        "shortDescription": {"text": "Improper Neutralization of Special Elements used in an OS Command"},
        "fullDescription": {"text": "Passing unsanitized input to system shells allows attackers to execute arbitrary system commands."},
        "defaultLevel": "error",
        "cwe": "CWE-78",
        "remediation": "Avoid invoking shell interpreters (sh, bash, cmd.exe); use exec arrays with fixed arguments.",
    },
    "ARTEX-CWE-639": {
        "id": "ARTEX-CWE-639",
        "name": "InsecureDirectObjectReference",
        "shortDescription": {"text": "Broken Object-Level Authorization (IDOR / BOLA)"},
        "fullDescription": {"text": "The system fails to verify that the requesting user has permission to access or modify the specified object identifier."},
        "defaultLevel": "error",
        "cwe": "CWE-639",
        "remediation": "Enforce object-level access control checks comparing resource ownership against the authenticated session.",
    },
    "ARTEX-CWE-362": {
        "id": "ARTEX-CWE-362",
        "name": "RaceCondition",
        "shortDescription": {"text": "Concurrent Execution using Shared Resource with Improper Synchronization"},
        "fullDescription": {"text": "A race condition (TOCTOU) allows microsecond concurrent requests to bypass business-logic limits, resulting in double-spend or multiple token redemptions."},
        "defaultLevel": "error",
        "cwe": "CWE-362",
        "remediation": "Implement atomic database transactions (SELECT FOR UPDATE) or distributed mutex locking.",
    },
    "ARTEX-CWE-918": {
        "id": "ARTEX-CWE-918",
        "name": "ServerSideRequestForgery",
        "shortDescription": {"text": "Server-Side Request Forgery (SSRF)"},
        "fullDescription": {"text": "The web server can be coerced into making arbitrary network requests to internal services, cloud metadata endpoints, or loopback interfaces."},
        "defaultLevel": "error",
        "cwe": "CWE-918",
        "remediation": "Restrict outbound network destinations using strict domain allowlists and block internal IP ranges (127.0.0.0/8, 169.254.169.254, 10.0.0.0/8).",
    },
    "ARTEX-CWE-200": {
        "id": "ARTEX-CWE-200",
        "name": "InformationExposure",
        "shortDescription": {"text": "Information Exposure / Memory Leak"},
        "fullDescription": {"text": "Sensitive information, secrets, or memory base addresses are exposed, enabling subsequent exploit chain stages."},
        "defaultLevel": "warning",
        "cwe": "CWE-200",
        "remediation": "Sanitize outbound responses, redact secrets, and ensure format string specifiers cannot leak stack data.",
    },
}

_EXTENDED_CWE_META = {
    "CWE-79": ("CrossSiteScripting", "Cross-Site Scripting (XSS)", "Encode untrusted output per HTML/JS context and enforce Content-Security-Policy."),
    "CWE-22": ("PathTraversal", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)", "Canonicalize paths and enforce confinement within the intended base directory."),
    "CWE-94": ("CodeInjection", "Improper Control of Generation of Code (Code / Template Injection)", "Disallow untrusted code/template evaluation and use sandboxed logicless templates."),
    "CWE-1336": ("TemplateInjection", "Improper Neutralization of Special Elements Used in a Template Engine (SSTI)", "Use sandboxed or logicless templates and never render user input as template source."),
    "CWE-502": ("DeserializationOfUntrustedData", "Deserialization of Untrusted Data", "Avoid native deserialization of untrusted input; use strict allowlisted schemas."),
    "CWE-611": ("ImproperRestrictionOfXXE", "Improper Restriction of XML External Entity Reference (XXE)", "Disable DTDs and external entity resolution in XML parsers."),
    "CWE-284": ("ImproperAccessControl", "Improper Access Control", "Enforce server-side authorization checks on every protected operation."),
    "CWE-287": ("ImproperAuthentication", "Improper Authentication", "Verify cryptographic signatures/tokens and fail closed on authentication errors."),
    "CWE-347": ("ImproperSignatureVerification", "Improper Verification of Cryptographic Signature", "Enforce strong signature verification, nonces, and domain/key binding."),
    "CWE-352": ("CrossSiteRequestForgery", "Cross-Site Request Forgery (CSRF)", "Require unpredictable anti-CSRF tokens and SameSite cookie attributes."),
    "CWE-601": ("OpenRedirect", "URL Redirection to Untrusted Site (Open Redirect)", "Validate redirect targets against strict allowlisted relative paths or origins."),
    "CWE-1321": ("PrototypePollution", "Improperly Controlled Modification of Object Prototype Attributes", "Freeze prototypes or reject __proto__/constructor/prototype keys during merges."),
    "CWE-367": ("TOCTOURaceCondition", "Time-of-check Time-of-use (TOCTOU) Race Condition", "Apply atomic locks, reentrancy guards, or CEI ordering."),
    "CWE-252": ("UncheckedReturnValue", "Unchecked Return Value", "Check and handle return/status values of all security-critical calls."),
    "CWE-682": ("IncorrectCalculation", "Incorrect Calculation / Business Logic Invariant", "Enforce bounds, precision, and accounting invariants server-side."),
}


def _normalize_uri(raw_path: object, fallback: str = "src/target.c") -> str:
    """Normalize a source or artifact path to a relative forward-slash SARIF URI."""
    cleaned = str(raw_path or "").replace("\\", "/").lstrip("/")
    return cleaned or fallback


def _normalize_cwe(raw_cwe: object) -> str:
    if isinstance(raw_cwe, (list, tuple)):
        raw_cwe = raw_cwe[0] if raw_cwe else ""
    text = str(raw_cwe or "").strip().upper()
    if not text:
        return ""
    m = re.search(r"CWE-(\d+)", text)
    if m:
        return f"CWE-{m.group(1)}"
    if text.isdigit():
        return f"CWE-{text}"
    return ""


def map_vuln_to_rule_id(vuln_name: str, vuln_class: str, caller_cwe: object = "") -> str:
    """Map caller CWE or vulnerability class/name to an OASIS SARIF rule ID."""
    norm_cwe = _normalize_cwe(caller_cwe)
    if norm_cwe:
        return f"ARTEX-{norm_cwe}"

    text = f"{vuln_name} {vuln_class}".lower()
    if "uaf" in text or "use-after-free" in text or "use_after_free" in text:
        return "ARTEX-CWE-416"
    if "heap" in text:
        return "ARTEX-CWE-122"
    if "sql" in text:
        return "ARTEX-CWE-89"
    if "command" in text or "cmdi" in text or "shell" in text or "rce" in text:
        return "ARTEX-CWE-78"
    if "xss" in text or "cross-site scripting" in text:
        return "ARTEX-CWE-79"
    if "ssti" in text or "template" in text:
        return "ARTEX-CWE-1336"
    if "xxe" in text:
        return "ARTEX-CWE-611"
    if "deser" in text or "pickle" in text or "fastjson" in text:
        return "ARTEX-CWE-502"
    if "travers" in text or "lfi" in text or "path" in text:
        return "ARTEX-CWE-22"
    if "csrf" in text:
        return "ARTEX-CWE-352"
    if "redirect" in text:
        return "ARTEX-CWE-601"
    if "prototype" in text:
        return "ARTEX-CWE-1321"
    if "idor" in text or "bola" in text or "auth" in text or "bfla" in text:
        return "ARTEX-CWE-639"
    if "race" in text or "concurrency" in text or "overrun" in text:
        return "ARTEX-CWE-362"
    if "ssrf" in text or "pivot" in text:
        return "ARTEX-CWE-918"
    if "leak" in text or "info" in text or "disclos" in text:
        return "ARTEX-CWE-200"
    return "ARTEX-CWE-787"


def _build_rule_entry(rule_id: str, meta: dict) -> dict:
    return {
        "id": rule_id,
        "name": meta["name"],
        "shortDescription": meta["shortDescription"],
        "fullDescription": meta["fullDescription"],
        "help": {
            "text": meta["remediation"],
            "markdown": f"### Remediation\n\n{meta['remediation']}",
        },
        "defaultConfiguration": {
            "level": meta["defaultLevel"],
        },
        "properties": {
            "tags": ["security", "vulnerability", "CRS", meta["cwe"]],
            "cwe": [meta["cwe"]],
        },
    }


def _dynamic_rule_meta(rule_id: str, v_name: str) -> dict:
    cwe = rule_id.replace("ARTEX-", "", 1)
    ext = _EXTENDED_CWE_META.get(cwe)
    if ext:
        r_name, short_desc, remediation = ext
    else:
        r_name = cwe.replace("-", "")
        short_desc = f"{cwe} Security Finding ({v_name})"
        remediation = f"Remediate {cwe} root cause and validate with regression/PoV checks."
    return {
        "id": rule_id,
        "name": r_name,
        "shortDescription": {"text": short_desc},
        "fullDescription": {"text": short_desc},
        "defaultLevel": "error",
        "cwe": cwe,
        "remediation": remediation,
    }


class SarifExporter:
    def __init__(self, findings: list, tool_name: str = "ARTEX-CRS", tool_version: str = "2.0.0"):
        self.findings = findings or []
        self.tool_name = tool_name
        self.tool_version = tool_version

    def generate(self) -> dict:
        rules_list = []
        rule_indices: dict[str, int] = {}
        for idx, (rule_id, meta) in enumerate(RULES_CATALOG.items()):
            rule_indices[rule_id] = idx
            rules_list.append(_build_rule_entry(rule_id, meta))

        results = []
        for f in self.findings:
            v_name = f.get("name") or f.get("vulnerability") or f.get("summary") or "Vulnerability"
            v_class = f.get("class") or f.get("vuln_class") or ""
            caller_cwe = f.get("cwe") or f.get("cwe_id") or ""
            rule_id = map_vuln_to_rule_id(v_name, v_class, caller_cwe=caller_cwe)
            if rule_id not in rule_indices:
                meta = _dynamic_rule_meta(rule_id, v_name)
                rule_indices[rule_id] = len(rules_list)
                rules_list.append(_build_rule_entry(rule_id, meta))
            rule_idx = rule_indices[rule_id]
            cwe_prop = rule_id.replace("ARTEX-", "", 1)

            sev = (f.get("severity") or "high").lower()
            level = "error" if sev in ["critical", "high"] else ("warning" if sev == "medium" else "note")

            file_path = f.get("file") or f.get("sink_file") or f.get("resolved_url") or f.get("location") or "src/target.c"
            line_no = f.get("line") or f.get("sink_line") or 1
            if not isinstance(line_no, int) or line_no <= 0:
                line_no = 1

            location = {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _normalize_uri(file_path),
                    },
                    "region": {
                        "startLine": line_no,
                        "endLine": line_no,
                        "startColumn": 1,
                        "snippet": {
                            "text": f.get("evidence") or f.get("description") or f.get("sink_call") or "Vulnerable instruction",
                        },
                    },
                },
            }

            result_entry = {
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": level,
                "message": {
                    "text": f.get("description") or f.get("summary") or v_name,
                },
                "locations": [location],
                "properties": {
                    "primitive_id": f.get("id") or f.get("primitive_id") or "",
                    "confidence": f.get("confidence") or "verified",
                    "severity": sev.upper(),
                    "cwe": cwe_prop,
                },
            }

            taint_path = f.get("taint_path") or f.get("code_flow")
            if taint_path and isinstance(taint_path, list):
                thread_flow_steps = []
                for s_idx, step in enumerate(taint_path):
                    s_file = step.get("file") or file_path
                    s_line = step.get("line") or line_no
                    thread_flow_steps.append({
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {"uri": _normalize_uri(s_file)},
                                "region": {"startLine": s_line},
                            },
                            "message": {"text": step.get("label") or f"Taint hop #{s_idx + 1}"},
                        },
                        "step": s_idx + 1,
                    })
                result_entry["codeFlows"] = [
                    {"threadFlows": [{"locations": thread_flow_steps}]},
                ]

            patch_diff = f.get("patch") or f.get("ast_patch")
            if patch_diff and isinstance(patch_diff, str):
                result_entry["fixes"] = [
                    {
                        "description": {"text": "Apply synthesized AST remediation patch"},
                        "artifactChanges": [
                            {
                                "artifactLocation": {"uri": _normalize_uri(file_path)},
                                "replacements": [
                                    {
                                        "deletedRegion": {"startLine": line_no, "endLine": line_no},
                                        "insertedContent": {"text": patch_diff},
                                    },
                                ],
                            },
                        ],
                    },
                ]

            results.append(result_entry)

        return {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.tool_name,
                            "version": self.tool_version,
                            "semanticVersion": self.tool_version,
                            "informationUri": "https://github.com/Autumn-27/artex",
                            "rules": rules_list,
                        },
                    },
                    "results": results,
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "endTimeUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        },
                    ],
                },
            ],
        }


def main():
    parser = argparse.ArgumentParser(description="ARTEX OASIS SARIF 2.1.0 Exporter")
    parser.add_argument("--findings-json", required=True, help="Path to input findings/primitives JSON file")
    parser.add_argument("--out-sarif", default="./sarif_report.sarif.json", help="Path to write SARIF output JSON")
    parser.add_argument("--test", action="store_true", help="Run self-test with sample finding")

    args = parser.parse_args()

    if args.test:
        sample_findings = [
            {
                "id": "prim_test_1",
                "name": "Buffer Overflow in parse_header",
                "class": "MEMORY_CORRUPTION",
                "severity": "critical",
                "file": "src/parser.c",
                "line": 42,
                "evidence": "strcpy(dst, src); // buffer overflow",
                "confidence": "verified",
            }
        ]
        exporter = SarifExporter(sample_findings)
        doc = exporter.generate()
        print(json.dumps(doc, indent=2))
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

    exporter = SarifExporter(findings)
    sarif_doc = exporter.generate()

    out_path = os.path.abspath(args.out_sarif)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sarif_doc, f, indent=2)

    sys.stderr.write(f"[+] SARIF 2.1.0 document successfully generated: {out_path} ({len(sarif_doc['runs'][0]['results'])} results)\n")
    print(json.dumps({
        "status": "success",
        "sarif_file": out_path,
        "results_count": len(sarif_doc["runs"][0]["results"]),
        "rules_count": len(sarif_doc["runs"][0]["tool"]["driver"]["rules"]),
    }, indent=2))


if __name__ == "__main__":
    main()
