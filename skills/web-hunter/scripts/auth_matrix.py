#!/usr/bin/env python3
# skills/web-hunter/scripts/auth_matrix.py
# Autonomous Dual-Role & Multi-Role Authorization Matrix Testing Engine
# Targets: Broken Object-Level Authorization (BOLA/IDOR), Broken Function-Level Authorization (BFLA),
# Missing Authentication, and Cross-Tenant Data Leakage.

import argparse
import difflib
import json
import os
import re
import sys
import urllib.request
import urllib.error
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

def substitute_template(url: str, body: str, resources: dict) -> tuple:
    """Substitute template parameters like {user_id}, :user_id, or query params with resource values."""
    sub_url = url
    sub_body = body

    for k, v in resources.items():
        val_str = str(v)
        # Handle {param}
        sub_url = sub_url.replace(f"{{{k}}}", val_str)
        # Handle :param
        sub_url = re.sub(rf":{k}\b", val_str, sub_url)
        # Handle query parameter substitution if key matches
        parsed = urlparse(sub_url)
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            if k in qs:
                qs[k] = [val_str]
                new_query = urlencode(qs, doseq=True)
                sub_url = urlunparse(parsed._replace(query=new_query))

        if sub_body and isinstance(sub_body, str):
            sub_body = sub_body.replace(f"{{{k}}}", val_str)
            sub_body = re.sub(rf":{k}\b", val_str, sub_body)
            # Try JSON substitution
            try:
                body_json = json.loads(sub_body)
                if isinstance(body_json, dict) and k in body_json:
                    body_json[k] = v
                    sub_body = json.dumps(body_json)
            except Exception:
                pass

    return sub_url, sub_body

def send_http_request(url: str, method: str, headers: dict, body: str = None, 
                      proxy: str = None, timeout: int = 10) -> dict:
    """Send HTTP request with optional proxy and return detailed response data."""
    req_headers = dict(headers or {})
    data_bytes = body.encode("utf-8") if body else None

    # Default User-Agent if none provided
    if "User-Agent" not in req_headers and "user-agent" not in req_headers:
        req_headers["User-Agent"] = "ARTEX-AuthMatrix/1.0 (Cyber Reasoning System)"

    req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method)

    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_bytes = resp.read()
            resp_text = resp_bytes.decode("utf-8", errors="replace")
            return {
                "status_code": resp.status,
                "reason": resp.reason,
                "headers": dict(resp.headers),
                "body": resp_text,
                "content_length": len(resp_bytes),
                "error": None
            }
    except urllib.error.HTTPError as e:
        resp_bytes = e.read()
        resp_text = resp_bytes.decode("utf-8", errors="replace")
        return {
            "status_code": e.code,
            "reason": e.reason,
            "headers": dict(e.headers),
            "body": resp_text,
            "content_length": len(resp_bytes),
            "error": str(e)
        }
    except Exception as e:
        return {
            "status_code": 0,
            "reason": "Connection Failed",
            "headers": {},
            "body": "",
            "content_length": 0,
            "error": str(e)
        }

def compute_body_similarity(body_a: str, body_b: str) -> float:
    """Compute structural and content similarity ratio between two response bodies."""
    if not body_a and not body_b:
        return 1.0
    if not body_a or not body_b:
        return 0.0

    # If both are valid JSON, compare keys and structure
    try:
        json_a = json.loads(body_a)
        json_b = json.loads(body_b)
        if isinstance(json_a, dict) and isinstance(json_b, dict):
            keys_a = set(json_a.keys())
            keys_b = set(json_b.keys())
            if not keys_a and not keys_b:
                return 1.0
            jaccard = len(keys_a.intersection(keys_b)) / len(keys_a.union(keys_b))
            return round(jaccard, 3)
    except Exception:
        pass

    # Fallback to SequenceMatcher on truncated text
    snippet_a = body_a[:2000]
    snippet_b = body_b[:2000]
    return round(difflib.SequenceMatcher(None, snippet_a, snippet_b).ratio(), 3)

def check_sensitive_data_leak(baseline_resources: dict, test_body: str) -> list:
    """Check if owner's private resource values leaked into attacker's response body."""
    leaked = []
    if not test_body:
        return leaked
    for k, v in baseline_resources.items():
        val_str = str(v)
        if len(val_str) >= 3 and val_str in test_body:
            leaked.append(f"{k}={val_str}")
    return leaked

class AuthMatrixEngine:
    def __init__(self, endpoints: list, roles_config: dict, proxy: str = None, timeout: int = 10):
        self.endpoints = endpoints
        self.roles = roles_config.get("roles", {})
        self.proxy = proxy
        self.timeout = timeout
        self.results = []
        self.findings = []

    def run(self) -> dict:
        # Determine primary owner role (defaults to user_a or first non-admin role)
        owner_role = None
        attacker_roles = []

        if "user_a" in self.roles:
            owner_role = "user_a"
        else:
            for r in self.roles:
                if r != "admin" and r != "unauthenticated":
                    owner_role = r
                    break
        if not owner_role:
            owner_role = list(self.roles.keys())[0] if self.roles else None

        for r in self.roles:
            if r != owner_role:
                attacker_roles.append(r)

        owner_cfg = self.roles.get(owner_role, {})
        owner_headers = owner_cfg.get("headers", {})
        owner_resources = owner_cfg.get("resources", {})

        sys.stderr.write(f"[*] Starting Auth Matrix evaluation. Owner Role: '{owner_role}', Attacker Roles: {attacker_roles}\n")

        for ep in self.endpoints:
            raw_url = ep.get("url", "")
            method = ep.get("method", "GET").upper()
            raw_body = ep.get("body")
            base_headers = ep.get("headers", {})

            # 1. Resolve owner URL & Body
            owner_url, owner_body = substitute_template(raw_url, raw_body, owner_resources)
            merged_owner_headers = dict(base_headers)
            merged_owner_headers.update(owner_headers)

            sys.stderr.write(f"[*] Baseline Request: {method} {owner_url} as [{owner_role}]\n")
            baseline_resp = send_http_request(
                owner_url, method, merged_owner_headers, owner_body, 
                proxy=self.proxy, timeout=self.timeout
            )

            ep_matrix = {
                "endpoint_template": raw_url,
                "method": method,
                "owner_role": owner_role,
                "resolved_owner_url": owner_url,
                "baseline_status": baseline_resp["status_code"],
                "role_evaluations": {}
            }

            # 2. Replay against attacker roles
            for att_role in attacker_roles:
                att_cfg = self.roles[att_role]
                att_headers = dict(base_headers)
                att_headers.update(att_cfg.get("headers", {}))

                # IDOR Probe: Attacker requests OWNER's resource URL using ATTACKER credentials!
                sys.stderr.write(f"    [-] Testing against [{att_role}] on {owner_url}...\n")
                att_resp = send_http_request(
                    owner_url, method, att_headers, owner_body,
                    proxy=self.proxy, timeout=self.timeout
                )

                similarity = compute_body_similarity(baseline_resp["body"], att_resp["body"])
                leaks = check_sensitive_data_leak(owner_resources, att_resp["body"])

                # Determine Access Control State
                state = "UNKNOWN"
                severity = "NONE"
                description = ""

                # Enforced responses
                if att_resp["status_code"] in [401, 403]:
                    state = "ENFORCED"
                    description = f"Access denied with HTTP {att_resp['status_code']} {att_resp['reason']}."
                elif att_resp["status_code"] == 404:
                    state = "RESOURCE_ISOLATED"
                    description = "Resource was not accessible/found under attacker context."
                elif att_resp["status_code"] in [200, 201, 204]:
                    # Attacker received success status code! Check if baseline was also successful
                    if baseline_resp["status_code"] in [200, 201, 204]:
                        if att_role == "unauthenticated":
                            state = "VULNERABLE_UNAUTHENTICATED_ACCESS"
                            severity = "CRITICAL"
                            description = f"Endpoint accessible without authentication (HTTP {att_resp['status_code']})."
                        else:
                            if leaks or similarity >= 0.75:
                                state = "VULNERABLE_IDOR"
                                severity = "HIGH"
                                description = (
                                    f"Horizontal privilege escalation (IDOR/BOLA): Attacker '{att_role}' accessed "
                                    f"Owner '{owner_role}' resource with status {att_resp['status_code']} "
                                    f"(similarity: {similarity}, leaked fields: {leaks})."
                                )
                            else:
                                state = "POTENTIAL_BYPASS"
                                severity = "MEDIUM"
                                description = f"HTTP {att_resp['status_code']} returned but response body differed significantly (similarity {similarity})."
                    else:
                        state = "INCONCLUSIVE"
                        description = f"Attacker returned {att_resp['status_code']} while owner returned {baseline_resp['status_code']}."
                else:
                    state = f"HTTP_{att_resp['status_code']}"
                    description = f"Unexpected status code {att_resp['status_code']}."

                eval_record = {
                    "role": att_role,
                    "status_code": att_resp["status_code"],
                    "similarity": similarity,
                    "leaked_fields": leaks,
                    "access_state": state,
                    "severity": severity,
                    "description": description
                }
                ep_matrix["role_evaluations"][att_role] = eval_record

                # Register finding if vulnerable
                if severity in ["CRITICAL", "HIGH", "MEDIUM"]:
                    finding = {
                        "vulnerability": "Broken Object-Level Authorization (IDOR/BOLA)" if state == "VULNERABLE_IDOR" else "Broken Function-Level Authorization (BFLA)",
                        "severity": severity,
                        "endpoint": raw_url,
                        "resolved_url": owner_url,
                        "method": method,
                        "owner_role": owner_role,
                        "attacker_role": att_role,
                        "status_code": att_resp["status_code"],
                        "description": description,
                        "curl_reproduction": (
                            f"curl -s -X {method} {owner_url} " +
                            " ".join([f"-H '{k}: {v}'" for k, v in att_headers.items()])
                        )
                    }
                    self.findings.append(finding)

            self.results.append(ep_matrix)

        report = {
            "summary": {
                "total_endpoints_evaluated": len(self.endpoints),
                "total_roles_tested": len(self.roles),
                "total_vulnerabilities_found": len(self.findings),
                "critical_bfla_count": sum(1 for f in self.findings if f["severity"] == "CRITICAL"),
                "high_idor_count": sum(1 for f in self.findings if f["severity"] == "HIGH"),
                "medium_count": sum(1 for f in self.findings if f["severity"] == "MEDIUM")
            },
            "findings": self.findings,
            "matrix": self.results
        }
        return report

def main():
    parser = argparse.ArgumentParser(description="ARTEX Autonomous Dual-Role Authorization Matrix Engine")
    parser.add_argument("--endpoints-json", required=True, help="Path to JSON file with endpoints list")
    parser.add_argument("--roles-config", required=True, help="Path to JSON file defining security roles and credentials")
    parser.add_argument("--proxy", default=None, help="Upstream HTTP proxy (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP request timeout in seconds (default: 10)")
    parser.add_argument("--out-json", default="./auth_matrix_report.json", help="Path to save output report JSON")

    args = parser.parse_args()

    # Load endpoints
    with open(args.endpoints_json, "r", encoding="utf-8") as f:
        ep_data = json.load(f)

    # Support either raw endpoints array or crawl_manifest.json format
    endpoints = []
    if isinstance(ep_data, list):
        endpoints = ep_data
    elif isinstance(ep_data, dict):
        if "discovered_endpoints" in ep_data and ep_data["discovered_endpoints"]:
            endpoints = ep_data["discovered_endpoints"]
        elif "discovered_routes" in ep_data:
            endpoints = [{"method": "GET", "url": r["url"]} for r in ep_data["discovered_routes"]]

    # Load roles
    with open(args.roles_config, "r", encoding="utf-8") as f:
        roles_config = json.load(f)

    engine = AuthMatrixEngine(
        endpoints=endpoints,
        roles_config=roles_config,
        proxy=args.proxy,
        timeout=args.timeout
    )

    report = engine.run()

    out_path = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    sys.stderr.write(f"[+] Auth Matrix evaluation complete. Report written to {out_path}\n")
    print(json.dumps(report["summary"], indent=2))

if __name__ == "__main__":
    main()
