#!/usr/bin/env python3
"""
smart_contract_auditor.py - Solidity Static AST/Pattern & Foundry/Slither Security Auditor
=============================================================================================
Scans Solidity (.sol) smart contracts inside a confined project directory for:
  - Classic CEI reentrancy (.call{value:...} before state mutation without reentrancy guard)
  - tx.origin authorization checks
  - Unchecked external .call/.send return values
  - Arbitrary delegatecall target control
  - ERC-4626 inflation / spot-reserve AMM oracle reliance (getReserves)
  - EIP-712 / ecrecover replay vectors missing nonce / chainid domain checks
  - Optional automated slither / forge test execution in local sandbox
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys


FUNC_RE = re.compile(r'function\s+([A-Za-z0-9_]+)\s*\([^)]*\)\s*([^{;]*)\{', re.S)
_REENTRANCY_MOD_RE = re.compile(r'\b(?:nonReentrant|reentrancyGuard|noReentrancy|locked|lock|mutex|guard)\b', re.I)
_REENTRANCY_STATE_RE = re.compile(r'\b_(?:locked|entered|status)\b\s*(?:==|!=|=)')
_LOCAL_DECL_PREFIX_RE = re.compile(
    r'^\s*(?:uint\d*|int\d*|bool|address|bytes\d*|string|memory|storage|calldata|\()\b'
)
_STATE_WRITE_RE = re.compile(
    r'(?m)^\s*(?!(?:return|require|assert|emit|if|else|for|while|uint|int|bool|address|bytes|string)\b)'
    r'([A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])*)\s*(?:=|\+=|-=|\*=|/=|\+\+|--)(?!=)'
)
_ERC4626_MITIGATIONS = (
    "_decimalsOffset",
    "decimalsOffset",
    "MINIMUM_LIQUIDITY",
    "DEAD_SHARES",
    "virtualShares",
    "virtualAssets",
    "10 **",
    "address(0xdead)",
)


def _scaled_timeout(base: float) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _truncate_text(text: str, default_limit: int) -> str:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    try:
        lim = int(raw) if raw else default_limit
    except ValueError:
        lim = default_limit
    if lim <= 0:
        return text
    return text[:lim]


def _find_matching_brace(src: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(src)):
        ch = src[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


def _strip_solidity_comments(src: str) -> str:
    """Strip // and /* */ comments while preserving string literals and newlines for accurate line numbers."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in ('"', "'"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\":
                    i += 1
                    if i < n:
                        out.append(src[i])
                    i += 1
                    continue
                if c == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = src[i + 1]
            if nxt == "/":
                i += 2
                while i < n and src[i] != "\n":
                    i += 1
                out.append(" ")
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
                i += 2
                out.append(" ")
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_solidity_source(src: str, rel_path: str) -> list[dict]:
    findings = []
    src = _strip_solidity_comments(src)

    def line_of(offset: int) -> int:
        return src[:offset].count("\n") + 1

    # 1. Whole-file patterns: tx.origin authentication
    for m in re.finditer(r'\btx\.origin\b', src):
        findings.append({
            "type": "tx_origin_auth",
            "severity": "HIGH",
            "cwe": "CWE-284",
            "file": rel_path,
            "line": line_of(m.start()),
            "detail": "tx.origin used in authorization/logic; vulnerable to phishing relay attacks.",
        })

    # 2. AMM spot-price reserve reliance
    for m in re.finditer(r'\bgetReserves\s*\(', src):
        findings.append({
            "type": "oracle_spot_reserves_manipulation",
            "severity": "HIGH",
            "cwe": "CWE-682",
            "file": rel_path,
            "line": line_of(m.start()),
            "detail": "Direct AMM getReserves() spot reserve usage is vulnerable to flash-loan manipulation.",
        })

    # 3. ERC-4626 share inflation indicator (concrete contracts only; check real virtual-offset / dead-share mitigations)
    if (
        re.search(r'\bcontract\s+[A-Za-z0-9_]+', src)
        and ("convertToShares" in src or "totalAssets" in src)
        and not any(mit in src for mit in _ERC4626_MITIGATIONS)
    ):
        findings.append({
            "type": "erc4626_inflation_risk",
            "severity": "MEDIUM",
            "cwe": "CWE-682",
            "file": rel_path,
            "line": 1,
            "detail": "ERC-4626 share/asset conversion lacks virtual offset mitigation (_decimalsOffset / dead shares).",
        })

    # Build function spans for enclosing-scope ecrecover & per-function checks
    func_spans: list[tuple[int, int, str, str, str, int]] = []
    for fm in FUNC_RE.finditer(src):
        fname = fm.group(1)
        fmods = fm.group(2) or ""
        open_idx = fm.end() - 1
        close_idx = _find_matching_brace(src, open_idx)
        body = src[open_idx + 1:close_idx]
        fline = line_of(fm.start())
        func_spans.append((open_idx, close_idx, fname, fmods, body, fline))

    has_contract_domain = "domain_separator" in src.lower() or "block.chainid" in src.lower()

    # 4. EIP-712 / ecrecover replay missing nonce or chainid check (enclosing function + contract domain scope)
    for m in re.finditer(r'\becrecover\s*\(', src):
        scope_txt = ""
        for o_idx, c_idx, _fname, _fmods, body, _fline in func_spans:
            if o_idx <= m.start() <= c_idx:
                scope_txt = body
                break
        if not scope_txt:
            scope_txt = src[max(0, m.start() - 500):m.end() + 300]
        scope_low = scope_txt.lower()
        has_nonce = "nonce" in scope_low
        has_chain = ("chainid" in scope_low) or ("domain_separator" in scope_low) or has_contract_domain
        if not has_nonce or not has_chain:
            findings.append({
                "type": "signature_replay_missing_nonce_or_chainid",
                "severity": "HIGH",
                "cwe": "CWE-347",
                "file": rel_path,
                "line": line_of(m.start()),
                "detail": "ecrecover() without surrounding nonce and chainid/DOMAIN_SEPARATOR enforcement.",
            })

    # 5. Per-function checks: CEI reentrancy, unchecked call, arbitrary delegatecall
    for _o_idx, _c_idx, fname, fmods, body, fline in func_spans:
        has_guard = bool(_REENTRANCY_MOD_RE.search(fmods) or _REENTRANCY_STATE_RE.search(body))
        ext_call = re.search(r'\.(?:call|send|transfer)\s*(?:\{[^}]*value|\()', body)
        if ext_call and not has_guard:
            after_call = body[ext_call.end():]
            state_written = False
            for wm in _STATE_WRITE_RE.finditer(after_call):
                line_start = after_call.rfind("\n", 0, wm.start()) + 1
                stmt_line = after_call[line_start:wm.end()]
                if not _LOCAL_DECL_PREFIX_RE.match(stmt_line):
                    state_written = True
                    break
            if state_written:
                findings.append({
                    "type": "reentrancy_cei_violation",
                    "severity": "CRITICAL",
                    "cwe": "CWE-367",
                    "function": fname,
                    "file": rel_path,
                    "line": fline,
                    "detail": f"Function {fname} updates state after external value call without reentrancy guard.",
                })

        for cm in re.finditer(r'(?m)^[ \t]*(?:[A-Za-z0-9_.\[\]]+)\.(?:call|send)\b[^;\n]*;', body):
            stmt = cm.group(0).strip()
            lhs = stmt.split(".")[0]
            if re.search(r'(?<![=!<>])=(?!=)', lhs) is None and not stmt.startswith(("require(", "if (", "assert(", "(")):
                findings.append({
                    "type": "unchecked_external_call",
                    "severity": "MEDIUM",
                    "cwe": "CWE-252",
                    "function": fname,
                    "file": rel_path,
                    "line": fline + body[:cm.start()].count("\n"),
                    "detail": f"External low-level call/send return value is ignored in {fname}.",
                })

        if ".delegatecall(" in body and not re.search(r'\b(?:onlyOwner|onlyRole|onlyAdmin|onlyGovernance)\b', fmods):
            findings.append({
                "type": "arbitrary_delegatecall",
                "severity": "CRITICAL",
                "cwe": "CWE-284",
                "function": fname,
                "file": rel_path,
                "line": fline,
                "detail": f"delegatecall in {fname} lacks obvious access-control modifier.",
            })

    return findings


def audit_contracts(cfg: dict) -> dict:
    proj_dir = os.path.abspath(str(cfg.get("project_dir") or "."))
    if not os.path.isdir(proj_dir):
        return {"status": "error", "message": f"project_dir not found: {proj_dir}"}

    findings = []
    files_scanned = 0
    for root, dirs, files in os.walk(proj_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "lib", "out", "cache")]
        for fn in files:
            if not fn.endswith(".sol"):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, proj_dir).replace("\\", "/")
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as sf:
                    src = sf.read()
            except OSError:
                continue
            files_scanned += 1
            findings.extend(scan_solidity_source(src, rel))

    tools_output: dict = {}
    if cfg.get("run_slither") and shutil.which("slither"):
        try:
            proc = subprocess.run(
                ["slither", ".", "--json", "-"],
                cwd=proj_dir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(60.0),
            )
            tools_output["slither_rc"] = proc.returncode
            tools_output["slither_out"] = _truncate_text(proc.stdout or "", 8192)
            try:
                sdoc = json.loads(proc.stdout or "{}")
                for det in (sdoc.get("results") or {}).get("detectors") or []:
                    if not isinstance(det, dict):
                        continue
                    elems = det.get("elements") or []
                    first_file = ""
                    first_line = 0
                    if elems and isinstance(elems[0], dict):
                        sm = elems[0].get("source_mapping") or {}
                        first_file = str(sm.get("filename_relative") or sm.get("filename_short") or "")
                        lines_arr = sm.get("lines") or []
                        if lines_arr:
                            first_line = int(lines_arr[0])
                    findings.append({
                        "type": f"slither:{det.get('check', 'detector')}",
                        "severity": str(det.get("impact") or "MEDIUM").upper(),
                        "confidence": str(det.get("confidence") or ""),
                        "file": first_file,
                        "line": first_line,
                        "detail": _truncate_text(str(det.get("description") or "").strip(), 400),
                        "source": "slither",
                    })
            except Exception as exc:
                tools_output["slither_parse_error"] = str(exc)
        except Exception as e:
            tools_output["slither_error"] = str(e)

    if cfg.get("run_forge") and shutil.which("forge"):
        try:
            proc = subprocess.run(
                ["forge", "test", "--no-match-contract", "Forbidden"],
                cwd=proj_dir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_scaled_timeout(90.0),
            )
            tools_output["forge_rc"] = proc.returncode
            combined_forge = (proc.stdout or "") + "\n" + (proc.stderr or "")
            tools_output["forge_out"] = _truncate_text(combined_forge, 8192)
            for fm in re.finditer(r'(?m)^\[FAIL[^\]]*\]\s+([^\n]+)', combined_forge):
                findings.append({
                    "type": "forge_test_failure",
                    "severity": "HIGH",
                    "file": "",
                    "line": 0,
                    "detail": _truncate_text(fm.group(1).strip(), 300),
                    "source": "forge",
                })
        except Exception as e:
            tools_output["forge_error"] = str(e)

    return {
        "status": "completed",
        "project_dir": proj_dir,
        "files_scanned": files_scanned,
        "findings_count": len(findings),
        "findings": findings,
        "external_tools": tools_output,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="ARTEX Smart Contract Security Auditor")
    ap.add_argument("--config-json", default="")
    ap.add_argument("--project-dir", default="")
    ap.add_argument("--run-slither", action="store_true")
    ap.add_argument("--run-forge", action="store_true")
    args = ap.parse_args()

    try:
        if args.config_json:
            if os.path.isfile(args.config_json):
                with open(args.config_json, "r", encoding="utf-8", errors="replace") as cf:
                    cfg = json.loads(cf.read() or "{}")
            else:
                cfg = json.loads(args.config_json)
        else:
            raw_stdin = sys.stdin.buffer.read().decode("utf-8", errors="replace")
            cfg = json.loads(raw_stdin or "{}")
    except Exception as exc:
        print(json.dumps({"status": "error", "message": f"invalid config JSON: {exc}"}))
        return 1

    if args.project_dir:
        cfg["project_dir"] = args.project_dir
    if args.run_slither:
        cfg["run_slither"] = True
    if args.run_forge:
        cfg["run_forge"] = True

    res = audit_contracts(cfg)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if res.get("status") == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
