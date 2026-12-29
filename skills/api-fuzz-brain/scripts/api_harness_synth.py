#!/usr/bin/env python3
"""
api_harness_synth.py — Closed-Loop Viable API Harness Synthesizer & Healer
=========================================================================
Generates executable stateful API harness specifications (`api_harness.json`)
from `api_surface.json` and performs iterative closed-loop validation repair
(`repair`) against 400/401/403/415/422 live feedback until endpoints clear
validation gates cleanly.

Zero credentials are written to harness files: authentication references only
logical session names (`session_a`, `session_b`, `anon`) bound by Go Control Plane.
"""

import argparse
import copy
import json
import re
from pathlib import Path

REQUIRED_FIELD_RX = [
    re.compile(r"(?:missing|required)\s+(?:field|property|param(?:eter)?)\s*[:\"']?\s*([A-Za-z0-9_.\-]+)", re.I),
    re.compile(r"[\"']([A-Za-z0-9_.\-]+)[\"']\s+(?:is\s+required|cannot\s+be\s+empty|must\s+not\s+be\s+null)", re.I),
    re.compile(r"field\s+[\"']?([A-Za-z0-9_.\-]+)[\"']?\s+required", re.I),
]
ENUM_RX = re.compile(
    r"(?:([A-Za-z0-9_.\-]+)\s+)?(?:must\s+be\s+one\s+of|allowed\s+values|expected\s+one\s+of)\s*[:\s]*\[([^\]]+)\]",
    re.I,
)
TYPE_HINT_RX = re.compile(
    r"[\"']?([A-Za-z0-9_.\-]+)[\"']?\s+must\s+be\s+(?:an?\s+)?(integer|int|number|boolean|bool|uuid|email|date|url)",
    re.I,
)
HEADER_REQUIRED_RX = re.compile(r"(?:missing|required)\s+header\s*[:\"']?\s*([A-Za-z0-9\-_]+)", re.I)


def parse_validation_feedback(status: int, headers: dict | None, body_excerpt: str) -> dict:
    """
    Extract concrete schema/header repair directives from 4xx HTTP validation errors.
    Works across JSON error payloads (FastAPI/Spring/Express/Rails/Go) and plain text.
    """
    fixes: dict = {
        "content_type": "",
        "add_headers": {},
        "set_fields": {},
        "requires_auth": False,
        "hints": [],
    }
    text = body_excerpt or ""
    hdr_ci = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if status == 415 or "unsupported media type" in text.lower():
        accept_hdr = hdr_ci.get("accept", "")
        text_low = text.lower()
        candidates = []
        for ct in (
            "application/json",
            "application/x-www-form-urlencoded",
            "application/xml",
            "multipart/form-data",
            "application/merge-patch+json",
            "application/graphql+json",
            "text/plain",
        ):
            if ct in text_low or ct in accept_hdr.lower():
                candidates.append(ct)
        if not candidates:
            candidates = [
                "application/json",
                "application/x-www-form-urlencoded",
                "application/xml",
                "multipart/form-data",
            ]
        fixes["content_type"] = candidates[0]
        fixes["content_type_candidates"] = candidates
        fixes["hints"].append("switch_content_type:" + "|".join(candidates))
    if status in (401, 403):
        fixes["requires_auth"] = True
        fixes["hints"].append(f"auth_gate:{status}")

    # Parse structured JSON validation arrays if present (e.g. FastAPI detail / Zod / JSR-303)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            detail = parsed.get("detail") or parsed.get("errors")
            if isinstance(detail, list):
                for item in detail:
                    if not isinstance(item, dict):
                        continue
                    loc = item.get("loc") or item.get("field")
                    msg = str(item.get("msg") or item.get("message") or "")
                    fname = ""
                    if isinstance(loc, list) and loc:
                        fname = str(loc[-1])
                    elif isinstance(loc, str):
                        fname = loc.split(".")[-1]
                    if fname and fname not in ("body", "query", "path"):
                        val = _infer_value_from_msg(fname, msg)
                        fixes["set_fields"][fname] = val
                        fixes["hints"].append(f"json_err:{fname}={val!r}")
    except Exception:
        pass

    for rx in REQUIRED_FIELD_RX:
        for m in rx.finditer(text):
            fname = m.group(1).strip()
            if fname and fname not in fixes["set_fields"]:
                fixes["set_fields"][fname] = _infer_value_from_msg(fname, text)
                fixes["hints"].append(f"missing_field:{fname}")

    for m in ENUM_RX.finditer(text):
        fname = (m.group(1) or "").strip()
        raw_vals = [x.strip().strip("\"' ") for x in m.group(2).split(",") if x.strip()]
        if raw_vals:
            target_field = fname or _guess_field_before(text, m.start())
            if target_field:
                fixes["set_fields"][target_field] = raw_vals[0]
                fixes["hints"].append(f"enum:{target_field}={raw_vals[0]}")

    for m in TYPE_HINT_RX.finditer(text):
        fname = m.group(1).strip()
        ftyp = m.group(2).lower()
        if ftyp in ("integer", "int", "number"):
            fixes["set_fields"][fname] = 1
        elif ftyp in ("boolean", "bool"):
            fixes["set_fields"][fname] = True
        elif ftyp == "uuid":
            fixes["set_fields"][fname] = "00000000-0000-4000-8000-000000000001"
        elif ftyp == "email":
            fixes["set_fields"][fname] = "artex@example.com"
        elif ftyp == "url":
            fixes["set_fields"][fname] = "https://example.com/callback"
        elif ftyp == "date":
            fixes["set_fields"][fname] = "2026-01-01"
        fixes["hints"].append(f"type:{fname}->{ftyp}")

    for m in HEADER_REQUIRED_RX.finditer(text):
        hname = m.group(1).strip()
        if hname and hname.lower() not in ("authorization", "cookie"):
            fixes["add_headers"][hname] = _default_header_value(hname)
            fixes["hints"].append(f"header:{hname}")

    return fixes


def _guess_field_before(text: str, pos: int) -> str:
    prefix = text[max(0, pos - 40):pos]
    m = re.findall(r"([A-Za-z0-9_]+)", prefix)
    return m[-1] if m else ""


def _infer_value_from_msg(fname: str, msg: str) -> object:
    lf = (fname or "").lower()
    lm = (msg or "").lower()
    if any(k in lm for k in ("int", "number", "numeric")) or lf.endswith("_id") or lf in ("id", "count", "qty", "limit"):
        return 1
    if "bool" in lm or lf.startswith("is_") or lf.startswith("has_"):
        return True
    if "email" in lm or "email" in lf:
        return "artex@example.com"
    if "uuid" in lm or "uuid" in lf:
        return "00000000-0000-4000-8000-000000000001"
    if "url" in lm or "url" in lf or "uri" in lf:
        return "https://example.com/callback"
    return "artex_valid_value"


def _default_header_value(hname: str) -> str:
    lh = hname.lower()
    if "request" in lh and "with" in lh:
        return "XMLHttpRequest"
    if "version" in lh:
        return "1"
    if "content-type" in lh:
        return "application/json"
    return "artex"


def _set_nested_body_field(body: dict, field_path: str, val: object, overwrite: bool = True) -> None:
    parts = [p for p in str(field_path or "").split(".") if p]
    if not parts:
        return
    cur = body
    for part in parts[:-1]:
        if not isinstance(cur.get(part), dict):
            cur[part] = {}
        cur = cur[part]
    if overwrite or parts[-1] not in cur:
        cur[parts[-1]] = val


def init_harness(
    surface: dict,
    base_url: str = "",
    session_a: str = "default",
    session_b: str = "",
    roles: list[str] | None = None,
    default_headers: dict | None = None,
) -> dict:
    resolved_base = (base_url or surface.get("base_url") or "").strip().rstrip("/")
    endpoints = surface.get("endpoints") or []
    dag = surface.get("dependency_edges") or []

    # Build lookup from consumer -> producer dependencies
    deps_by_consumer: dict[str, list[dict]] = {}
    for edge in dag:
        deps_by_consumer.setdefault(edge["consumer_id"], []).append(edge)

    targets = []
    for ep in endpoints:
        method = ep.get("method", "GET").upper()
        path = ep.get("normalized_path") or ep.get("path") or "/"
        params = copy.deepcopy(ep.get("parameters") or [])
        body = copy.deepcopy(ep.get("body_template") or {})
        headers = copy.deepcopy(default_headers or {})
        ct = ep.get("content_type") or ""
        if ep.get("soap_action"):
            headers.setdefault("SOAPAction", str(ep["soap_action"]))

        query = {}
        path_vars = {}
        for p in params:
            pin = str(p.get("in") or "query").lower()
            pname = str(p.get("name") or "")
            if not pname:
                continue
            val = p.get("default", "artex_test")
            if pin == "query":
                query[pname] = val
            elif pin == "path":
                path_vars[pname] = val
            elif pin == "header":
                headers.setdefault(pname, str(val))
            elif pin in ("json", "body"):
                if not isinstance(body, dict):
                    body = {}
                _set_nested_body_field(body, pname, val, overwrite=False)

        supports_body = method in ("POST", "PUT", "PATCH") or (method == "DELETE" and (bool(body) or "json" in ct.lower()))
        if ct and "Content-Type" not in headers and supports_body:
            headers["Content-Type"] = ct
        elif not ct and supports_body and body:
            headers.setdefault("Content-Type", "application/json")

        target_rec = {
            "endpoint_id": ep.get("id") or f"{method}:{path}",
            "method": method,
            "path": path,
            "protocol": ep.get("protocol") or "",
            "auth_required": bool(ep.get("auth_required", False)),
            "headers": headers,
            "query": query,
            "path_vars": path_vars,
            "body": body,
            "raw_body_template": ep.get("raw_body_template") or "",
            "proto_fields": ep.get("proto_fields") or [],
            "produces_fields": ep.get("produces_fields") or [],
            "expected_response_keys": ep.get("response_schema_keys") or [],
            "expected_response_types": ep.get("response_schema_types") or {},
            "setup_dependencies": deps_by_consumer.get(ep.get("id") or f"{method}:{path}", []),
            "parameters": params,
            "viable": False,
            "last_status": 0,
            "repair_notes": [],
        }
        targets.append(target_rec)

    role_list = []
    for r in ([session_a or "default"] + ([session_b] if session_b else []) + list(roles or []) + ["anon"]):
        rs = str(r or "").strip()
        if rs and rs not in role_list:
            role_list.append(rs)

    viable_count = sum(1 for t in targets if t["viable"])
    score = round(viable_count / len(targets), 3) if targets else 0.0
    return {
        "surface_id": surface.get("surface_id", ""),
        "base_url": resolved_base,
        "sessions": {
            "primary": session_a or "default",
            "secondary": session_b,
            "roles": role_list,
        },
        "repair_round": 0,
        "viability_score": score,
        "repaired_constraints": [],
        "targets": targets,
        "replay_script": _render_replay_script(resolved_base),
    }


def apply_repair_feedback(harness: dict, feedback_items: list[dict]) -> dict:
    """Apply closed-loop HTTP calibration results onto harness recipes."""
    h = copy.deepcopy(harness)
    h["repair_round"] = int(h.get("repair_round", 0)) + 1
    by_id = {t["endpoint_id"]: t for t in h.get("targets", [])}
    applied = list(h.get("repaired_constraints") or [])

    for fb in feedback_items:
        eid = fb.get("endpoint_id", "")
        target = by_id.get(eid)
        if not target:
            continue
        status = int(fb.get("status", 0))
        target["last_status"] = status
        if 200 <= status < 300:
            target["viable"] = True
            continue
        if status == 400 or status == 401 or status == 403 or status == 415 or status == 422:
            fixes = parse_validation_feedback(status, fb.get("headers") or {}, fb.get("body_excerpt") or "")
            if fixes["content_type"]:
                target["headers"]["Content-Type"] = fixes["content_type"]
            for hk, hv in fixes["add_headers"].items():
                target["headers"][hk] = hv
            for fk, fv in fixes["set_fields"].items():
                has_body_ctx = (
                    target["method"] in ("POST", "PUT", "PATCH")
                    or (
                        target["method"] == "DELETE"
                        and (
                            bool(target.get("body"))
                            or "json" in str(target.get("headers", {}).get("Content-Type", "")).lower()
                            or any(p.get("in") in ("json", "form", "body") for p in target.get("parameters", []))
                        )
                    )
                )
                if has_body_ctx:
                    if not isinstance(target.get("body"), dict):
                        target["body"] = {}
                    _set_nested_body_field(target["body"], fk, fv, overwrite=True)
                    target["headers"].setdefault("Content-Type", "application/json")
                else:
                    target.setdefault("query", {})[fk] = str(fv)
                if not any(p.get("name") == fk for p in target.get("parameters", [])):
                    target.setdefault("parameters", []).append({
                        "name": fk,
                        "in": "json" if has_body_ctx else "query",
                        "type": "integer" if isinstance(fv, int) and not isinstance(fv, bool) else "string",
                        "required": True,
                        "default": fv,
                        "risks": [],
                    })
            if fixes["requires_auth"]:
                target["auth_required"] = True
            for hint in fixes["hints"]:
                note = f"{eid}: {hint}"
                if note not in target["repair_notes"]:
                    target["repair_notes"].append(note)
                if note not in applied:
                    applied.append(note)

    targets = h.get("targets", [])
    viable_count = sum(1 for t in targets if t.get("viable"))
    h["viability_score"] = round(viable_count / len(targets), 3) if targets else 0.0
    h["repaired_constraints"] = applied
    return h


def _render_replay_script(base_url: str) -> str:
    return (
        "#!/usr/bin/env python3\n"
        "\"\"\"Standalone API Harness PoV Replay Template (reads cookie/token/guard from env).\"\"\"\n"
        "import ipaddress, json, os, socket, sys, urllib.parse, urllib.request\n"
        "from pathlib import Path\n"
        "_COMMON_CANDIDATES = [\n"
        "    os.path.join(os.environ.get('ARTEX_SKILL_DIR', ''), '_common') if os.environ.get('ARTEX_SKILL_DIR') else '',\n"
        "    str(Path(__file__).resolve().parents[2] / '_common') if len(Path(__file__).resolve().parents) >= 3 else '',\n"
        "    '/app/skills/_common',\n"
        "]\n"
        "for _c in _COMMON_CANDIDATES:\n"
        "    if _c and os.path.isdir(_c) and _c not in sys.path:\n"
        "        sys.path.insert(0, _c)\n"
        "        break\n"
        "try:\n"
        "    from artex_guard import guarded_urlopen as _urlopen, check_ssrf_url as _check_ssrf\n"
        "except Exception:\n"
        "    def _check_ssrf(u, **_kw):\n"
        "        p = urllib.parse.urlparse(str(u))\n"
        "        if p.scheme.lower() not in ('http', 'https') or not p.hostname:\n"
        "            raise ValueError(f'blocked url: {u}')\n"
        "        allow_int = os.environ.get('ARTEX_ALLOW_INTERNAL_TARGETS') == '1' or os.environ.get('ARTEX_ALLOW_PRIVATE_LAB') == '1'\n"
        "        h = p.hostname.strip('[]').lower()\n"
        "        if h in ('metadata.google.internal', 'metadata'):\n"
        "            raise ValueError(f'blocked metadata host: {h}')\n"
        "        for info in socket.getaddrinfo(h, None):\n"
        "            ip = ipaddress.ip_address(info[4][0].split('%')[0])\n"
        "            if ip.is_link_local or ip.is_multicast or (not allow_int and (ip.is_private or ip.is_loopback or ip.is_reserved)):\n"
        "                raise ValueError(f'blocked non-public IP: {ip}')\n"
        "    def _urlopen(req, timeout=15, **kw):\n"
        "        _check_ssrf(req.full_url if hasattr(req, 'full_url') else str(req))\n"
        "        return urllib.request.urlopen(req, timeout=timeout)\n"
        f"BASE = os.environ.get('TARGET_BASE', {base_url!r})\n"
        "TOKEN = os.environ.get('ARTEX_API_TOKEN', '')\n"
        "def send(method, path, body=None, headers=None):\n"
        "    target_url = BASE.rstrip('/') + path\n"
        "    _check_ssrf(target_url)\n"
        "    hdrs = dict(headers or {})\n"
        "    if TOKEN: hdrs.setdefault('Authorization', f'Bearer {TOKEN}')\n"
        "    data = json.dumps(body).encode() if body is not None else None\n"
        "    if data is not None: hdrs.setdefault('Content-Type', 'application/json')\n"
        "    req = urllib.request.Request(target_url, data=data, headers=hdrs, method=method)\n"
        "    with _urlopen(req, timeout=15) as r:\n"
        "        return r.status, r.read().decode('utf-8', 'replace')\n"
    )


def main():
    ap = argparse.ArgumentParser(description="API Viable Harness Synthesizer & Closed-Loop Repair")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--surface", required=True)
    p_init.add_argument("--base-url", default="")
    p_init.add_argument("--session-a", default="default")
    p_init.add_argument("--session-b", default="")
    p_init.add_argument("--roles", default="")
    p_init.add_argument("--out", required=True)

    p_rep = sub.add_parser("repair")
    p_rep.add_argument("--harness", required=True)
    p_rep.add_argument("--feedback", required=True)
    p_rep.add_argument("--out", required=True)

    args = ap.parse_args()
    if args.cmd == "init":
        surf = json.loads(Path(args.surface).read_text(encoding="utf-8"))
        role_arg = [x.strip() for x in args.roles.split(",") if x.strip()] if args.roles else None
        h = init_harness(
            surf,
            base_url=args.base_url,
            session_a=args.session_a,
            session_b=args.session_b,
            roles=role_arg,
        )
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(h, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"status": "ok", "targets": len(h["targets"]), "viability_score": h["viability_score"]}))
    elif args.cmd == "repair":
        h = json.loads(Path(args.harness).read_text(encoding="utf-8"))
        fb = json.loads(Path(args.feedback).read_text(encoding="utf-8"))
        h2 = apply_repair_feedback(h, fb if isinstance(fb, list) else fb.get("items", []))
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(h2, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({
            "status": "ok",
            "repair_round": h2["repair_round"],
            "viability_score": h2["viability_score"],
            "repaired_constraints": h2["repaired_constraints"],
        }, ensure_ascii=False))


if __name__ == "__main__":
    main()
