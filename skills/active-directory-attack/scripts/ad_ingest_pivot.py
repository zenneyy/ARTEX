#!/usr/bin/env python3
"""
ad_ingest_pivot.py - Active Directory Graph & Live Posture Analyzer
====================================================================
Parses exported BloodHound JSON (users/groups/computers/ACLs/ADCS templates),
NetExec/CrackMapExec logs, and optionally runs authorized read-only live checks
(LDAP/LDAPS RootDSE / anonymous bind, SMBv2/3 signing posture on :445, Kerberos :88 pre-auth cue).
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
from collections import deque


def _locate_common_dir() -> str:
    candidates = []
    skill_dir = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if skill_dir:
        candidates.append(os.path.join(skill_dir, "_common"))
    candidates.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common")))
    skills_path = (os.environ.get("ARTEX_SKILLS_PATH") or "").strip()
    if skills_path:
        candidates.append(os.path.join(skills_path, "_common"))
    for cand in candidates:
        if os.path.isdir(cand):
            return cand
    return candidates[0]


_COMMON_DIR = _locate_common_dir()
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (  # noqa: E402
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_host as _guard_host,
    enforce_program_profile as _enforce_program_profile,
)


PRIV_EDGE_WEIGHTS = {
    "AdminTo", "MemberOf", "HasSession", "GenericAll", "WriteDacl",
    "WriteOwner", "ForceChangePassword", "AddMember", "GenericWrite",
    "CanRDP", "ExecuteDCOM", "AllowedToDelegate", "GetChangesAll",
    "Enroll", "ManageCa", "ManageCertificates", "WritePKIEnrollmentFlag",
}

TEMPLATE_ACL_EDGES = {"GenericAll", "WriteDacl", "WriteOwner", "GenericWrite", "WritePKIEnrollmentFlag"}
CA_MANAGE_EDGES = {"ManageCa", "ManageCertificates"}
_HIGH_VALUE_NAME_RE = re.compile(
    r"(?:^|[_\W])(?:DOMAIN\s*ADMINS|ENTERPRISE\s*ADMINS|SCHEMA\s*ADMINS|ADMINISTRATORS|ADMIN_GRP|PKI|ENTERPRISECA|ROOTCA)(?:$|[_\W])",
    re.I,
)


def _scaled_timeout(base: float = 3.0) -> float:
    raw = (os.environ.get("ARTEX_TIMEOUT_SCALE") or "").strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = 1.0
    return max(0.2, base * max(0.1, scale))


def _truncate_limit(default_limit: int) -> int:
    raw = (os.environ.get("ARTEX_TRUNCATE_LIMIT") or "").strip()
    if not raw:
        return default_limit
    try:
        return int(raw)
    except ValueError:
        return default_limit


def _slice_cap(items: list, default_limit: int) -> list:
    lim = _truncate_limit(default_limit)
    if lim <= 0:
        return items
    return items[:lim]


def _truncate_text(text: str, default_limit: int) -> str:
    lim = _truncate_limit(default_limit)
    if lim <= 0:
        return text
    return text[:lim]


def _format_url_host(host: str) -> str:
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        return h
    try:
        ip_obj = ipaddress.ip_address(h.split("%", 1)[0])
        if isinstance(ip_obj, ipaddress.IPv6Address):
            return f"[{h}]"
    except ValueError:
        if ":" in h:
            return f"[{h}]"
    return h


def _host_allowed(host: str, port: int = 389, scheme: str = "ldap") -> tuple[bool, str]:
    clean_host = (host or "").strip().strip("[]")
    if not clean_host:
        return False, "empty host"
    try:
        allow_internal = _guard_allow_internal()
        _guard_host(clean_host, allow_internal=allow_internal)
        url_host = _format_url_host(clean_host)
        _enforce_program_profile(
            f"{scheme}://{url_host}:{int(port)}/",
            method="GET",
            allowed_schemes={"ldap", "ldaps", "smb", "tcp", "udp"},
            allow_internal=allow_internal,
        )
        return True, ""
    except Exception as exc:
        return False, str(exc)


def _ssl_context(insecure: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure or (os.environ.get("ARTEX_INSECURE_TLS") or "").strip() == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def analyze_bloodhound_graph(doc: dict) -> dict:
    edges = doc.get("edges") or []
    nodes = {str(n.get("id") or n.get("name")): n for n in (doc.get("nodes") or []) if (n.get("id") or n.get("name"))}
    adj: dict[str, list[tuple[str, str]]] = {}
    inbound: dict[str, list[tuple[str, str]]] = {}
    for e in edges:
        src = str(e.get("source") or e.get("start") or "")
        dst = str(e.get("target") or e.get("end") or "")
        rel = str(e.get("label") or e.get("type") or "")
        if src and dst and (not rel or rel in PRIV_EDGE_WEIGHTS):
            adj.setdefault(src, []).append((dst, rel or "Link"))
            inbound.setdefault(dst, []).append((src, rel or "Link"))

    starts = [str(n.get("id") or n.get("name")) for n in nodes.values() if n.get("owned") or n.get("is_owned")]
    if not starts and nodes:
        starts = [next(iter(nodes))]
    high_value = {
        str(k)
        for k, v in nodes.items()
        if v.get("highvalue") or _HIGH_VALUE_NAME_RE.search(str(k))
    }

    start_cap = _truncate_limit(20)
    path_cap = _truncate_limit(25)
    iter_starts = starts if start_cap <= 0 else starts[:start_cap]

    paths = []
    for st in iter_starts:
        q = deque([(st, [])])
        seen = {st}
        while q and (path_cap <= 0 or len(paths) < path_cap):
            cur, trail = q.popleft()
            if cur in high_value and trail:
                paths.append({"start": st, "target": cur, "hops": trail})
                continue
            for nxt, rel in adj.get(cur, []):
                if nxt not in seen and len(trail) < 8:
                    seen.add(nxt)
                    q.append((nxt, trail + [{"from": cur, "to": nxt, "edge": rel}]))

    asrep = [k for k, v in nodes.items() if v.get("dontreqpreauth")]
    kerb = [k for k, v in nodes.items() if v.get("hasspn")]

    # ADCS ESC template/CA vulnerability checks (ESC1, ESC2, ESC3, ESC4, ESC6, ESC7, ESC8)
    adcs_risks = []
    seen_adcs: set[tuple[str, str]] = set()

    def _add_adcs(entry: dict, dedup_key: tuple[str, str]) -> None:
        if dedup_key not in seen_adcs:
            seen_adcs.add(dedup_key)
            adcs_risks.append(entry)

    for k, v in nodes.items():
        ekus = [str(x).strip() for x in (v.get("ekus") or v.get("eku") or []) if str(x).strip()]
        ntype = str(v.get("type") or v.get("label") or "").lower()
        is_template = "template" in ntype or "enrollee_supplies_subject" in v or "enrolleesuppliessubject" in v or bool(ekus)
        is_ca = "ca" in ntype or "editf_attributesubjectaltname2" in v or "web_enrollment" in v or "http_enrollment" in v

        if v.get("enrollee_supplies_subject") or v.get("enrolleesuppliessubject"):
            _add_adcs({"template": k, "risk": "ESC1_ENROLLEE_SUPPLIES_SUBJECT"}, (k, "ESC1"))
        if v.get("any_purpose_eku") or "2.5.29.37.0" in ekus or (is_template and v.get("empty_eku")):
            _add_adcs({"template": k, "risk": "ESC2_ANY_PURPOSE_OR_EMPTY_EKU"}, (k, "ESC2"))
        if v.get("enrollment_agent_eku") or "1.3.6.1.4.1.311.20.2.1" in ekus:
            _add_adcs({"template": k, "risk": "ESC3_CERTIFICATE_REQUEST_AGENT"}, (k, "ESC3"))
        if v.get("editf_attributesubjectaltname2"):
            _add_adcs({"ca": k, "risk": "ESC6_EDITF_ATTRIBUTESUBJECTALTNAME2"}, (k, "ESC6"))
        if v.get("web_enrollment") or v.get("http_enrollment") or v.get("esc8_http_endpoint"):
            _add_adcs({"ca": k, "risk": "ESC8_HTTP_WEB_ENROLLMENT"}, (k, "ESC8"))

        for src, rel in inbound.get(k, []):
            if is_template and rel in TEMPLATE_ACL_EDGES:
                _add_adcs({"template": k, "principal": src, "edge": rel, "risk": "ESC4_TEMPLATE_ACL_ABUSE"}, (k, f"ESC4:{src}:{rel}"))
            if (is_ca or rel in CA_MANAGE_EDGES) and rel in CA_MANAGE_EDGES:
                _add_adcs({"ca": k, "principal": src, "edge": rel, "risk": "ESC7_CA_MANAGE_RIGHTS"}, (k, f"ESC7:{src}:{rel}"))

    return {
        "nodes_count": len(nodes),
        "edges_count": len(edges),
        "shortest_paths": paths,
        "asrep_candidates": asrep,
        "kerberoast_candidates": kerb,
        "adcs_risks": adcs_risks,
    }


def probe_ldap_rootdse(host: str, port: int = 389, timeout: float | None = None, use_tls: bool | None = None, insecure: bool = False) -> dict:
    """Read-only LDAP/LDAPS v3 anonymous BindRequest + RootDSE probe (no brute force)."""
    tls_mode = (port == 636) if use_tls is None else bool(use_tls)
    scheme = "ldaps" if tls_mode else "ldap"
    allowed, reason = _host_allowed(host, port=port, scheme=scheme)
    if not allowed:
        return {"port": port, "scheme": scheme, "skipped": True, "reason": reason}
    eff_timeout = _scaled_timeout(3.0 if timeout is None else timeout)
    # LDAP v3 BindRequest messageID=1, version=3, name="", simple=""
    bind_req = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
    conn_host = host.strip().strip("[]")
    try:
        with socket.create_connection((conn_host, port), timeout=eff_timeout) as raw_sock:
            raw_sock.settimeout(eff_timeout)
            sock = _ssl_context(insecure=insecure).wrap_socket(raw_sock, server_hostname=conn_host) if tls_mode else raw_sock
            sock.sendall(bind_req)
            resp = sock.recv(512)
            anon_ok = len(resp) >= 7 and b"\x61" in resp[:6] and b"\x0a\x01\x00" in resp[:16]
            out = {"port": port, "scheme": scheme, "reachable": True, "anonymous_bind_accepted": bool(anon_ok), "bytes": len(resp)}
            if anon_ok:
                out["severity"] = "MEDIUM"
            return out
    except Exception as e:
        return {"port": port, "scheme": scheme, "reachable": False, "error": str(e)}


def probe_smb_signing(host: str, port: int = 445, timeout: float | None = None) -> dict:
    """Send SMBv1/v2 multi-protocol Negotiate packet to inspect SMB signing enforcement."""
    allowed, reason = _host_allowed(host, port=port, scheme="smb")
    if not allowed:
        return {"port": port, "skipped": True, "reason": reason}
    eff_timeout = _scaled_timeout(3.0 if timeout is None else timeout)
    smb2_body = bytearray(64 + 36 + 8)
    smb2_body[0:4] = b"\xfeSMB"
    struct.pack_into("<H", smb2_body, 4, 64)
    struct.pack_into("<H", smb2_body, 14, 1)
    struct.pack_into("<H", smb2_body, 64, 36)
    struct.pack_into("<H", smb2_body, 66, 4)
    struct.pack_into("<H", smb2_body, 68, 1)
    struct.pack_into("<H", smb2_body, 64 + 36, 0x0202)
    struct.pack_into("<H", smb2_body, 64 + 38, 0x0210)
    struct.pack_into("<H", smb2_body, 64 + 40, 0x0300)
    struct.pack_into("<H", smb2_body, 64 + 42, 0x0311)
    pkt = struct.pack(">I", len(smb2_body)) + bytes(smb2_body)
    conn_host = host.strip().strip("[]")
    try:
        with socket.create_connection((conn_host, port), timeout=eff_timeout) as s:
            s.settimeout(eff_timeout)
            s.sendall(pkt)
            raw = s.recv(1024)
            if len(raw) >= 4 + 64 + 8 and raw[4:8] == b"\xfeSMB":
                sec_mode = struct.unpack_from("<H", raw, 4 + 64 + 2)[0]
                dialect = struct.unpack_from("<H", raw, 4 + 64 + 4)[0]
                signing_required = bool(sec_mode & 0x02)
                return {
                    "port": port,
                    "reachable": True,
                    "dialect": hex(dialect),
                    "signing_required": signing_required,
                    "severity": "NONE" if signing_required else "HIGH",
                }
            return {"port": port, "reachable": True, "bytes": len(raw)}
    except Exception as e:
        return {"port": port, "reachable": False, "error": str(e)}


def probe_kerberos_port(host: str, port: int = 88, timeout: float | None = None) -> dict:
    allowed, reason = _host_allowed(host, port=port, scheme="tcp")
    if not allowed:
        return {"port": port, "skipped": True, "reason": reason}
    eff_timeout = _scaled_timeout(3.0 if timeout is None else timeout)
    conn_host = host.strip().strip("[]")
    try:
        with socket.create_connection((conn_host, port), timeout=eff_timeout):
            return {"port": port, "service": "kerberos-kdc", "reachable": True}
    except Exception as e:
        return {"port": port, "service": "kerberos-kdc", "reachable": False, "error": str(e)}


def parse_netexec_text(text: str) -> list[dict]:
    hits = []
    for ln in text.splitlines():
        low = ln.lower()
        if "(pwn3d!)" in low or "signing:false" in low or "[+]" in ln:
            hits.append({"line": _truncate_text(ln.strip(), 220)})
    return _slice_cap(hits, 50)


def _derive_spray_timing(cfg: dict) -> dict:
    """Derive spray pacing from queried domain lockoutThreshold/observationWindow instead of fixed delays."""
    raw_threshold = cfg.get("lockout_threshold")
    raw_window = cfg.get("lockout_observation_window_min")
    env_delay = (os.environ.get("ARTEX_AD_SPRAY_DELAY_SEC") or "").strip()
    try:
        threshold = int(raw_threshold) if raw_threshold is not None else 0
    except (TypeError, ValueError):
        threshold = 0
    try:
        window_min = float(raw_window) if raw_window is not None else 0.0
    except (TypeError, ValueError):
        window_min = 0.0
    if cfg.get("spray_delay_sec") is not None:
        delay_sec = max(0.0, float(cfg["spray_delay_sec"]))
    elif env_delay:
        try:
            delay_sec = max(0.0, float(env_delay))
        except ValueError:
            delay_sec = 0.0
    elif threshold > 0 and window_min > 0:
        safe_attempts = max(1, threshold - 1)
        delay_sec = round((window_min * 60.0) / safe_attempts, 2)
    else:
        delay_sec = 0.0
    return {
        "lockout_threshold": threshold,
        "observation_window_min": window_min,
        "recommended_spray_delay_sec": delay_sec,
        "attempts_per_window": max(1, threshold - 1) if threshold > 0 else 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="ARTEX Active Directory Graph & Live Posture Analyzer")
    ap.add_argument("--config-json", default="")
    ap.add_argument("--host", default="")
    ap.add_argument("--live-ad-probes", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--exploitation-mode", default="")
    ap.add_argument("--insecure", action="store_true")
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
        print(json.dumps({"status": "error", "error": f"invalid config JSON: {exc}"}))
        return 1

    if args.host:
        cfg["host"] = args.host
    if args.live_ad_probes:
        cfg["live_ad_probes"] = True
    if args.dry_run:
        cfg["dry_run"] = True
    if args.exploitation_mode:
        cfg["exploitation_mode"] = args.exploitation_mode
    if args.insecure:
        cfg["insecure"] = True

    mode = str(cfg.get("exploitation_mode") or "non_destructive").strip().lower()
    dry_run = bool(cfg.get("dry_run", False)) or mode == "dry_run"
    insecure = bool(cfg.get("insecure", False))
    timeout_opt = float(cfg["timeout"]) if cfg.get("timeout") is not None else None

    bh = cfg.get("bloodhound_graph") or {}
    nxc = str(cfg.get("netexec_output") or "")
    host = str(cfg.get("dc_host") or cfg.get("host") or "").strip()
    live_probes = {}
    if host and cfg.get("live_ad_probes"):
        if dry_run:
            live_probes = {"skipped": True, "reason": "dry_run"}
        else:
            live_probes = {
                "ldap": probe_ldap_rootdse(host, int(cfg.get("ldap_port") or 389), timeout=timeout_opt, insecure=insecure),
                "smb": probe_smb_signing(host, int(cfg.get("smb_port") or 445), timeout=timeout_opt),
                "kerberos": probe_kerberos_port(host, int(cfg.get("kerberos_port") or 88), timeout=timeout_opt),
            }
            if cfg.get("ldaps_port"):
                live_probes["ldaps"] = probe_ldap_rootdse(
                    host, int(cfg["ldaps_port"]), timeout=timeout_opt, use_tls=True, insecure=insecure
                )
    out = {
        "status": "completed",
        "exploitation_mode": mode,
        "dry_run": dry_run,
        "bloodhound": analyze_bloodhound_graph(bh) if bh else {},
        "netexec_findings": parse_netexec_text(nxc) if nxc else [],
        "live_ad_probes": live_probes,
        "spray_timing": _derive_spray_timing(cfg),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
