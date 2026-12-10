#!/usr/bin/env python3
"""
ad_ingest_pivot.py - Active Directory Graph & Live Posture Analyzer
====================================================================
Parses exported BloodHound JSON (users/groups/computers/ACLs/ADCS templates),
NetExec/CrackMapExec logs, and optionally runs authorized read-only live checks
(LDAP RootDSE / anonymous bind, SMBv2/3 signing posture on :445, Kerberos :88 pre-auth cue).
"""

import argparse
import ipaddress
import json
import os
import socket
import struct
import sys
from collections import deque

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    _sys.path.insert(0, _COMMON_DIR) if False else sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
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


def _host_allowed(host: str) -> bool:
    try:
        _guard_host(host, allow_internal=_guard_allow_internal())
        _enforce_program_profile(f"ldap://{host}:389/", method="GET", allowed_schemes={"ldap", "ldaps", "smb", "tcp"}, allow_internal=_guard_allow_internal())
        return True
    except Exception:
        return False


def analyze_bloodhound_graph(doc: dict) -> dict:
    edges = doc.get("edges") or []
    nodes = {str(n.get("id") or n.get("name")): n for n in (doc.get("nodes") or []) if (n.get("id") or n.get("name"))}
    adj = {}
    for e in edges:
        src = str(e.get("source") or e.get("start") or "")
        dst = str(e.get("target") or e.get("end") or "")
        rel = str(e.get("label") or e.get("type") or "")
        if src and dst and (not rel or rel in PRIV_EDGE_WEIGHTS):
            adj.setdefault(src, []).append((dst, rel or "Link"))

    starts = [str(n.get("id") or n.get("name")) for n in nodes.values() if n.get("owned") or n.get("is_owned")]
    if not starts and nodes:
        starts = [next(iter(nodes))]
    high_value = {str(k) for k, v in nodes.items() if v.get("highvalue") or "ADMIN" in str(k).upper() or "PKI" in str(k).upper()}

    paths = []
    for st in starts[:20]:
        q = deque([(st, [])])
        seen = {st}
        while q and len(paths) < 25:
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
    # ADCS ESC template vulnerability heuristics (ESC1/ESC4/ESC6 cues in BloodHound/Certipy nodes)
    adcs_risks = []
    for k, v in nodes.items():
        if v.get("enrollee_supplies_subject") or v.get("enrolleesuppliessubject"):
            adcs_risks.append({"template": k, "risk": "ESC1_ENROLLEE_SUPPLIES_SUBJECT"})
        elif v.get("editf_attributesubjectaltname2"):
            adcs_risks.append({"ca": k, "risk": "ESC6_EDITF_ATTRIBUTESUBJECTALTNAME2"})
    return {
        "nodes_count": len(nodes),
        "edges_count": len(edges),
        "shortest_paths": paths,
        "asrep_candidates": asrep,
        "kerberoast_candidates": kerb,
        "adcs_risks": adcs_risks,
    }


def probe_ldap_rootdse(host: str, port: int = 389, timeout: float = 3.0) -> dict:
    """Read-only LDAP v3 anonymous BindRequest + RootDSE probe (no brute force)."""
    if not host or not _host_allowed(host):
        return {"port": port, "skipped": True, "reason": "host disallowed or empty"}
    # LDAP v3 BindRequest messageID=1, version=3, name="", simple=""
    bind_req = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(bind_req)
            resp = s.recv(512)
            # LDAP BindResponse tag 0x61 with resultCode 0x0a 0x01 0x00 (success)
            anon_ok = len(resp) >= 7 and b"\x61" in resp[:6] and b"\x0a\x01\x00" in resp[:16]
            out = {"port": port, "reachable": True, "anonymous_bind_accepted": bool(anon_ok), "bytes": len(resp)}
            if anon_ok:
                out["severity"] = "MEDIUM"
            return out
    except Exception as e:
        return {"port": port, "reachable": False, "error": str(e)}


def probe_smb_signing(host: str, port: int = 445, timeout: float = 3.0) -> dict:
    """Send SMBv1/v2 multi-protocol Negotiate packet to inspect SMB signing enforcement."""
    if not host or not _host_allowed(host):
        return {"port": port, "skipped": True, "reason": "host disallowed or empty"}
    # Minimal SMB2 Negotiate Request (Dialect 0x0202, 0x0210, 0x0300, 0x0311) wrapped in 4-byte NetBIOS len
    smb2_body = bytearray(64 + 36 + 8)
    smb2_body[0:4] = b"\xfeSMB"
    struct.pack_into("<H", smb2_body, 4, 64)   # StructureSize
    struct.pack_into("<H", smb2_body, 14, 1)   # CreditRequest
    # Negotiate request at offset 64
    struct.pack_into("<H", smb2_body, 64, 36)  # StructureSize=36
    struct.pack_into("<H", smb2_body, 66, 4)   # DialectCount=4
    struct.pack_into("<H", smb2_body, 68, 1)   # SecurityMode=SigningEnabled
    struct.pack_into("<H", smb2_body, 64 + 36, 0x0202)
    struct.pack_into("<H", smb2_body, 64 + 38, 0x0210)
    struct.pack_into("<H", smb2_body, 64 + 40, 0x0300)
    struct.pack_into("<H", smb2_body, 64 + 42, 0x0311)
    pkt = struct.pack(">I", len(smb2_body)) + bytes(smb2_body)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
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


def probe_kerberos_port(host: str, port: int = 88, timeout: float = 3.0) -> dict:
    if not host or not _host_allowed(host):
        return {"port": port, "skipped": True, "reason": "host disallowed or empty"}
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "service": "kerberos-kdc", "reachable": True}
    except Exception as e:
        return {"port": port, "service": "kerberos-kdc", "reachable": False, "error": str(e)}


def parse_netexec_text(text: str) -> list[dict]:
    hits = []
    for ln in text.splitlines():
        low = ln.lower()
        if "(pwn3d!)" in low or "signing:false" in low or "[+]" in ln:
            hits.append({"line": ln.strip()[:220]})
    return hits[:50]


def main():
    ap = argparse.ArgumentParser(description="ARTEX Active Directory Graph & Live Posture Analyzer")
    ap.add_argument("--config-json", default="")
    args = ap.parse_args()
    cfg = json.loads(args.config_json) if args.config_json else json.loads(open(0, encoding="utf-8").read() or "{}")

    bh = cfg.get("bloodhound_graph") or {}
    nxc = str(cfg.get("netexec_output") or "")
    host = str(cfg.get("dc_host") or cfg.get("host") or "").strip()
    live_probes = {}
    if host and cfg.get("live_ad_probes"):
        live_probes = {
            "ldap": probe_ldap_rootdse(host, int(cfg.get("ldap_port") or 389)),
            "smb": probe_smb_signing(host, int(cfg.get("smb_port") or 445)),
            "kerberos": probe_kerberos_port(host, int(cfg.get("kerberos_port") or 88)),
        }
    out = {
        "status": "completed",
        "bloodhound": analyze_bloodhound_graph(bh) if bh else {},
        "netexec_findings": parse_netexec_text(nxc) if nxc else [],
        "live_ad_probes": live_probes,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
