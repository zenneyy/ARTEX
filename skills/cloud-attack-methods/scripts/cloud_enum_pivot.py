#!/usr/bin/env python3
"""
cloud_enum_pivot.py - Read-Only Cloud IAM/STS/Storage Pivot & Trust-Graph Auditor
===================================================================================
Supports:
  - Offline IAM trust/policy simulation (PassRole/AssumeRole chains, Principal:* without ExternalId)
  - Read-only public object storage ACL auditing (S3/OSS/GCS/Azure Blob listing checks)
  - Attempt -> AccessDenied -> Pivot rotation across discovered buckets, metadata endpoints, or tokens
"""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import deque

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    check_ssrf_url as _guard_url,
    ScopedRedirectHandler as _ScopedRedirectHandler,
    enforce_program_profile as _enforce_program_profile,
)


def _guarded_urlopen(req: urllib.request.Request, timeout: float = 6.0):
    target_url = req.full_url if hasattr(req, "full_url") else str(req)
    _enforce_program_profile(target_url)
    _guard_url(target_url)
    opener = urllib.request.build_opener(_ScopedRedirectHandler())
    return opener.open(req, timeout=timeout)


PRIVESC_ACTIONS = {
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PassRole",
    "sts:AssumeRole",
    "iam:CreateAccessKey",
    "lambda:UpdateFunctionCode",
}


def analyze_iam_bundle(iam_doc: dict) -> dict:
    """Analyze IAM roles, policies, and trust relationships for escalation paths."""
    roles = iam_doc.get("roles") or iam_doc.get("Roles") or []
    policies = iam_doc.get("policies") or iam_doc.get("Policies") or []
    edges = []
    findings = []

    for r in roles:
        rname = str(r.get("RoleName") or r.get("arn") or r.get("name") or "")
        trust = r.get("AssumeRolePolicyDocument") or r.get("trust_policy") or {}
        if isinstance(trust, str):
            try:
                trust = json.loads(trust)
            except Exception:
                trust = {}
        for st in (trust.get("Statement") or []):
            if str(st.get("Effect", "")).lower() != "allow":
                continue
            princ = st.get("Principal")
            cond = st.get("Condition") or {}
            princ_str = json.dumps(princ)
            if '"*"' in princ_str or princ == "*":
                if not cond:
                    findings.append({
                        "severity": "CRITICAL",
                        "type": "wildcard_trust_policy_no_condition",
                        "resource": rname,
                        "detail": "Role trust policy permits any AWS/cloud principal without ExternalId/Condition",
                    })
                edges.append({"from": "*", "to": rname, "action": "sts:AssumeRole"})
            elif isinstance(princ, dict):
                aws_p = princ.get("AWS")
                svc_p = princ.get("Service")
                if aws_p:
                    targets = aws_p if isinstance(aws_p, list) else [aws_p]
                    for src in targets:
                        edges.append({"from": str(src), "to": rname, "action": "sts:AssumeRole"})
                if svc_p:
                    svcs = svc_p if isinstance(svc_p, list) else [svc_p]
                    for s in svcs:
                        edges.append({"from": f"service:{s}", "to": rname, "action": "iam:PassRole"})

    for pol in policies:
        pname = str(pol.get("PolicyName") or pol.get("name") or "inline_policy")
        doc = pol.get("Document") or pol.get("PolicyDocument") or pol
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except Exception:
                doc = {}
        for st in (doc.get("Statement") or []):
            if str(st.get("Effect", "")).lower() != "allow":
                continue
            acts = st.get("Action") or []
            if isinstance(acts, str):
                acts = [acts]
            res = st.get("Resource") or "*"
            cond = st.get("Condition") if isinstance(st.get("Condition"), dict) else {}
            matched = [a for a in acts if a in PRIVESC_ACTIONS or a in ("*", "iam:*")]
            if matched and (res == "*" or (isinstance(res, list) and "*" in res) or "role" in str(res).lower()):
                has_restrictive_cond = bool(cond) and (res != "*" and not (isinstance(res, list) and "*" in res))
                findings.append({
                    "severity": "MEDIUM" if has_restrictive_cond else "HIGH",
                    "type": "iam_privesc_permission_constrained" if has_restrictive_cond else "iam_privesc_permission_wildcard",
                    "resource": pname,
                    "actions": matched,
                    "conditioned": bool(cond),
                    "detail": f"Privilege escalation action(s) granted: {matched}" + (" (restricted by Condition/Resource)" if has_restrictive_cond else ""),
                })
                if "iam:PassRole" in matched:
                    edges.append({"from": pname, "to": "service:lambda.amazonaws.com", "action": "iam:PassRole"})
                    edges.append({"from": pname, "to": "service:ec2.amazonaws.com", "action": "iam:PassRole"})

    # BFS shortest chain over assume-role edges
    adj = {}
    for e in edges:
        adj.setdefault(e["from"], []).append(e["to"])
    chains = []
    q = deque([("*", ["*"])])
    seen = {"*"}
    while q:
        cur, path = q.popleft()
        for nxt in adj.get(cur, []):
            new_path = path + [nxt]
            chains.append(new_path)
            if nxt not in seen and len(new_path) < 8:
                seen.add(nxt)
                q.append((nxt, new_path))

    return {"findings": findings, "trust_edges": edges, "assume_chains": chains}


def probe_object_storage_url(url: str, timeout: float = 6.0) -> dict:
    """Safely check read-only public object storage listing ACLs (S3/OSS/GCS/Azure Blob)."""
    if not url or not url.startswith(("http://", "https://")):
        return {"url": url, "status": 0, "exposed": False, "error": "invalid_url"}
    base = url.rstrip("/")
    probes = [
        ("s3_list", f"{base}/?list-type=2&max-keys=5"),
        ("azure_blob_list", f"{base}/?restype=container&comp=list&maxresults=5"),
    ]
    _opsec_ua = os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    for kind, probe_url in probes:
        req = urllib.request.Request(probe_url, method="GET", headers={"User-Agent": _opsec_ua})
        try:
            with _guarded_urlopen(req, timeout=timeout) as resp:
                body = resp.read(16384).decode("utf-8", errors="replace")
                if "<ListBucketResult" in body or "<EnumerationResults" in body:
                    return {
                        "url": probe_url,
                        "status": resp.status,
                        "exposed": True,
                        "provider": "s3_or_oss_or_gcs" if "ListBucketResult" in body else "azure_blob",
                        "sample": body[:400],
                    }
        except urllib.error.HTTPError as e:
            if e.code == 403:
                continue  # AccessDenied -> pivot to next storage ACL flavor
        except Exception as e:
            return {"url": probe_url, "status": 0, "exposed": False, "error": str(e)}
    return {"url": base, "status": 403, "exposed": False, "detail": "private_or_non_listable"}


def _aws_v4_sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _aws_v4_signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _aws_v4_sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _aws_v4_sign(k_date, region)
    k_service = _aws_v4_sign(k_region, service)
    return _aws_v4_sign(k_service, "aws4_request")


def sign_aws_v4_request(
    method: str,
    url: str,
    access_key: str,
    secret_key: str,
    session_token: str = "",
    region: str = "us-east-1",
    service: str = "sts",
    body: bytes = b"",
    now: datetime.datetime | None = None,
) -> dict:
    """Compute AWS Signature Version 4 headers using pure stdlib hmac/hashlib."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    uri = parsed.path or "/"
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query_pairs.sort()
    canonical_qs = urllib.parse.urlencode(query_pairs, quote_via=urllib.parse.quote)

    now = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body or b"").hexdigest()

    headers_to_sign = {"host": host, "x-amz-date": amz_date}
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token
    sorted_hdrs = sorted(headers_to_sign.items())
    canonical_hdrs = "".join(f"{k}:{v}\n" for k, v in sorted_hdrs)
    signed_hdrs = ";".join(k for k, _ in sorted_hdrs)

    canonical_req = "\n".join([
        method.upper(),
        uri,
        canonical_qs,
        canonical_hdrs,
        signed_hdrs,
        payload_hash,
    ])
    cred_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    str_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        cred_scope,
        hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
    ])
    signing_key = _aws_v4_signing_key(secret_key, date_stamp, region, service)
    sig = hmac.new(signing_key, str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out_headers = {
        "Host": host,
        "X-Amz-Date": amz_date,
        "X-Amz-Content-SHA256": payload_hash,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={access_key}/{cred_scope}, SignedHeaders={signed_hdrs}, Signature={sig}",
        "User-Agent": os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }
    if session_token:
        out_headers["X-Amz-Security-Token"] = session_token
    return out_headers


def _aws_signed_get(url: str, creds: dict, service: str, timeout: float = 6.0) -> dict:
    region = str(creds.get("AWS_DEFAULT_REGION") or "us-east-1")
    ak = str(creds.get("AWS_ACCESS_KEY_ID") or "")
    sk = str(creds.get("AWS_SECRET_ACCESS_KEY") or "")
    st = str(creds.get("AWS_SESSION_TOKEN") or "")
    if not ak or not sk:
        return {"status": 0, "error": "missing_aws_keys"}
    hdrs = sign_aws_v4_request("GET", url, ak, sk, session_token=st, region=region, service=service)
    req = urllib.request.Request(url, method="GET", headers=hdrs)
    try:
        with _guarded_urlopen(req, timeout=timeout) as resp:
            return {"status": resp.status, "body": resp.read(32768).decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read(8192).decode("utf-8", errors="replace")}
    except Exception as e:
        return {"status": 0, "error": str(e)}


def _extract_xml_tag(xml_text: str, tag: str) -> str:
    m = re.search(rf"<{re.escape(tag)}>([^<]+)</{re.escape(tag)}>", xml_text or "")
    return m.group(1).strip() if m else ""


def run_live_aws_sigv4_enum(env_creds: dict | None, assume_roles: list | None = None, max_depth: int = 3) -> dict:
    """Execute pure-Python AWS SigV4 read-only STS/IAM/S3 enumeration and recursive multi-hop AssumeRole BFS."""
    if not env_creds or not env_creds.get("AWS_ACCESS_KEY_ID") or not env_creds.get("AWS_SECRET_ACCESS_KEY"):
        return {"skipped": True, "reason": "no_aws_credentials"}
    ak_init = str(env_creds.get("AWS_ACCESS_KEY_ID") or "")
    st_init = str(env_creds.get("AWS_SESSION_TOKEN") or "")
    warnings = []
    if ak_init.startswith("ASIA") and not st_init:
        warnings.append("ASIA_temporary_key_missing_session_token")

    region = str(env_creds.get("AWS_DEFAULT_REGION") or "us-east-1")
    regions = [region] + [r for r in ("us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1") if r != region]
    ident = _aws_signed_get(f"https://sts.{regions[0]}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15", env_creds, "sts")
    # Paginated IAM ListRoles (bounded to 20 pages / 1000 roles)
    discovered_roles = []
    roles_res = {"status": 0}
    marker = ""
    for _ in range(20):
        m_q = f"&Marker={urllib.parse.quote(marker)}" if marker else ""
        roles_res = _aws_signed_get(f"https://iam.amazonaws.com/?Action=ListRoles&Version=2010-05-08&MaxItems=50{m_q}", env_creds, "iam")
        if roles_res.get("status") != 200:
            break
        rb = roles_res.get("body", "")
        discovered_roles.extend(re.findall(r"<Arn>(arn:aws:iam::[^<]+)</Arn>", rb))
        if _extract_xml_tag(rb, "IsTruncated").lower() != "true":
            break
        marker = _extract_xml_tag(rb, "Marker")
        if not marker:
            break
    discovered_roles = list(dict.fromkeys(discovered_roles))[:200]
    role_policies = {}
    for r_arn in discovered_roles[:50]:
        r_name = r_arn.rsplit("/", 1)[-1]
        if not r_name:
            continue
        ap = _aws_signed_get(f"https://iam.amazonaws.com/?Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName={urllib.parse.quote(r_name)}", env_creds, "iam")
        ip = _aws_signed_get(f"https://iam.amazonaws.com/?Action=ListRolePolicies&Version=2010-05-08&RoleName={urllib.parse.quote(r_name)}", env_creds, "iam")
        attached = re.findall(r"<PolicyName>([^<]+)</PolicyName>", ap.get("body", "")) if ap.get("status") == 200 else []
        inline = re.findall(r"<member>([^<]+)</member>", ip.get("body", "")) if ip.get("status") == 200 else []
        if attached or inline:
            role_policies[r_name] = {"attached": attached[:20], "inline": inline[:20]}
    s3_res = _aws_signed_get("https://s3.amazonaws.com/", env_creds, "s3")
    region_ec2 = {}
    for rg in regions[:2]:
        r_creds = dict(env_creds, AWS_DEFAULT_REGION=rg)
        ec2_res = _aws_signed_get(f"https://ec2.{rg}.amazonaws.com/?Action=DescribeInstances&Version=2016-11-15&MaxResults=5", r_creds, "ec2")
        region_ec2[rg] = ec2_res.get("status")

    caller_arn = _extract_xml_tag(ident.get("body", ""), "Arn") if ident.get("status") == 200 else ""

    assume_pivots = []
    assumed_hop_creds = []
    visited_arns = {caller_arn} if caller_arn else set()
    bfs = deque()
    for r_arn in (assume_roles or []) + discovered_roles:
        if r_arn and r_arn not in visited_arns:
            bfs.append((r_arn, env_creds, 1, caller_arn or "root_creds"))

    while bfs and len(assume_pivots) < 64:
        r_arn, cur_creds, hop_depth, parent_arn = bfs.popleft()
        if not r_arn or r_arn in visited_arns or hop_depth > max(1, max_depth):
            continue
        visited_arns.add(r_arn)
        q = urllib.parse.urlencode({"Action": "AssumeRole", "RoleArn": r_arn, "RoleSessionName": f"artexHop{hop_depth}", "Version": "2011-06-15"})
        ares = _aws_signed_get(f"https://sts.{regions[0]}.amazonaws.com/?{q}", cur_creds, "sts")
        body_a = ares.get("body", "")
        if ares.get("status") == 200 and "<AccessKeyId>" in body_a:
            new_ak = _extract_xml_tag(body_a, "AccessKeyId")
            new_sk = _extract_xml_tag(body_a, "SecretAccessKey")
            new_st = _extract_xml_tag(body_a, "SessionToken")
            assumed_arn = _extract_xml_tag(body_a, "Arn") or r_arn
            hop_creds = {
                "AWS_ACCESS_KEY_ID": new_ak,
                "AWS_SECRET_ACCESS_KEY": new_sk,
                "AWS_SESSION_TOKEN": new_st,
                "AWS_DEFAULT_REGION": regions[0],
            }
            sub_roles_res = _aws_signed_get("https://iam.amazonaws.com/?Action=ListRoles&Version=2010-05-08&MaxItems=50", hop_creds, "iam")
            sub_s3_res = _aws_signed_get("https://s3.amazonaws.com/", hop_creds, "s3")
            sub_roles = []
            if sub_roles_res.get("status") == 200:
                sub_roles = re.findall(r"<Arn>(arn:aws:iam::[^<]+)</Arn>", sub_roles_res.get("body", ""))
                for sr in sub_roles:
                    if sr and sr not in visited_arns and sr not in discovered_roles:
                        discovered_roles.append(sr)
            assume_pivots.append({
                "role_arn": r_arn,
                "assumed_arn": assumed_arn,
                "via_parent": parent_arn,
                "hop_depth": hop_depth,
                "assumed": True,
                "has_session_token": bool(new_st),
                "is_temporary_asia": new_ak.startswith("ASIA"),
                "sub_iam_status": sub_roles_res.get("status"),
                "sub_s3_status": sub_s3_res.get("status"),
                "discovered_child_roles": sub_roles,
            })
            assumed_hop_creds.append({
                "role_arn": assumed_arn,
                "access_key_id": new_ak,
                "secret_access_key": new_sk,
                "session_token": new_st,
                "region": regions[0],
            })
            if hop_depth < max_depth and new_ak and new_sk:
                for sr in sub_roles:
                    if sr not in visited_arns:
                        bfs.append((sr, hop_creds, hop_depth + 1, assumed_arn))

    return {
        "caller_identity_status": ident.get("status"),
        "caller_arn": caller_arn,
        "iam_roles_status": roles_res.get("status"),
        "discovered_roles": discovered_roles,
        "role_policies": role_policies,
        "s3_list_status": s3_res.get("status"),
        "ec2_region_statuses": region_ec2,
        "assume_role_pivots": assume_pivots,
        "assumed_hop_creds": assumed_hop_creds,
        "warnings": warnings,
    }


def run_live_gcp_azure_enum(cfg: dict) -> dict:
    """Read-only GCP Cloud Resource Manager / GCS & Azure ARM Storage/KeyVault enumeration when OAuth bearer tokens are supplied."""
    out = {}
    gcp_tok = str(cfg.get("gcp_token") or "").strip()
    _ua = os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    if gcp_tok:
        gcp_url = "https://cloudresourcemanager.googleapis.com/v1/projects"
        req = urllib.request.Request(
            gcp_url,
            headers={"Authorization": f"Bearer {gcp_tok}", "User-Agent": _ua},
        )
        try:
            with _guarded_urlopen(req, timeout=6.0) as resp:
                raw_p = resp.read(8192).decode("utf-8", errors="replace")
                out["gcp"] = {"status": resp.status, "projects_sample": raw_p}
                try:
                    pdoc = json.loads(raw_p)
                    for proj in (pdoc.get("projects") or [])[:2]:
                        pid = proj.get("projectId")
                        if pid:
                            burl = f"https://storage.googleapis.com/storage/v1/b?project={urllib.parse.quote(str(pid))}"
                            breq = urllib.request.Request(burl, headers={"Authorization": f"Bearer {gcp_tok}", "User-Agent": _ua})
                            with _guarded_urlopen(breq, timeout=5.0) as br:
                                out["gcp"]["gcs_buckets_status"] = br.status
                                out["gcp"]["gcs_buckets_sample"] = br.read(4096).decode("utf-8", errors="replace")
                except Exception:
                    pass
        except Exception as e:
            out["gcp"] = {"status": 0, "error": str(e)}
    az_tok = str(cfg.get("azure_token") or "").strip()
    if az_tok:
        az_url = "https://management.azure.com/subscriptions?api-version=2020-01-01"
        req = urllib.request.Request(
            az_url,
            headers={"Authorization": f"Bearer {az_tok}", "User-Agent": _ua},
        )
        try:
            with _guarded_urlopen(req, timeout=6.0) as resp:
                raw_s = resp.read(8192).decode("utf-8", errors="replace")
                out["azure"] = {"status": resp.status, "subscriptions_sample": raw_s}
                try:
                    sdoc = json.loads(raw_s)
                    for sub in (sdoc.get("value") or [])[:2]:
                        sid = sub.get("subscriptionId")
                        if sid:
                            rg_url = f"https://management.azure.com/subscriptions/{urllib.parse.quote(str(sid))}/resources?api-version=2021-04-01"
                            rg_req = urllib.request.Request(rg_url, headers={"Authorization": f"Bearer {az_tok}", "User-Agent": _ua})
                            with _guarded_urlopen(rg_req, timeout=5.0) as rr:
                                out["azure"]["resources_status"] = rr.status
                                out["azure"]["resources_sample"] = rr.read(4096).decode("utf-8", errors="replace")
                except Exception:
                    pass
        except Exception as e:
            out["azure"] = {"status": 0, "error": str(e)}
    return out


def run_cli_aws_readonly(env_creds: dict | None = None) -> dict:
    """When authorized AWS temporary/IAM env creds are passed and `aws` CLI exists, run strictly read-only STS/IAM checks."""
    aws_bin = shutil.which("aws")
    if not aws_bin:
        return {"skipped": True, "reason": "aws CLI not present"}
    env = os.environ.copy()
    if env_creds:
        for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_DEFAULT_REGION"):
            if env_creds.get(k):
                env[k] = str(env_creds[k])
    res = {"caller_identity": None, "errors": []}
    for subcmd in (["sts", "get-caller-identity"], ["s3", "ls"]):
        try:
            out = subprocess.check_output([aws_bin] + subcmd + ["--output", "json"], env=env, stderr=subprocess.STDOUT, timeout=12)
            key = "caller_identity" if subcmd[0] == "sts" else "s3_buckets"
            try:
                res[key] = json.loads(out.decode("utf-8", errors="replace"))
            except Exception:
                res[key] = out.decode("utf-8", errors="replace")[:500]
        except Exception as e:
            res["errors"].append(f"{subcmd}: {str(e)[:200]}")
    return res


def _probe_imds_fallback(cfg: dict) -> dict:
    """Test IMDSv1 -> IMDSv2 token-gated metadata retrieval only when explicitly scoped by storage_urls / imds_urls."""
    urls = [u for u in (cfg.get("imds_urls") or []) if isinstance(u, str) and u.startswith(("http://", "https://"))]
    if not urls:
        return {"skipped": True, "reason": "no_imds_urls"}
    findings = []
    attempts = []
    _ua = os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    for base in urls[:4]:
        b = base.rstrip("/")
        # Attempt 1: IMDSv1 direct GET
        req1 = urllib.request.Request(f"{b}/latest/meta-data/iam/security-credentials/", method="GET", headers={"User-Agent": _ua})
        try:
            with _guarded_urlopen(req1, timeout=4.0) as r1:
                body1 = r1.read(4096).decode("utf-8", errors="replace")
                findings.append({"type": "imdsv1_exposed", "url": req1.full_url, "status": r1.status, "sample": body1[:200]})
                attempts.append({"strategy": "imdsv1_get", "url": b, "success": True})
                continue
        except urllib.error.HTTPError as e1:
            attempts.append({"strategy": "imdsv1_get", "url": b, "status": e1.code, "success": False})
            if e1.code in (401, 403):
                # Observe 401/403 -> Adapt to IMDSv2 PUT api/token
                tok_req = urllib.request.Request(
                    f"{b}/latest/api/token",
                    method="PUT",
                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600", "User-Agent": _ua},
                )
                try:
                    with _guarded_urlopen(tok_req, timeout=4.0) as tr:
                        tok = tr.read(2048).decode("utf-8", errors="replace").strip()
                        if tok:
                            meta_req = urllib.request.Request(
                                f"{b}/latest/meta-data/iam/security-credentials/",
                                method="GET",
                                headers={"X-aws-ec2-metadata-token": tok, "User-Agent": _ua},
                            )
                            with _guarded_urlopen(meta_req, timeout=4.0) as mr:
                                mbody = mr.read(4096).decode("utf-8", errors="replace")
                                findings.append({"type": "imdsv2_token_retrieved", "url": meta_req.full_url, "status": mr.status, "sample": mbody[:200]})
                                attempts.append({"strategy": "imdsv2_put_token", "url": b, "success": True})
                except Exception as e2:
                    attempts.append({"strategy": "imdsv2_put_token", "url": b, "error": str(e2)[:120], "success": False})
        except Exception as e:
            attempts.append({"strategy": "imdsv1_get", "url": b, "error": str(e)[:120], "success": False})
    return {"findings": findings, "attempt_outcomes": attempts}


def main():
    ap = argparse.ArgumentParser(description="ARTEX Cloud Enum & IAM Pivot Auditor")
    ap.add_argument("--config-json", default="")
    args = ap.parse_args()
    if args.config_json and os.path.isfile(args.config_json):
        cfg = json.loads(open(args.config_json, "r", encoding="utf-8").read())
    elif args.config_json:
        cfg = json.loads(args.config_json)
    else:
        cfg = json.loads(open(0, encoding="utf-8").read() or "{}")

    mode = str(cfg.get("exploitation_mode") or "non_destructive").strip().lower()
    if mode not in ("dry_run", "non_destructive", "maximum_destructive"):
        mode = "non_destructive"
    max_hop_depth = 5 if mode == "maximum_destructive" else 3

    aws_audit = (
        run_live_aws_sigv4_enum(cfg.get("aws_env"), cfg.get("assume_roles"), max_depth=max_hop_depth)
        if (cfg.get("run_aws_cli") or cfg.get("aws_env"))
        else {"skipped": True}
    )
    imds_audit = _probe_imds_fallback(cfg) if mode != "dry_run" else {"skipped": True, "reason": "dry_run"}
    attempt_outcomes = list(imds_audit.get("attempt_outcomes") or [])
    for apiv in (aws_audit.get("assume_role_pivots") or []):
        attempt_outcomes.append({
            "strategy": f"assume_role_hop_{apiv.get('hop_depth', 1)}",
            "target": apiv.get("role_arn", ""),
            "success": bool(apiv.get("assumed")),
        })

    report = {
        "status": "completed",
        "exploitation_mode": mode,
        "iam_analysis": analyze_iam_bundle(cfg.get("iam_bundle") or {}),
        "storage_checks": [probe_object_storage_url(u) for u in (cfg.get("storage_urls") or [])],
        "imds_audit": imds_audit,
        "aws_sigv4_audit": aws_audit,
        "gcp_azure_audit": run_live_gcp_azure_enum(cfg),
        "cli_audit": run_cli_aws_readonly(cfg.get("aws_env")) if (cfg.get("run_aws_cli") and mode != "dry_run") else {"skipped": True},
        "attempt_outcomes": attempt_outcomes,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
