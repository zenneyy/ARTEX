#!/usr/bin/env python3
"""
api_surface_ingest.py — API Attack Surface Ingestion & Producer-Consumer DAG Builder
===================================================================================
Parses OpenAPI 2.0/3.x JSON, GraphQL Introspection JSON, Postman collections, and
captured HTTP traffic records into a canonical `api_surface.json` graph containing:
  - Typed endpoint descriptors (method, path, params, body_schema, auth_required)
  - Producer -> Consumer data dependencies (e.g. POST /orders -> response.id -> /orders/{id})
  - High-risk parameter annotations (IDOR, SSRF, SQLi, SSTI, MassAssignment, File)
  - Canonicalized path normalization & seed value synthesis
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import yaml  # PyYAML
except Exception:
    yaml = None

HTTP_METHODS = ("get", "post", "put", "delete", "patch", "options", "head", "trace")
PATH_VAR_RE = re.compile(r"\{([A-Za-z0-9_.\-]+)\}")
NUM_SEGMENT_RE = re.compile(r"^\d+$")
UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HEX_SEGMENT_RE = re.compile(r"^[0-9a-fA-F]{16,}$")

HIGH_RISK_PATTERNS = {
    "ssrf": re.compile(r"(url|uri|webhook|callback|endpoint|dest|redirect|next|proxy|fetch|src)", re.I),
    "idor": re.compile(r"(^id$|_id$|Id$|uuid|account|user|tenant|org|order|doc|record|owner)", re.I),
    "sqli": re.compile(r"(query|search|filter|sort|order|column|table|where|sql|limit|offset)", re.I),
    "rce": re.compile(r"(cmd|exec|command|shell|script|eval|template|expr|code)", re.I),
    "path_traversal": re.compile(r"(file|path|dir|folder|template|include|import|export|avatar|name)", re.I),
    "mass_assignment": re.compile(r"(role|admin|is_admin|permission|verified|status|balance|tier|plan|credit|tenant)", re.I),
}

RESOURCE_PRODUCER_KEYS = ("id", "uuid", "item_id", "order_id", "user_id", "token", "key", "slug", "code")


def normalize_api_path(raw_path: str) -> str:
    """Normalize concrete URLs or paths into parameterized route templates."""
    p = raw_path.strip() or "/"
    if "://" in p:
        p = urllib.parse.urlparse(p).path or "/"
    p = p.split("?", 1)[0]
    if not p.startswith("/"):
        p = "/" + p
    segs = []
    prev = ""
    for seg in p.split("/"):
        if not seg:
            continue
        if NUM_SEGMENT_RE.match(seg) or UUID_SEGMENT_RE.match(seg) or HEX_SEGMENT_RE.match(seg):
            singular = prev.rstrip("s") if len(prev) > 2 else "item"
            segs.append(f"{{{singular}_id}}")
        else:
            segs.append(seg)
            prev = seg.lower()
    return "/" + "/".join(segs) if segs else "/"


def classify_param_risks(name: str) -> list[str]:
    tags = []
    for tag, rx in HIGH_RISK_PATTERNS.items():
        if rx.search(name or ""):
            tags.append(tag)
    return tags


def default_value_for_schema(name: str, schema: dict | None) -> object:
    sch = schema or {}
    if "example" in sch:
        return sch["example"]
    if "default" in sch:
        return sch["default"]
    enums = sch.get("enum")
    if isinstance(enums, list) and enums:
        return enums[0]
    t = str(sch.get("type") or "").lower()
    fmt = str(sch.get("format") or "").lower()
    lname = (name or "").lower()
    if t in ("integer", "number"):
        return 1
    if t == "boolean":
        return True
    if t == "array":
        item_sch = sch.get("items") if isinstance(sch.get("items"), dict) else {"type": "string"}
        return [default_value_for_schema(name, item_sch)]
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "email" or "email" in lname:
        return "artex@example.com"
    if "url" in lname or "uri" in lname or fmt == "uri":
        return "https://example.com/callback"
    if fmt in ("date-time", "datetime"):
        return "2026-01-01T00:00:00Z"
    if fmt == "date":
        return "2026-01-01"
    if lname == "name" or lname.endswith("_name"):
        return "artex_probe_item"
    return "artex_test"


def _resolve_ref(root: dict, ref: str, seen: set[str] | None = None) -> dict | None:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    seen = seen or set()
    if ref in seen:
        return None
    seen.add(ref)
    cur: object = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if isinstance(cur, dict):
        if "$ref" in cur:
            return _resolve_ref(root, cur["$ref"], seen)
        return cur
    return None


def _flatten_schema(root: dict, schema: dict | None, prefix: str = "", depth: int = 0) -> tuple[list[dict], dict]:
    """Flatten nested JSON schema properties into dot-path params + default skeleton object."""
    if not isinstance(schema, dict) or depth > 12:
        return [], {}
    if "$ref" in schema:
        resolved = _resolve_ref(root, schema["$ref"])
        return _flatten_schema(root, resolved, prefix, depth + 1)

    merged: dict = {}
    for comb in ("allOf", "oneOf", "anyOf"):
        if isinstance(schema.get(comb), list):
            for sub in schema[comb]:
                if isinstance(sub, dict):
                    _, sub_skel = _flatten_schema(root, sub, "", depth + 1)
                    if isinstance(sub_skel, dict):
                        merged.update(sub_skel)
                    sub_fields, _ = _flatten_schema(root, sub, prefix, depth + 1)
                    if sub_fields and comb == "allOf":
                        # merge below via properties recursion
                        pass

    params: list[dict] = []
    skeleton = dict(merged)

    if isinstance(schema.get("allOf"), list):
        for sub in schema["allOf"]:
            sf, ss = _flatten_schema(root, sub, prefix, depth + 1)
            params.extend(sf)
            if isinstance(ss, dict):
                skeleton.update(ss)

    props = schema.get("properties")
    req_list = schema.get("required") if isinstance(schema.get("required"), list) else []
    req_set = set(str(x) for x in req_list)

    if isinstance(props, dict):
        for prop_name, raw_prop in props.items():
            if not isinstance(raw_prop, dict):
                continue
            prop = _resolve_ref(root, raw_prop["$ref"]) if "$ref" in raw_prop else raw_prop
            if not isinstance(prop, dict):
                continue
            full_name = f"{prefix}.{prop_name}" if prefix else prop_name
            ptype = str(prop.get("type") or "").lower()
            if ptype == "object" or isinstance(prop.get("properties"), dict):
                nested_params, nested_skel = _flatten_schema(root, prop, full_name, depth + 1)
                params.extend(nested_params)
                skeleton[prop_name] = nested_skel
            else:
                dv = default_value_for_schema(prop_name, prop)
                skeleton[prop_name] = dv
                params.append({
                    "name": full_name,
                    "in": "json",
                    "type": ptype or "string",
                    "required": prop_name in req_set,
                    "enum": prop.get("enum") if isinstance(prop.get("enum"), list) else [],
                    "default": dv,
                    "risks": classify_param_risks(prop_name),
                })
    elif params == [] and schema.get("type"):
        # Scalar or array top-level body
        return [], {}

    return params, skeleton


def _extract_openapi(doc: dict, base_url: str = "") -> tuple[str, list[dict]]:
    if not base_url:
        servers = doc.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            base_url = str(servers[0].get("url") or "").strip()
        elif doc.get("host"):
            schemes = doc.get("schemes") or ["http"]
            bp = str(doc.get("basePath") or "")
            base_url = f"{schemes[0]}://{doc['host']}{bp}"

    has_root_sec = bool(doc.get("security"))
    endpoints: list[dict] = []
    paths = doc.get("paths") or {}
    if not isinstance(paths, dict):
        return base_url, endpoints

    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for m in HTTP_METHODS:
            op = path_item.get(m)
            if not isinstance(op, dict):
                continue
            method = m.upper()
            auth_req = bool(op.get("security")) if "security" in op else has_root_sec
            params: list[dict] = []
            body_template: dict = {}
            content_type = ""

            for p_raw in list(path_params) + list(op.get("parameters") or []):
                if not isinstance(p_raw, dict):
                    continue
                pm = _resolve_ref(doc, p_raw["$ref"]) if "$ref" in p_raw else p_raw
                if not isinstance(pm, dict):
                    continue
                p_in = str(pm.get("in") or "query").lower()
                p_name = str(pm.get("name") or "")
                p_sch = pm.get("schema") if isinstance(pm.get("schema"), dict) else pm
                if p_in == "body" and isinstance(pm.get("schema"), dict):
                    content_type = content_type or "application/json"
                    bp, bs = _flatten_schema(doc, pm["schema"])
                    params.extend(bp)
                    if isinstance(bs, dict):
                        body_template.update(bs)
                elif p_name:
                    dv = default_value_for_schema(p_name, p_sch)
                    params.append({
                        "name": p_name,
                        "in": p_in,
                        "type": str(p_sch.get("type") or "string"),
                        "required": bool(pm.get("required")) or p_in == "path",
                        "enum": p_sch.get("enum") if isinstance(p_sch.get("enum"), list) else [],
                        "default": dv,
                        "risks": classify_param_risks(p_name),
                    })

            rb = op.get("requestBody")
            if isinstance(rb, dict):
                if "$ref" in rb:
                    rb = _resolve_ref(doc, rb["$ref"]) or rb
                content = rb.get("content") if isinstance(rb, dict) else None
                if isinstance(content, dict):
                    for ct in (
                        "application/json",
                        "application/x-www-form-urlencoded",
                        "multipart/form-data",
                        "application/xml",
                        "text/xml",
                        "application/graphql",
                    ):
                        mt = content.get(ct)
                        if isinstance(mt, dict) and isinstance(mt.get("schema"), dict):
                            content_type = ct
                            bp, bs = _flatten_schema(doc, mt["schema"])
                            if ct in ("application/x-www-form-urlencoded", "multipart/form-data"):
                                for item in bp:
                                    item["in"] = "form"
                            elif ct in ("application/xml", "text/xml"):
                                for item in bp:
                                    item["in"] = "xml"
                            params.extend(bp)
                            if isinstance(bs, dict):
                                body_template.update(bs)
                            break

            # Extract response producer keys & expected response schema fields (for Oracle 19)
            produces_fields: list[str] = []
            response_schema_keys: list[str] = []
            response_schema_types: dict[str, str] = {}
            responses = op.get("responses")
            if isinstance(responses, dict):
                for code, resp_obj in responses.items():
                    if not str(code).startswith("2") or not isinstance(resp_obj, dict):
                        continue
                    r_sch = resp_obj.get("schema")
                    if not isinstance(r_sch, dict) and isinstance(resp_obj.get("content"), dict):
                        j_mt = resp_obj["content"].get("application/json")
                        if isinstance(j_mt, dict):
                            r_sch = j_mt.get("schema")
                    if isinstance(r_sch, dict):
                        rf, _ = _flatten_schema(doc, r_sch)
                        for f in rf:
                            leaf = f["name"].split(".")[-1]
                            if f["name"] not in response_schema_keys:
                                response_schema_keys.append(f["name"])
                            if leaf and leaf not in response_schema_types:
                                response_schema_types[leaf] = str(f.get("type") or "string")
                            if leaf.lower() in RESOURCE_PRODUCER_KEYS or leaf.lower().endswith("_id"):
                                produces_fields.append(f["name"])

            # Path template variables guaranteed present
            for pv in PATH_VAR_RE.findall(raw_path):
                if not any(x["name"] == pv and x["in"] == "path" for x in params):
                    params.append({
                        "name": pv,
                        "in": "path",
                        "type": "string",
                        "required": True,
                        "enum": [],
                        "default": "1",
                        "risks": classify_param_risks(pv) or ["idor"],
                    })

            endpoints.append({
                "id": f"{method}:{raw_path}",
                "method": method,
                "path": raw_path,
                "normalized_path": raw_path,
                "summary": str(op.get("summary") or op.get("operationId") or ""),
                "auth_required": auth_req,
                "content_type": content_type,
                "parameters": params,
                "body_template": body_template,
                "produces_fields": sorted(set(produces_fields)),
                "response_schema_keys": sorted(set(response_schema_keys)),
                "response_schema_types": response_schema_types,
                "consumes_vars": PATH_VAR_RE.findall(raw_path),
                "source": "openapi",
            })

    return base_url, endpoints


def _extract_postman(doc: dict, base_url: str = "") -> tuple[str, list[dict]]:
    """Parse Postman Collection v2.0/v2.1 items recursively with query/path/headers/body/auth."""
    endpoints: list[dict] = []

    def walk(items: list):
        nonlocal base_url
        for it in items or []:
            if not isinstance(it, dict):
                continue
            if isinstance(it.get("item"), list):
                walk(it["item"])
                continue
            req = it.get("request") if isinstance(it.get("request"), dict) else {}
            method = str(req.get("method") or "GET").upper()
            url_val = req.get("url")
            raw_url = ""
            url_query = []
            url_vars = []
            if isinstance(url_val, str):
                raw_url = url_val
            elif isinstance(url_val, dict):
                raw_url = str(url_val.get("raw") or "")
                url_query = url_val.get("query") if isinstance(url_val.get("query"), list) else []
                url_vars = url_val.get("variable") if isinstance(url_val.get("variable"), list) else []
                if not raw_url and isinstance(url_val.get("path"), list):
                    raw_url = "/" + "/".join(str(x) for x in url_val["path"])
            raw_clean = raw_url.replace("{{baseUrl}}", "").replace("{{base_url}}", "")
            parsed = urllib.parse.urlparse(raw_clean)
            if not base_url and parsed.scheme and parsed.netloc and "{{" not in parsed.netloc:
                base_url = f"{parsed.scheme}://{parsed.netloc}"
            path_part = parsed.path or "/"
            path_part = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path_part)
            if not path_part.startswith("/"):
                path_part = "/" + path_part

            params: list[dict] = []
            for pv in PATH_VAR_RE.findall(path_part):
                val = "1"
                for uv in url_vars:
                    if isinstance(uv, dict) and str(uv.get("key") or "") == pv and uv.get("value"):
                        val = str(uv["value"])
                params.append({"name": pv, "in": "path", "type": "string", "required": True, "enum": [], "default": val, "risks": classify_param_risks(pv) or ["idor"]})
            for qitem in url_query:
                if isinstance(qitem, dict) and qitem.get("key"):
                    qk = str(qitem["key"])
                    qv = str(qitem.get("value") or "artex_test")
                    params.append({"name": qk, "in": "query", "type": "string", "required": False, "enum": [], "default": qv, "risks": classify_param_risks(qk)})
            if parsed.query and not url_query:
                for qk, qvs in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
                    params.append({"name": qk, "in": "query", "type": "string", "required": False, "enum": [], "default": qvs[0] if qvs else "artex_test", "risks": classify_param_risks(qk)})
            for hitem in (req.get("header") or []):
                if isinstance(hitem, dict) and hitem.get("key") and str(hitem["key"]).lower() not in ("authorization", "cookie"):
                    hk = str(hitem["key"])
                    params.append({"name": hk, "in": "header", "type": "string", "required": False, "enum": [], "default": str(hitem.get("value") or "artex"), "risks": classify_param_risks(hk)})

            body_tpl: dict = {}
            ct = ""
            body_obj = req.get("body") if isinstance(req.get("body"), dict) else {}
            bmode = str(body_obj.get("mode") or "").lower()
            if bmode == "raw":
                raw_txt = str(body_obj.get("raw") or "")
                try:
                    loaded = json.loads(raw_txt)
                    if isinstance(loaded, dict):
                        body_tpl = loaded
                        ct = "application/json"
                        for bk, bv in loaded.items():
                            params.append({"name": bk, "in": "json", "type": "integer" if isinstance(bv, int) else "string", "required": False, "enum": [], "default": bv, "risks": classify_param_risks(bk)})
                except Exception:
                    if raw_txt.strip().startswith("<"):
                        ct = "application/xml"
            elif bmode in ("urlencoded", "formdata"):
                ct = "application/x-www-form-urlencoded" if bmode == "urlencoded" else "multipart/form-data"
                for fitem in (body_obj.get(bmode) or []):
                    if isinstance(fitem, dict) and fitem.get("key"):
                        fk = str(fitem["key"])
                        fv = str(fitem.get("value") or "artex_test")
                        body_tpl[fk] = fv
                        params.append({"name": fk, "in": "form", "type": "string", "required": False, "enum": [], "default": fv, "risks": classify_param_risks(fk)})

            has_auth = bool(req.get("auth")) or any(isinstance(h, dict) and str(h.get("key") or "").lower() in ("authorization", "cookie", "x-api-key") for h in (req.get("header") or []))
            endpoints.append({
                "id": f"{method}:{path_part}",
                "method": method,
                "path": path_part,
                "normalized_path": path_part,
                "summary": str(it.get("name") or ""),
                "auth_required": has_auth,
                "content_type": ct,
                "parameters": params,
                "body_template": body_tpl,
                "produces_fields": ["id"] if method == "POST" else [],
                "consumes_vars": PATH_VAR_RE.findall(path_part),
                "source": "postman",
            })

    walk(doc.get("item") or [])
    return base_url, endpoints


def _extract_wsdl(xml_text: str, base_url: str = "") -> tuple[str, list[dict]]:
    """Parse WSDL 1.1/2.0 SOAP operations and XSD element parameters."""
    endpoints: list[dict] = []
    root = None
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        # Retry after stripping unbound namespace prefixes so malformed/partial WSDLs still ingest cleanly
        sanitized = re.sub(r"<(/?)[A-Za-z_][A-Za-z0-9_.-]*:([A-Za-z_][A-Za-z0-9_.-]*)", r"<\1\2", xml_text)
        try:
            root = ET.fromstring(sanitized)
        except Exception:
            root = None

    ep_path = "/soap"
    xsd_elements: list[str] = []
    xsd_complex_children: dict[str, list[str]] = {}
    messages_parts: dict[str, list[str]] = {}
    port_op_input_msg: dict[str, str] = {}
    ops_ordered: list[str] = []
    soap_actions: dict[str, str] = {}

    def _local_name(qname: str) -> str:
        s = (qname or "").strip()
        return s.split(":", 1)[-1] if ":" in s else s

    if root is not None:
        cur_op = ""
        for el in root.iter():
            tag = el.tag.split("}")[-1].lower()
            if tag == "address" and el.attrib.get("location"):
                loc = el.attrib["location"].strip()
                p = urllib.parse.urlparse(loc)
                if p.scheme and p.netloc and not base_url:
                    base_url = f"{p.scheme}://{p.netloc}"
                if p.path:
                    ep_path = p.path
            elif tag == "element" and el.attrib.get("name"):
                nm = el.attrib["name"].strip()
                if nm and nm not in xsd_elements:
                    xsd_elements.append(nm)
                # Collect direct child <element name="..."> inside this element's complexType/sequence
                child_names: list[str] = []
                for sub in el.iter():
                    if sub is el:
                        continue
                    stag = sub.tag.split("}")[-1].lower()
                    if stag == "element" and sub.attrib.get("name"):
                        cnm = sub.attrib["name"].strip()
                        if cnm and cnm not in child_names:
                            child_names.append(cnm)
                if child_names:
                    xsd_complex_children[nm] = child_names
            elif tag == "complextype" and el.attrib.get("name"):
                ct_name = el.attrib["name"].strip()
                child_names = []
                for sub in el.iter():
                    if sub is el:
                        continue
                    stag = sub.tag.split("}")[-1].lower()
                    if stag == "element" and sub.attrib.get("name"):
                        cnm = sub.attrib["name"].strip()
                        if cnm and cnm not in child_names:
                            child_names.append(cnm)
                if child_names:
                    xsd_complex_children[ct_name] = child_names
            elif tag == "message" and el.attrib.get("name"):
                m_name = el.attrib["name"].strip()
                m_elems: list[str] = []
                for sub in el:
                    if sub.tag.split("}")[-1].lower() == "part":
                        elem_ref = _local_name(sub.attrib.get("element", ""))
                        if elem_ref:
                            m_elems.append(elem_ref)
                        elif sub.attrib.get("name"):
                            m_elems.append(sub.attrib["name"].strip())
                if m_elems:
                    messages_parts[m_name] = m_elems
            elif tag == "operation":
                if el.attrib.get("name"):
                    op_name = el.attrib["name"].strip()
                    cur_op = op_name
                    if op_name and op_name not in ops_ordered:
                        ops_ordered.append(op_name)
                    for sub in el:
                        if sub.tag.split("}")[-1].lower() == "input" and sub.attrib.get("message"):
                            port_op_input_msg.setdefault(op_name, _local_name(sub.attrib["message"]))
                if el.attrib.get("soapAction") and cur_op:
                    soap_actions[cur_op] = el.attrib["soapAction"].strip()
    else:
        for m in re.finditer(r'location=["\']([^"\']+)["\']', xml_text, re.I):
            p = urllib.parse.urlparse(m.group(1).strip())
            if p.scheme and p.netloc and not base_url:
                base_url = f"{p.scheme}://{p.netloc}"
            if p.path:
                ep_path = p.path
        for m in re.finditer(r'<(?:[\w-]+:)?operation\b[^>]*\bname=["\']([^"\']+)["\']', xml_text, re.I):
            op_name = m.group(1).strip()
            if op_name and op_name not in ops_ordered:
                ops_ordered.append(op_name)

    for op_name in ops_ordered:
        op_fields: list[str] = []
        if op_name in xsd_complex_children:
            op_fields = list(xsd_complex_children[op_name])
        elif f"{op_name}Request" in xsd_complex_children:
            op_fields = list(xsd_complex_children[f"{op_name}Request"])
        elif op_name in port_op_input_msg:
            msg_key = port_op_input_msg[op_name]
            for part_ref in messages_parts.get(msg_key, []):
                if part_ref in xsd_complex_children:
                    op_fields.extend(xsd_complex_children[part_ref])
                else:
                    op_fields.append(part_ref)
        if not op_fields:
            op_fields = [fn for fn in xsd_elements if fn != op_name][:6]
        op_fields = list(dict.fromkeys(op_fields))[:12]
        params = [{"name": fn, "in": "xml", "type": "string", "required": False, "enum": [], "default": "artex_soap", "risks": classify_param_risks(fn)} for fn in op_fields]
        inner_args = "".join(f"<{fn}>artex_soap</{fn}>" for fn in op_fields[:6])
        soap_body = f'<?xml version="1.0" encoding="utf-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><{op_name}>{inner_args}</{op_name}></soapenv:Body></soapenv:Envelope>'
        sa = soap_actions.get(op_name) or op_name
        endpoints.append({
            "id": f"POST:{ep_path}#{op_name}",
            "method": "POST",
            "path": ep_path,
            "normalized_path": ep_path,
            "summary": f"SOAP {op_name}",
            "auth_required": False,
            "protocol": "soap",
            "content_type": "text/xml",
            "soap_action": sa,
            "parameters": params,
            "body_template": {fn: "artex_soap" for fn in op_fields[:6]} or {op_name: "artex_soap"},
            "raw_body_template": soap_body,
            "produces_fields": [],
            "consumes_vars": [],
            "source": "wsdl",
        })
    return base_url, endpoints


def _proto_wire_type(ftype: str) -> str:
    fl = (ftype or "").lower()
    if fl in ("int32", "int64", "uint32", "uint64", "sint32", "sint64", "bool", "enum"):
        return "varint"
    if fl in ("fixed64", "sfixed64", "double"):
        return "fixed64"
    if fl in ("fixed32", "sfixed32", "float"):
        return "fixed32"
    return "bytes"


def _iter_proto_blocks(text: str, keyword: str) -> list[tuple[str, str]]:
    """Extract top-level and nested `<keyword> <Name> { ... }` blocks respecting nested braces."""
    blocks: list[tuple[str, str]] = []
    rx = re.compile(rf"\b{keyword}\s+([A-Za-z0-9_]+)\s*\{{")
    n = len(text)
    for m in rx.finditer(text):
        name = m.group(1)
        pos = m.end()
        depth = 1
        in_str = None
        while pos < n and depth > 0:
            ch = text[pos]
            if in_str:
                if ch == "\\" and pos + 1 < n:
                    pos += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ('"', "'"):
                    in_str = ch
                elif ch == "/" and pos + 1 < n and text[pos + 1] == "/":
                    nl = text.find("\n", pos)
                    pos = nl if nl != -1 else n
                    continue
                elif ch == "/" and pos + 1 < n and text[pos + 1] == "*":
                    end_c = text.find("*/", pos + 2)
                    pos = (end_c + 2) if end_c != -1 else n
                    continue
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        blocks.append((name, text[m.end():pos]))
                        break
            pos += 1
    return blocks


def _strip_nested_braces(body: str) -> str:
    """Return text at brace depth 0 (strips nested message/oneof/enum/option sub-blocks cleanly)."""
    out = []
    depth = 0
    in_str = None
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if in_str:
            if depth == 0:
                out.append(ch)
            if ch == "\\" and i + 1 < n:
                if depth == 0:
                    out.append(body[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
                if depth == 0:
                    out.append(ch)
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif depth == 0:
                out.append(ch)
        i += 1
    return "".join(out)


def _extract_proto(proto_text: str) -> list[dict]:
    """Parse .proto gRPC service/rpc/message definitions (including nested blocks & oneofs)."""
    pkg_m = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", proto_text, re.M)
    pkg = pkg_m.group(1) if pkg_m else ""
    msgs: dict[str, list[dict]] = {}
    for mname, mbody in _iter_proto_blocks(proto_text, "message"):
        fields = []
        # Extract fields at message level plus inside oneof blocks (excluding nested message/enum blocks)
        cleaned = mbody
        for _, sub_m in _iter_proto_blocks(mbody, "message"):
            cleaned = cleaned.replace(sub_m, "")
        for _, sub_e in _iter_proto_blocks(mbody, "enum"):
            cleaned = cleaned.replace(sub_e, "")
        for fm in re.finditer(r"(?:repeated|optional|required)?\s*(map<[^;>]+>|[A-Za-z0-9_.]+)\s+([A-Za-z0-9_]+)\s*=\s*(\d+)", cleaned):
            ft, fn, fnum = fm.group(1), fm.group(2), int(fm.group(3))
            wt = _proto_wire_type(ft)
            dv: object = 1 if wt in ("varint", "fixed32", "fixed64") and ft != "bool" else (True if ft == "bool" else "artex_grpc")
            fields.append({
                "name": fn, "in": "json", "type": ft, "field_num": fnum, "wire_type": wt,
                "required": False, "enum": [], "default": dv, "risks": classify_param_risks(fn),
            })
        msgs[mname] = fields

    endpoints: list[dict] = []
    for svc, svc_body in _iter_proto_blocks(proto_text, "service"):
        fq_svc = f"{pkg}.{svc}" if pkg else svc
        svc_top = _strip_nested_braces(svc_body)
        for rm in re.finditer(r"rpc\s+([A-Za-z0-9_]+)\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)", svc_top):
            mname, req_t, _ = rm.group(1), rm.group(2).split(".")[-1], rm.group(3)
            flds = msgs.get(req_t, [])
            body_tpl = {f["name"]: f["default"] for f in flds}
            gpath = f"/{fq_svc}/{mname}"
            endpoints.append({
                "id": f"POST:{gpath}",
                "method": "POST",
                "path": gpath,
                "normalized_path": gpath,
                "summary": f"gRPC {fq_svc}.{mname}",
                "auth_required": True,
                "protocol": "grpc",
                "content_type": "application/grpc-web",
                "proto_fields": [{"name": f["name"], "field_num": f["field_num"], "wire_type": f["wire_type"], "type": f["type"]} for f in flds],
                "parameters": flds,
                "body_template": body_tpl,
                "produces_fields": ["id"],
                "consumes_vars": [],
                "source": "grpc_proto",
            })
    return endpoints


def _pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val, shift = 0, 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("truncated protobuf varint")


def _pb_parse_fields(buf: bytes, pos: int = 0, end_group_fnum: int | None = None) -> tuple[list[tuple[int, int, object]], int] | list[tuple[int, int, object]]:
    out = []
    top_level = end_group_fnum is None
    n = len(buf)
    while pos < n:
        tag, pos = _pb_read_varint(buf, pos)
        fnum, wtype = tag >> 3, tag & 0x7
        if wtype == 0:
            val, pos = _pb_read_varint(buf, pos)
            out.append((fnum, wtype, val))
        elif wtype == 1:
            if pos + 8 > n:
                break
            out.append((fnum, wtype, buf[pos:pos + 8]))
            pos += 8
        elif wtype == 2:
            ln, pos = _pb_read_varint(buf, pos)
            if ln < 0 or pos + ln > n:
                break
            out.append((fnum, wtype, buf[pos:pos + ln]))
            pos += ln
        elif wtype == 3:
            # Proto2 start-group: recursively consume until matching end-group (wire type 4)
            group_fields, pos = _pb_parse_fields(buf, pos, end_group_fnum=fnum)
            out.append((fnum, wtype, group_fields))
        elif wtype == 4:
            if end_group_fnum is not None and fnum == end_group_fnum:
                return out, pos
            if end_group_fnum is not None:
                return out, pos
        elif wtype == 5:
            if pos + 4 > n:
                break
            out.append((fnum, wtype, buf[pos:pos + 4]))
            pos += 4
        else:
            break
    return out if top_level else (out, pos)


_PB_FIELD_TYPES = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32", 6: "fixed64",
    7: "fixed32", 8: "bool", 9: "string", 11: "message", 12: "bytes", 13: "uint32",
    14: "enum", 15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64",
}


def _extract_descriptor_set_pb(raw_bytes: bytes) -> list[dict]:
    """Pure-Python FileDescriptorSet (.pb/.desc/.binpb) decoder yielding gRPC endpoints & wire field schemas."""
    messages: dict[str, list[dict]] = {}
    endpoints: list[dict] = []

    def _parse_desc_proto(msg_bytes: bytes, prefix: str):
        name = ""
        fields = []
        nested = []
        for fnum, wt, val in _pb_parse_fields(msg_bytes):
            if fnum == 1 and wt == 2:
                name = val.decode("utf-8", errors="replace")
            elif fnum == 2 and wt == 2:
                fn_name, fn_num, fn_type = "", 0, "string"
                for ff, fwt, fval in _pb_parse_fields(val):
                    if ff == 1 and fwt == 2:
                        fn_name = fval.decode("utf-8", errors="replace")
                    elif ff == 3 and fwt == 0:
                        fn_num = int(fval)
                    elif ff == 5 and fwt == 0:
                        fn_type = _PB_FIELD_TYPES.get(int(fval), "string")
                if fn_name and fn_num > 0:
                    fields.append({"name": fn_name, "field_num": fn_num, "wire_type": _proto_wire_type(fn_type), "type": fn_type})
            elif fnum == 3 and wt == 2:
                nested.append(val)
        if name:
            fq = f"{prefix}.{name}" if prefix else name
            messages[fq] = fields
            messages[name] = fields
            for nb in nested:
                _parse_desc_proto(nb, fq)

    for fd_fnum, fd_wt, fd_val in _pb_parse_fields(raw_bytes):
        if fd_fnum != 1 or fd_wt != 2:
            continue
        pkg = ""
        svc_blobs = []
        for fnum, wt, val in _pb_parse_fields(fd_val):
            if fnum == 2 and wt == 2:
                pkg = val.decode("utf-8", errors="replace")
            elif fnum == 4 and wt == 2:
                _parse_desc_proto(val, pkg)
            elif fnum == 6 and wt == 2:
                svc_blobs.append(val)
        for sb in svc_blobs:
            svc_name = ""
            methods = []
            for fnum, wt, val in _pb_parse_fields(sb):
                if fnum == 1 and wt == 2:
                    svc_name = val.decode("utf-8", errors="replace")
                elif fnum == 2 and wt == 2:
                    mname, inp_type = "", ""
                    for mf, mwt, mval in _pb_parse_fields(val):
                        if mf == 1 and mwt == 2:
                            mname = mval.decode("utf-8", errors="replace")
                        elif mf == 2 and mwt == 2:
                            inp_type = mval.decode("utf-8", errors="replace").lstrip(".")
                    if mname:
                        methods.append((mname, inp_type))
            if svc_name:
                fq_svc = f"{pkg}.{svc_name}" if pkg else svc_name
                for mname, inp_type in methods:
                    flds = messages.get(inp_type) or messages.get(inp_type.rsplit(".", 1)[-1]) or [{"name": "payload", "field_num": 1, "wire_type": "bytes", "type": "string"}]
                    params = [{"name": f["name"], "in": "body", "type": f["type"], "required": False, "enum": [], "default": "artex_grpc", "risks": classify_param_risks(f["name"])} for f in flds]
                    body_tpl = {f["name"]: (1 if f["wire_type"] == "varint" else "artex_grpc") for f in flds}
                    endpoints.append({
                        "id": f"POST:/{fq_svc}/{mname}",
                        "method": "POST",
                        "path": f"/{fq_svc}/{mname}",
                        "raw_path": f"/{fq_svc}/{mname}",
                        "normalized_path": f"/{fq_svc}/{mname}",
                        "summary": f"gRPC PB {fq_svc}.{mname}",
                        "auth_required": True,
                        "protocol": "grpc",
                        "content_type": "application/grpc",
                        "proto_fields": flds,
                        "parameters": params,
                        "body_template": body_tpl,
                        "produces_fields": ["id"],
                        "consumes_vars": [],
                        "source": "grpc_descriptor_set",
                    })
    return endpoints


def parse_contract_input(raw_text: str):
    """Parse JSON (OpenAPI/Postman/GraphQL/gRPC-reflection), OpenAPI YAML, WSDL XML, or .proto."""
    txt = (raw_text or "").strip()
    if not txt:
        return None
    if txt.startswith("{") or txt.startswith("["):
        try:
            return json.loads(txt)
        except Exception:
            pass
    if txt.startswith("<"):
        low = txt.lower()
        is_html = bool(re.match(r"^\s*(?:<!doctype\s+html|<html\b)", low))
        has_wsdl_marker = (
            "schemas.xmlsoap.org/wsdl" in low
            or "www.w3.org/ns/wsdl" in low
            or bool(re.search(r"<(?:wsdl:)?(?:definitions|description)\b", low))
        )
        if not is_html and has_wsdl_marker:
            return {"__raw_format": "wsdl", "text": txt}
    if re.search(r"^\s*(?:syntax\s*=|service\s+[A-Za-z0-9_]+\s*\{)", txt, re.M):
        return {"__raw_format": "proto", "text": txt}
    if yaml is not None:
        try:
            loaded = yaml.safe_load(txt)
            if isinstance(loaded, dict):
                return loaded
        except Exception:
            pass
    return None


def _format_gql_type(type_ref: dict | None) -> tuple[str, str]:
    """Reconstruct full GraphQL Type string (e.g. [Int!]!) and unwrap base scalar/input type name."""
    if not isinstance(type_ref, dict):
        return "String", "String"
    kind = str(type_ref.get("kind") or "")
    name = str(type_ref.get("name") or "")
    of_t = type_ref.get("ofType")
    if kind == "NON_NULL":
        inner, base = _format_gql_type(of_t)
        return f"{inner}!", base
    if kind == "LIST":
        inner, base = _format_gql_type(of_t)
        return f"[{inner}]", base
    return (name or "String"), (name or "String")


def _extract_gql_selection(type_ref: dict | None, types_map: dict, depth: int = 0) -> str:
    """Recursively build scalar selection sets { id name ... } for object return types."""
    if depth >= 2:
        return "{ __typename }"
    _, base = _format_gql_type(type_ref)
    tobj = types_map.get(base)
    if not isinstance(tobj, dict):
        return ""
    if tobj.get("kind") not in ("OBJECT", "INTERFACE"):
        return ""
    picks = []
    for fld in (tobj.get("fields") or [])[:8]:
        if not isinstance(fld, dict) or not fld.get("name"):
            continue
        _, fbase = _format_gql_type(fld.get("type"))
        ft_obj = types_map.get(fbase)
        if not ft_obj or ft_obj.get("kind") in ("SCALAR", "ENUM"):
            picks.append(fld["name"])
    if not picks:
        picks = ["__typename"]
    return "{ " + " ".join(picks) + " }"


def _extract_graphql(doc: dict, endpoint_path: str = "/graphql") -> list[dict]:
    schema = doc.get("__schema") or (doc.get("data") or {}).get("__schema")
    if not isinstance(schema, dict):
        return []
    types = {t.get("name"): t for t in (schema.get("types") or []) if isinstance(t, dict) and t.get("name")}
    root_names = []
    for k in ("queryType", "mutationType", "subscriptionType"):
        rt = schema.get(k)
        if isinstance(rt, dict) and rt.get("name"):
            root_names.append((k, rt["name"]))
    endpoints = []
    for kind, tname in root_names:
        tobj = types.get(tname) or {}
        op_kind = "mutation" if kind == "mutationType" else ("subscription" if kind == "subscriptionType" else "query")
        for field in tobj.get("fields") or []:
            if not isinstance(field, dict) or not field.get("name"):
                continue
            fname = field["name"]
            args = []
            body_vars = {}
            arg_sig = []
            call_args = []
            for a in field.get("args") or []:
                if not isinstance(a, dict) or not a.get("name"):
                    continue
                aname = a["name"]
                gql_type_str, base_type = _format_gql_type(a.get("type"))
                if base_type in ("Int", "ID"):
                    dv: object = 1
                elif base_type == "Float":
                    dv = 1.5
                elif base_type == "Boolean":
                    dv = True
                else:
                    dv = "1" if "id" in aname.lower() else "artex_gql"
                args.append({
                    "name": aname,
                    "in": "json",
                    "type": base_type,
                    "required": gql_type_str.endswith("!"),
                    "enum": [],
                    "default": dv,
                    "risks": classify_param_risks(aname),
                })
                body_vars[aname] = dv
                arg_sig.append(f"${aname}: {gql_type_str}")
                call_args.append(f"{aname}: ${aname}")
            header = f"{op_kind}({', '.join(arg_sig)})" if arg_sig else op_kind
            sel_set = _extract_gql_selection(field.get("type"), types)
            invoke = f"{fname}({', '.join(call_args)}) {sel_set}".strip() if call_args else f"{fname} {sel_set}".strip()
            gql_query = f"{header} {{ {invoke} }}"
            endpoints.append({
                "id": f"POST:{endpoint_path}#{fname}",
                "method": "POST",
                "path": endpoint_path,
                "normalized_path": endpoint_path,
                "summary": f"GraphQL {op_kind} {fname}",
                "auth_required": True,
                "protocol": "graphql",
                "content_type": "application/json",
                "parameters": args,
                "body_template": {"query": gql_query, "variables": body_vars},
                "produces_fields": ["id"] if op_kind == "mutation" else [],
                "consumes_vars": [a["name"] for a in args if "id" in a["name"].lower()],
                "source": "graphql",
            })
    return endpoints


def _flatten_json_body_params(obj, prefix: str = "", depth: int = 0) -> list[dict]:
    if depth > 6:
        return []
    out: list[dict] = []
    if isinstance(obj, dict):
        for bk, bv in obj.items():
            full_k = f"{prefix}.{bk}" if prefix else str(bk)
            if isinstance(bv, dict):
                out.extend(_flatten_json_body_params(bv, full_k, depth + 1))
            elif isinstance(bv, list) and bv and isinstance(bv[0], dict):
                out.extend(_flatten_json_body_params(bv[0], full_k, depth + 1))
            else:
                ptype = "boolean" if isinstance(bv, bool) else ("integer" if isinstance(bv, int) else ("number" if isinstance(bv, float) else "string"))
                out.append({
                    "name": full_k,
                    "in": "json",
                    "type": ptype,
                    "required": False,
                    "enum": [],
                    "default": bv,
                    "risks": classify_param_risks(str(bk)),
                })
    elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
        out.extend(_flatten_json_body_params(obj[0], prefix, depth + 1))
    return out


def _extract_response_producer_keys(rec: dict) -> list[str]:
    prod_keys: list[str] = []
    for k in (rec.get("produces_fields") or []):
        ks = str(k).strip()
        if ks and ks not in prod_keys:
            prod_keys.append(ks)
    raw_resp = rec.get("response_body") or rec.get("response") or ""
    resp_obj = raw_resp
    if isinstance(raw_resp, str) and raw_resp.strip().startswith(("{", "[")):
        try:
            resp_obj = json.loads(raw_resp)
        except Exception:
            resp_obj = None
    if isinstance(resp_obj, list) and resp_obj and isinstance(resp_obj[0], dict):
        resp_obj = resp_obj[0]
    if isinstance(resp_obj, dict):
        for rk in resp_obj.keys():
            rks = str(rk).strip()
            rkl = rks.lower()
            if (rkl in RESOURCE_PRODUCER_KEYS or rkl.endswith("_id")) and rks not in prod_keys:
                prod_keys.append(rks)
    return prod_keys


def _extract_traffic_records(records: list[dict], default_base_url: str = "") -> tuple[str, list[dict]]:
    base_url = default_base_url
    seen: dict[tuple[str, str], dict] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        method = str(rec.get("method") or "GET").upper()
        raw_url = str(rec.get("url") or rec.get("path") or "/")
        parsed = urllib.parse.urlparse(raw_url)
        if not base_url and parsed.scheme and parsed.netloc:
            base_url = f"{parsed.scheme}://{parsed.netloc}"
        norm = normalize_api_path(raw_url)
        key = (method, norm)
        params: list[dict] = []
        for pv in PATH_VAR_RE.findall(norm):
            params.append({
                "name": pv,
                "in": "path",
                "type": "string",
                "required": True,
                "enum": [],
                "default": "1",
                "risks": classify_param_risks(pv) or ["idor"],
            })
        if parsed.query:
            for k, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
                params.append({
                    "name": k,
                    "in": "query",
                    "type": "string",
                    "required": False,
                    "enum": [],
                    "default": vals[0] if vals else "artex_test",
                    "risks": classify_param_risks(k),
                })
        body_tpl: object = {}
        ct = str(rec.get("content_type") or "")
        raw_body = rec.get("body") if rec.get("body") is not None else (rec.get("request_body") or "")
        if isinstance(raw_body, (dict, list)):
            body_tpl = raw_body
            ct = ct or "application/json"
        elif isinstance(raw_body, str) and raw_body.strip().startswith(("{", "[")):
            try:
                loaded = json.loads(raw_body)
                if isinstance(loaded, (dict, list)):
                    body_tpl = loaded
                    ct = ct or "application/json"
            except Exception:
                pass
        params.extend(_flatten_json_body_params(body_tpl))

        prod_fields = _extract_response_producer_keys(rec)
        if method in ("POST", "PUT", "PATCH") and not prod_fields:
            prod_fields = ["id"]

        status = int(rec.get("status_code") or rec.get("status") or 0)
        headers_raw = json.dumps(rec.get("headers") or "").lower()
        auth_req = status in (401, 403) or "authorization" in headers_raw or "cookie" in headers_raw

        if key not in seen:
            seen[key] = {
                "id": f"{method}:{norm}",
                "method": method,
                "path": norm,
                "normalized_path": norm,
                "summary": "",
                "auth_required": auth_req,
                "content_type": ct or ("application/json" if body_tpl else ""),
                "parameters": params,
                "body_template": body_tpl,
                "produces_fields": prod_fields,
                "consumes_vars": PATH_VAR_RE.findall(norm),
                "source": "traffic",
            }
        else:
            existing = seen[key]
            existing["auth_required"] = existing["auth_required"] or auth_req
            for pf in prod_fields:
                if pf not in existing["produces_fields"]:
                    existing["produces_fields"].append(pf)
            have_names = {(p["in"], p["name"]) for p in existing["parameters"]}
            for p in params:
                if (p["in"], p["name"]) not in have_names:
                    existing["parameters"].append(p)
                    have_names.add((p["in"], p["name"]))
            if isinstance(existing.get("body_template"), dict) and isinstance(body_tpl, dict):
                for bk, bv in body_tpl.items():
                    existing["body_template"].setdefault(bk, bv)

    return base_url, list(seen.values())


def _resource_prefix(path: str) -> str:
    segs = [s.lower() for s in path.split("/") if s and not s.startswith("{")]
    # Ignore api/v1/v2 prefixes for grouping
    filtered = [s for s in segs if s not in ("api", "v1", "v2", "v3")]
    return filtered[0] if filtered else (segs[0] if segs else "root")


def _resource_tokens(path: str) -> set[str]:
    tokens: set[str] = set()
    for seg in path.split("/"):
        s = seg.strip().lower()
        if not s or s in ("api", "v1", "v2", "v3", "rest", "graphql"):
            continue
        if s.startswith("{") and s.endswith("}"):
            inner = s[1:-1].strip().lower()
            if inner:
                tokens.add(inner)
                tokens.add(inner.removesuffix("_id"))
        else:
            tokens.add(s)
            if s.endswith("s") and len(s) > 2:
                tokens.add(s[:-1])
    return {t for t in tokens if t}


def _match_consumer_targets(prod: dict, cons: dict) -> list[dict]:
    """Match any produced variable from POST/PUT/PATCH/GET into downstream path/query/json/form/header."""
    prod_fields = [str(f).strip() for f in (prod.get("produces_fields") or []) if str(f).strip()]
    if not prod_fields:
        if prod.get("method") in ("POST", "PUT", "PATCH"):
            prod_fields = ["id"]
        else:
            return []
    prod_tokens = _resource_tokens(prod.get("path", ""))
    cons_prefix = _resource_prefix(cons.get("path", ""))
    prod_prefix = _resource_prefix(prod.get("path", ""))
    same_resource = cons_prefix == prod_prefix or bool(prod_tokens & _resource_tokens(cons.get("path", "")))

    matches: list[dict] = []
    seen_targets: set[tuple[str, str]] = set()
    for p in cons.get("parameters") or []:
        pname = str(p.get("name") or "").strip()
        pin = str(p.get("in") or "query").lower()
        pl = pname.lower()
        if not pl:
            continue
        for pf in prod_fields:
            pfl = pf.lower()
            exact = pl == pfl
            prefixed_id = pfl == "id" and any(pl == f"{tok}_id" or pl == f"{tok}id" for tok in prod_tokens)
            shared_generic = pfl == "id" and pl == "id" and same_resource
            token_match = pfl in ("token", "access_token", "jwt", "session_id", "etag") and pfl in pl
            if exact or prefixed_id or shared_generic or token_match:
                if (pin, pname) not in seen_targets:
                    seen_targets.add((pin, pname))
                    matches.append({
                        "extract_field": pf,
                        "inject_var": pname,
                        "inject_in": pin,
                        "confidence": "high" if (exact or prefixed_id or token_match) else "medium",
                    })
                break
    return matches


def build_dependency_dag(endpoints: list[dict]) -> list[dict]:
    """Build multi-hop Producer -> Consumer dependency edges across POST/PUT/PATCH/GET & all locations."""
    edges: list[dict] = []
    seen_edges: set[tuple[str, str, str, str]] = set()
    producers = [
        ep for ep in endpoints
        if ep.get("method") in ("POST", "PUT", "PATCH") or (ep.get("method") == "GET" and ep.get("produces_fields"))
    ]
    for prod in producers:
        prod_prefix = _resource_prefix(prod["path"])
        for cons in endpoints:
            if cons["id"] == prod["id"]:
                continue
            targets = _match_consumer_targets(prod, cons)
            if not targets and _resource_prefix(cons["path"]) == prod_prefix and cons["method"] in ("GET", "PUT", "PATCH", "DELETE"):
                vars_needed = cons.get("consumes_vars") or []
                if vars_needed:
                    targets = [{
                        "extract_field": (prod.get("produces_fields") or ["id"])[0],
                        "inject_var": vars_needed[0],
                        "inject_in": "path",
                        "confidence": "medium",
                    }]
            for tgt in targets:
                ekey = (prod["id"], cons["id"], tgt["extract_field"], tgt["inject_var"])
                if ekey in seen_edges:
                    continue
                seen_edges.add(ekey)
                edges.append({
                    "producer_id": prod["id"],
                    "consumer_id": cons["id"],
                    "resource": prod_prefix,
                    "extract_field": tgt["extract_field"],
                    "inject_var": tgt["inject_var"],
                    "inject_in": tgt["inject_in"],
                    "confidence": tgt["confidence"],
                })
    return edges


def build_surface(
    base_url: str = "",
    contract_doc: dict | None = None,
    traffic_records: list[dict] | None = None,
    extra_urls: list[str] | None = None,
) -> dict:
    merged: dict[tuple[str, str], dict] = {}
    inferred_base = base_url.strip().rstrip("/")

    if isinstance(contract_doc, dict):
        if contract_doc.get("__raw_format") == "wsdl":
            b, eps = _extract_wsdl(contract_doc.get("text", ""), inferred_base)
            inferred_base = inferred_base or b.rstrip("/")
            for ep in eps:
                merged[(ep["method"], ep["normalized_path"] + "#" + ep["summary"])] = ep
        elif contract_doc.get("__raw_format") == "proto":
            for ep in _extract_proto(contract_doc.get("text", "")):
                merged[(ep["method"], ep["normalized_path"])] = ep
        elif contract_doc.get("__raw_format") == "descriptor_pb":
            import base64
            pb_bytes = base64.b64decode(contract_doc.get("b64", ""))
            for ep in _extract_descriptor_set_pb(pb_bytes):
                merged[(ep["method"], ep["normalized_path"])] = ep
        elif "paths" in contract_doc:
            b, eps = _extract_openapi(contract_doc, inferred_base)
            inferred_base = inferred_base or b.rstrip("/")
            for ep in eps:
                merged[(ep["method"], ep["normalized_path"])] = ep
        elif isinstance(contract_doc.get("item"), list):
            b, eps = _extract_postman(contract_doc, inferred_base)
            inferred_base = inferred_base or b.rstrip("/")
            for ep in eps:
                merged[(ep["method"], ep["normalized_path"])] = ep
        elif "__schema" in contract_doc or ("data" in contract_doc and isinstance(contract_doc["data"], dict)):
            for ep in _extract_graphql(contract_doc):
                merged[(ep["method"], ep["normalized_path"] + "#" + ep["summary"])] = ep

    if traffic_records:
        b, eps = _extract_traffic_records(traffic_records, inferred_base)
        inferred_base = inferred_base or b.rstrip("/")
        for ep in eps:
            key = (ep["method"], ep["normalized_path"])
            if key not in merged:
                merged[key] = ep
            else:
                cur = merged[key]
                have = {(p["in"], p["name"]) for p in cur["parameters"]}
                for p in ep["parameters"]:
                    if (p["in"], p["name"]) not in have:
                        cur["parameters"].append(p)
                for bk, bv in (ep.get("body_template") or {}).items():
                    cur.setdefault("body_template", {}).setdefault(bk, bv)

    if extra_urls:
        _, eps = _extract_traffic_records([{"method": "GET", "url": u} for u in extra_urls], inferred_base)
        for ep in eps:
            key = (ep["method"], ep["normalized_path"])
            if key not in merged:
                merged[key] = ep

    endpoints = sorted(merged.values(), key=lambda x: (x["normalized_path"], x["method"]))
    dag = build_dependency_dag(endpoints)

    risk_counts: dict[str, int] = {}
    total_params = 0
    for ep in endpoints:
        total_params += len(ep.get("parameters") or [])
        for p in ep.get("parameters") or []:
            for r in p.get("risks") or []:
                risk_counts[r] = risk_counts.get(r, 0) + 1

    ep_sigs = []
    for e in endpoints:
        ep_sigs.append({
            "id": e.get("id"),
            "params": [(p.get("name"), p.get("in") or p.get("location"), p.get("type"), bool(p.get("required"))) for p in (e.get("parameters") or [])],
            "auth": e.get("auth_required", False),
            "body_keys": sorted((e.get("body_template") or {}).keys()) if isinstance(e.get("body_template"), dict) else [],
        })
    surface_seed = json.dumps({"base": inferred_base, "eps": ep_sigs}, sort_keys=True)
    surface_id = "surf_" + hashlib.sha256(surface_seed.encode("utf-8")).hexdigest()[:12]

    return {
        "surface_id": surface_id,
        "base_url": inferred_base,
        "endpoint_count": len(endpoints),
        "param_count": total_params,
        "dependency_edges": dag,
        "risk_summary": risk_counts,
        "endpoints": endpoints,
    }


def main():
    ap = argparse.ArgumentParser(description="Ingest API surface into Producer-Consumer DAG")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--contract-file", default="")
    ap.add_argument("--traffic-file", default="")
    ap.add_argument("--urls-file", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    contract_doc = None
    if args.contract_file:
        cf_path = Path(args.contract_file)
        if cf_path.suffix.lower() in (".pb", ".desc", ".binpb"):
            import base64
            contract_doc = {"__raw_format": "descriptor_pb", "b64": base64.b64encode(cf_path.read_bytes()).decode("ascii")}
        else:
            contract_doc = parse_contract_input(cf_path.read_text(encoding="utf-8", errors="replace"))
    traffic_records = None
    if args.traffic_file:
        traffic_records = json.loads(Path(args.traffic_file).read_text(encoding="utf-8"))
    extra_urls = None
    if args.urls_file:
        extra_urls = [line.strip() for line in Path(args.urls_file).read_text(encoding="utf-8").splitlines() if line.strip()]

    surface = build_surface(
        base_url=args.base_url,
        contract_doc=contract_doc,
        traffic_records=traffic_records,
        extra_urls=extra_urls,
    )
    rendered = json.dumps(surface, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
