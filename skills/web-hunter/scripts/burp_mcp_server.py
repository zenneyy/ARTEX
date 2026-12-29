#!/usr/bin/env python3
# skills/web-hunter/scripts/burp_mcp_server.py
# Production Model Context Protocol (MCP) Server & Dual-Backend Bridge for PortSwigger Burp Suite Pro
# Supports:
#   1. Stock Burp Suite Pro REST API (:1337 / BURP_REST_URL) including scan task tracking & issue_events
#   2. Official PortSwigger Burp MCP Extension (:9876/sse or Streamable HTTP :9876/mcp / BURP_MCP_URL)
#   3. Burp Proxy MITM listener (:8080 / BURP_PROXY_URL) & auto-discovery across 127.0.0.1 / host.docker.internal
# Standard: MCP JSON-RPC 2.0 over stdio & CLI execution (--call / --args / --args-stdin)

import argparse
import base64
import difflib
import gzip
import hashlib
import http.client
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlparse

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _guard_allow_internal,
    check_ssrf_host as _shared_check_ssrf_host,
    check_ssrf_url as _shared_check_ssrf_url,
    ScopedRedirectHandler as _ScopedRedirectHandler,
    enforce_program_profile as _enforce_program_profile,
)

BURP_HOST = os.environ.get("BURP_HOST", "").strip()
BURP_REST_URL = os.environ.get("BURP_REST_URL", "").strip().rstrip("/")
BURP_PROXY_URL = os.environ.get("BURP_PROXY_URL", "").strip()
BURP_MCP_URL = os.environ.get("BURP_MCP_URL", "").strip()
BURP_API_KEY = os.environ.get("BURP_API_KEY", "").strip()
_RUNTIME_API_KEY = ""

STATE_FILE = Path(os.environ.get("BURP_STATE_FILE", str(Path(tempfile.gettempdir()) / "artex_burp_state.json")))

COMMON_SCAN_CONFIGS = {
    "fast": "Crawl and audit - Fast",
    "balanced": "Crawl and audit - Balanced",
    "deep": "Crawl and audit - Deep",
    "lightweight": "Crawl and audit - Lightweight",
    "critical": "Audit checks - critical issues only",
    "all_safe": "Audit checks - all except time-based",
    "passive": "Audit checks - passive",
    "extensions": "Audit checks - extensions only",
}

TOOLS_MANIFEST = [
    {
        "name": "burp_status",
        "description": "Probe live connectivity and capabilities across Burp Suite Pro Proxy (:8080), REST API (:1337), Official Burp MCP Server (:9876), and tracked scan tasks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "refresh_mcp_tools": {
                    "type": "boolean",
                    "description": "Whether to perform an MCP handshake to enumerate exposed tools from Official Burp MCP Server."
                }
            }
        }
    },
    {
        "name": "burp_get_proxy_history",
        "description": "Fetch and filter HTTP transactions captured in Burp Suite Pro's proxy history via Official Burp MCP or REST API.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url_pattern": {
                    "type": "string",
                    "description": "Regex or substring to filter requested URLs."
                },
                "method": {
                    "type": "string",
                    "description": "Filter by HTTP method (GET, POST, PUT, DELETE, etc.)."
                },
                "status_code": {
                    "type": "integer",
                    "description": "Filter by HTTP response status code (e.g. 200, 302, 500)."
                },
                "in_scope_only": {
                    "type": "boolean",
                    "description": "If true, request only in-scope proxy entries when supported."
                },
                "offset": {
                    "type": "integer",
                    "description": "Offset for paginated Official Burp MCP proxy history."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of transactions to return (default: 50)."
                }
            }
        }
    },
    {
        "name": "burp_get_websocket_history",
        "description": "Fetch and filter WebSocket frames captured in Burp Suite Pro proxy history via Official Burp MCP Server.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Optional regex to filter WebSocket messages or URLs."
                },
                "offset": {
                    "type": "integer",
                    "description": "Pagination offset (default: 0)."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum WebSocket records to return (default: 30)."
                }
            }
        }
    },
    {
        "name": "burp_send_repeater",
        "description": "Replay an HTTP/1.1 or HTTP/2 request through Official Burp MCP / Burp Proxy and optionally open a live Repeater tab in Burp Pro GUI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_request": {
                    "type": "string",
                    "description": "Full RFC 7230 raw HTTP request text including method, path, headers, and body."
                },
                "target_host": {
                    "type": "string",
                    "description": "Target hostname or IP address."
                },
                "target_port": {
                    "type": "integer",
                    "description": "Target port (e.g. 80, 443, 8080)."
                },
                "use_https": {
                    "type": "boolean",
                    "description": "Whether to use TLS/HTTPS (default: false)."
                },
                "http_version": {
                    "type": "string",
                    "description": "Protocol hint: '1' for HTTP/1.1 (default) or '2' for HTTP/2 via Official Burp MCP."
                },
                "create_tab": {
                    "type": "boolean",
                    "description": "If true, also push the request into a Repeater tab in the live Burp Suite GUI."
                },
                "tab_name": {
                    "type": "string",
                    "description": "Optional label for the created Burp Repeater tab."
                },
                "stream_wait_sec": {
                    "type": "number",
                    "description": "Bounded capture window in seconds for streaming/SSE responses (default 2.5)."
                },
                "raw_bytes_b64": {
                    "type": "string",
                    "description": "Optional base64-encoded exact raw HTTP wire bytes (useful for byte-level smuggling or non-UTF8 payloads)."
                }
            },
            "required": ["raw_request", "target_host"]
        }
    },
    {
        "name": "burp_send_intruder",
        "description": "Send a raw HTTP request template to Burp Suite Pro Intruder via Official Burp MCP Server for targeted manual or automated fuzzing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_request": {
                    "type": "string",
                    "description": "Raw HTTP request text (may include Burp Intruder payload markers)."
                },
                "target_host": {
                    "type": "string",
                    "description": "Target hostname or IP address."
                },
                "target_port": {
                    "type": "integer",
                    "description": "Target port (default: 443 if use_https else 80)."
                },
                "use_https": {
                    "type": "boolean",
                    "description": "Whether to use TLS/HTTPS."
                },
                "tab_name": {
                    "type": "string",
                    "description": "Optional tab name inside Burp Intruder."
                }
            },
            "required": ["raw_request", "target_host"]
        }
    },
    {
        "name": "burp_active_scan",
        "description": "Initiate an active crawl + vulnerability audit scan in Burp Suite Pro with configurable scan preset, scope boundaries, and authenticated logins.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_url": {
                    "type": "string",
                    "description": "Primary URL to scan with Burp Active Scanner."
                },
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of multiple seed URLs to scan in one task."
                },
                "scan_config": {
                    "type": "string",
                    "description": "Named Burp scan configuration or shorthand (fast, balanced, deep, lightweight, critical, all_safe, passive, or exact NamedConfiguration string)."
                },
                "scope_include": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit URL/prefix rules to include in Burp scan scope."
                },
                "scope_exclude": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "URL/prefix rules to exclude (e.g. logout/delete endpoints)."
                },
                "application_logins": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "username": {"type": "string"},
                            "password": {"type": "string"},
                            "label": {"type": "string"}
                        }
                    },
                    "description": "Optional credentials for Burp Scanner recorded/form login."
                },
                "insertion_points": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional query/body parameters to prioritize."
                }
            }
        }
    },
    {
        "name": "burp_scan_status",
        "description": "Poll live scan progress, request metrics, and discovered issue count for Burp Scanner task(s).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "string",
                    "description": "Scan task ID returned by burp_active_scan (optional; omits to inspect all tracked tasks)."
                }
            }
        }
    },
    {
        "name": "burp_get_scan_issues",
        "description": "Retrieve security issues across Official Burp MCP Server and Burp REST API scan tasks (including issue_events and evidence).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "string",
                    "description": "Optional specific Burp scan task ID."
                },
                "url_prefix": {
                    "type": "string",
                    "description": "Filter issues by target URL prefix."
                },
                "severity": {
                    "type": "string",
                    "description": "Filter by severity (High, Medium, Low, Information)."
                },
                "confidence": {
                    "type": "string",
                    "description": "Filter by confidence (Certain, Firm, Tentative)."
                },
                "include_evidence": {
                    "type": "boolean",
                    "description": "Include decoded HTTP request/response evidence snippets (default: true)."
                }
            }
        }
    },
    {
        "name": "burp_generate_collaborator",
        "description": "Generate or register a Burp Collaborator OAST payload identifier when supported by Burp REST/MCP extensions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "custom_label": {
                    "type": "string",
                    "description": "Optional logical tag to associate with this OAST canary in ARTEX state."
                }
            }
        }
    },
    {
        "name": "burp_poll_collaborator",
        "description": "Poll Burp Collaborator server for asynchronous out-of-band (OAST) interactions (DNS/HTTP/SMTP).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_id": {
                    "type": "string",
                    "description": "Collaborator payload subdomain or tracking secret."
                }
            },
            "required": ["payload_id"]
        }
    },
    {
        "name": "burp_get_sitemap",
        "description": "Retrieve the hierarchical application sitemap from Burp REST API or synthesize it from live Official Burp MCP proxy history.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url_prefix": {
                    "type": "string",
                    "description": "Root URL prefix to filter sitemap branches."
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum proxy items to synthesize from if falling back to MCP history (default: 200)."
                }
            }
        }
    },
    {
        "name": "burp_sync_scope",
        "description": "Synchronize ARTEX in-scope/out-of-scope domain rules (including wildcards like *.example.com) into Burp Suite Pro Target Scope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "in_scope_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Authorized domains or wildcard patterns (e.g. ['*.example.com', 'example.com'])."
                },
                "out_of_scope_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Excluded domains or paths."
                },
                "apply": {
                    "type": "boolean",
                    "description": "If true, push updated Target Scope via Official Burp MCP set_project_options when available (default: true)."
                }
            },
            "required": ["in_scope_domains"]
        }
    },
    {
        "name": "burp_decode_encode",
        "description": "Smart recursive Decoder/Encoder & Base64-JSON claim mutator (unwraps URL/Base64/JWT/Hex/Gzip/JSON layers and patches JSON path segments or tokens cleanly).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "unwrap (default), encode, or mutate_base64_json."},
                "data": {"type": "string", "description": "Input string, JWT, URL path segment, or encoded blob."},
                "encoding": {"type": "string", "description": "Encoding for action=encode (url, double_url, base64, base64url, hex, html)."},
                "mutations": {"type": "object", "description": "Key/dot-path overrides for action=mutate_base64_json (e.g. {'role': 'admin', 'ctx.id': 42})."}
            },
            "required": ["data"]
        }
    },
    {
        "name": "burp_intruder_run",
        "description": "Execute multi-mode automated Intruder attack (sniper, battering_ram, pitchfork, cluster_bomb) against §marker§ templates through Burp Proxy with baseline response clustering.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_request": {"type": "string", "description": "Raw HTTP template with §baseline§ payload markers."},
                "target_host": {"type": "string"},
                "target_port": {"type": "integer"},
                "use_https": {"type": "boolean"},
                "attack_mode": {"type": "string", "description": "sniper (default), battering_ram, pitchfork, or cluster_bomb."},
                "payload_sets": {"type": "array", "description": "Array of payload arrays or preset names (sqli_probe, xss_probe, ssti_probe, path_traversal, cors_origins, ssrf_canaries, header_smuggle_cache, idor_adjacent, idor_integers, auth_verbs, graphql_probes)."},
                "transform": {"type": "string", "description": "Optional payload encoding transform: none, url_encode, double_url_encode, base64, base64url, hex."},
                "oob_domain": {"type": "string"},
                "grep_regex": {"type": "array", "items": {"type": "string"}},
                "workers": {"type": "integer"},
                "delay_ms": {"type": "integer"},
                "max_requests": {"type": "integer"}
            },
            "required": ["raw_request", "target_host", "payload_sets"]
        }
    },
    {
        "name": "burp_organizer",
        "description": "Read Burp Pro Organizer items via Official MCP and manage ARTEX candidate manual audit queue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "list (default), add, or clear."},
                "title": {"type": "string"},
                "url": {"type": "string"},
                "method": {"type": "string"},
                "severity_hint": {"type": "string"},
                "notes": {"type": "string"},
                "raw_request": {"type": "string"},
                "push_to_burp": {"type": "boolean"}
            }
        }
    },
    {
        "name": "burp_proxy_intercept",
        "description": "Query or toggle Burp Proxy Intercept state and generate/apply Proxy Match & Replace rules via Official MCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "status (default), set, or match_replace_add."},
                "enabled": {"type": "boolean"},
                "rule": {"type": "object", "description": "Match & Replace rule definition for match_replace_add."}
            }
        }
    },
    {
        "name": "burp_compare",
        "description": "Comparer differential engine: compare two captured responses OR replay two live raw HTTP requests and analyze status, length, timing, header, JSON-key, and line diffs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "response_a": {"type": "object", "description": "Captured response A ({status_code, headers, body, elapsed_ms})."},
                "response_b": {"type": "object", "description": "Captured response B ({status_code, headers, body, elapsed_ms})."},
                "request_a": {"type": "object", "description": "Live request spec A ({raw_request, target_host, target_port, use_https})."},
                "request_b": {"type": "object", "description": "Live request spec B ({raw_request, target_host, target_port, use_https})."}
            }
        }
    },
    {
        "name": "burp_analyze_tokens",
        "description": "Sequencer entropy & randomness analyzer: evaluate Shannon entropy, effective keyspace bits, charset bias, and sequential predictability over supplied tokens or live sampled responses.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tokens": {"type": "array", "items": {"type": "string"}, "description": "Explicit sample tokens to analyze."},
                "request_spec": {"type": "object", "description": "Optional live request spec to sample repeatedly ({raw_request, target_host, target_port, use_https})."},
                "sample_count": {"type": "integer", "description": "Number of samples to collect when using request_spec (2-30, default 10)."},
                "extract_regex": {"type": "string", "description": "Regex with capture group 1 to extract token from live responses."},
                "cookie_name": {"type": "string", "description": "Set-Cookie name to extract from live responses."},
                "json_field": {"type": "string", "description": "JSON response field name to extract token from live responses."}
            }
        }
    },
    {
        "name": "burp_list_bchecks",
        "description": "List curated PortSwigger BCheck v2 security rules bundled with ARTEX for Burp Suite Pro Scanner import.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tag": {"type": "string", "description": "Optional tag or keyword filter."},
                "include_source": {"type": "boolean", "description": "Include full .bcheck script text (default: true)."}
            }
        }
    },
    {
        "name": "burp_verify_issue",
        "description": "Manual Validation Gate: deterministically verify or eliminate false positives for a candidate finding (CORS, SQLi, XSS, SSTI, SSRF, Cache Poisoning, IDOR, Open Redirect) via baseline vs proof Repeater replay and optional Collaborator checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue_type": {"type": "string", "description": "cors, cache_poisoning, sqli, xss, ssti, ssrf, idor, open_redirect, or generic."},
                "url": {"type": "string", "description": "Target endpoint URL."},
                "raw_request": {"type": "string", "description": "Optional full baseline raw HTTP request."},
                "proof_request": {"type": "string", "description": "Optional custom mutated raw proof request (for generic/idor/sqli)."},
                "param": {"type": "string", "description": "Query or body parameter name under test."},
                "method": {"type": "string"},
                "headers": {"type": "object"},
                "collaborator_id": {"type": "string"},
                "attacker_headers": {"type": "object"},
                "create_tab": {"type": "boolean"},
                "tab_name": {"type": "string"}
            }
        }
    },
    {
        "name": "burp_extract_principals",
        "description": "Harvest live authenticated principals (Authorization Bearer JWT, Cookie sessions, API keys), decode identity claims, discover candidate resource IDs, and generate an auth_matrix roles_config from Burp Proxy History.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url_prefix": {"type": "string"},
                "limit": {"type": "integer"},
                "out_roles_json": {"type": "string", "description": "Optional output path to save generated roles_config JSON."}
            }
        }
    },
    {
        "name": "burp_audit_jwt",
        "description": "Analyze and test JWT/JOSE security: offline weak HMAC secret dictionary crack, alg=none/kid/jku attack candidate generation, claim hygiene inspection, and optional live replay verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "replay_url": {"type": "string"},
                "method": {"type": "string"},
                "headers": {"type": "object"},
                "auth_header": {"type": "string"},
                "auth_prefix": {"type": "string"},
                "cookie_name": {"type": "string"},
                "claim_overrides": {"type": "object"},
                "extra_secrets": {"type": "array", "items": {"type": "string"}},
                "oob_domain": {"type": "string"}
            },
            "required": ["token"]
        }
    },
    {
        "name": "burp_audit_graphql_ws",
        "description": "Audit GraphQL (introspection, field suggestions, alias batching) OR WebSocket / Cross-Site WebSocket Hijacking (CSWSH arbitrary/null Origin + unauthenticated handshake) endpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "description": "graphql (default) or websocket."},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "evil_origin": {"type": "string"},
                "probe_message": {"type": "string"}
            },
            "required": ["url"]
        }
    },
    {
        "name": "burp_coverage_diff",
        "description": "Cross-reference optional OpenAPI paths and existing asset URLs against Burp Proxy History + Sitemap to surface untested / shadow endpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url_prefix": {"type": "string"},
                "openapi_paths": {"type": "array", "items": {"type": "string"}},
                "known_urls": {"type": "array", "items": {"type": "string"}},
                "history_limit": {"type": "integer"}
            }
        }
    },
    {
        "name": "burp_manage_bcheck",
        "description": "Create, validate, list, or delete PortSwigger BCheck v2 custom scanner rules inside skills/web-hunter/bchecks/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "create, validate, list, or delete."},
                "filename": {"type": "string", "description": "Safe .bcheck filename (e.g. custom-ssrf.bcheck)."},
                "source": {"type": "string", "description": "BCheck v2 rule definition text."}
            },
            "required": ["action"]
        }
    },
    {
        "name": "burp_scan_control",
        "description": "Pause, resume, or cancel running Burp Suite Pro scan tasks via REST API, or toggle global Task Execution Engine state via Official Burp MCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "pause, resume, cancel, task_engine_get, or task_engine_set."},
                "task_id": {"type": "string", "description": "Burp REST scan task ID (for pause/resume/cancel)."},
                "enabled": {"type": "boolean", "description": "Target Task Execution Engine state for task_engine_set."}
            },
            "required": ["action"]
        }
    },
    {
        "name": "burp_project_options",
        "description": "Read or update live Burp Suite Pro project options, push authenticated session cookies / headers into Cookie Jar and Match-and-Replace, or push CIDR/scope rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "get, set, push_session_auth, or push_scope_config."},
                "options_json": {"type": "object", "description": "Raw Burp project options JSON snippet for action=set."},
                "headers": {"type": "object", "description": "Authenticated request headers (Authorization, Cookie, X-API-Key, etc.) to maintain in Burp."},
                "cookies": {"type": "array", "description": "Optional [{name, value, domain, path}] cookies for Cookie Jar."},
                "host_pattern": {"type": "string", "description": "Optional target host regex/substring for Match-and-Replace scope."},
                "scope_json": {"type": "object", "description": "Target scope configuration object for action=push_scope_config."}
            },
            "required": ["action"]
        }
    },
    {
        "name": "burp_send_websocket",
        "description": "Send a WebSocket message to an authorized ws:// or wss:// endpoint via Official Burp MCP or scoped native RFC 6455 handshake.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target ws:// or wss:// URL."},
                "message": {"type": "string", "description": "Payload frame text to transmit."},
                "headers": {"type": "object", "description": "Optional handshake headers."},
                "origin": {"type": "string", "description": "Optional Origin header (e.g. for CSWSH verification)."},
                "timeout_sec": {"type": "number", "description": "Read timeout in seconds."}
            },
            "required": ["url"]
        }
    },
    {
        "name": "burp_mcp_passthrough",
        "description": "Invoke any live Official Burp MCP extension tool (:9876 Montoya API) dynamically with scope/SSRF enforcement.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mcp_tool": {"type": "string", "description": "Exact Official Burp MCP tool name."},
                "arguments": {"type": "object", "description": "JSON arguments forwarded to the Official Burp MCP tool."}
            },
            "required": ["mcp_tool"]
        }
    }
]


def _effective_api_key() -> str:
    return (_RUNTIME_API_KEY or BURP_API_KEY or os.environ.get("BURP_API_KEY", "")).strip()


def _auth_headers(extra: dict | None = None) -> dict[str, str]:
    hdrs = dict(extra or {})
    api_key = _effective_api_key()
    if api_key:
        hdrs.setdefault("Authorization", f"Bearer {api_key}")
        hdrs.setdefault("X-API-Key", api_key)
    return hdrs


def _fmt_host_port(host: str, port: int | None = None) -> str:
    h = (host or "").strip().strip("[]")
    if ":" in h:
        h = f"[{h}]"
    return f"{h}:{port}" if port else h


def _allow_internal() -> bool:
    return bool(
        _guard_allow_internal()
        or os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS", "").strip().lower() in ("1", "true", "yes")
    )


def _check_burp_target_url(target_url: str, method: str = "GET", skip_dns: bool = False) -> None:
    if not target_url:
        return
    eff = _allow_internal()
    _enforce_program_profile(target_url, method=method, allow_internal=eff, skip_dns=skip_dns)
    _shared_check_ssrf_url(target_url, allow_internal=eff, skip_dns=skip_dns)


def _check_burp_service_url(service_url: str) -> None:
    if service_url:
        _shared_check_ssrf_url(service_url, allow_internal=True, skip_dns=False)


def _candidate_hosts() -> list[str]:
    hosts = []
    if BURP_HOST:
        hosts.append(BURP_HOST)
    for h in ("127.0.0.1", "host.docker.internal"):
        if h not in hosts:
            hosts.append(h)
    return hosts


def _probe_tcp(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host.strip("[]"), port), timeout=timeout):
            return True
    except Exception:
        return False


def _resolve_url(explicit: str, port: int, path: str = "", scheme: str = "http") -> str:
    if explicit:
        return explicit.rstrip("/") if not path else explicit
    for host in _candidate_hosts():
        if _probe_tcp(host, port):
            return f"{scheme}://{_fmt_host_port(host, port)}{path}"
    default_host = _candidate_hosts()[0]
    return f"{scheme}://{_fmt_host_port(default_host, port)}{path}"


def get_rest_url() -> str:
    return _resolve_url(BURP_REST_URL, 1337).rstrip("/")


def get_proxy_url() -> str:
    return _resolve_url(BURP_PROXY_URL, 8080)


def get_mcp_urls() -> list[str]:
    if BURP_MCP_URL:
        return [BURP_MCP_URL]
    urls = []
    for host in _candidate_hosts():
        if _probe_tcp(host, 9876):
            urls.append(f"http://{_fmt_host_port(host, 9876)}/sse")
            urls.append(f"http://{_fmt_host_port(host, 9876)}/mcp")
            return urls
    default_host = _candidate_hosts()[0]
    return [f"http://{_fmt_host_port(default_host, 9876)}/sse", f"http://{_fmt_host_port(default_host, 9876)}/mcp"]


def _load_state() -> dict:
    try:
        if STATE_FILE.exists():
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("scan_tasks", [])
                data.setdefault("collaborator_payloads", [])
                return data
    except Exception:
        pass
    return {"scan_tasks": [], "collaborator_payloads": []}


def _save_state(state: dict) -> None:
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        # Keep bounded history
        state["scan_tasks"] = state.get("scan_tasks", [])[-50:]
        state["collaborator_payloads"] = state.get("collaborator_payloads", [])[-50:]
        STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception:
        pass


def _record_scan_task(task_id: str, urls: list[str], scan_config: str) -> None:
    if not task_id:
        return
    state = _load_state()
    tasks = [t for t in state.get("scan_tasks", []) if str(t.get("task_id")) != str(task_id)]
    tasks.append({
        "task_id": str(task_id),
        "urls": urls,
        "scan_config": scan_config,
        "created_at": int(time.time()),
    })
    state["scan_tasks"] = tasks
    _save_state(state)


def _rest_request(method: str, path: str, payload: dict | None = None, timeout: float = 5.0, base_url: str | None = None):
    rest_base = (base_url or get_rest_url()).rstrip("/")
    url = f"{rest_base}{path}"
    _check_burp_service_url(url)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    for hk, hv in _auth_headers().items():
        req.add_header(hk, hv)
    opener = urllib.request.build_opener(_ScopedRedirectHandler(allow_internal=True))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        body = json.loads(raw) if raw.strip() else {}
        return resp.status, dict(resp.headers), body


class OfficialBurpMCPClient:
    """Zero-dependency client for PortSwigger's official Burp MCP Server extension (:9876/sse or /mcp)."""

    def __init__(self, endpoint_url: str, timeout: float = 5.0):
        self.endpoint_url = endpoint_url
        self.timeout = timeout
        self._next_id = 1
        self._session_id = None
        self._mode = "sse" if endpoint_url.rstrip("/").endswith("/sse") else "streamable"

    def _call_streamable(self, method: str, params: dict) -> dict:
        _check_burp_service_url(self.endpoint_url)
        msg_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}
        hdrs = _auth_headers({
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        })
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        if self._session_id:
            req.add_header("Mcp-Session-Id", self._session_id)
        opener = urllib.request.build_opener(_ScopedRedirectHandler(allow_internal=True))
        with opener.open(req, timeout=self.timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self._session_id = sid
            ctype = (resp.headers.get("Content-Type") or "").lower()
            raw = resp.read().decode("utf-8", errors="replace")
            if "text/event-stream" in ctype:
                for line in raw.splitlines():
                    if line.startswith("data:"):
                        chunk = line[5:].strip()
                        if chunk:
                            parsed = json.loads(chunk)
                            if parsed.get("id") == msg_id or "result" in parsed or "error" in parsed:
                                return parsed
                raise RuntimeError("No JSON-RPC payload in SSE streamable response")
            return json.loads(raw)

    def _sse_read_until(self, sse_resp, target_id: int | None = None, want_endpoint: bool = False) -> object:
        event_type = "message"
        data_lines = []
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            raw_line = sse_resp.fp.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data_lines:
                    data_str = "\n".join(data_lines)
                    if want_endpoint and event_type == "endpoint":
                        return data_str.strip()
                    if not want_endpoint:
                        try:
                            msg = json.loads(data_str)
                            if target_id is None or msg.get("id") == target_id:
                                return msg
                        except Exception:
                            pass
                event_type = "message"
                data_lines = []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_type = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        raise TimeoutError("Timed out reading Official Burp MCP SSE stream")

    def execute_sequence(self, tool_name: str | None = None, tool_args: dict | None = None, list_tools: bool = False):
        if self._mode == "streamable":
            self._call_streamable(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "artex-burp-bridge", "version": "2.0.0"},
                },
            )
            out = {}
            if list_tools:
                r = self._call_streamable("tools/list", {})
                if "error" in r:
                    raise RuntimeError(r["error"])
                out["tools"] = r.get("result", {}).get("tools", [])
            if tool_name:
                r = self._call_streamable("tools/call", {"name": tool_name, "arguments": tool_args or {}})
                if "error" in r:
                    raise RuntimeError(r["error"])
                out["call"] = r.get("result", {})
            return out

        parsed = urlparse(self.endpoint_url)
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), timeout=self.timeout)
        try:
            path = parsed.path or "/sse"
            if parsed.query:
                path += f"?{parsed.query}"
            conn.request("GET", path, headers=_auth_headers({"Accept": "text/event-stream"}))
            sse_resp = conn.getresponse()
            if sse_resp.status != 200:
                raise RuntimeError(f"SSE HTTP {sse_resp.status}")
            msg_endpoint = self._sse_read_until(sse_resp, want_endpoint=True)
            post_url = urljoin(self.endpoint_url, str(msg_endpoint))
            _check_burp_service_url(post_url)

            def post_rpc(method: str, params: dict, rpc_id: int | None):
                body = {"jsonrpc": "2.0", "method": method, "params": params}
                if rpc_id is not None:
                    body["id"] = rpc_id
                req = urllib.request.Request(
                    post_url,
                    data=json.dumps(body).encode("utf-8"),
                    headers=_auth_headers({"Content-Type": "application/json"}),
                    method="POST",
                )
                opener = urllib.request.build_opener(_ScopedRedirectHandler(allow_internal=True))
                with opener.open(req, timeout=self.timeout) as pr:
                    return pr.read()

            post_rpc(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "artex-burp-bridge", "version": "2.0.0"},
                },
                1,
            )
            init_resp = self._sse_read_until(sse_resp, target_id=1)
            if isinstance(init_resp, dict) and init_resp.get("error"):
                raise RuntimeError(init_resp["error"])

            try:
                post_rpc("notifications/initialized", {}, None)
            except Exception:
                pass

            out = {}
            next_id = 2
            if list_tools:
                post_rpc("tools/list", {}, next_id)
                tl_resp = self._sse_read_until(sse_resp, target_id=next_id)
                if isinstance(tl_resp, dict) and tl_resp.get("error"):
                    raise RuntimeError(tl_resp["error"])
                out["tools"] = tl_resp.get("result", {}).get("tools", [])
                next_id += 1
            if tool_name:
                post_rpc("tools/call", {"name": tool_name, "arguments": tool_args or {}}, next_id)
                call_resp = self._sse_read_until(sse_resp, target_id=next_id)
                if isinstance(call_resp, dict) and call_resp.get("error"):
                    raise RuntimeError(call_resp["error"])
                out["call"] = call_resp.get("result", {})
            return out
        finally:
            conn.close()


def _extract_mcp_text_payload(call_result: dict):
    content = call_result.get("content", [])
    texts = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            texts.append(item.get("text", ""))
    joined = "\n".join(t for t in texts if t).strip()
    if not joined:
        return call_result
    try:
        return json.loads(joined)
    except Exception:
        return joined


def _call_official_burp_mcp(tool_name: str, tool_args: dict | None = None, timeout: float = 6.0):
    errors = []
    for mcp_url in get_mcp_urls():
        try:
            client = OfficialBurpMCPClient(mcp_url, timeout=timeout)
            res = client.execute_sequence(tool_name=tool_name, tool_args=tool_args or {})
            return True, mcp_url, _extract_mcp_text_payload(res.get("call", {})), None
        except Exception as e:
            errors.append(f"{mcp_url}: {e}")
    return False, None, None, "; ".join(errors)


def _discover_official_burp_mcp(timeout: float = 3.5):
    errors = []
    for mcp_url in get_mcp_urls():
        try:
            client = OfficialBurpMCPClient(mcp_url, timeout=timeout)
            res = client.execute_sequence(list_tools=True)
            tools = res.get("tools", [])
            return True, mcp_url, [t.get("name") for t in tools if isinstance(t, dict)], None
        except Exception as e:
            errors.append(f"{mcp_url}: {e}")
    return False, None, [], "; ".join(errors)


def check_burp_rest_health():
    """Verify if Burp REST API is responsive and return metadata."""
    rest_url = get_rest_url()
    try:
        status, _, body = _rest_request("GET", "/v0.1/knowledge_base/issue_definitions", timeout=2.5, base_url=rest_url)
        count = len(body) if isinstance(body, list) else len(body.get("issue_definitions", [])) if isinstance(body, dict) else 0
        return True, rest_url, status, count, ""
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return True, rest_url, e.code, 0, f"HTTP {e.code} (API Key required or invalid)"
        return False, rest_url, e.code, 0, str(e)
    except Exception as e:
        return False, rest_url, 0, 0, str(e)


def check_burp_proxy_health():
    """Verify if Burp HTTP proxy is listening."""
    proxy_url = get_proxy_url()
    try:
        parsed = urlparse(proxy_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8080
        conn = http.client.HTTPConnection(host, port, timeout=2.0)
        conn.request("GET", "http://burp/")
        resp = conn.getresponse()
        return resp.status in [200, 302, 400, 403, 502], proxy_url, resp.status, ""
    except Exception as e:
        return False, proxy_url, 0, str(e)


def _parse_proxy_item(item) -> dict:
    if isinstance(item, dict):
        req_str = item.get("request", "") or ""
        resp_str = item.get("response", "") or ""
        url = item.get("url", "")
        method = (item.get("method") or "").upper()
        status_code = item.get("status_code")
        if (not method or not url) and isinstance(req_str, str) and req_str:
            first = req_str.splitlines()[0].split() if req_str.splitlines() else []
            if len(first) >= 2 and not method:
                method = first[0].upper()
            host = ""
            for line in req_str.splitlines()[1:]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
                    break
            if not url and host and len(first) >= 2:
                scheme = "https" if item.get("httpService", {}).get("secure") else "http"
                url = f"{scheme}://{host}{first[1]}"
        if status_code is None and isinstance(resp_str, str) and resp_str.startswith("HTTP/"):
            parts = resp_str.splitlines()[0].split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
        has_auth = bool(re.search(r"(?im)^(Authorization|Cookie|X-Auth-Token|X-API-Key):", req_str)) if req_str else False
        return {
            "url": url,
            "method": method or "GET",
            "status_code": status_code,
            "has_auth": has_auth,
            "request_snippet": req_str[:8192] if isinstance(req_str, str) else "",
            "response_snippet": resp_str[:8192] if isinstance(resp_str, str) else "",
        }
    return {"raw": str(item)[:1000]}


def _assess_v2026_mcp_readiness(mcp_ok: bool, mcp_url: str, mcp_tools: list) -> dict:
    """Inspect Official Burp MCP Server v2026 capabilities and live approval readiness."""
    tool_names = set(mcp_tools or [])
    capabilities = {
        "http_history": any(t in tool_names for t in ("get_proxy_http_history", "get_proxy_http_history_regex")),
        "ws_history": any(t in tool_names for t in ("get_proxy_websocket_history", "get_proxy_websocket_history_regex")),
        "repeater_send": "send_http1_request" in tool_names or "send_http2_request" in tool_names,
        "repeater_tab": "create_repeater_tab" in tool_names,
        "intruder_tab": "send_to_intruder" in tool_names,
        "scanner_issues": "get_scanner_issues" in tool_names,
        "project_options_read": "output_project_options" in tool_names,
        "project_options_write": "set_project_options" in tool_names or "set_user_options" in tool_names,
        "intercept_control": "set_proxy_intercept_state" in tool_names or "get_proxy_intercept_state" in tool_names,
        "task_engine": "get_task_execution_engine_state" in tool_names or "set_task_execution_engine_state" in tool_names,
    }
    readiness = {
        "reachable": mcp_ok,
        "mcp_url": mcp_url,
        "tool_count": len(tool_names),
        "capabilities": capabilities,
        "history_access_ready": False,
        "history_access_error": "",
        "project_options_readable": False,
        "docker_bridge_env": {
            "BURP_HOST": BURP_HOST or "(auto)",
            "BURP_PROXY_URL": get_proxy_url(),
            "BURP_MCP_URL": BURP_MCP_URL or "(auto-discovered)",
            "BURP_REST_URL": BURP_REST_URL or "(auto-discovered)",
        },
        "burp_mcp_tab_recommendations": [
            "Bind Server host to a reachable interface or tunnel for host.docker.internal (default port 9876).",
            "Enable 'Always allow HTTP history access' and 'Always allow WebSocket history access' under MCP -> Project data access.",
            "Add authorized program wildcards to 'Auto-Approved HTTP Targets' (e.g., *.target.com) for unattended Repeater runs.",
            "Run host Burp Proxy on 0.0.0.0:8080 (or SSH/socat bridge) if ARTEX runs inside Docker so BURP_PROXY_URL traffic is captured in Proxy history.",
        ],
    }
    if not mcp_ok:
        return readiness

    hist_ok, _, _, hist_err = _call_official_burp_mcp("get_proxy_http_history", {"count": 1, "offset": 0}, timeout=4.0)
    readiness["history_access_ready"] = hist_ok
    if not hist_ok and hist_err:
        readiness["history_access_error"] = hist_err

    if capabilities["project_options_read"]:
        opt_ok, _, _, _ = _call_official_burp_mcp("output_project_options", {}, timeout=4.0)
        readiness["project_options_readable"] = opt_ok

    return readiness


def handle_burp_status(args):
    refresh_mcp = args.get("refresh_mcp_tools", True)
    proxy_ok, proxy_url, proxy_code, proxy_err = check_burp_proxy_health()
    rest_ok, rest_url, rest_code, kb_count, rest_err = check_burp_rest_health()
    mcp_ok, mcp_url, mcp_tools, mcp_err = _discover_official_burp_mcp() if refresh_mcp else (False, "", [], "skipped")
    state = _load_state()
    v2026_readiness = _assess_v2026_mcp_readiness(mcp_ok, mcp_url, mcp_tools) if refresh_mcp else {"reachable": False, "skipped": True}
    status = "ready" if (rest_ok or mcp_ok) else ("proxy_only" if proxy_ok else "offline")
    return {
        "status": status,
        "proxy": {"listening": proxy_ok, "url": proxy_url, "http_status": proxy_code, "error": proxy_err},
        "rest_api": {"reachable": rest_ok, "url": rest_url, "http_status": rest_code, "issue_definitions_count": kb_count, "error": rest_err},
        "official_burp_mcp": {"reachable": mcp_ok, "url": mcp_url, "tools": mcp_tools, "error": mcp_err},
        "v2026_mcp_readiness": v2026_readiness,
        "tracked_scan_tasks": state.get("scan_tasks", []),
        "tracked_collaborator_payloads": len(state.get("collaborator_payloads", [])),
        "docker_hint": (
            "On Kali Docker stacks, run Burp REST (:1337), Proxy (:8080), and Official Burp MCP (:9876) bound cleanly or set BURP_HOST=host.docker.internal."
        ),
    }


def _fetch_mcp_history_items(url_pattern: str, limit: int, offset: int, in_scope_only: bool):
    if url_pattern:
        tool_name = "get_proxy_http_history_regex"
        tool_args = {"regex": url_pattern, "count": limit, "offset": offset}
    else:
        tool_name = "get_proxy_http_history"
        tool_args = {"count": limit, "offset": offset}
    if in_scope_only:
        tool_args["inScopeOnly"] = True

    ok, mcp_url, payload, err = _call_official_burp_mcp(tool_name, tool_args)
    if not ok and url_pattern:
        # Retry plain history tool if regex variant rejects optional params
        ok, mcp_url, payload, err = _call_official_burp_mcp("get_proxy_http_history", {"count": limit, "offset": offset})
    return ok, mcp_url, payload, err


def handle_burp_get_proxy_history(args):
    url_pattern = args.get("url_pattern", "")
    method = args.get("method", "").upper()
    status_code = args.get("status_code")
    in_scope_only = bool(args.get("in_scope_only", False))
    offset = int(args.get("offset", 0) or 0)
    limit = int(args.get("limit", 50) or 50)

    # 1. Try Official PortSwigger Burp MCP Server first (native proxy history access)
    ok, mcp_url, payload, _ = _fetch_mcp_history_items(url_pattern, max(limit * 2, limit), offset, in_scope_only)
    if ok:
        raw_items = payload if isinstance(payload, list) else payload.get("items", payload.get("messages", [payload])) if isinstance(payload, dict) else []
        filtered = []
        for raw in raw_items:
            tx = _parse_proxy_item(raw)
            if url_pattern and tx.get("url") and not re.search(url_pattern, tx["url"]):
                continue
            if method and tx.get("method", "").upper() != method:
                continue
            if status_code and tx.get("status_code") != status_code:
                continue
            filtered.append(tx)
            if len(filtered) >= limit:
                break
        return {
            "status": "success",
            "source": "official_burp_mcp",
            "mcp_url": mcp_url,
            "count": len(filtered),
            "transactions": filtered,
        }

    # 2. Try REST API /v0.1/proxy/history (supported by burp-rest-api / Montoya bridges)
    rest_url = get_rest_url()
    try:
        _, _, data = _rest_request("GET", "/v0.1/proxy/history", timeout=3.5, base_url=rest_url)
        raw_items = data.get("messages", data if isinstance(data, list) else [])
        if offset > 0 and isinstance(raw_items, list):
            raw_items = raw_items[offset:]
        filtered = []
        for item in raw_items:
            tx = _parse_proxy_item(item)
            if url_pattern and not re.search(url_pattern, tx.get("url", "")):
                continue
            if method and tx.get("method", "").upper() != method:
                continue
            if status_code and tx.get("status_code") != status_code:
                continue
            filtered.append(tx)
            if len(filtered) >= limit:
                break
        return {
            "status": "success",
            "source": "burp_rest_api",
            "rest_api_url": rest_url,
            "count": len(filtered),
            "transactions": filtered,
        }
    except Exception:
        pass

    # 3. Diagnostic fallback
    proxy_live, proxy_url, _, _ = check_burp_proxy_health()
    return {
        "status": "diagnostic",
        "proxy_listening": proxy_live,
        "proxy_url": proxy_url,
        "rest_api_url": rest_url,
        "message": (
            "Burp Suite Pro proxy is active, but neither Official Burp MCP Server (:9876) nor /v0.1/proxy/history REST endpoint responded. "
            "Install PortSwigger's official 'MCP Server' BApp extension on port 9876 (recommended) or mount a REST history extension."
            if proxy_live else
            f"Burp Suite Pro is not reachable on {proxy_url} or {rest_url}. "
            "Launch Burp Suite Pro, enable Proxy listener + REST API (:1337) and/or Official MCP Server (:9876)."
        ),
        "transactions": [],
    }


def handle_burp_get_websocket_history(args):
    pattern = args.get("pattern", "")
    offset = int(args.get("offset", 0) or 0)
    limit = int(args.get("limit", 30) or 30)

    tool_name = "get_proxy_websocket_history_regex" if pattern else "get_proxy_websocket_history"
    tool_args = {"count": limit, "offset": offset}
    if pattern:
        tool_args["regex"] = pattern

    ok, mcp_url, payload, err = _call_official_burp_mcp(tool_name, tool_args)
    if ok:
        items = payload if isinstance(payload, list) else [payload]
        return {
            "status": "success",
            "source": "official_burp_mcp",
            "mcp_url": mcp_url,
            "count": len(items),
            "messages": items[:limit],
        }
    return {
        "status": "diagnostic",
        "message": f"Official Burp MCP WebSocket history unavailable: {err}",
        "messages": [],
    }


def _split_raw_http(raw_request: str):
    normalized = raw_request.replace("\r\n", "\n")
    if "\n\n" in normalized:
        head_part, body = normalized.split("\n\n", 1)
    else:
        head_part, body = normalized, ""
    lines = head_part.split("\n")
    if not lines or not lines[0].strip():
        return None
    req_parts = lines[0].strip().split()
    method = req_parts[0] if len(req_parts) > 0 else "GET"
    path = req_parts[1] if len(req_parts) > 1 else "/"
    headers = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return method, path, headers, body


def _set_stream_socket_timeout(resp, timeout_s: float):
    """Best-effort short read timeout on urllib/http.client response underlying socket for bounded SSE reads."""
    candidates = [
        getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None),
        getattr(getattr(resp, "raw", None), "_sock", None),
        getattr(getattr(resp, "fp", None), "_sock", None),
    ]
    for sock in candidates:
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(timeout_s)
                return
            except Exception:
                pass


def parse_sse_events(text: str, max_events: int = 50) -> list[dict]:
    """Parse Server-Sent Events (event:/data:/id:) blocks cleanly from bounded response text."""
    events = []
    cur_event = "message"
    cur_id = ""
    data_lines = []
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        if raw_line == "":
            if data_lines:
                events.append({
                    "event": cur_event,
                    "id": cur_id or None,
                    "data": "\n".join(data_lines)[:4000],
                })
                if len(events) >= max_events:
                    break
            cur_event = "message"
            cur_id = ""
            data_lines = []
            continue
        if raw_line.startswith(":"):
            continue
        if raw_line.startswith("event:"):
            cur_event = raw_line[6:].strip() or "message"
        elif raw_line.startswith("id:"):
            cur_id = raw_line[3:].strip()
        elif raw_line.startswith("data:"):
            data_lines.append(raw_line[5:].lstrip())
    if data_lines and len(events) < max_events:
        events.append({
            "event": cur_event,
            "id": cur_id or None,
            "data": "\n".join(data_lines)[:4000],
        })
    return events


def _read_http_response_bounded(resp, stream_wait_sec: float = 2.5, max_bytes: int = 65536) -> dict:
    """Read HTTP response safely with bounded SSE streaming capture (never hangs until stream EOF)."""
    headers = dict(getattr(resp, "headers", {}) or {})
    ct = ""
    for k, v in headers.items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
            break

    is_sse = "text/event-stream" in ct
    if is_sse:
        wait_window = max(0.2, min(float(stream_wait_sec or 2.5), 10.0))
        deadline = time.monotonic() + wait_window
        _set_stream_socket_timeout(resp, min(0.25, wait_window))
        chunks = []
        total = 0
        truncated = False
        while time.monotonic() < deadline and total < max_bytes:
            try:
                line = resp.readline(min(8192, max_bytes - total))
            except (socket.timeout, TimeoutError):
                break
            except Exception:
                break
            if not line:
                break
            chunks.append(line)
            total += len(line)
            # Once we receive an empty line terminating at least one data event, allow quick 0.15s grace for follow-up frame
            if line in (b"\n", b"\r\n") and total > 0:
                deadline = min(deadline, time.monotonic() + 0.15)
        if total >= max_bytes:
            truncated = True
        raw_bytes = b"".join(chunks)
        body_text = raw_bytes.decode("utf-8", errors="replace")
        return {
            "headers": headers,
            "body": body_text[:6000],
            "bytes_read": len(raw_bytes),
            "stream_mode": "sse_bounded",
            "truncated_stream": truncated or (total > 0 and time.monotonic() >= deadline),
            "sse_events": parse_sse_events(body_text),
        }

    # Standard HTTP body: read bounded bytes in chunks
    chunks = []
    total = 0
    truncated = False
    while total < max_bytes:
        chunk = resp.read(min(8192, max_bytes - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total >= max_bytes:
        truncated = True
    body_text = b"".join(chunks).decode("utf-8", errors="replace")
    return {
        "headers": headers,
        "body": body_text[:6000],
        "bytes_read": total,
        "stream_mode": "buffered",
        "truncated_stream": truncated,
        "sse_events": [],
    }


def _should_ignore_tls(args: dict | None = None) -> bool:
    if isinstance(args, dict) and bool(args.get("insecure")):
        return True
    return (
        os.environ.get("ARTEX_INSECURE_TLS", "").strip() == "1"
        or os.environ.get("BURP_INSECURE_TLS", "").strip() == "1"
    )


def _extract_cookie_from_headers(headers: dict, cname: str) -> str:
    if not headers or not cname:
        return ""
    for hk, hv in headers.items():
        if str(hk).lower() == "set-cookie":
            raw_val = str(hv or "")
            parts = re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+.^_`|~-]+=)", raw_val)
            for part in parts:
                m = re.match(rf"^\s*{re.escape(cname)}=([^;\r\n]*)", part.strip())
                if m:
                    return m.group(1).strip()
    return ""


def _replay_raw_bytes_via_proxy_or_direct(
    raw_bytes: bytes,
    target_host: str,
    target_port: int,
    use_https: bool,
    proxy_host: str,
    proxy_port: int,
    stream_wait_sec: float = 2.5,
    insecure: bool = False,
) -> dict:
    """Replay exact raw HTTP wire bytes through Burp Proxy (:8080) or direct TLS/TCP socket."""
    import ssl

    def _exchange(sock: socket.socket) -> dict:
        sock.settimeout(max(2.0, min(float(stream_wait_sec or 2.5) + 3.0, 12.0)))
        sock.sendall(raw_bytes)
        deadline = time.monotonic() + max(0.3, min(float(stream_wait_sec or 2.5), 10.0))
        buf = bytearray()
        headers_done = False
        header_end = -1
        is_sse = False
        while time.monotonic() < deadline and len(buf) < 65536:
            try:
                sock.settimeout(0.3 if headers_done and is_sse else 2.5)
                chunk = sock.recv(4096)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            buf.extend(chunk)
            if not headers_done:
                idx = buf.find(b"\r\n\r\n")
                if idx != -1:
                    headers_done = True
                    header_end = idx
                    hdr_text = bytes(buf[:idx]).decode("iso-8859-1", errors="replace")
                    is_sse = "text/event-stream" in hdr_text.lower()
                    if not is_sse and "content-length:" in hdr_text.lower():
                        m = re.search(r"(?im)^content-length:\s*(\d+)", hdr_text)
                        if m and len(buf) >= idx + 4 + int(m.group(1)):
                            break
        raw_resp = bytes(buf)
        if header_end == -1:
            return {"status_code": 0, "reason": "", "headers": {}, "body": raw_resp.decode("utf-8", errors="replace")[:6000], "stream_mode": "raw_socket", "sse_events": []}
        hdr_lines = raw_resp[:header_end].decode("iso-8859-1", errors="replace").split("\r\n")
        parts = hdr_lines[0].split(" ", 2)
        status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        reason = parts[2] if len(parts) >= 3 else ""
        hdrs = {}
        for line in hdr_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip()] = v.strip()
        body_text = raw_resp[header_end + 4:].decode("utf-8", errors="replace")
        return {
            "status_code": status_code,
            "reason": reason,
            "headers": hdrs,
            "body": body_text[:6000],
            "stream_mode": "sse_bounded" if is_sse else "raw_socket",
            "sse_events": parse_sse_events(body_text) if is_sse else [],
        }

    scheme_raw = "https" if use_https else "http"
    has_proxy = bool(proxy_host and proxy_port)
    allow_int = _allow_internal()
    _enforce_program_profile(f"{scheme_raw}://{_fmt_host_port(target_host, int(target_port))}/", skip_dns=has_proxy)
    _shared_check_ssrf_host(target_host, allow_internal=allow_int, skip_dns=has_proxy)

    # Try tunneling via Burp Proxy first
    try:
        if not _probe_tcp(proxy_host, proxy_port, timeout=0.25):
            raise ConnectionRefusedError(f"Burp proxy {proxy_host}:{proxy_port} not listening")
        sock = socket.create_connection((proxy_host, proxy_port), timeout=4.0)
        try:
            if use_https:
                connect_req = f"CONNECT {_fmt_host_port(target_host, int(target_port))} HTTP/1.1\r\nHost: {_fmt_host_port(target_host, int(target_port))}\r\n\r\n".encode("ascii")
                sock.sendall(connect_req)
                tunnel_resp = sock.recv(4096)
                if b" 200 " not in tunnel_resp.split(b"\r\n", 1)[0]:
                    raise RuntimeError(f"Proxy CONNECT rejected: {tunnel_resp[:120]!r}")
                ctx = ssl.create_default_context()
                if insecure or _should_ignore_tls():
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=target_host)
            resp_data = _exchange(sock)
            return {"status": "success", "source": "burp_proxy_raw", "proxied_through_burp": True, "response": resp_data}
        finally:
            try:
                sock.close()
            except Exception:
                pass
    except Exception as proxy_err:
        scheme_raw = "https" if use_https else "http"
        _enforce_program_profile(f"{scheme_raw}://{_fmt_host_port(target_host, int(target_port))}/", skip_dns=False)
        _shared_check_ssrf_host(target_host, allow_internal=allow_int, skip_dns=False)
        dial_host = target_host
        infos = socket.getaddrinfo(target_host.strip("[]"), int(target_port), type=socket.SOCK_STREAM)
        resolved_ips = [ai[4][0].split("%")[0] for ai in infos if ai[4]]
        if not resolved_ips:
            raise ValueError(f"SSRF Guard: DNS resolution returned no addresses for {target_host!r}")
        for rip in resolved_ips:
            _shared_check_ssrf_host(rip, allow_internal=allow_int, skip_dns=True)
        dial_host = resolved_ips[0]
        sock = socket.create_connection((dial_host, int(target_port)), timeout=5.0)
        try:
            if use_https:
                ctx = ssl.create_default_context()
                if insecure or _should_ignore_tls():
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=target_host)
            resp_data = _exchange(sock)
            return {"status": "fallback_direct", "source": "direct_raw_socket", "proxied_through_burp": False, "proxy_error": str(proxy_err), "response": resp_data}
        finally:
            try:
                sock.close()
            except Exception:
                pass


def _apply_repeater_macro_chain(raw_request, prereq_request, extract_vars):
    """Execute prerequisite request A, extract dynamic tokens/nonces, and substitute {{VAR}} in request B."""
    if not isinstance(prereq_request, dict) or not raw_request:
        return raw_request, {}
    pre_res = handle_burp_send_repeater(prereq_request)
    pre_resp = pre_res.get("response") if isinstance(pre_res, dict) else None
    if not isinstance(pre_resp, dict):
        return raw_request, {}
    pre_body = str(pre_resp.get("body", "") or "")
    pre_hdrs = pre_resp.get("headers") or {}
    extracted = {}
    for var_name, rule in (extract_vars or {}).items():
        if not isinstance(rule, dict):
            continue
        val = ""
        if rule.get("regex"):
            m = re.search(str(rule["regex"]), pre_body)
            if m:
                val = m.group(1) if m.groups() else m.group(0)
        elif rule.get("cookie"):
            cname = str(rule["cookie"])
            val = _extract_cookie_from_headers(pre_hdrs, cname)
        elif rule.get("json_field"):
            try:
                parsed = json.loads(pre_body)
                cur = parsed
                for part in str(rule["json_field"]).split("."):
                    if isinstance(cur, dict) and part in cur:
                        cur = cur[part]
                    else:
                        cur = None
                        break
                if cur is not None:
                    val = str(cur)
            except Exception:
                pass
        if val:
            extracted[str(var_name)] = val
            raw_request = raw_request.replace("{{" + str(var_name) + "}}", val)
    return raw_request, extracted


def handle_burp_send_repeater(args):
    raw_request = args.get("raw_request", "")
    macro_extracted = {}
    if isinstance(args.get("prereq_request"), dict):
        raw_request, macro_extracted = _apply_repeater_macro_chain(
            raw_request, args.get("prereq_request"), args.get("extract_vars") or {}
        )
    target_host = args.get("target_host", "")
    target_port = args.get("target_port")
    use_https = bool(args.get("use_https", False))
    http_version = str(args.get("http_version", "1") or "1").strip()
    create_tab = bool(args.get("create_tab", False))
    tab_name = args.get("tab_name", "") or f"ARTEX {target_host}"
    stream_wait_sec = float(args.get("stream_wait_sec", 2.5) or 2.5)
    raw_bytes_b64 = str(args.get("raw_bytes_b64", "") or "").strip()

    if not target_port:
        target_port = 443 if use_https else 80

    parsed_req = _split_raw_http(raw_request)
    if not parsed_req and not raw_bytes_b64:
        return {"error": "Invalid raw HTTP request"}
    method, path, header_pairs, body = parsed_req or ("GET", "/", [], "")

    scheme = "https" if use_https else "http"
    target_full_url = f"{scheme}://{_fmt_host_port(target_host, int(target_port))}{path}"
    _check_burp_target_url(target_full_url, method=method, skip_dns=True)

    crlf_raw = raw_request.replace("\r\n", "\n").replace("\n", "\r\n")
    if crlf_raw and not crlf_raw.endswith("\r\n") and not body:
        crlf_raw += "\r\n\r\n"

    tab_created = False
    if create_tab and crlf_raw:
        tab_ok, _, _, _ = _call_official_burp_mcp(
            "create_repeater_tab",
            {
                "content": crlf_raw,
                "targetHostname": target_host,
                "targetPort": int(target_port),
                "usesHttps": use_https,
                "tabName": tab_name,
            },
        )
        tab_created = tab_ok

    proxy_url = get_proxy_url()
    parsed_proxy = urlparse(proxy_url)
    proxy_host = parsed_proxy.hostname or "127.0.0.1"
    proxy_port = parsed_proxy.port or 8080

    if raw_bytes_b64:
        try:
            raw_wire = base64.b64decode(raw_bytes_b64, validate=True)
        except Exception as b64_err:
            return {"error": f"Invalid raw_bytes_b64: {b64_err}"}
        res = _replay_raw_bytes_via_proxy_or_direct(
            raw_wire, target_host, int(target_port), use_https, proxy_host, proxy_port,
            stream_wait_sec=stream_wait_sec, insecure=_should_ignore_tls(args),
        )
        res["repeater_tab_created"] = tab_created
        return res

    wants_sse = any(k.lower() == "accept" and "text/event-stream" in v.lower() for k, v in header_pairs)

    # 1. Try Official Burp MCP send_http1_request / send_http2_request unless SSE streaming requires bounded proxy read
    if not wants_sse:
        mcp_tool = "send_http2_request" if http_version.startswith("2") else "send_http1_request"
        if http_version.startswith("2"):
            pseudo_headers = {k.lower(): v for k, v in header_pairs}
            mcp_args = {
                "pseudoHeaders": {
                    ":method": method,
                    ":path": path,
                    ":scheme": "https" if use_https else "http",
                    ":authority": pseudo_headers.get("host", target_host),
                },
                "headers": {k: v for k, v in header_pairs if k.lower() != "host"},
                "requestBody": body,
                "targetHostname": target_host,
                "targetPort": int(target_port),
                "usesHttps": use_https,
            }
        else:
            mcp_args = {
                "content": crlf_raw,
                "targetHostname": target_host,
                "targetPort": int(target_port),
                "usesHttps": use_https,
            }

        ok, mcp_url, mcp_payload, _ = _call_official_burp_mcp(mcp_tool, mcp_args, timeout=12.0)
        if ok:
            return {
                "status": "success",
                "source": "official_burp_mcp",
                "mcp_url": mcp_url,
                "proxied_through_burp": True,
                "repeater_tab_created": tab_created,
                "response": mcp_payload if isinstance(mcp_payload, dict) else {"raw": str(mcp_payload)[:6000]},
            }

    # 2. Proxy dispatch through Burp :8080 with bounded SSE streaming support
    scheme = "https" if use_https else "http"
    target_full_url = f"{scheme}://{_fmt_host_port(target_host, int(target_port))}{path}"
    _check_burp_target_url(target_full_url, method=method, skip_dns=True)
    body_bytes = body.encode("utf-8") if body else None
    header_dict = {}
    for k, v in header_pairs:
        if k.lower() == "content-length":
            continue
        if k in header_dict and k.lower() == "cookie":
            header_dict[k] = header_dict[k] + "; " + v
        else:
            header_dict[k] = v

    def _build_resp_payload(status_code, reason, captured):
        return {
            "status_code": status_code,
            "reason": reason,
            "headers": captured["headers"],
            "body": captured["body"],
            "bytes_read": captured["bytes_read"],
            "stream_mode": captured["stream_mode"],
            "truncated_stream": captured["truncated_stream"],
            "sse_events": captured["sse_events"],
        }

    _check_burp_target_url(target_full_url, method=method, skip_dns=True)
    try:
        if not _probe_tcp(proxy_host, proxy_port, timeout=0.25):
            raise ConnectionRefusedError(f"Burp proxy {proxy_host}:{proxy_port} not listening")
        proxy_handler = urllib.request.ProxyHandler({
            "http": f"http://{proxy_host}:{proxy_port}",
            "https": f"http://{proxy_host}:{proxy_port}",
        })
        p_handlers = [_ScopedRedirectHandler(skip_dns=True), proxy_handler]
        if _should_ignore_tls(args):
            p_ctx = ssl.create_default_context()
            p_ctx.check_hostname = False
            p_ctx.verify_mode = ssl.CERT_NONE
            p_handlers.append(urllib.request.HTTPSHandler(context=p_ctx))
        opener = urllib.request.build_opener(*p_handlers)
        req = urllib.request.Request(target_full_url, data=body_bytes, headers=header_dict, method=method)
        with opener.open(req, timeout=10) as resp:
            captured = _read_http_response_bounded(resp, stream_wait_sec=stream_wait_sec)
            return {
                "status": "success",
                "source": "burp_proxy",
                "proxy_url": proxy_url,
                "proxied_through_burp": True,
                "repeater_tab_created": tab_created,
                "macro_extracted": macro_extracted,
                "response": _build_resp_payload(resp.status, resp.reason, captured),
            }
    except urllib.error.HTTPError as e:
        captured = _read_http_response_bounded(e, stream_wait_sec=stream_wait_sec)
        return {
            "status": "success",
            "source": "burp_proxy",
            "proxy_url": proxy_url,
            "proxied_through_burp": True,
            "repeater_tab_created": tab_created,
            "macro_extracted": macro_extracted,
            "response": _build_resp_payload(e.code, e.reason, captured),
        }
    except Exception as e:
        try:
            _check_burp_target_url(target_full_url, method=method)
            d_handlers = [_ScopedRedirectHandler()]
            if _should_ignore_tls(args):
                d_ctx = ssl.create_default_context()
                d_ctx.check_hostname = False
                d_ctx.verify_mode = ssl.CERT_NONE
                d_handlers.append(urllib.request.HTTPSHandler(context=d_ctx))
            opener_direct = urllib.request.build_opener(*d_handlers)
            req = urllib.request.Request(target_full_url, data=body_bytes, headers=header_dict, method=method)
            with opener_direct.open(req, timeout=10) as resp:
                captured = _read_http_response_bounded(resp, stream_wait_sec=stream_wait_sec)
                return {
                    "status": "fallback_direct",
                    "proxied_through_burp": False,
                    "proxy_error": str(e),
                    "macro_extracted": macro_extracted,
                    "response": _build_resp_payload(resp.status, resp.reason, captured),
                }
        except urllib.error.HTTPError as direct_http_err:
            captured = _read_http_response_bounded(direct_http_err, stream_wait_sec=stream_wait_sec)
            return {
                "status": "fallback_direct",
                "proxied_through_burp": False,
                "proxy_error": str(e),
                "macro_extracted": macro_extracted,
                "response": _build_resp_payload(direct_http_err.code, direct_http_err.reason, captured),
            }
        except Exception as direct_err:
            return {
                "error": f"Failed to replay request: {e} (direct fallback error: {direct_err})"
            }


def handle_burp_send_intruder(args):
    raw_request = args.get("raw_request", "")
    target_host = args.get("target_host", "")
    use_https = bool(args.get("use_https", False))
    target_port = int(args.get("target_port") or (443 if use_https else 80))
    tab_name = args.get("tab_name") or f"ARTEX Intruder {target_host}"
    crlf_raw = raw_request.replace("\r\n", "\n").replace("\n", "\r\n")

    ok, mcp_url, payload, err = _call_official_burp_mcp(
        "send_to_intruder",
        {
            "content": crlf_raw,
            "targetHostname": target_host,
            "targetPort": target_port,
            "usesHttps": use_https,
            "tabName": tab_name,
        },
    )
    if ok:
        return {
            "status": "sent_to_intruder",
            "source": "official_burp_mcp",
            "mcp_url": mcp_url,
            "tab_name": tab_name,
            "result": payload,
        }
    return {
        "status": "diagnostic",
        "message": f"Official Burp MCP Intruder dispatch unavailable ({err}). Ensure Burp MCP Server (:9876) is enabled.",
    }


def _resolve_scan_config_name(raw_cfg: str) -> str:
    key = (raw_cfg or "").strip().lower()
    if not key:
        return "Crawl and audit - Balanced"
    return COMMON_SCAN_CONFIGS.get(key, raw_cfg.strip())


def handle_burp_active_scan(args):
    urls = [u for u in (args.get("urls") or []) if isinstance(u, str) and u.strip()]
    target_url = (args.get("target_url") or "").strip()
    if target_url and target_url not in urls:
        urls.insert(0, target_url)
    if not urls:
        return {"error": "target_url or urls is required"}

    for u in urls:
        _check_burp_target_url(u, method="GET", skip_dns=True)

    scan_config = _resolve_scan_config_name(args.get("scan_config", ""))
    scope_include = args.get("scope_include") or []
    scope_exclude = args.get("scope_exclude") or []
    app_logins = args.get("application_logins") or []
    insertion_points = args.get("insertion_points") or []
    scan_config_json = args.get("scan_configuration_json")
    resource_pool = str(args.get("resource_pool", "") or "").strip()

    for inc_u in scope_include:
        if isinstance(inc_u, str) and "://" in inc_u:
            _check_burp_target_url(inc_u, method="GET", skip_dns=True)

    include_rules = [{"rule": u, "type": "SimpleScopeRule"} for u in (scope_include or urls)]
    scan_configs = [{"name": scan_config, "type": "NamedConfiguration"}]
    if isinstance(scan_config_json, dict) and scan_config_json:
        scan_configs = [{"config": json.dumps(scan_config_json), "type": "CustomConfiguration"}]
    elif isinstance(scan_config_json, str) and scan_config_json.strip():
        scan_configs = [{"config": scan_config_json.strip(), "type": "CustomConfiguration"}]

    payload = {
        "urls": urls,
        "scope": {
            "include": include_rules,
        },
        "scan_configurations": scan_configs,
    }
    if resource_pool:
        payload["resource_pool"] = resource_pool
    if insertion_points:
        payload["insertion_points"] = insertion_points
    if scope_exclude:
        payload["scope"]["exclude"] = [{"rule": u, "type": "SimpleScopeRule"} for u in scope_exclude]
    if app_logins:
        payload["application_logins"] = [
            {
                "username": l.get("username", ""),
                "password": l.get("password", ""),
                "label": l.get("label", "ARTEX Session"),
                "type": l.get("type", "UsernameAndPasswordLogin"),
            }
            for l in app_logins if isinstance(l, dict)
        ]

    rest_url = get_rest_url()
    try:
        status, headers, body = _rest_request("POST", "/v0.1/scan", payload=payload, timeout=8.0, base_url=rest_url)
        location = headers.get("Location") or headers.get("location") or ""
        task_id = location.rstrip("/").split("/")[-1] if location else str((body or {}).get("task_id", ""))
        _record_scan_task(task_id, urls, scan_config)
        return {
            "status": "scan_initiated",
            "task_id": task_id,
            "urls": urls,
            "target_url": urls[0],
            "scan_config": scan_config,
            "insertion_points": insertion_points,
            "rest_api_url": rest_url,
            "response_code": status,
        }
    except Exception as e:
        return {
            "status": "error",
            "target_url": urls[0],
            "rest_api_url": rest_url,
            "message": f"Could not connect to Burp REST API at {rest_url}/v0.1/scan: {e}",
            "hint": "Ensure Burp Suite Pro REST API is enabled (User/Project Options -> Misc -> REST API, port 1337; or set BURP_HOST=host.docker.internal inside Docker).",
        }


def handle_burp_scan_status(args):
    task_id = str(args.get("task_id") or "").strip()
    state = _load_state()
    task_ids = [task_id] if task_id else [str(t.get("task_id")) for t in state.get("scan_tasks", []) if t.get("task_id")]
    if not task_ids:
        return {
            "status": "diagnostic",
            "message": "No tracked scan task_id found. Call web_burp_active_scan first or pass an explicit task_id.",
            "tasks": [],
        }

    rest_url = get_rest_url()
    tasks_out = []
    for tid in task_ids:
        try:
            _, _, body = _rest_request("GET", f"/v0.1/scan/{tid}", timeout=5.0, base_url=rest_url)
            tasks_out.append({
                "task_id": tid,
                "scan_status": body.get("scan_status", "unknown"),
                "scan_metrics": body.get("scan_metrics", {}),
                "issue_events_count": len(body.get("issue_events", [])),
            })
        except Exception as e:
            tasks_out.append({
                "task_id": tid,
                "scan_status": "error",
                "error": str(e),
            })
    return {
        "status": "success",
        "rest_api_url": rest_url,
        "tasks": tasks_out,
    }


def _decode_burp_b64(val: str, max_len: int = 800) -> str:
    if not val or not isinstance(val, str):
        return ""
    try:
        raw = base64.b64decode(val, validate=True).decode("utf-8", errors="replace")
        return raw[:max_len]
    except Exception:
        return val[:max_len]


def _normalize_issue(raw_issue: dict, source: str, include_evidence: bool) -> dict:
    iss = raw_issue.get("issue", raw_issue) if isinstance(raw_issue, dict) else {}
    origin = iss.get("origin", "")
    path = iss.get("path", "")
    url = iss.get("url") or (f"{origin.rstrip('/')}{path}" if origin else path)
    evidence_out = []
    if include_evidence:
        for ev in (iss.get("evidence") or [])[:2]:
            if not isinstance(ev, dict):
                continue
            rr = ev.get("request_response") or ev
            req_b64 = rr.get("request")
            resp_b64 = rr.get("response")
            if isinstance(req_b64, list) and req_b64:
                req_b64 = req_b64[0].get("data", "") if isinstance(req_b64[0], dict) else ""
            if isinstance(resp_b64, list) and resp_b64:
                resp_b64 = resp_b64[0].get("data", "") if isinstance(resp_b64[0], dict) else ""
            evidence_out.append({
                "type": ev.get("type", ""),
                "request": _decode_burp_b64(req_b64 or ""),
                "response": _decode_burp_b64(resp_b64 or ""),
            })
    return {
        "name": iss.get("name", "Unknown Burp Issue"),
        "url": url,
        "origin": origin,
        "path": path,
        "severity": iss.get("severity", "Information"),
        "confidence": iss.get("confidence", "Tentative"),
        "description": (iss.get("description") or iss.get("issue_background") or "")[:1500],
        "remediation": (iss.get("remediation") or iss.get("remediation_background") or "")[:1000],
        "evidence": evidence_out,
        "source": source,
    }


def handle_burp_get_scan_issues(args):
    task_id = str(args.get("task_id") or "").strip()
    url_prefix = args.get("url_prefix", "")
    severity = args.get("severity", "")
    confidence = args.get("confidence", "")
    include_evidence = bool(args.get("include_evidence", True))

    collected = []
    sources_used = []
    errors = []

    # 1. Stock Burp Suite Pro REST API: GET /v0.1/scan/{task_id} issue_events
    rest_url = get_rest_url()
    state = _load_state()
    task_ids = [task_id] if task_id else [str(t.get("task_id")) for t in state.get("scan_tasks", []) if t.get("task_id")]
    for tid in task_ids:
        try:
            _, _, body = _rest_request("GET", f"/v0.1/scan/{tid}", timeout=5.0, base_url=rest_url)
            if "rest_scan_task" not in sources_used:
                sources_used.append("rest_scan_task")
            for ev in body.get("issue_events", []):
                collected.append(_normalize_issue(ev, f"rest_scan_task:{tid}", include_evidence))
        except Exception as e:
            errors.append(f"scan/{tid}: {e}")

    # 2. Official PortSwigger Burp MCP Server get_scanner_issues
    if not task_id:
        ok, mcp_url, payload, mcp_err = _call_official_burp_mcp("get_scanner_issues", {"count": 100, "offset": 0})
        if ok:
            sources_used.append("official_burp_mcp")
            raw_list = payload if isinstance(payload, list) else payload.get("issues", [payload]) if isinstance(payload, dict) else []
            for raw in raw_list:
                if isinstance(raw, dict):
                    collected.append(_normalize_issue(raw, "official_burp_mcp", include_evidence))
        elif mcp_err:
            errors.append(f"mcp: {mcp_err}")

    # 3. Legacy community REST endpoint /v0.1/scan/issues
    if not task_id and not collected:
        try:
            _, _, data = _rest_request("GET", "/v0.1/scan/issues", timeout=4.0, base_url=rest_url)
            sources_used.append("burp_rest_issues")
            for raw in data.get("issues", []):
                collected.append(_normalize_issue(raw, "burp_rest_issues", include_evidence))
        except Exception as e:
            errors.append(f"scan/issues: {e}")

    filtered = []
    seen = set()
    for iss in collected:
        iss_url = iss.get("url", "")
        if url_prefix and not iss_url.startswith(url_prefix):
            continue
        if severity and iss.get("severity", "").lower() != severity.lower():
            continue
        if confidence and iss.get("confidence", "").lower() != confidence.lower():
            continue
        dedup_key = (iss.get("name"), iss_url, iss.get("severity"))
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        filtered.append(iss)

    if not sources_used:
        return {
            "status": "diagnostic",
            "message": f"Burp scanner issue sources unavailable: {'; '.join(errors) if errors else 'no active scan tasks or MCP connection'}",
            "issues": [],
        }

    return {
        "status": "success",
        "sources": sources_used,
        "total_issues": len(filtered),
        "issues": filtered,
    }


def handle_burp_generate_collaborator(args):
    label = (args.get("custom_label") or "artex-oob").strip()
    rest_url = get_rest_url()
    for path in ("/v0.1/collaborator/generate", "/v0.1/collaborator/payload"):
        try:
            _, _, body = _rest_request("POST", path, payload={"label": label}, timeout=4.0, base_url=rest_url)
            payload_id = body.get("payload") or body.get("payload_id") or body.get("domain") or ""
            if payload_id:
                state = _load_state()
                state["collaborator_payloads"].append({"payload_id": payload_id, "label": label, "ts": int(time.time())})
                _save_state(state)
                return {"status": "success", "source": "burp_rest_api", "payload_id": payload_id, "label": label}
        except Exception:
            pass
    return {
        "status": "diagnostic",
        "message": "Collaborator generator REST endpoint unavailable; pass an active Burp Collaborator subdomain from Burp Pro UI or Collaborator extension directly to burp_poll_collaborator.",
    }


def handle_burp_poll_collaborator(args):
    payload_id = str(args.get("payload_id", "") or "").strip()
    rest_url = get_rest_url()
    parsed_rest = urllib.parse.urlparse(rest_url)
    if parsed_rest.scheme.lower() not in ("http", "https") or not parsed_rest.hostname:
        return {"status": "diagnostic", "payload_id": payload_id, "message": "Invalid Burp REST URL", "interactions": []}
    endpoint = f"/v0.1/collaborator/interactions?payload={urllib.parse.quote(payload_id, safe='')}"
    try:
        _, _, data = _rest_request("GET", endpoint, timeout=5.0, base_url=rest_url)
        return {
            "status": "success",
            "payload_id": payload_id,
            "interactions": data.get("interactions", []),
        }
    except Exception as e:
        return {
            "status": "diagnostic",
            "payload_id": payload_id,
            "message": f"Collaborator poll endpoint returned: {e}",
            "interactions": [],
        }


def handle_burp_get_sitemap(args):
    url_prefix = args.get("url_prefix", "")
    limit = int(args.get("limit", 200) or 200)
    rest_url = get_rest_url()

    # 1. Try REST /v0.1/sitemap first
    try:
        _, _, data = _rest_request("GET", "/v0.1/sitemap", timeout=4.0, base_url=rest_url)
        return {"status": "success", "source": "burp_rest_api", "sitemap": data}
    except Exception:
        pass

    # 2. Synthesize hierarchical sitemap from Official Burp MCP proxy history
    ok, mcp_url, payload, err = _fetch_mcp_history_items(re.escape(url_prefix) if url_prefix else "", limit, 0, False)
    if ok:
        tree = {}
        raw_items = payload if isinstance(payload, list) else payload.get("items", [payload]) if isinstance(payload, dict) else []
        for raw in raw_items:
            tx = _parse_proxy_item(raw)
            u = tx.get("url", "")
            if not u or (url_prefix and not u.startswith(url_prefix)):
                continue
            p = urlparse(u)
            origin = f"{p.scheme}://{p.netloc}"
            tree.setdefault(origin, set()).add(f"{tx.get('method', 'GET')} {p.path or '/'}")
        sitemap = [{"origin": k, "endpoints": sorted(v)} for k, v in sorted(tree.items())]
        return {
            "status": "success",
            "source": "official_burp_mcp_synthesized",
            "mcp_url": mcp_url,
            "origins": len(sitemap),
            "sitemap": sitemap,
        }

    return {
        "status": "diagnostic",
        "message": f"Burp sitemap unavailable from REST ({rest_url}) and Official MCP ({err})",
        "sitemap": [],
    }


def _wildcard_to_burp_regex(rule: str) -> tuple[str, str]:
    cleaned = rule.strip().lower()
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or cleaned
    cleaned = cleaned.rstrip(".")
    had_wild = cleaned.startswith("*.")
    base = cleaned
    while base.startswith("*."):
        base = base[2:]
    escaped = re.escape(base)
    host_regex = f"^(?:.+\\.)?{escaped}$" if had_wild else f"^{escaped}$"
    return host_regex, f"https?://{base}.*"


def _cidr_to_burp_regex(cidr: str) -> str:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        if net.prefixlen >= 24 and net.version == 4:
            octets = str(net.network_address).split(".")[:3]
            return f"^{re.escape('.'.join(octets))}\\.\\d+$"
        if net.prefixlen >= 16 and net.version == 4:
            octets = str(net.network_address).split(".")[:2]
            return f"^{re.escape('.'.join(octets))}\\.\\d+\\.\\d+$"
        return f"^{re.escape(str(net.network_address).split(':')[0])}.*$"
    except Exception:
        return f"^{re.escape(cidr.strip())}$"


def handle_burp_sync_scope(args):
    in_scope = [s.strip() for s in (args.get("in_scope_domains") or []) if isinstance(s, str) and s.strip()]
    out_scope = [s.strip() for s in (args.get("out_of_scope_domains") or []) if isinstance(s, str) and s.strip()]
    scope_cidrs = [c.strip() for c in (args.get("scope_cidrs") or []) if isinstance(c, str) and c.strip()]
    scope_ports = [int(p) for p in (args.get("scope_ports") or []) if str(p).isdigit()]
    program_handle = str(args.get("program_handle", "") or "").strip()
    apply_cfg = bool(args.get("apply", True))
    if not in_scope and not scope_cidrs:
        return {"error": "in_scope_domains or scope_cidrs is required"}

    include_rules = []
    for dom in in_scope:
        host_rx, prefix_url = _wildcard_to_burp_regex(dom)
        include_rules.append({
            "enabled": True,
            "host": host_rx,
            "protocol": "any",
            "prefix_hint": prefix_url,
        })
    for cidr in scope_cidrs:
        include_rules.append({
            "enabled": True,
            "host": _cidr_to_burp_regex(cidr),
            "protocol": "any",
            "prefix_hint": cidr,
        })
    exclude_rules = []
    for dom in out_scope:
        host_rx, prefix_url = _wildcard_to_burp_regex(dom)
        exclude_rules.append({
            "enabled": True,
            "host": host_rx,
            "protocol": "any",
            "prefix_hint": prefix_url,
        })

    burp_target_scope = {
        "target": {
            "scope": {
                "advanced_mode": True,
                "include": [{"enabled": r["enabled"], "host": r["host"], "protocol": r["protocol"]} for r in include_rules],
                "exclude": [{"enabled": r["enabled"], "host": r["host"], "protocol": r["protocol"]} for r in exclude_rules],
            }
        }
    }

    applied = False
    mcp_note = ""
    if apply_cfg:
        ok, mcp_url, _, err = _call_official_burp_mcp(
            "set_project_options",
            {"json": json.dumps(burp_target_scope)},
        )
        if ok:
            applied = True
            mcp_note = f"Applied live via {mcp_url}"
        else:
            mcp_note = f"MCP set_project_options unavailable ({err}); generated Burp Target Scope JSON config"

    return {
        "status": "success" if applied else "generated",
        "applied_live": applied,
        "note": mcp_note,
        "include_count": len(include_rules),
        "exclude_count": len(exclude_rules),
        "scope_cidrs": scope_cidrs,
        "scope_ports": scope_ports,
        "program_handle": program_handle,
        "burp_project_options": burp_target_scope,
    }


def _try_decode_base64(text: str) -> tuple[bytes | None, str]:
    cleaned = text.strip()
    if len(cleaned) < 4 or cleaned.startswith("/") or "://" in cleaned or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", cleaned):
        return None, ""
    is_urlsafe = "-" in cleaned or "_" in cleaned
    padded = cleaned + ("=" * (-len(cleaned) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii")) if is_urlsafe else base64.b64decode(padded.encode("ascii"), validate=True)
        return raw, ("base64url" if is_urlsafe else "base64")
    except Exception:
        return None, ""


def _decode_jwt_preview(token: str) -> dict | None:
    parts = token.strip().split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return None
    if not all(re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in parts if p):
        return None
    try:
        hdr_bytes = base64.urlsafe_b64decode((parts[0] + "=" * (-len(parts[0]) % 4)).encode("ascii"))
        pay_bytes = base64.urlsafe_b64decode((parts[1] + "=" * (-len(parts[1]) % 4)).encode("ascii"))
        hdr = json.loads(hdr_bytes.decode("utf-8"))
        pay = json.loads(pay_bytes.decode("utf-8"))
        if isinstance(hdr, dict) and isinstance(pay, dict):
            return {"header": hdr, "payload": pay, "signature_b64url": parts[2]}
    except Exception:
        return None
    return None


def _unwrap_layered_data(data: str, max_depth: int = 6) -> dict:
    layers = []
    cur = data
    parsed_json = None
    for depth in range(max_depth):
        jwt_obj = _decode_jwt_preview(cur)
        if jwt_obj is not None:
            layers.append({"layer": depth, "encoding": "jwt", "decoded": jwt_obj})
            parsed_json = jwt_obj
            break

        unquoted = urllib.parse.unquote(cur)
        if unquoted != cur:
            layers.append({"layer": depth, "encoding": "url", "decoded": unquoted[:4000]})
            cur = unquoted
            continue

        try:
            obj = json.loads(cur)
            if isinstance(obj, (dict, list)):
                layers.append({"layer": depth, "encoding": "json", "decoded": obj})
                parsed_json = obj
                break
        except Exception:
            pass

        if len(cur) >= 4 and len(cur) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cur.strip()) and any(c in "abcdefABCDEF" for c in cur):
            try:
                raw_hex = bytes.fromhex(cur.strip())
                txt = raw_hex.decode("utf-8")
                if txt.isprintable():
                    layers.append({"layer": depth, "encoding": "hex", "decoded": txt[:4000]})
                    cur = txt
                    continue
            except Exception:
                pass

        raw_b64, b64_kind = _try_decode_base64(cur)
        if raw_b64 is not None:
            if raw_b64[:2] == b"\x1f\x8b":
                try:
                    raw_b64 = gzip.decompress(raw_b64)
                    b64_kind = b64_kind + "+gzip"
                except Exception:
                    pass
            try:
                decoded_str = raw_b64.decode("utf-8")
                if all((ch.isprintable() or ch in "\r\n\t") for ch in decoded_str):
                    layers.append({"layer": depth, "encoding": b64_kind, "decoded": decoded_str[:4000]})
                    cur = decoded_str
                    continue
            except UnicodeDecodeError:
                layers.append({"layer": depth, "encoding": b64_kind + "_binary", "hex": raw_b64.hex()[:1000]})
                break

        # If input is a full path/URL containing embedded eyJ... Base64-JSON segments, surface them cleanly
        embedded = re.findall(r"(eyJ[A-Za-z0-9_-]{8,}(?:={0,2}))", cur)
        if embedded and depth == 0:
            sub_decoded = []
            for seg in embedded[:5]:
                sub_raw, sub_kind = _try_decode_base64(seg)
                if sub_raw:
                    try:
                        sub_obj = json.loads(sub_raw.decode("utf-8"))
                        sub_decoded.append({"segment": seg, "encoding": sub_kind, "json": sub_obj})
                    except Exception:
                        pass
            if sub_decoded:
                layers.append({"layer": depth, "encoding": "embedded_base64_json", "segments": sub_decoded})
                parsed_json = sub_decoded[0]["json"] if len(sub_decoded) == 1 else sub_decoded
        break

    return {
        "input": data[:1000],
        "layers_count": len(layers),
        "layers": layers,
        "final_text": cur[:4000],
        "parsed_json": parsed_json,
    }


def _set_nested_value(obj: dict, dot_path: str, val):
    keys = [k for k in dot_path.split(".") if k]
    if not keys:
        return
    cur = obj
    for k in keys[:-1]:
        nxt = cur.get(k)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[k] = nxt
        cur = nxt
    cur[keys[-1]] = val


def handle_burp_decode_encode(args):
    import html as _html
    action = str(args.get("action", "unwrap") or "unwrap").strip().lower()
    data = str(args.get("data", "") or "")
    if not data:
        return {"error": "data is required"}

    if action in ("unwrap", "smart_decode", "decode"):
        return _unwrap_layered_data(data)

    if action == "encode":
        enc = str(args.get("encoding", "base64") or "base64").strip().lower()
        if enc == "url":
            out = urllib.parse.quote(data, safe="")
        elif enc == "double_url":
            out = urllib.parse.quote(urllib.parse.quote(data, safe=""), safe="")
        elif enc == "base64":
            out = base64.b64encode(data.encode("utf-8")).decode("ascii")
        elif enc == "base64url":
            out = base64.urlsafe_b64encode(data.encode("utf-8")).decode("ascii").rstrip("=")
        elif enc == "hex":
            out = data.encode("utf-8").hex()
        elif enc == "html":
            out = _html.escape(data, quote=True)
        else:
            return {"error": f"Unsupported encoding '{enc}'"}
        return {"action": "encode", "encoding": enc, "output": out}

    if action == "mutate_base64_json":
        mutations = args.get("mutations") or {}
        if not isinstance(mutations, dict) or not mutations:
            return {"error": "mutations object is required for mutate_base64_json"}

        # Detect standalone base64/base64url token or embedded segment inside URL/path
        target_token = data
        raw_b64, b64_kind = _try_decode_base64(data)
        embedded_match = None
        if raw_b64 is None:
            m = re.search(r"(eyJ[A-Za-z0-9_-]{8,}(?:={0,2}))", data)
            if not m:
                return {"error": "Could not locate Base64-JSON payload or embedded eyJ... segment"}
            embedded_match = m
            target_token = m.group(1)
            raw_b64, b64_kind = _try_decode_base64(target_token)
            if raw_b64 is None:
                return {"error": "Embedded token failed Base64 decoding"}

        try:
            obj = json.loads(raw_b64.decode("utf-8"))
        except Exception as e:
            return {"error": f"Decoded Base64 payload is not valid JSON: {e}"}
        if not isinstance(obj, dict):
            return {"error": "Decoded Base64 JSON root must be an object"}

        for k, v in mutations.items():
            _set_nested_value(obj, str(k), v)

        compact_json = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if b64_kind == "base64url":
            had_pad = target_token.endswith("=")
            new_tok = base64.urlsafe_b64encode(compact_json).decode("ascii")
            if not had_pad:
                new_tok = new_tok.rstrip("=")
        else:
            new_tok = base64.b64encode(compact_json).decode("ascii")

        mutated_input = data[:embedded_match.start(1)] + new_tok + data[embedded_match.end(1):] if embedded_match else new_tok
        return {
            "status": "mutated",
            "encoding": b64_kind,
            "original_token": target_token,
            "mutated_json": obj,
            "mutated_token": new_tok,
            "mutated_input": mutated_input,
        }

    return {"error": f"Unsupported action '{action}'. Use unwrap, encode, or mutate_base64_json."}


def handle_burp_intruder_run(args):
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import intruder_engine
    try:
        return intruder_engine.run_intruder_attack(args)
    except Exception as e:
        return {"error": f"Intruder execution error: {e}"}


def _normalize_mcp_list(payload) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        items = payload.get("items", payload.get("messages"))
        if isinstance(items, list):
            return items
        return [payload]
    return []


def handle_burp_organizer(args):
    action = str(args.get("action", "list") or "list").strip().lower()
    state = _load_state()
    queue = state.setdefault("organizer_items", [])

    if action == "list":
        mcp_items = []
        mcp_ok = False
        ok, _, payload, _ = _call_official_burp_mcp("get_organizer_items", {}, timeout=4.0)
        if ok:
            mcp_ok = True
            mcp_items = _normalize_mcp_list(payload)[:30]
        return {
            "status": "ok",
            "official_burp_mcp_organizer_reachable": mcp_ok,
            "burp_gui_organizer_items": mcp_items,
            "artex_queue_count": len(queue),
            "artex_organizer_queue": queue[-50:],
        }

    if action == "add":
        item = {
            "id": f"org-{len(queue)+1}-{int(time.time())}",
            "title": str(args.get("title", "") or args.get("url", "") or "Manual Investigation"),
            "url": str(args.get("url", "") or ""),
            "method": str(args.get("method", "GET") or "GET").upper(),
            "severity_hint": str(args.get("severity_hint", "Medium") or "Medium"),
            "notes": str(args.get("notes", "") or ""),
            "raw_request": str(args.get("raw_request", "") or "")[:4000],
            "added_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        queue.append(item)
        state["organizer_items"] = queue[-200:]
        _save_state(state)

        pushed_organizer = False
        pushed_repeater = False
        if bool(args.get("push_to_burp", False)) and item["raw_request"] and item["url"]:
            parsed = urlparse(item["url"])
            host = parsed.hostname or ""
            if host:
                _check_burp_target_url(item["url"], method=item["method"], skip_dns=True)
                use_https = parsed.scheme == "https"
                port = parsed.port or (443 if use_https else 80)
                raw_norm = item["raw_request"].replace("\r\n", "\n").replace("\n", "\r\n")
                # Prefer native Burp Organizer MCP tool if exposed; fallback to labeled Repeater tab.
                for org_tool in ("send_to_organizer", "add_organizer_item"):
                    ok_org, _, _, _ = _call_official_burp_mcp(
                        org_tool,
                        {
                            "content": raw_norm,
                            "request": raw_norm,
                            "targetHostname": host,
                            "targetPort": int(port),
                            "usesHttps": use_https,
                            "notes": f"[ARTEX] {item['title']} — {item['notes']}".strip(),
                        },
                    )
                    if ok_org:
                        pushed_organizer = True
                        break
                if not pushed_organizer:
                    ok_rep, _, _, _ = _call_official_burp_mcp(
                        "create_repeater_tab",
                        {
                            "content": raw_norm,
                            "targetHostname": host,
                            "targetPort": int(port),
                            "usesHttps": use_https,
                            "tabName": f"[ORG] {item['title'][:28]}",
                        },
                    )
                    pushed_repeater = ok_rep

        return {
            "status": "added",
            "item": item,
            "pushed_to_burp_organizer": pushed_organizer,
            "pushed_to_burp_repeater_tab": pushed_repeater,
            "artex_queue_count": len(state["organizer_items"]),
        }

    if action == "clear":
        cleared = len(queue)
        state["organizer_items"] = []
        _save_state(state)
        return {"status": "cleared", "removed_count": cleared}

    return {"error": f"Unsupported action '{action}'. Use list, add, or clear."}


def handle_burp_proxy_intercept(args):
    action = str(args.get("action", "status") or "status").strip().lower()
    if action == "status":
        ok, mcp_url, payload, err = _call_official_burp_mcp("get_proxy_intercept_state", {}, timeout=4.0)
        return {
            "status": "ok" if ok else "unavailable",
            "mcp_url": mcp_url,
            "intercept_state": payload if ok else None,
            "error": "" if ok else err,
        }
    if action == "set":
        enabled = bool(args.get("enabled", False))
        ok, mcp_url, payload, err = _call_official_burp_mcp(
            "set_proxy_intercept_state", {"intercepting": enabled}, timeout=4.0
        )
        return {
            "status": "updated" if ok else "unavailable",
            "enabled": enabled,
            "mcp_url": mcp_url,
            "result": payload if ok else None,
            "error": "" if ok else err,
        }
    if action == "match_replace_add":
        rule = args.get("rule")
        if not isinstance(rule, dict) or not rule:
            return {"error": "rule object is required for match_replace_add"}
        new_rule = {
            "enabled": bool(rule.get("enabled", True)),
            "is_simple_match": bool(rule.get("is_simple_match", False)),
            "rule_type": str(rule.get("rule_type", "request_header")),
            "string_match": str(rule.get("string_match", "")),
            "string_replace": str(rule.get("string_replace", "")),
            "comment": str(rule.get("comment", "ARTEX automated rule")),
        }
        cfg_snippet = _merge_match_replace_rules([new_rule])
        ok, mcp_url, _, err = _call_official_burp_mcp(
            "set_project_options", {"json": json.dumps(cfg_snippet)}, timeout=5.0
        )
        return {
            "status": "applied" if ok else "generated",
            "applied_live": ok,
            "mcp_url": mcp_url,
            "rule_config": cfg_snippet,
            "note": "" if ok else f"MCP set_project_options unavailable ({err}); apply JSON rule manually if needed",
        }
    return {"error": f"Unsupported action '{action}'. Use status, set, or match_replace_add."}


def _normalize_compare_response(resp_dict: dict) -> dict:
    headers = resp_dict.get("headers") or {}
    lower_hdrs = {str(k).lower(): str(v) for k, v in headers.items()} if isinstance(headers, dict) else {}
    body = str(resp_dict.get("body", "") or "")
    return {
        "status_code": int(resp_dict.get("status_code") or 0),
        "headers": lower_hdrs,
        "body": body,
        "length": len(body.encode("utf-8", errors="replace")),
        "elapsed_ms": float(resp_dict.get("elapsed_ms") or 0),
    }


def _collect_json_key_paths(obj, prefix: str = "") -> dict[str, str]:
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.update(_collect_json_key_paths(v, p))
            else:
                out[p] = str(v)[:120]
    elif isinstance(obj, list):
        out[f"{prefix}[]"] = f"len={len(obj)}"
    return out


def handle_burp_compare(args):
    resp_a = args.get("response_a")
    resp_b = args.get("response_b")
    req_a = args.get("request_a")
    req_b = args.get("request_b")

    if resp_a is None and isinstance(req_a, dict):
        t0 = time.monotonic()
        r = handle_burp_send_repeater(req_a)
        if "error" in r:
            return {"error": f"request_a failed: {r['error']}"}
        resp_a = dict(r.get("response") or {})
        resp_a.setdefault("elapsed_ms", round((time.monotonic() - t0) * 1000, 2))
    if resp_b is None and isinstance(req_b, dict):
        t0 = time.monotonic()
        r = handle_burp_send_repeater(req_b)
        if "error" in r:
            return {"error": f"request_b failed: {r['error']}"}
        resp_b = dict(r.get("response") or {})
        resp_b.setdefault("elapsed_ms", round((time.monotonic() - t0) * 1000, 2))

    if not isinstance(resp_a, dict) or not isinstance(resp_b, dict):
        return {"error": "Provide either (response_a, response_b) or (request_a, request_b)."}

    a = _normalize_compare_response(resp_a)
    b = _normalize_compare_response(resp_b)

    all_hdr_keys = set(a["headers"]) | set(b["headers"])
    hdr_diff = {"added": {}, "removed": {}, "changed": {}}
    for k in sorted(all_hdr_keys):
        if k not in a["headers"]:
            hdr_diff["added"][k] = b["headers"][k]
        elif k not in b["headers"]:
            hdr_diff["removed"][k] = a["headers"][k]
        elif a["headers"][k] != b["headers"][k]:
            hdr_diff["changed"][k] = {"a": a["headers"][k], "b": b["headers"][k]}

    def _scrub_volatile_compare(txt: str) -> str:
        t = re.sub(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b', 'TS', txt or "")
        t = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', 'UUID', t)
        return re.sub(r'\b[0-9a-fA-F]{24,64}\b', 'HEX', t)

    lines_a = _scrub_volatile_compare(a["body"]).splitlines()
    lines_b = _scrub_volatile_compare(b["body"]).splitlines()
    similarity = round(difflib.SequenceMatcher(None, lines_a[:300], lines_b[:300]).ratio(), 4)
    udiff = list(difflib.unified_diff(lines_a[:200], lines_b[:200], fromfile="response_a", tofile="response_b", lineterm=""))[:80]

    json_diff = None
    try:
        ja = json.loads(a["body"])
        jb = json.loads(b["body"])
        ka = _collect_json_key_paths(ja)
        kb = _collect_json_key_paths(jb)
        json_diff = {
            "added_keys": sorted(set(kb) - set(ka)),
            "removed_keys": sorted(set(ka) - set(kb)),
            "changed_values": {k: {"a": ka[k], "b": kb[k]} for k in sorted(set(ka) & set(kb)) if ka[k] != kb[k]},
        }
    except Exception:
        pass

    # Structural HTML DOM diff (strips volatile nonces/UUIDs/timestamps before tag-skeleton comparison)
    dom_diff = None
    low_a = a["body"].lower()
    low_b = b["body"].lower()
    if any(tag in low_a or tag in low_b for tag in ("<html", "<div", "<form", "<body")):
        def _dom_skeleton(html_text):
            cleaned = re.sub(r'(?i)(nonce|csrf|_token|timestamp|value)=["\'][^"\']{6,}["\']', r'\1="VOLATILE"', html_text)
            cleaned = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', 'UUID', cleaned)
            tags = re.findall(r'<([a-zA-Z0-9]+)[^>]*>', cleaned)
            return tags[:400]
        tags_a = _dom_skeleton(a["body"])
        tags_b = _dom_skeleton(b["body"])
        dom_sim = round(difflib.SequenceMatcher(None, tags_a, tags_b).ratio(), 4) if (tags_a or tags_b) else 1.0
        dom_diff = {
            "tag_count_a": len(tags_a),
            "tag_count_b": len(tags_b),
            "dom_similarity_ratio": dom_sim,
            "structure_changed": dom_sim < 0.98,
        }

    return {
        "status": "compared",
        "status_code_a": a["status_code"],
        "status_code_b": b["status_code"],
        "status_changed": a["status_code"] != b["status_code"],
        "length_a": a["length"],
        "length_b": b["length"],
        "length_delta": b["length"] - a["length"],
        "timing_delta_ms": round(b["elapsed_ms"] - a["elapsed_ms"], 2),
        "body_similarity_ratio": similarity,
        "significant_difference": (a["status_code"] != b["status_code"]) or (similarity < 0.95) or bool(hdr_diff["added"] or hdr_diff["removed"]) or bool(dom_diff and dom_diff["structure_changed"]),
        "header_diff": hdr_diff,
        "json_diff": json_diff,
        "dom_diff": dom_diff,
        "unified_diff_excerpt": udiff,
    }


def handle_burp_analyze_tokens(args):
    tokens = [str(t) for t in (args.get("tokens") or []) if str(t).strip()]
    req_spec = args.get("request_spec")

    if not tokens and isinstance(req_spec, dict):
        sample_count = max(2, min(int(args.get("sample_count") or 10), 250))
        extract_regex = str(args.get("extract_regex", "") or "")
        cookie_name = str(args.get("cookie_name", "") or "")
        json_field = str(args.get("json_field", "") or "")

        for _ in range(sample_count):
            r = handle_burp_send_repeater(req_spec)
            resp = r.get("response") if isinstance(r, dict) else None
            if not isinstance(resp, dict):
                continue
            body = str(resp.get("body", "") or "")
            headers = resp.get("headers") or {}
            extracted = ""
            if extract_regex:
                m = re.search(extract_regex, body)
                if m:
                    extracted = m.group(1) if m.groups() else m.group(0)
            elif cookie_name:
                extracted = _extract_cookie_from_headers(headers, cookie_name)
            elif json_field:
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict) and json_field in parsed:
                        extracted = str(parsed[json_field])
                except Exception:
                    pass
            else:
                extracted = body.strip()[:256]
            if extracted:
                tokens.append(extracted)

    if len(tokens) < 2:
        return {"error": f"Need at least 2 tokens for entropy analysis (collected {len(tokens)})."}

    lengths = [len(t) for t in tokens]
    all_chars = "".join(tokens)
    char_counts = {}
    for ch in all_chars:
        char_counts[ch] = char_counts.get(ch, 0) + 1
    total_chars = max(1, len(all_chars))
    shannon_per_char = -sum((c / total_chars) * math.log2(c / total_chars) for c in char_counts.values())

    avg_len = sum(lengths) / len(lengths)
    # Count variable positions where not all samples share the identical character
    min_len = min(lengths)
    variable_positions = 0
    for pos in range(min_len):
        if len({t[pos] for t in tokens}) > 1:
            variable_positions += 1

    # Detect numeric sequential predictability
    numeric_seq_detected = False
    if all(t.isdigit() for t in tokens):
        ints = [int(t) for t in tokens]
        diffs = {ints[i + 1] - ints[i] for i in range(len(ints) - 1)}
        if len(diffs) <= 2:
            numeric_seq_detected = True

    effective_bits = round(shannon_per_char * variable_positions, 2)
    unique_count = len(set(tokens))

    # FIPS-140-2 Monobit & Chi-Square byte/char uniformity diagnostics
    raw_bytes = all_chars.encode("utf-8", errors="ignore")
    total_bits = max(1, len(raw_bytes) * 8)
    ones = sum(bin(b).count("1") for b in raw_bytes)
    ones_ratio = round(ones / total_bits, 4)
    # 20,000-bit FIPS band scales roughly 0.486..0.514; for small sample sizes flag extreme skew <0.35 or >0.65
    fips_monobit_ok = (0.35 <= ones_ratio <= 0.65)
    distinct_k = max(2, len(char_counts))
    expected_freq = len(all_chars) / distinct_k
    chi_sq = round(sum(((c - expected_freq) ** 2) / max(1e-9, expected_freq) for c in char_counts.values()), 2)

    lag1_matches = sum(1 for i in range(len(tokens) - 1) if tokens[i] == tokens[i + 1])

    # NIST SP 800-22 Runs, Longest-Run-of-Ones, and Lag-1 Bit Autocorrelation diagnostics
    bit_str = "".join(f"{b:08b}" for b in raw_bytes[:512])
    n_bits = len(bit_str)
    runs_count = 1 if n_bits > 0 else 0
    longest_ones = 0
    cur_ones = 0
    same_adj = 0
    for idx_b, ch_b in enumerate(bit_str):
        if ch_b == "1":
            cur_ones += 1
            if cur_ones > longest_ones:
                longest_ones = cur_ones
        else:
            cur_ones = 0
        if idx_b > 0:
            if ch_b != bit_str[idx_b - 1]:
                runs_count += 1
            else:
                same_adj += 1
    p1 = (bit_str.count("1") / n_bits) if n_bits else 0.5
    expected_runs = round(1.0 + 2.0 * n_bits * p1 * (1.0 - p1), 2) if n_bits else 0.0
    bit_autocorr = round((same_adj - (runs_count - 1)) / max(1, n_bits - 1), 4) if n_bits > 1 else 0.0
    # NIST SP 800-22 Section 2.3 Runs Test p-value using complementary error function erfc()
    nist_runs_pvalue = 1.0
    if n_bits >= 64 and 0.0 < p1 < 1.0:
        denom = 2.0 * math.sqrt(2.0 * n_bits) * p1 * (1.0 - p1)
        if denom > 0:
            nist_runs_pvalue = round(math.erfc(abs(runs_count - 2.0 * n_bits * p1 * (1.0 - p1)) / denom), 6)
    nist_runs_pass = (nist_runs_pvalue >= 0.01 and abs(bit_autocorr) < 0.35) if n_bits >= 64 else True

    if numeric_seq_detected or unique_count < len(tokens) or effective_bits < 32 or not fips_monobit_ok or not nist_runs_pass:
        verdict = "WEAK"
    elif effective_bits < 64:
        verdict = "MODERATE"
    else:
        verdict = "STRONG"

    return {
        "status": "analyzed",
        "sample_count": len(tokens),
        "unique_tokens": unique_count,
        "collision_detected": unique_count < len(tokens),
        "length_min": min(lengths),
        "length_max": max(lengths),
        "average_length": round(avg_len, 2),
        "variable_positions_count": variable_positions,
        "shannon_entropy_bits_per_char": round(shannon_per_char, 3),
        "estimated_effective_entropy_bits": effective_bits,
        "fips_monobit_ones_ratio": ones_ratio,
        "fips_monobit_pass": fips_monobit_ok,
        "nist_runs_count": runs_count,
        "nist_runs_expected": expected_runs,
        "nist_runs_pvalue": nist_runs_pvalue,
        "nist_longest_run_ones": longest_ones,
        "bit_autocorrelation_lag1": bit_autocorr,
        "nist_runs_pass": nist_runs_pass,
        "chi_square": chi_sq,
        "adjacent_duplicates": lag1_matches,
        "sequential_numeric_pattern": numeric_seq_detected,
        "verdict": verdict,
        "recommendation": (
            "Tokens exhibit low effective entropy or predictability; test session fixation / token prediction / brute-force."
            if verdict == "WEAK"
            else "Token entropy appears acceptable under this sample size."
        ),
    }


def _parse_bcheck_metadata(text: str) -> dict:
    meta = {}
    for key in ("name", "description", "author", "tags"):
        m = re.search(rf'^\s*{key}:\s*"?(.+?)"?\s*$', text, re.MULTILINE)
        if m:
            meta[key] = m.group(1).strip().strip('"')
    return meta


def handle_burp_list_bchecks(args):
    tag_filter = str(args.get("tag", "") or "").strip().lower()
    include_source = bool(args.get("include_source", True))
    bchecks_dir = Path(__file__).resolve().parent.parent / "bchecks"
    if not bchecks_dir.exists():
        return {"status": "empty", "bchecks_dir": str(bchecks_dir), "bchecks": []}

    entries = []
    for fpath in sorted(bchecks_dir.glob("*.bcheck")):
        src = fpath.read_text(encoding="utf-8", errors="replace")
        meta = _parse_bcheck_metadata(src)
        tags_str = meta.get("tags", "").lower()
        name_str = meta.get("name", fpath.stem).lower()
        if tag_filter and tag_filter not in tags_str and tag_filter not in name_str and tag_filter not in fpath.name.lower():
            continue
        item = {
            "filename": fpath.name,
            "path": str(fpath),
            "name": meta.get("name", fpath.stem),
            "description": meta.get("description", ""),
            "tags": [t.strip() for t in meta.get("tags", "").split(",") if t.strip()],
        }
        if include_source:
            item["source"] = src
        entries.append(item)

    return {
        "status": "ok",
        "bchecks_dir": str(bchecks_dir),
        "count": len(entries),
        "bchecks": entries,
    }


def _build_raw_req_from_url(url: str, method: str = "GET", headers: dict | None = None, body: str = "") -> tuple[str, str, int, bool]:
    parsed = urlparse(url)
    use_https = parsed.scheme == "https"
    host = parsed.hostname or ""
    port = parsed.port or (443 if use_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    hdrs = dict(headers or {})
    host_hdr = parsed.netloc or host
    lines = [f"{method.upper()} {path} HTTP/1.1", f"Host: {host_hdr}"]
    for k, v in hdrs.items():
        if str(k).lower() == "host":
            continue
        lines.append(f"{k}: {v}")
    lines.append("Connection: close")
    raw = "\r\n".join(lines) + "\r\n\r\n" + (body or "")
    return raw, host, int(port), use_https


def _replace_raw_header(raw_req: str, header_name: str, header_val: str) -> str:
    norm = raw_req.replace("\r\n", "\n")
    head, sep, body = norm.partition("\n\n")
    lines = head.split("\n")
    replaced = False
    out_lines = [lines[0]] if lines else []
    for line in lines[1:]:
        if ":" in line and line.split(":", 1)[0].strip().lower() == header_name.lower():
            if not replaced:
                out_lines.append(f"{header_name}: {header_val}")
                replaced = True
        else:
            out_lines.append(line)
    if not replaced:
        out_lines.append(f"{header_name}: {header_val}")
    return "\r\n".join(out_lines) + "\r\n\r\n" + body


def _strip_auth_headers_raw(raw_req: str) -> str:
    norm = raw_req.replace("\r\n", "\n")
    head, sep, body = norm.partition("\n\n")
    lines = head.split("\n")
    kept = [lines[0]] if lines else []
    for line in lines[1:]:
        k = line.split(":", 1)[0].strip().lower() if ":" in line else ""
        if k in ("authorization", "cookie", "x-api-key", "x-auth-token"):
            continue
        kept.append(line)
    return "\r\n".join(kept) + "\r\n\r\n" + body


def _format_raw_http_response(resp_dict: dict) -> str:
    if not isinstance(resp_dict, dict):
        return ""
    sc = resp_dict.get("status_code", 0)
    reason = resp_dict.get("reason", "")
    lines = [f"HTTP/1.1 {sc} {reason}".strip()]
    for k, v in (resp_dict.get("headers") or {}).items():
        lines.append(f"{k}: {v}")
    body = str(resp_dict.get("body", "") or "")
    return "\r\n".join(lines) + "\r\n\r\n" + body


def handle_burp_verify_issue(args):
    issue_type = str(args.get("issue_type", "generic") or "generic").strip().lower()
    raw_request = str(args.get("raw_request", "") or "")
    url = str(args.get("url", "") or "").strip()
    method = str(args.get("method", "GET") or "GET").upper()
    headers = dict(args.get("headers") or {})
    create_tab = bool(args.get("create_tab", False))
    tab_name = str(args.get("tab_name", "") or "")

    target_host = str(args.get("target_host", "") or "").strip()
    target_port = int(args.get("target_port") or 0)
    use_https = bool(args.get("use_https", False))

    if raw_request and target_host:
        if not target_port:
            target_port = 443 if use_https else 80
        base_raw = raw_request
        if not url:
            parsed_req = _split_raw_http(raw_request)
            req_path = parsed_req[1] if parsed_req else "/"
            url = f"{'https' if use_https else 'http'}://{_fmt_host_port(target_host, int(target_port))}{req_path}"
        _check_burp_target_url(url, method=method, skip_dns=True)
    elif url:
        _check_burp_target_url(url, method=method, skip_dns=True)
        base_raw, target_host, target_port, use_https = _build_raw_req_from_url(url, method=method, headers=headers)
        if args.get("body"):
            req_hdrs_part, _, _ = base_raw.partition("\r\n\r\n")
            base_raw = req_hdrs_part + "\r\n\r\n" + str(args.get("body"))
    else:
        return {"error": "Either url or (raw_request + target_host) is required"}

    def _send(raw_req: str, open_tab: bool = False, tname: str = "") -> dict:
        return handle_burp_send_repeater({
            "raw_request": raw_req,
            "target_host": target_host,
            "target_port": target_port,
            "use_https": use_https,
            "create_tab": open_tab,
            "tab_name": tname,
        })

    base_res = _send(base_raw)
    base_resp = dict(base_res.get("response") or {})
    verdict = "inconclusive"
    confidence = "tentative"
    evidence_notes = []
    proof_raw = base_raw
    proof_resp = base_resp

    if issue_type == "cors":
        evil_origin = "https://artex-evil-cors.example"
        null_origin = "null"
        prefix_origin = f"https://evil.{target_host}"
        best_probe = None
        for probe_name, origin_val in [("arbitrary", evil_origin), ("null", null_origin), ("subdomain_prefix", prefix_origin)]:
            req_mut = _replace_raw_header(base_raw, "Origin", origin_val)
            pr = _send(req_mut)
            pr_resp = dict(pr.get("response") or {})
            hdrs_l = {str(k).lower(): str(v) for k, v in (pr_resp.get("headers") or {}).items()}
            acao = hdrs_l.get("access-control-allow-origin", "")
            acac = hdrs_l.get("access-control-allow-credentials", "").lower() == "true"
            has_auth_hdrs = bool(re.search(r"(?im)^(Authorization|Cookie|X-API-Key|X-Auth-Token):", base_raw))
            if (acao == origin_val or (acao == "*" and acac)):
                best_probe = (probe_name, req_mut, pr_resp, acao, acac, has_auth_hdrs)
                if acac:
                    break
        if best_probe:
            pname, req_mut, pr_resp, acao, acac, has_auth = best_probe
            proof_raw, proof_resp = req_mut, pr_resp
            if acac and has_auth:
                verdict = "verified"
                confidence = "certain"
                evidence_notes.append(f"Exploitable credentialed CORS via {pname}: ACAO={acao!r} with ACAC=true and authenticated session headers.")
            elif acao == "*" and not acac:
                verdict = "false_positive"
                confidence = "firm"
                evidence_notes.append("Wildcard ACAO=* without Allow-Credentials on public response; downgraded to informational unless sensitive auth context proven.")
            else:
                verdict = "verified" if acac else "inconclusive"
                confidence = "firm"
                evidence_notes.append(f"Reflected Origin ({pname}: ACAO={acao!r}, ACAC={acac}). Verify whether response contains sensitive non-public data.")
        else:
            verdict = "false_positive"
            confidence = "firm"
            evidence_notes.append("Tested arbitrary, null, and prefix Origins; none reflected in Access-Control-Allow-Origin.")

    elif issue_type == "cache_poisoning":
        cb = f"cb_artex={int(time.time())}"
        parsed_u = urlparse(url)
        sep = "&" if parsed_u.query else "?"
        req_lines = base_raw.replace("\r\n", "\n").split("\n")
        first = req_lines[0].split(" ")
        if len(first) >= 2:
            first[1] = first[1] + sep + cb
            req_lines[0] = " ".join(first)
        cb_raw = "\r\n".join(req_lines)
        canary = "artexpoison8821.example"
        poison_raw = _replace_raw_header(_replace_raw_header(cb_raw, "X-Forwarded-Host", canary), "X-Host", canary)
        _ = _send(poison_raw)
        victim_res = _send(cb_raw)
        v_resp = dict(victim_res.get("response") or {})
        v_body = str(v_resp.get("body", "") or "")
        v_hdrs = json.dumps(v_resp.get("headers") or {})
        proof_raw, proof_resp = poison_raw, v_resp
        if canary in v_body or canary in v_hdrs:
            verdict = "verified"
            confidence = "certain"
            evidence_notes.append(f"Cache poisoning confirmed: canary {canary} served to subsequent unpoisoned victim request on {cb}.")
        else:
            verdict = "false_positive"
            confidence = "firm"
            evidence_notes.append("Canary was not stored/served on subsequent unpoisoned cache-buster request.")

    elif issue_type == "ssrf":
        collab_id = str(args.get("collaborator_id", "") or "").strip()
        oob_hits = 0
        if collab_id:
            poll = handle_burp_poll_collaborator({"payload_id": collab_id})
            oob_hits = int(poll.get("interactions_count") or len(poll.get("interactions") or []))
            if oob_hits > 0:
                verdict = "verified"
                confidence = "certain"
                evidence_notes.append(f"Collaborator recorded {oob_hits} out-of-band interaction(s) for payload {collab_id}.")
        if verdict != "verified":
            body_l = str(base_resp.get("body", "") or "").lower()
            meta_hits = [ind for ind in ("ami-id", "instance-id", "accesskeyid", "secretaccesskey", "computemetadata") if ind in body_l]
            proof_req_ssrf = str(args.get("proof_request", "") or "")
            if proof_req_ssrf:
                ssrf_proof_resp = dict(_send(proof_req_ssrf).get("response") or {})
                proof_l = str(ssrf_proof_resp.get("body", "") or "").lower()
                new_hits = [ind for ind in ("ami-id", "instance-id", "accesskeyid", "secretaccesskey", "computemetadata") if ind in proof_l and ind not in body_l]
                if len(new_hits) >= 2:
                    verdict = "verified"
                    confidence = "firm"
                    evidence_notes.append(f"New cloud metadata fields returned in proof response: {new_hits}.")
            elif len(meta_hits) >= 2:
                verdict = "verified"
                confidence = "firm"
                evidence_notes.append(f"Multiple cloud metadata fields present in response: {meta_hits}.")
            if verdict != "verified":
                evidence_notes.append("No confirmed OOB Collaborator callback or multi-field internal metadata response observed.")

    elif issue_type in ("sqli", "ssti", "xss", "open_redirect", "cmdi", "rce"):
        param = str(args.get("param", "") or "").strip()
        location = str(args.get("location", "auto") or "auto").strip().lower()
        ssti_a, ssti_b = random.randint(313, 699), random.randint(419, 799)
        ssti_prod = str(ssti_a * ssti_b)
        ssti_expr = f"{ssti_a}*{ssti_b}"
        probe_val = {
            "sqli": "' OR '1'='1",
            "ssti": f"{{{{{ssti_expr}}}}}",
            "xss": "<artex_xss_verify>",
            "open_redirect": "https://evil-artex-redirect.example",
            "cmdi": ";sleep 3;",
            "rce": ";sleep 3;",
        }[issue_type]

        def _build_mutated_req(mut_val: str) -> str:
            parsed_u = urlparse(url)
            qs = urllib.parse.parse_qs(parsed_u.query, keep_blank_values=True)
            norm_base = base_raw.replace("\r\n", "\n")
            head_part, _, body_part = norm_base.partition("\n\n")
            use_loc = location
            if use_loc == "auto":
                if param in qs:
                    use_loc = "query"
                elif body_part.lstrip().startswith("{"):
                    use_loc = "json"
                elif "=" in body_part and method in ("POST", "PUT", "PATCH"):
                    use_loc = "form"
                elif method in ("POST", "PUT", "PATCH") and not qs:
                    use_loc = "json" if "json" in head_part.lower() else "form"
                else:
                    use_loc = "query"
            if use_loc == "header":
                return _replace_raw_header(base_raw, param, mut_val)
            if use_loc == "json":
                try:
                    jobj = json.loads(body_part or "{}")
                    if isinstance(jobj, dict):
                        _set_nested_value(jobj, param, mut_val)
                        new_body = json.dumps(jobj)
                        return head_part.replace("\n", "\r\n") + "\r\n\r\n" + new_body
                except Exception:
                    pass
            if use_loc == "form":
                bqs = urllib.parse.parse_qs(body_part, keep_blank_values=True)
                bqs[param] = [mut_val]
                new_body = urllib.parse.urlencode(bqs, doseq=True)
                return head_part.replace("\n", "\r\n") + "\r\n\r\n" + new_body
            # query
            qs_m = dict(qs)
            qs_m[param] = [mut_val]
            mut_u = urllib.parse.urlunparse(parsed_u._replace(query=urllib.parse.urlencode(qs_m, doseq=True)))
            raw_m, _, _, _ = _build_raw_req_from_url(mut_u, method=method, headers=headers)
            if body_part:
                hp, _, _ = raw_m.partition("\r\n\r\n")
                raw_m = hp + "\r\n\r\n" + body_part
            return raw_m

        if param:
            if issue_type == "sqli":
                orig_val = (urllib.parse.parse_qs(urlparse(url).query, keep_blank_values=True).get(param) or ["1"])[0]
                r_t = _build_mutated_req(f"{orig_val}' AND '1'='1")
                r_f = _build_mutated_req(f"{orig_val}' AND '1'='2")
                resp_t = dict(_send(r_t).get("response") or {})
                resp_f = dict(_send(r_f).get("response") or {})
                cmp_res = handle_burp_compare({"response_a": resp_t, "response_b": resp_f})
                proof_raw, proof_resp = r_t, resp_t
                sql_err_rx = re.compile(r"(you have an error in your sql syntax|sqlstate\[|pg_query|sqlite3\.|ora-\d{5}|syntax error at or near|psycopg2\.|pymysql\.)", re.I)
                base_body_s = str(base_resp.get("body", "") or "")
                probe_err_hit = bool(sql_err_rx.search(str(resp_t.get("body", "")) + str(resp_f.get("body", "")))) and not bool(sql_err_rx.search(base_body_s))
                bool_diff_confirmed = False
                cmp_base_t = handle_burp_compare({"response_a": base_resp, "response_b": resp_t})
                cmp_base_f = handle_burp_compare({"response_a": base_resp, "response_b": resp_f})
                t_matches_baseline = (
                    int(resp_t.get("status_code") or 0) == int(base_resp.get("status_code") or 0)
                    and float(cmp_base_t.get("body_similarity_ratio") or 0.0) >= 0.85
                )
                if cmp_res.get("significant_difference") and t_matches_baseline and cmp_base_f.get("significant_difference"):
                    # 2-of-2 boolean replay confirmation against dynamic noise + baseline parity
                    resp_t2 = dict(_send(r_t).get("response") or {})
                    resp_f2 = dict(_send(r_f).get("response") or {})
                    cmp_res2 = handle_burp_compare({"response_a": resp_t2, "response_b": resp_f2})
                    cmp_base_t2 = handle_burp_compare({"response_a": base_resp, "response_b": resp_t2})
                    t2_matches_baseline = (
                        int(resp_t2.get("status_code") or 0) == int(base_resp.get("status_code") or 0)
                        and float(cmp_base_t2.get("body_similarity_ratio") or 0.0) >= 0.85
                    )
                    bool_diff_confirmed = bool(cmp_res2.get("significant_difference") and t2_matches_baseline)
                if probe_err_hit or bool_diff_confirmed:
                    verdict = "verified"
                    confidence = "firm"
                    evidence_notes.append("Boolean true/false 2/2 SQLi probes or differential SQL error signature confirmed.")
                else:
                    # Time-based SQLi 2-of-2 fallback across Postgres / MySQL / MSSQL
                    base_ms = float(base_resp.get("elapsed_ms") or 0)
                    for sqli_time_tpl in (
                        f"{orig_val}' OR (SELECT 1 FROM PG_SLEEP(3))--",
                        f"{orig_val}' OR SLEEP(3)-- ",
                        f"{orig_val}'; WAITFOR DELAY '0:0:3'--",
                    ):
                        r_time = _build_mutated_req(sqli_time_tpl)
                        t0 = time.monotonic()
                        resp_time = dict(_send(r_time).get("response") or {})
                        dt_ms = (time.monotonic() - t0) * 1000.0
                        dt_ms2 = 0.0
                        if dt_ms >= max(2800.0, base_ms + 2500.0):
                            t1 = time.monotonic()
                            _ = _send(r_time)
                            dt_ms2 = (time.monotonic() - t1) * 1000.0
                        if dt_ms >= max(2800.0, base_ms + 2500.0) and dt_ms2 >= max(2800.0, base_ms + 2500.0):
                            proof_raw, proof_resp = r_time, resp_time
                            verdict, confidence = "verified", "firm"
                            evidence_notes.append(f"Time-based SQLi 2/2 sleep delayed responses ({dt_ms:.0f}ms, {dt_ms2:.0f}ms vs baseline {base_ms:.0f}ms).")
                            break
                    if verdict != "verified":
                        verdict = "false_positive"
                        evidence_notes.append("SQLi boolean & timing differentials did not reproduce cleanly (2/2 required).")
            elif issue_type in ("cmdi", "rce"):
                base_ms = float(base_resp.get("elapsed_ms") or 0)
                for cmd_payload in (probe_val, "& ping -n 4 127.0.0.1 &", "| timeout /t 3"):
                    proof_raw = _build_mutated_req(cmd_payload)
                    t0 = time.monotonic()
                    proof_resp = dict(_send(proof_raw).get("response") or {})
                    dt_ms = (time.monotonic() - t0) * 1000.0
                    dt_ms2 = 0.0
                    if dt_ms >= max(2800.0, base_ms + 2500.0):
                        t1 = time.monotonic()
                        _ = _send(proof_raw)
                        dt_ms2 = (time.monotonic() - t1) * 1000.0
                    if dt_ms >= max(2800.0, base_ms + 2500.0) and dt_ms2 >= max(2800.0, base_ms + 2500.0):
                        verdict, confidence = "verified", "firm"
                        evidence_notes.append(f"Time-based command injection 2/2 sleep delayed responses ({dt_ms:.0f}ms, {dt_ms2:.0f}ms).")
                        break
                if verdict != "verified":
                    verdict = "false_positive"
                    evidence_notes.append("Time-based command injection did not delay response repeatably (2/2).")
            else:
                proof_raw = _build_mutated_req(probe_val)
                proof_resp = dict(_send(proof_raw).get("response") or {})
                b_txt = str(proof_resp.get("body", "") or "")
                base_txt = str(base_resp.get("body", "") or "")
                loc = ""
                ct_resp = ""
                xcto = ""
                for hk, hv in (proof_resp.get("headers") or {}).items():
                    hkl = str(hk).lower()
                    if hkl == "location":
                        loc = str(hv).strip()
                    elif hkl == "content-type":
                        ct_resp = str(hv).lower()
                    elif hkl == "x-content-type-options":
                        xcto = str(hv).lower()
                is_html_ct = (not ct_resp) or ("html" in ct_resp) or ("svg" in ct_resp) or ("xhtml" in ct_resp)
                if "nosniff" in xcto and ct_resp and not any(t in ct_resp for t in ("html", "svg", "xhtml")):
                    is_html_ct = False
                canary = "<artex_xss_verify>"
                stripped_b_txt = re.sub(r'(?is)<!--.*?-->|<textarea\b[^>]*>.*?</textarea>|<title\b[^>]*>.*?</title>', '', b_txt)
                loc_host = (urlparse(loc).hostname or "").lower() if loc else ""
                if issue_type == "ssti" and ssti_prod in b_txt and ssti_prod not in base_txt and ssti_expr not in b_txt:
                    verdict, confidence = "verified", "certain"
                    evidence_notes.append(f"Evaluated SSTI arithmetic expression {{{{{ssti_expr}}}}} -> {ssti_prod} confirmed.")
                elif issue_type == "xss" and canary in stripped_b_txt and canary not in base_txt and is_html_ct:
                    verdict, confidence = "verified", "firm"
                    evidence_notes.append("Unencoded HTML tag canary <artex_xss_verify> reflected in active HTML/markup context.")
                elif issue_type == "open_redirect" and loc_host == "evil-artex-redirect.example":
                    verdict, confidence = "verified", "certain"
                    evidence_notes.append(f"Open redirect confirmed in Location header hostname: {loc}")
                else:
                    verdict = "false_positive"
                    evidence_notes.append(f"Probe payload for {issue_type} did not trigger verification oracle.")
        else:
            evidence_notes.append(f"Pass 'param' or explicit 'proof_request' to verify {issue_type}.")

    elif issue_type in ("idor", "auth", "generic"):
        proof_request = str(args.get("proof_request", "") or "")
        attacker_hdrs = args.get("attacker_headers")
        if proof_request:
            proof_raw = proof_request
        elif isinstance(attacker_hdrs, dict) and attacker_hdrs:
            proof_raw = base_raw
            for hk, hv in attacker_hdrs.items():
                proof_raw = _replace_raw_header(proof_raw, str(hk), str(hv))
        else:
            proof_raw = _strip_auth_headers_raw(base_raw)
        proof_resp = dict(_send(proof_raw).get("response") or {})
        cmp_res = handle_burp_compare({"response_a": base_resp, "response_b": proof_resp})
        if issue_type in ("idor", "auth"):
            proof_body_str = str(proof_resp.get("body", "") or "")
            soft_auth_re = re.compile(r'(?i)(?:(?:"(?:ok|success|authenticated|authorized)"\s*:\s*false)|"error"\s*:\s*"[^"]*(?:unauth|forbid|denied|login|token|expired|invalid)[^"]*"|<input[^>]+type=["\']?password|\b(?:unauthorized|access\s+denied|please\s+log\s*in|authentication\s+required|invalid\s+token)\b)')
            if 200 <= int(base_resp.get("status_code") or 0) < 300 and int(proof_resp.get("status_code") or 0) == int(base_resp.get("status_code") or 0) and cmp_res.get("body_similarity_ratio", 0) > 0.85 and not soft_auth_re.search(proof_body_str):
                verdict, confidence = "verified", "firm"
                evidence_notes.append("Stripped/alternate principal received equivalent 2xx response to privileged baseline.")
            else:
                verdict = "false_positive"
                evidence_notes.append(f"Access denied or response diverged (status {base_resp.get('status_code')} vs {proof_resp.get('status_code')}).")
        else:
            verdict = "verified" if cmp_res.get("significant_difference") else "inconclusive"
            confidence = "firm" if verdict == "verified" else "tentative"
            evidence_notes.append(f"Differential comparison similarity={cmp_res.get('body_similarity_ratio')}.")

    if create_tab:
        _call_official_burp_mcp(
            "create_repeater_tab",
            {
                "content": proof_raw,
                "targetHostname": target_host,
                "targetPort": int(target_port),
                "usesHttps": use_https,
                "tabName": tab_name or f"[{verdict.upper()}] {issue_type.upper()}",
            },
        )

    return {
        "status": "completed",
        "issue_type": issue_type,
        "url": url,
        "verdict": verdict,
        "confidence": confidence,
        "notes": evidence_notes,
        "baseline_status": base_resp.get("status_code"),
        "proof_status": proof_resp.get("status_code"),
        "proof_transcript": {
            "url": url,
            "method": method,
            "baseline_request": base_raw[:8000],
            "baseline_response": _format_raw_http_response(base_resp)[:16000],
            "baseline_status": base_resp.get("status_code", 0),
            "proof_request": proof_raw[:8000],
            "proof_response": _format_raw_http_response(proof_resp)[:16000],
            "proof_status": proof_resp.get("status_code", 0),
        },
    }


def _extract_jwt_claims_safe(auth_val: str) -> dict | None:
    tok = auth_val.strip()
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()
    jwt_info = _decode_jwt_preview(tok)
    if isinstance(jwt_info, dict):
        return jwt_info.get("payload")
    return None


def handle_burp_extract_principals(args):
    url_prefix = str(args.get("url_prefix", "") or "").strip()
    limit = int(args.get("limit") or 100)
    out_roles_json = str(args.get("out_roles_json", "") or "").strip()

    hist = handle_burp_get_proxy_history({"url_pattern": re.escape(url_prefix) if url_prefix else "", "limit": limit})
    txs = hist.get("transactions") or []

    principals = {}
    observed_ids = set()
    id_rx = re.compile(r"(?i)(?:user_id|account_id|org_id|tenant_id|id)=([A-Za-z0-9_-]{1,64})|/users?/([A-Za-z0-9_-]{1,48})")

    for tx in txs:
        req_str = str(tx.get("request_snippet", "") or "")
        tx_url = str(tx.get("url", "") or "")
        for m in id_rx.finditer(tx_url):
            val = m.group(1) or m.group(2)
            if val:
                observed_ids.add(val)

        headers_found = {}
        for line in req_str.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if kl in ("authorization", "cookie", "x-api-key", "x-auth-token"):
                    headers_found[k.strip()] = v.strip()
        if not headers_found:
            continue

        sig_raw = json.dumps(headers_found, sort_keys=True)
        fp = hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()[:12]
        if fp not in principals:
            claims = None
            if "Authorization" in headers_found or "authorization" in headers_found:
                claims = _extract_jwt_claims_safe(headers_found.get("Authorization") or headers_found.get("authorization", ""))
            label = f"principal_{len(principals)+1}"
            if isinstance(claims, dict):
                sub = claims.get("sub") or claims.get("email") or claims.get("username")
                role = claims.get("role")
                if sub or role:
                    label = f"{sub or 'user'}_{role or 'default'}".replace(" ", "_")
            principals[fp] = {
                "fingerprint": fp,
                "label": label,
                "headers": headers_found,
                "jwt_claims": claims,
                "sample_urls": [tx_url] if tx_url else [],
            }
        elif tx_url and len(principals[fp]["sample_urls"]) < 5 and tx_url not in principals[fp]["sample_urls"]:
            principals[fp]["sample_urls"].append(tx_url)

    roles_cfg = {"roles": {"anonymous": {"headers": {}}}}
    for info in principals.values():
        roles_cfg["roles"][info["label"]] = {"headers": info["headers"]}

    if out_roles_json:
        out_p = Path(out_roles_json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(roles_cfg, indent=2), encoding="utf-8")

    return {
        "status": "ok",
        "source": hist.get("source", "proxy"),
        "transactions_scanned": len(txs),
        "principals_count": len(principals),
        "principals": list(principals.values()),
        "observed_resource_ids": sorted(observed_ids)[:30],
        "roles_config": roles_cfg,
        "out_roles_json": out_roles_json or None,
    }


def _import_api_suite():
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import api_protocol_suite
    return api_protocol_suite


def handle_burp_audit_jwt(args):
    suite = _import_api_suite()
    return suite.audit_jwt(args)


def handle_burp_audit_graphql_ws(args):
    suite = _import_api_suite()
    mode = str(args.get("mode", "graphql") or "graphql").strip().lower()
    if mode in ("ws", "websocket", "cswsh"):
        return suite.audit_websocket_cswsh(args)
    return suite.audit_graphql(args)


def handle_burp_coverage_diff(args):
    url_prefix = str(args.get("url_prefix", "") or "").strip()
    openapi_paths = [str(p).strip() for p in (args.get("openapi_paths") or []) if str(p).strip()]
    known_urls = [str(u).strip() for u in (args.get("known_urls") or []) if str(u).strip()]
    limit = int(args.get("history_limit") or 200)

    hist = handle_burp_get_proxy_history({"url_pattern": re.escape(url_prefix) if url_prefix else "", "limit": limit})
    sitemap = handle_burp_get_sitemap({"url_prefix": url_prefix, "limit": limit})

    observed_urls = set()
    observed_paths = set()
    observed_endpoints = {}
    for tx in (hist.get("transactions") or []):
        u = str(tx.get("url", "") or "").strip()
        m_http = str(tx.get("method", "GET") or "GET").upper()
        if u:
            observed_urls.add(u)
            observed_paths.add(urlparse(u).path or "/")
            observed_endpoints[(m_http, u)] = {"method": m_http, "url": u}
    sitemap_entries = sitemap.get("sitemap")
    if sitemap_entries is None:
        sitemap_entries = sitemap.get("tree") or []
    for entry in (sitemap_entries or []):
        if isinstance(entry, str):
            u = entry.strip()
            if u:
                observed_urls.add(u)
                observed_paths.add(urlparse(u).path or "/")
                observed_endpoints.setdefault(("GET", u), {"method": "GET", "url": u})
            continue
        if not isinstance(entry, dict):
            continue
        origin = str(entry.get("origin", "") or "").rstrip("/")
        raw_eps = entry.get("endpoints") if entry.get("endpoints") is not None else entry.get("paths")
        for ep in (raw_eps or []):
            ep_str = str(ep or "").strip()
            if not ep_str:
                continue
            ep_method = "GET"
            if " " in ep_str and not ep_str.startswith("/"):
                ep_method, ep_str = ep_str.split(" ", 1)
                ep_method = ep_method.strip().upper() or "GET"
                ep_str = ep_str.strip()
            ep_path = urlparse(ep_str).path or "/" if "://" in ep_str else (ep_str.split("?", 1)[0] or "/")
            observed_paths.add(ep_path)
            if origin:
                full_u = ep_str if "://" in ep_str else (origin + (ep_str if ep_str.startswith("/") else "/" + ep_str))
                observed_urls.add(full_u)
                observed_endpoints[(ep_method, full_u)] = {"method": ep_method, "url": full_u}

    known_paths = {urlparse(u).path or "/" for u in known_urls}
    all_doc_paths = set()
    for p in openapi_paths:
        if "://" in p:
            all_doc_paths.add(urlparse(p).path or "/")
        else:
            all_doc_paths.add(p if p.startswith("/") else "/" + p)

    documented_unobserved = sorted(all_doc_paths - observed_paths)
    shadow_endpoints = sorted(observed_paths - all_doc_paths) if all_doc_paths else []
    known_unobserved_in_burp = sorted(known_paths - observed_paths)

    total_expected = len(all_doc_paths | known_paths)
    cov_pct = round((len((all_doc_paths | known_paths) & observed_paths) / total_expected) * 100.0, 2) if total_expected > 0 else 100.0

    return {
        "status": "ok",
        "observed_urls_count": len(observed_urls),
        "observed_paths_count": len(observed_paths),
        "documented_paths_count": len(all_doc_paths),
        "coverage_pct": cov_pct,
        "documented_unobserved": documented_unobserved[:50],
        "shadow_endpoints": shadow_endpoints[:50],
        "known_unobserved_in_burp": known_unobserved_in_burp[:50],
        "observed_urls": sorted(observed_urls)[:200],
        "observed_endpoints": list(observed_endpoints.values())[:200],
    }


def _push_bcheck_to_burp(rules_to_push: list[dict]) -> tuple[bool, str | None, str]:
    existing_bchecks = []
    ok_get, _, cur_opts, _ = _call_official_burp_mcp("output_project_options", {}, timeout=3.5)
    if ok_get:
        if isinstance(cur_opts, str):
            try:
                cur_opts = json.loads(cur_opts)
            except Exception:
                cur_opts = {}
        if isinstance(cur_opts, dict):
            existing_bchecks = list((cur_opts.get("scanner") or {}).get("bchecks") or [])
    by_name = {}
    ordered = []
    for item in existing_bchecks:
        if isinstance(item, dict):
            nm = str(item.get("name") or item.get("filename") or len(ordered))
            by_name[nm] = len(ordered)
            ordered.append(item)
    for r in rules_to_push:
        nm = str(r.get("name") or r.get("filename") or "")
        if nm and nm in by_name:
            ordered[by_name[nm]] = r
        else:
            if nm:
                by_name[nm] = len(ordered)
            ordered.append(r)
    cfg = {"scanner": {"bchecks": ordered}}
    ok, mcp_url, _, err = _call_official_burp_mcp("set_project_options", {"json": json.dumps(cfg)}, timeout=4.0)
    if not ok:
        ok2, mcp_url2, _, err2 = _call_official_burp_mcp("set_user_options", {"json": json.dumps({"bchecks": ordered})}, timeout=4.0)
        if ok2:
            return True, mcp_url2, ""
        return False, mcp_url or mcp_url2, err or err2 or ""
    return True, mcp_url, ""


def handle_burp_manage_bcheck(args):
    action = str(args.get("action", "list") or "list").strip().lower()
    if action == "list":
        return handle_burp_list_bchecks(args)
    bchecks_dir = Path(__file__).resolve().parent.parent / "bchecks"
    bchecks_dir.mkdir(parents=True, exist_ok=True)
    if action == "push":
        fname = str(args.get("filename", "") or "").strip()
        rules = []
        if fname:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.bcheck", fname) or ".." in fname:
                return {"error": "Invalid bcheck filename (expected safe [A-Za-z0-9_.-]+.bcheck)"}
            target_path = (bchecks_dir / fname).resolve()
            if target_path.parent != bchecks_dir.resolve() or not target_path.exists():
                return {"error": f"BCheck not found: {fname}"}
            src = target_path.read_text(encoding="utf-8")
            meta = _parse_bcheck_metadata(src)
            rules.append({"enabled": True, "name": meta.get("name") or fname, "filename": fname, "script": src})
        else:
            for fpath in sorted(bchecks_dir.glob("*.bcheck")):
                src = fpath.read_text(encoding="utf-8", errors="replace")
                meta = _parse_bcheck_metadata(src)
                rules.append({"enabled": True, "name": meta.get("name") or fpath.name, "filename": fpath.name, "script": src})
        pushed, mcp_url, push_err = _push_bcheck_to_burp(rules)
        return {
            "status": "pushed" if pushed else "generated",
            "pushed_to_burp": pushed,
            "count": len(rules),
            "mcp_url": mcp_url,
            "error": "" if pushed else push_err,
        }
    fname = str(args.get("filename", "") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.bcheck", fname) or ".." in fname:
        return {"error": "Invalid bcheck filename (expected safe [A-Za-z0-9_.-]+.bcheck)"}
    target_path = (bchecks_dir / fname).resolve()
    if target_path.parent != bchecks_dir.resolve():
        return {"error": "Path traversal rejected"}
    source = str(args.get("source", "") or "")
    if action == "validate":
        ok_hdr = "metadata:" in source and "given " in source and "then" in source
        meta = _parse_bcheck_metadata(source)
        return {"valid": bool(ok_hdr and meta.get("name")), "metadata": meta, "filename": fname}
    if action == "create":
        if "metadata:" not in source or "given " not in source:
            return {"error": "BCheck source must define metadata: and given ... then block"}
        target_path.write_text(source, encoding="utf-8")
        meta = _parse_bcheck_metadata(source)
        res = {"status": "created", "filename": fname, "path": str(target_path), "metadata": meta}
        if args.get("push", False):
            pushed, mcp_url, push_err = _push_bcheck_to_burp([{"enabled": True, "name": meta.get("name") or fname, "filename": fname, "script": source}])
            res["pushed_to_burp"] = pushed
            res["mcp_url"] = mcp_url
            if not pushed and push_err:
                res["push_error"] = push_err
        return res
    if action == "delete":
        if target_path.exists():
            target_path.unlink()
            return {"status": "deleted", "filename": fname}
        return {"status": "not_found", "filename": fname}
    return {"error": f"Unsupported action '{action}'. Use create, validate, list, push, or delete."}


def handle_burp_scan_control(args):
    action = str(args.get("action", "") or "").strip().lower()
    task_id = str(args.get("task_id", "") or "").strip()
    rest_url = get_rest_url()
    if action in ("task_engine_get", "task_engine_set"):
        if action == "task_engine_get":
            ok, mcp_url, payload, err = _call_official_burp_mcp("get_task_execution_engine_state", {}, timeout=4.0)
            return {"status": "ok" if ok else "unavailable", "mcp_url": mcp_url, "result": payload if ok else None, "error": err}
        enabled = bool(args.get("enabled", True))
        ok, mcp_url, payload, err = _call_official_burp_mcp("set_task_execution_engine_state", {"running": enabled}, timeout=5.0)
        return {"status": "updated" if ok else "unavailable", "enabled": enabled, "mcp_url": mcp_url, "result": payload, "error": err}
    if action in ("pause", "resume", "cancel"):
        if not task_id:
            return {"error": "task_id is required for pause/resume/cancel"}
        try:
            if action == "cancel":
                status, _, body = _rest_request("DELETE", f"/v0.1/scan/{urllib.parse.quote(task_id)}", timeout=5.0, base_url=rest_url)
            else:
                status, _, body = _rest_request("POST", f"/v0.1/scan/{urllib.parse.quote(task_id)}/{action}", payload={}, timeout=5.0, base_url=rest_url)
            return {"status": "ok", "action": action, "task_id": task_id, "http_status": status, "result": body}
        except Exception as e:
            return {"status": "error", "action": action, "task_id": task_id, "error": str(e)}
    return {"error": f"Unsupported action '{action}'."}


def _merge_match_replace_rules(new_rules: list[dict]) -> dict:
    existing_rules: list[dict] = []
    ok_get, _, cur_opts, _ = _call_official_burp_mcp("output_project_options", {}, timeout=3.5)
    if ok_get:
        if isinstance(cur_opts, str):
            try:
                cur_opts = json.loads(cur_opts)
            except Exception:
                cur_opts = {}
        if isinstance(cur_opts, dict):
            raw_existing = (cur_opts.get("proxy") or {}).get("match_replace_rules")
            if isinstance(raw_existing, list):
                existing_rules = [r for r in raw_existing if isinstance(r, dict)]
    merged = list(existing_rules)
    for nr in new_rules:
        nr_comment = str(nr.get("comment") or "")
        nr_key = (str(nr.get("rule_type") or ""), str(nr.get("string_match") or ""))
        replaced = False
        for idx, er in enumerate(merged):
            er_comment = str(er.get("comment") or "")
            er_key = (str(er.get("rule_type") or ""), str(er.get("string_match") or ""))
            if (nr_comment and er_comment == nr_comment) or (nr_key[1] and er_key == nr_key):
                merged[idx] = nr
                replaced = True
                break
        if not replaced:
            merged.append(nr)
    return {"proxy": {"match_replace_rules": merged}}


def handle_burp_project_options(args):
    action = str(args.get("action", "get") or "get").strip().lower()
    if action == "get":
        ok, mcp_url, payload, err = _call_official_burp_mcp("output_project_options", {}, timeout=5.0)
        return {"status": "ok" if ok else "unavailable", "mcp_url": mcp_url, "options": payload if ok else None, "error": err}
    if action == "set":
        opts = args.get("options_json")
        if not isinstance(opts, dict) or not opts:
            return {"error": "options_json object is required for set"}
        ok, mcp_url, payload, err = _call_official_burp_mcp("set_project_options", {"json": json.dumps(opts)}, timeout=5.0)
        return {"status": "applied" if ok else "unavailable", "mcp_url": mcp_url, "result": payload, "error": err}
    if action == "push_session_auth":
        headers = args.get("headers") or {}
        cookies = args.get("cookies") or []
        rules = []
        if isinstance(headers, dict):
            for hk, hv in headers.items():
                if not str(hk).strip() or not str(hv).strip():
                    continue
                rules.append({
                    "enabled": True,
                    "is_simple_match": False,
                    "rule_type": "request_header",
                    "string_match": f"^{re.escape(str(hk).strip())}: .*$",
                    "string_replace": f"{str(hk).strip()}: {str(hv).strip()}",
                    "comment": f"ARTEX Live Auth Header ({hk})",
                })
        if isinstance(cookies, list) and cookies:
            cookie_str = "; ".join(f"{c.get('name')}={c.get('value')}" for c in cookies if isinstance(c, dict) and c.get("name"))
            if cookie_str:
                rules.append({
                    "enabled": True,
                    "is_simple_match": False,
                    "rule_type": "request_header",
                    "string_match": "^Cookie: .*$",
                    "string_replace": f"Cookie: {cookie_str}",
                    "comment": "ARTEX Live Browser Cookie Sync",
                })
        cfg_snippet = _merge_match_replace_rules(rules)
        ok, mcp_url, payload, err = _call_official_burp_mcp("set_project_options", {"json": json.dumps(cfg_snippet)}, timeout=5.0)
        return {"status": "applied" if ok else "generated", "applied_live": ok, "mcp_url": mcp_url, "rules_count": len(rules), "config": cfg_snippet, "error": err}
    if action == "push_scope_config":
        scope_obj = args.get("scope_json")
        if not isinstance(scope_obj, dict) or not scope_obj:
            return {"error": "scope_json is required for push_scope_config"}
        ok, mcp_url, _, err = _call_official_burp_mcp("set_project_options", {"json": json.dumps(scope_obj)}, timeout=5.0)
        return {"status": "applied" if ok else "generated", "applied_live": ok, "mcp_url": mcp_url, "error": err}
    return {"error": f"Unsupported action '{action}'."}


def _collect_burp_target_urls(val, key_hint="", depth=0):
    if depth > 6 or val is None:
        return []
    out = []
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return out
        lk = key_hint.lower()
        if "://" in s:
            out.append(s)
        elif lk in ("url", "target_url", "uri", "target", "targethostname", "target_host", "host", "hostname"):
            if not s.startswith("/"):
                out.append("http://" + s)
        return out
    if isinstance(val, list):
        for item in val:
            out.extend(_collect_burp_target_urls(item, key_hint=key_hint, depth=depth + 1))
    elif isinstance(val, dict):
        for k, v in val.items():
            out.extend(_collect_burp_target_urls(v, key_hint=str(k), depth=depth + 1))
    return out


def handle_burp_mcp_passthrough(args):
    mcp_tool = str(args.get("mcp_tool", "") or "").strip()
    tool_args = args.get("arguments") or {}
    if not mcp_tool:
        return {"error": "mcp_tool is required"}
    if not isinstance(tool_args, dict):
        return {"error": "arguments must be an object"}
    for u in _collect_burp_target_urls(tool_args):
        _check_burp_target_url(u, skip_dns=True)
    ok, mcp_url, payload, err = _call_official_burp_mcp(mcp_tool, tool_args, timeout=8.0)
    return {"status": "ok" if ok else "unavailable", "mcp_tool": mcp_tool, "mcp_url": mcp_url, "result": payload if ok else None, "error": err}


def handle_burp_send_websocket(args):
    ws_url = str(args.get("url", "") or "").strip()
    message = str(args.get("message", "") or "")
    extra_headers = args.get("headers") or {}
    origin = str(args.get("origin", "") or "").strip()
    timeout_sec = max(1.0, min(float(args.get("timeout_sec", 6.0) or 6.0), 20.0))
    if not ws_url:
        return {"error": "url (ws:// or wss://) is required"}
    parsed = urlparse(ws_url)
    if parsed.scheme not in ("ws", "wss"):
        return {"error": f"Unsupported WebSocket scheme: {parsed.scheme!r} (expected ws or wss)"}
    http_equiv = ("https://" if parsed.scheme == "wss" else "http://") + parsed.netloc + (parsed.path or "/")
    _check_burp_target_url(http_equiv, method="POST")

    # 1. Try Official Burp MCP WebSocket relay when connected
    ok, mcp_url, payload, _ = _call_official_burp_mcp(
        "send_websocket_message",
        {"url": ws_url, "message": message, "headers": extra_headers, "origin": origin},
        timeout=min(timeout_sec, 6.0),
    )
    if ok:
        return {"status": "success", "source": "official_burp_mcp", "mcp_url": mcp_url, "result": payload}

    # 2. Scoped native RFC 6455 WebSocket handshake + masked text frame exchange
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    if any(ch in path or ch in origin for ch in ("\r", "\n", "\x00")):
        return {"error": "CRLF/control character rejected in WebSocket target or origin"}
    hdrs = [
        f"GET {path} HTTP/1.1",
        f"Host: {parsed.netloc}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    if origin:
        hdrs.append(f"Origin: {origin}")
    if isinstance(extra_headers, dict):
        for hk, hv in extra_headers.items():
            hks, hvs = str(hk), str(hv)
            if any(ch in hks or ch in hvs for ch in ("\r", "\n", "\x00")):
                return {"error": f"CRLF/control character rejected in WebSocket header {hks!r}"}
            kl = hks.strip().lower()
            if kl and kl not in ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "origin"):
                hdrs.append(f"{hks}: {hvs}")
    raw_hs = ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8")

    # Resolve & verify ALL safe IPs before dialing (fail-closed, never swallow SSRF ValueError; support Burp proxy CONNECT)
    allow_int = _allow_internal()
    proxy_url = get_proxy_url()
    parsed_proxy = urlparse(proxy_url) if proxy_url else None
    proxy_host = parsed_proxy.hostname if parsed_proxy else ""
    proxy_port = parsed_proxy.port or 8080 if parsed_proxy else 0
    raw_sock = None
    if proxy_host and proxy_port and _probe_tcp(proxy_host, proxy_port, timeout=0.25):
        _check_burp_target_url(http_equiv, method="POST", skip_dns=True)
        raw_sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout_sec)
        connect_req = f"CONNECT {_fmt_host_port(host, int(port))} HTTP/1.1\r\nHost: {_fmt_host_port(host, int(port))}\r\n\r\n".encode("ascii")
        raw_sock.sendall(connect_req)
        t_resp = raw_sock.recv(4096)
        if b" 200 " not in t_resp.split(b"\r\n", 1)[0]:
            raw_sock.close()
            return {"error": f"Proxy CONNECT rejected for WebSocket: {t_resp[:120]!r}"}
    else:
        _check_burp_target_url(http_equiv, method="POST", skip_dns=False)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as gai_err:
            raise ValueError(f"SSRF Guard: DNS resolution failed for '{host}': {gai_err}") from gai_err
        resolved_ips = [ai[4][0].split("%")[0] for ai in infos if ai[4]]
        if not resolved_ips:
            raise ValueError(f"SSRF Guard: DNS resolution returned no addresses for '{host}'")
        for rip in resolved_ips:
            _shared_check_ssrf_host(rip, allow_internal=allow_int, skip_dns=True)
        raw_sock = socket.create_connection((resolved_ips[0], port), timeout=timeout_sec)
    sock = raw_sock
    try:
        if parsed.scheme == "wss":
            ctx_tls = ssl.create_default_context()
            if _should_ignore_tls(args):
                ctx_tls.check_hostname = False
                ctx_tls.verify_mode = ssl.CERT_NONE
            sock = ctx_tls.wrap_socket(raw_sock, server_hostname=host)
        sock.settimeout(timeout_sec)
        sock.sendall(raw_hs)
        hs_buf = b""
        while b"\r\n\r\n" not in hs_buf and len(hs_buf) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            hs_buf += chunk
        hs_head = hs_buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
        status_line = hs_head.splitlines()[0] if hs_head else ""
        if " 101 " not in status_line:
            return {"status": "handshake_rejected", "source": "native_rfc6455", "status_line": status_line, "handshake_headers": hs_head[:2000]}

        # Send masked RFC 6455 text frame (FIN=1, opcode=0x1)
        payload_bytes = message.encode("utf-8")
        mask_key = os.urandom(4)
        masked = bytes(payload_bytes[i] ^ mask_key[i % 4] for i in range(len(payload_bytes)))
        plen = len(payload_bytes)
        if plen < 126:
            frame_hdr = struct.pack("!BB", 0x81, 0x80 | plen)
        elif plen < 65536:
            frame_hdr = struct.pack("!BBH", 0x81, 0x80 | 126, plen)
        else:
            frame_hdr = struct.pack("!BBQ", 0x81, 0x80 | 127, plen)
        sock.sendall(frame_hdr + mask_key + masked)

        # Read bounded response frame(s) across multi-chunk TCP reads
        reply_raw = hs_buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in hs_buf else b""
        ws_deadline = time.monotonic() + min(timeout_sec, 3.0)
        sock.settimeout(0.4)
        while time.monotonic() < ws_deadline and len(reply_raw) < 262144:
            if len(reply_raw) >= 2:
                b2_peek = reply_raw[1]
                flen_peek = b2_peek & 0x7F
                hdr_sz = 2 + (2 if flen_peek == 126 else (8 if flen_peek == 127 else 0)) + (4 if (b2_peek & 0x80) else 0)
                if len(reply_raw) >= hdr_sz:
                    if flen_peek == 126:
                        flen_peek = struct.unpack("!H", reply_raw[2:4])[0]
                    elif flen_peek == 127:
                        flen_peek = struct.unpack("!Q", reply_raw[2:10])[0]
                    if len(reply_raw) >= hdr_sz + flen_peek:
                        break
            try:
                more = sock.recv(16384)
                if not more:
                    break
                reply_raw += more
            except socket.timeout:
                if reply_raw:
                    break
                continue

        decoded_msgs = []
        idx = 0
        while idx + 2 <= len(reply_raw) and len(decoded_msgs) < 8:
            b1, b2 = reply_raw[idx], reply_raw[idx + 1]
            opcode = b1 & 0x0F
            is_masked = bool(b2 & 0x80)
            flen = b2 & 0x7F
            pos = idx + 2
            if flen == 126 and pos + 2 <= len(reply_raw):
                flen = struct.unpack("!H", reply_raw[pos:pos + 2])[0]
                pos += 2
            elif flen == 127 and pos + 8 <= len(reply_raw):
                flen = struct.unpack("!Q", reply_raw[pos:pos + 8])[0]
                pos += 8
            mkey = b""
            if is_masked and pos + 4 <= len(reply_raw):
                mkey = reply_raw[pos:pos + 4]
                pos += 4
            if pos + flen > len(reply_raw):
                break
            fdata = reply_raw[pos:pos + flen]
            if is_masked and mkey:
                fdata = bytes(fdata[i] ^ mkey[i % 4] for i in range(len(fdata)))
            decoded_msgs.append({"opcode": opcode, "text": fdata.decode("utf-8", errors="replace")[:4000]})
            idx = pos + flen
        return {
            "status": "success",
            "source": "native_rfc6455",
            "status_line": status_line,
            "sent_bytes": len(payload_bytes),
            "received_frames": decoded_msgs,
        }
    finally:
        try:
            sock.close()
        except Exception:
            pass


TOOL_HANDLERS = {
    "burp_status": handle_burp_status,
    "burp_get_proxy_history": handle_burp_get_proxy_history,
    "burp_get_websocket_history": handle_burp_get_websocket_history,
    "burp_send_websocket": handle_burp_send_websocket,
    "burp_send_repeater": handle_burp_send_repeater,
    "burp_send_intruder": handle_burp_send_intruder,
    "burp_active_scan": handle_burp_active_scan,
    "burp_scan_status": handle_burp_scan_status,
    "burp_get_scan_issues": handle_burp_get_scan_issues,
    "burp_generate_collaborator": handle_burp_generate_collaborator,
    "burp_poll_collaborator": handle_burp_poll_collaborator,
    "burp_get_sitemap": handle_burp_get_sitemap,
    "burp_sync_scope": handle_burp_sync_scope,
    "burp_decode_encode": handle_burp_decode_encode,
    "burp_intruder_run": handle_burp_intruder_run,
    "burp_organizer": handle_burp_organizer,
    "burp_proxy_intercept": handle_burp_proxy_intercept,
    "burp_compare": handle_burp_compare,
    "burp_analyze_tokens": handle_burp_analyze_tokens,
    "burp_list_bchecks": handle_burp_list_bchecks,
    "burp_manage_bcheck": handle_burp_manage_bcheck,
    "burp_scan_control": handle_burp_scan_control,
    "burp_project_options": handle_burp_project_options,
    "burp_mcp_passthrough": handle_burp_mcp_passthrough,
    "burp_verify_issue": handle_burp_verify_issue,
    "burp_extract_principals": handle_burp_extract_principals,
    "burp_audit_jwt": handle_burp_audit_jwt,
    "burp_audit_graphql_ws": handle_burp_audit_graphql_ws,
    "burp_coverage_diff": handle_burp_coverage_diff,
}


def execute_tool(name: str, arguments: dict) -> dict:
    global _RUNTIME_API_KEY
    args = dict(arguments or {})
    runtime_key = args.pop("_burp_api_key", "")
    if isinstance(runtime_key, str) and runtime_key.strip():
        _RUNTIME_API_KEY = runtime_key.strip()
    handler = TOOL_HANDLERS.get(name)
    if not handler:
        return {"error": f"Unknown tool: {name}"}
    return handler(args)


def run_stdio_server():
    """Run standard MCP stdio JSON-RPC 2.0 loop."""
    sys.stderr.write("[+] Burp Suite Pro MCP Server initialized over stdio\n")
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except Exception as e:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {e}"}
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue

        msg_id = req.get("id")
        method = req.get("method")
        params = req.get("params", {})

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "burp-suite-pro-mcp",
                        "version": "2.0.0"
                    }
                }
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": TOOLS_MANIFEST}
            }
        elif method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            tool_res = execute_tool(tool_name, tool_args)
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(tool_res, indent=2)}],
                    "isError": "error" in tool_res
                }
            }
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"}
            }

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description="Burp Suite Pro MCP Server (Dual REST + Official MCP Bridge)")
    parser.add_argument("--test", action="store_true", help="Run self-test and output manifest")
    parser.add_argument("--call", type=str, help="Call a tool directly in CLI mode")
    parser.add_argument("--args", type=str, default="{}", help="JSON string arguments for tool call")
    parser.add_argument("--args-stdin", action="store_true", help="Read JSON arguments from stdin (keeps optional _burp_api_key out of cmdline)")
    args = parser.parse_args()

    if args.test:
        print(json.dumps({
            "status": "ok",
            "tools_count": len(TOOLS_MANIFEST),
            "tools": [t["name"] for t in TOOLS_MANIFEST]
        }, indent=2))
        return

    if args.call:
        raw_args = sys.stdin.read() if args.args_stdin else args.args
        try:
            tool_args = json.loads(raw_args or "{}")
        except Exception as exc:
            print(json.dumps({"error": f"invalid JSON arguments: {exc}"}, indent=2))
            sys.exit(1)
        res = execute_tool(args.call, tool_args)
        print(json.dumps(res, indent=2))
        return

    run_stdio_server()


if __name__ == "__main__":
    main()
