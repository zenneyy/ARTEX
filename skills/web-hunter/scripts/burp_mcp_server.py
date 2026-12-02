#!/usr/bin/env python3
# skills/web-hunter/scripts/burp_mcp_server.py
# Production Model Context Protocol (MCP) Server for PortSwigger Burp Suite Pro
# Standard: MCP JSON-RPC 2.0 over stdio & CLI execution

import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error
import http.client
from urllib.parse import urlparse

BURP_REST_URL = os.environ.get("BURP_REST_URL", "http://127.0.0.1:1337").rstrip("/")
BURP_PROXY_URL = os.environ.get("BURP_PROXY_URL", "http://127.0.0.1:8080")
BURP_API_KEY = os.environ.get("BURP_API_KEY", "")

TOOLS_MANIFEST = [
    {
        "name": "burp_get_proxy_history",
        "description": "Fetch and filter HTTP transactions captured in Burp Suite Pro's proxy history.",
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
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of transactions to return (default: 50)."
                }
            }
        }
    },
    {
        "name": "burp_send_repeater",
        "description": "Replay an HTTP request through Burp Suite's upstream proxy/repeater engine with cookie and session tracking.",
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
                }
            },
            "required": ["raw_request", "target_host"]
        }
    },
    {
        "name": "burp_active_scan",
        "description": "Initiate an active vulnerability scan task on a specific URL or endpoint in Burp Suite Pro.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_url": {
                    "type": "string",
                    "description": "Full URL to scan with Burp Active Scanner."
                },
                "insertion_points": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Specific query/body parameters to audit."
                }
            },
            "required": ["target_url"]
        }
    },
    {
        "name": "burp_get_scan_issues",
        "description": "Retrieve security issues (SQLi, XSS, SSRF, IDOR, etc.) identified by Burp Suite Scanner.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url_prefix": {
                    "type": "string",
                    "description": "Filter issues by target URL prefix."
                },
                "severity": {
                    "type": "string",
                    "description": "Filter by severity (High, Medium, Low, Information)."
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
        "description": "Retrieve the hierarchical application sitemap tree parsed by Burp Suite Pro.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url_prefix": {
                    "type": "string",
                    "description": "Root URL prefix to query sitemap branches for."
                }
            }
        }
    }
]

def check_burp_rest_health():
    """Verify if Burp REST API is responsive."""
    try:
        req = urllib.request.Request(f"{BURP_REST_URL}/v0.1/knowledge_base/issue_definitions")
        if BURP_API_KEY:
            req.add_header("Authorization", f"Bearer {BURP_API_KEY}")
        with urllib.request.urlopen(req, timeout=2) as resp:
            return resp.status in [200, 401, 403]
    except Exception:
        return False

def check_burp_proxy_health():
    """Verify if Burp HTTP proxy is listening."""
    try:
        parsed = urlparse(BURP_PROXY_URL)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8080
        conn = http.client.HTTPConnection(host, port, timeout=2)
        conn.request("GET", "http://burp/")
        resp = conn.getresponse()
        return resp.status in [200, 400, 403, 502]
    except Exception:
        return False

def handle_burp_get_proxy_history(args):
    url_pattern = args.get("url_pattern", "")
    method = args.get("method", "").upper()
    status_code = args.get("status_code")
    limit = args.get("limit", 50)

    # Attempt to query Burp REST API if available
    endpoint = f"{BURP_REST_URL}/v0.1/proxy/history"
    try:
        req = urllib.request.Request(endpoint)
        if BURP_API_KEY:
            req.add_header("Authorization", f"Bearer {BURP_API_KEY}")
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            filtered = []
            for item in data.get("messages", []):
                req_url = item.get("url", "")
                req_method = item.get("method", "").upper()
                res_status = item.get("status_code")
                if url_pattern and not re.search(url_pattern, req_url):
                    continue
                if method and req_method != method:
                    continue
                if status_code and res_status != status_code:
                    continue
                filtered.append(item)
                if len(filtered) >= limit:
                    break
            return {
                "status": "success",
                "source": "burp_rest_api",
                "count": len(filtered),
                "transactions": filtered
            }
    except Exception:
        pass

    # Fallback diagnostics when REST API extension is not mounted
    proxy_live = check_burp_proxy_health()
    return {
        "status": "diagnostic",
        "proxy_listening": proxy_live,
        "proxy_url": BURP_PROXY_URL,
        "rest_api_url": BURP_REST_URL,
        "message": (
            "Burp Suite Pro proxy is active, but REST API history endpoint is offline. "
            "To enable live proxy history queries, ensure the Burp REST API extension "
            "or OpenAPI service is running on port 1337."
            if proxy_live else
            f"Burp Suite Pro is not running on {BURP_PROXY_URL} or {BURP_REST_URL}. "
            "Launch Burp Suite Pro and enable proxy listener."
        ),
        "transactions": []
    }

def handle_burp_send_repeater(args):
    raw_request = args.get("raw_request", "")
    target_host = args.get("target_host", "")
    target_port = args.get("target_port")
    use_https = args.get("use_https", False)

    if not target_port:
        target_port = 443 if use_https else 80

    lines = raw_request.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].strip():
        return {"error": "Invalid raw HTTP request"}

    req_line = lines[0].strip().split()
    method = req_line[0] if len(req_line) > 0 else "GET"
    path = req_line[1] if len(req_line) > 1 else "/"

    headers = {}
    body_lines = []
    parsing_headers = True
    for l in lines[1:]:
        if parsing_headers:
            if not l.strip():
                parsing_headers = False
                continue
            if ":" in l:
                k, v = l.split(":", 1)
                headers[k.strip()] = v.strip()
        else:
            body_lines.append(l)

    body = "\r\n".join(body_lines) if body_lines else None

    # Route request through Burp Proxy if proxy is active
    parsed_proxy = urlparse(BURP_PROXY_URL)
    proxy_host = parsed_proxy.hostname or "127.0.0.1"
    proxy_port = parsed_proxy.port or 8080

    scheme = "https" if use_https else "http"
    target_full_url = f"{scheme}://{target_host}:{target_port}{path}"

    try:
        # Route via proxy
        proxy_handler = urllib.request.ProxyHandler({
            "http": f"http://{proxy_host}:{proxy_port}",
            "https": f"http://{proxy_host}:{proxy_port}"
        })
        opener = urllib.request.build_opener(proxy_handler)
        req = urllib.request.Request(
            target_full_url,
            data=body.encode("utf-8") if body else None,
            headers=headers,
            method=method
        )
        with opener.open(req, timeout=10) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace")
            return {
                "status": "success",
                "proxied_through_burp": True,
                "response": {
                    "status_code": resp.status,
                    "reason": resp.reason,
                    "headers": dict(resp.headers),
                    "body": resp_body[:4000]
                }
            }
    except urllib.error.HTTPError as e:
        resp_body = e.read().decode("utf-8", errors="replace")
        return {
            "status": "success",
            "proxied_through_burp": True,
            "response": {
                "status_code": e.code,
                "reason": e.reason,
                "headers": dict(e.headers),
                "body": resp_body[:4000]
            }
        }
    except Exception as e:
        # If proxy connection failed, attempt direct dispatch
        try:
            req = urllib.request.Request(
                target_full_url,
                data=body.encode("utf-8") if body else None,
                headers=headers,
                method=method
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")
                return {
                    "status": "fallback_direct",
                    "proxied_through_burp": False,
                    "proxy_error": str(e),
                    "response": {
                        "status_code": resp.status,
                        "reason": resp.reason,
                        "headers": dict(resp.headers),
                        "body": resp_body[:4000]
                    }
                }
        except Exception as direct_err:
            return {
                "error": f"Failed to replay request: {e} (direct fallback error: {direct_err})"
            }

def handle_burp_active_scan(args):
    target_url = args.get("target_url", "")
    insertion_points = args.get("insertion_points", [])

    endpoint = f"{BURP_REST_URL}/v0.1/scan"
    payload = {
        "urls": [target_url],
        "scope": {"include": [target_url]},
        "scan_configurations": [{"name": "Crawl and audit - Fast", "type": "NamedConfiguration"}]
    }

    try:
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}
        )
        if BURP_API_KEY:
            req.add_header("Authorization", f"Bearer {BURP_API_KEY}")
        with urllib.request.urlopen(req, timeout=5) as resp:
            task_id = resp.headers.get("Location", "").split("/")[-1]
            return {
                "status": "scan_initiated",
                "task_id": task_id,
                "target_url": target_url,
                "response_code": resp.status
            }
    except Exception as e:
        return {
            "status": "error",
            "message": f"Could not connect to Burp REST API at {endpoint}: {e}",
            "hint": "Ensure Burp Suite Pro REST API is started with --rest-api or via Burp Project Options."
        }

def handle_burp_get_scan_issues(args):
    url_prefix = args.get("url_prefix", "")
    severity = args.get("severity", "")

    endpoint = f"{BURP_REST_URL}/v0.1/scan/issues"
    try:
        req = urllib.request.Request(endpoint)
        if BURP_API_KEY:
            req.add_header("Authorization", f"Bearer {BURP_API_KEY}")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            issues = data.get("issues", [])
            filtered = []
            for iss in issues:
                iss_url = iss.get("url", "")
                iss_sev = iss.get("severity", "")
                if url_prefix and not iss_url.startswith(url_prefix):
                    continue
                if severity and iss_sev.lower() != severity.lower():
                    continue
                filtered.append(iss)
            return {
                "status": "success",
                "total_issues": len(filtered),
                "issues": filtered
            }
    except Exception as e:
        return {
            "status": "diagnostic",
            "message": f"Burp REST scan issues endpoint unavailable: {e}",
            "issues": []
        }

def handle_burp_poll_collaborator(args):
    payload_id = args.get("payload_id", "")
    # Check Burp REST API collaborator interactions endpoint
    endpoint = f"{BURP_REST_URL}/v0.1/collaborator/interactions?payload={payload_id}"
    try:
        req = urllib.request.Request(endpoint)
        if BURP_API_KEY:
            req.add_header("Authorization", f"Bearer {BURP_API_KEY}")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {
                "status": "success",
                "payload_id": payload_id,
                "interactions": data.get("interactions", [])
            }
    except Exception as e:
        return {
            "status": "diagnostic",
            "payload_id": payload_id,
            "message": f"Collaborator poll endpoint returned: {e}",
            "interactions": []
        }

def handle_burp_get_sitemap(args):
    url_prefix = args.get("url_prefix", "")
    endpoint = f"{BURP_REST_URL}/v0.1/sitemap"
    try:
        req = urllib.request.Request(endpoint)
        if BURP_API_KEY:
            req.add_header("Authorization", f"Bearer {BURP_API_KEY}")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {
                "status": "success",
                "sitemap": data
            }
    except Exception as e:
        return {
            "status": "diagnostic",
            "message": f"Burp sitemap endpoint unavailable: {e}",
            "sitemap": []
        }

TOOL_HANDLERS = {
    "burp_get_proxy_history": handle_burp_get_proxy_history,
    "burp_send_repeater": handle_burp_send_repeater,
    "burp_active_scan": handle_burp_active_scan,
    "burp_get_scan_issues": handle_burp_get_scan_issues,
    "burp_poll_collaborator": handle_burp_poll_collaborator,
    "burp_get_sitemap": handle_burp_get_sitemap,
}

def execute_tool(name: str, arguments: dict) -> dict:
    handler = TOOL_HANDLERS.get(name)
    if not handler:
        return {"error": f"Unknown tool: {name}"}
    return handler(arguments or {})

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
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "burp-suite-pro-mcp",
                        "version": "1.0.0"
                    }
                }
            }
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": TOOLS_MANIFEST
                }
            }
        elif method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            tool_res = execute_tool(tool_name, tool_args)
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(tool_res, indent=2)
                        }
                    ],
                    "isError": "error" in tool_res
                }
            }
        elif method == "ping":
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {}
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32601,
                    "message": f"Method not found: {method}"
                }
            }

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

def main():
    parser = argparse.ArgumentParser(description="Burp Suite Pro MCP Server")
    parser.add_argument("--test", action="store_true", help="Run self-test and output manifest")
    parser.add_argument("--call", type=str, help="Call a tool directly in CLI mode")
    parser.add_argument("--args", type=str, default="{}", help="JSON string arguments for tool call")
    args = parser.parse_args()

    if args.test:
        print(json.dumps({
            "status": "ok",
            "tools_count": len(TOOLS_MANIFEST),
            "tools": [t["name"] for t in TOOLS_MANIFEST]
        }, indent=2))
        return

    if args.call:
        tool_args = json.loads(args.args)
        res = execute_tool(args.call, tool_args)
        print(json.dumps(res, indent=2))
        return

    run_stdio_server()

if __name__ == "__main__":
    main()
