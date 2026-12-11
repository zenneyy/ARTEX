#!/usr/bin/env python3
"""Read-only HexStrike CLI & loopback bridge inventory helper."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List

DEFAULT_CLI_GROUPS: Dict[str, List[str]] = {
    "web_surface": ["katana", "gau", "arjun", "feroxbuster"],
    "active_web": ["dalfox", "nikto", "wpscan"],
    "network_ad": ["enum4linux-ng", "ldapsearch", "smbmap", "rpcclient"],
    "cloud_iac": ["trivy", "checkov", "prowler"],
    "binary_forensics": ["radare2", "r2", "binwalk", "checksec", "analyzeHeadless"],
}


def inventory_binaries() -> Dict[str, Any]:
    groups: Dict[str, Dict[str, str]] = {}
    available: List[str] = []
    missing: List[str] = []
    for group, bins in DEFAULT_CLI_GROUPS.items():
        grp_map: Dict[str, str] = {}
        for name in bins:
            path = shutil.which(name) or ""
            grp_map[name] = path
            if path:
                available.append(name)
            else:
                missing.append(name)
        groups[group] = grp_map
    return {
        "groups": groups,
        "available": sorted(set(available)),
        "missing": sorted(set(missing)),
    }


def probe_loopback_mcp(url: str, timeout: float = 2.0) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in ("127.0.0.1", "localhost", "::1"):
        return {
            "probed": False,
            "reachable": False,
            "error": "loopback_only_policy: only http://127.0.0.1 or localhost permitted",
        }
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2048).decode("utf-8", errors="replace")
            return {
                "probed": True,
                "reachable": 200 <= resp.status < 500,
                "status_code": resp.status,
                "snippet": body[:300],
            }
    except urllib.error.HTTPError as exc:
        return {
            "probed": True,
            "reachable": True,
            "status_code": exc.code,
            "error": str(exc),
        }
    except Exception as exc:
        return {
            "probed": True,
            "reachable": False,
            "error": str(exc),
        }


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="ARTEX HexStrike Bridge Inspector")
    parser.add_argument("--probe-url", default="", help="Optional loopback HexStrike MCP health URL")
    parser.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args(argv)

    result: Dict[str, Any] = {
        "status": "ok",
        "inventory": inventory_binaries(),
    }
    if args.probe_url.strip():
        result["server_probe"] = probe_loopback_mcp(args.probe_url.strip(), timeout=args.timeout)

    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
