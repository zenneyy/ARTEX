"""FOFA asset search MCP server (stdio).

三账号：优先主号 FOFA_EMAIL/FOFA_KEY；遇 429/限流/820041 依次切
FOFA_EMAIL_BACKUP/FOFA_KEY_BACKUP，再用 FOFA_EMAIL_BACKUP2/FOFA_KEY_BACKUP2。
第四通道：get_alerts_onefox 走 ONE-FOX 社区代理（fofa.one-fox.cn），
不消耗自己的 key/F 点，站方 60s 频控，密码在 .env ONEFOX_PASSWORD。
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

FOFA_API_BASE = "https://fofa.info/api/v1/search/all"
DEFAULT_FOFA_FIELDS = "host,ip,port,title,server,os,banner,cert,jarm"
_HAS_HTTP2 = importlib.util.find_spec("h2") is not None


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


FOFA_TRUST_ENV = _env_bool("FOFA_TRUST_ENV", default=False)
USER_AGENT = (
    os.getenv("ARTEX_OPSEC_USER_AGENT", "").strip()
    or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_fofa_client: httpx.AsyncClient | None = None
_fofa_client_lock: asyncio.Lock | None = None
_onefox_client: httpx.AsyncClient | None = None
_onefox_client_lock: asyncio.Lock | None = None


def _build_fofa_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        http2=_HAS_HTTP2,
        trust_env=FOFA_TRUST_ENV,
        timeout=30.0,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
    )


def _build_onefox_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        http2=_HAS_HTTP2,
        trust_env=FOFA_TRUST_ENV,
        follow_redirects=True,
        timeout=60.0,
        limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        headers={"User-Agent": ONEFOX_UA},
    )


async def _get_fofa_client() -> httpx.AsyncClient:
    global _fofa_client, _fofa_client_lock
    if _fofa_client is not None and not _fofa_client.is_closed:
        return _fofa_client
    if _fofa_client_lock is None:
        _fofa_client_lock = asyncio.Lock()
    async with _fofa_client_lock:
        if _fofa_client is None or _fofa_client.is_closed:
            _fofa_client = _build_fofa_client()
        return _fofa_client


async def _get_onefox_client() -> httpx.AsyncClient:
    global _onefox_client, _onefox_client_lock
    if _onefox_client is not None and not _onefox_client.is_closed:
        return _onefox_client
    if _onefox_client_lock is None:
        _onefox_client_lock = asyncio.Lock()
    async with _onefox_client_lock:
        if _onefox_client is None or _onefox_client.is_closed:
            _onefox_client = _build_onefox_client()
        return _onefox_client


@asynccontextmanager
async def _app_lifespan(_server: FastMCP) -> AsyncIterator[None]:
    global _fofa_client, _onefox_client
    _fofa_client = _build_fofa_client()
    _onefox_client = _build_onefox_client()
    try:
        yield
    finally:
        if _fofa_client is not None and not _fofa_client.is_closed:
            await _fofa_client.aclose()
        _fofa_client = None
        if _onefox_client is not None and not _onefox_client.is_closed:
            await _onefox_client.aclose()
        _onefox_client = None


mcp = FastMCP("fofasearch", lifespan=_app_lifespan)

# Prefer env (Grok config.toml env=...); fall back to .env file.
FOFA_EMAIL = os.getenv("FOFA_EMAIL", "").strip()
FOFA_KEY = os.getenv("FOFA_KEY", "").strip() or os.getenv("FOFA_API_KEY", "").strip()
FOFA_EMAIL_BACKUP = os.getenv("FOFA_EMAIL_BACKUP", "").strip()
FOFA_KEY_BACKUP = (
    os.getenv("FOFA_KEY_BACKUP", "").strip()
    or os.getenv("FOFA_API_KEY_BACKUP", "").strip()
)
FOFA_EMAIL_BACKUP2 = os.getenv("FOFA_EMAIL_BACKUP2", "").strip()
FOFA_KEY_BACKUP2 = (
    os.getenv("FOFA_KEY_BACKUP2", "").strip()
    or os.getenv("FOFA_API_KEY_BACKUP2", "").strip()
)

# 会话内记住已限流的号，后续请求优先走还没限的
_exhausted: set[str] = set()


def _account_list() -> list[tuple[str, str, str]]:
    """返回 [(label, email, key), ...]，主号 → 备用1 → 备用2；已限流的排后。"""
    accs = [
        ("primary", FOFA_EMAIL or os.getenv("FOFA_EMAIL", "").strip(), FOFA_KEY),
        (
            "backup",
            FOFA_EMAIL_BACKUP or os.getenv("FOFA_EMAIL_BACKUP", "").strip(),
            FOFA_KEY_BACKUP or os.getenv("FOFA_KEY_BACKUP", "").strip(),
        ),
        (
            "backup2",
            FOFA_EMAIL_BACKUP2 or os.getenv("FOFA_EMAIL_BACKUP2", "").strip(),
            FOFA_KEY_BACKUP2 or os.getenv("FOFA_KEY_BACKUP2", "").strip(),
        ),
    ]
    valid = [a for a in accs if a[2]]
    live = [a for a in valid if a[0] not in _exhausted]
    dead = [a for a in valid if a[0] in _exhausted]
    return live + dead


def _is_rate_limited(result: dict[str, Any] | None, status_code: int | None = None) -> bool:
    if status_code in (429, 403):
        return True
    if not result:
        return False
    msg = str(result.get("message") or result.get("errmsg") or result.get("error") or "")
    low = msg.lower()
    if "429" in low or "too many" in low or "rate" in low:
        return True
    # FOFA 业务限流码
    if "820041" in msg or "今日" in msg or "上限" in msg or "F点" in msg or "fpoint" in low:
        return True
    if result.get("error") and ("[-4]" in msg or "请求频繁" in msg or "访问频率" in msg):
        return True
    return False


async def make_fofa_request(url: str) -> dict[str, Any]:
    client = await _get_fofa_client()
    try:
        response = await client.get(url, timeout=30.0)
        try:
            data = response.json()
        except Exception:
            data = {"error": True, "message": response.text[:500], "http_status": response.status_code}
        if not isinstance(data, dict):
            data = {"error": True, "message": str(data), "http_status": response.status_code}
        data.setdefault("http_status", response.status_code)
        if response.status_code >= 400 and "error" not in data:
            data["error"] = True
            data["message"] = data.get("errmsg") or data.get("message") or f"HTTP {response.status_code}"
        return data
    except Exception as e:
        return {"error": True, "message": str(e)}


_FIELD_LABELS = {
    "host": "主机名",
    "ip": "IP地址",
    "port": "端口",
    "title": "标题",
    "server": "Server",
    "os": "操作系统",
    "banner": "Banner",
    "cert": "证书",
    "jarm": "JARM",
}


def format_alerts(alerts: list[list[Any]], fields: list[str] | None = None) -> str:
    """Format FOFA result rows into readable text."""
    if not alerts:
        return ""

    default_cols = [f.strip() for f in DEFAULT_FOFA_FIELDS.split(",") if f.strip()]
    lines: list[str] = []
    for result in alerts:
        if not isinstance(result, (list, tuple)):
            lines.append(str(result))
            continue
        cols = fields
        if cols is None:
            cols = ["host", "ip", "port"] if len(result) == 3 else default_cols
        if len(result) >= len(cols) and cols:
            row_lines = []
            for idx, col in enumerate(cols):
                val = str(result[idx] if result[idx] is not None else "")
                if col in ("banner", "cert") and len(val) > 200:
                    val = val[:200] + "..."
                if val or col in ("host", "ip", "port"):
                    label = _FIELD_LABELS.get(col, col)
                    row_lines.append(f"{label}: {val}")
            lines.append("\n".join(row_lines) + "\n")
        else:
            lines.append(" | ".join(str(x) for x in result) + "\n")
    return "\n".join(lines)


def _escape_fofa_value(value: str) -> str:
    """Escape backslashes/quotes and strip CR/LF before interpolating into FOFA quoted literals."""
    cleaned = value.replace("\r", "").replace("\n", "")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


def _normalize_fields(fields: str) -> str:
    cols = [c.strip() for c in fields.split(",") if c.strip() and re.fullmatch(r"[A-Za-z0-9_]+", c.strip())]
    return ",".join(cols) if cols else DEFAULT_FOFA_FIELDS


def _build_url(email: str, key: str, query_str: str, fields: str = DEFAULT_FOFA_FIELDS, size: int = 100) -> str:
    clamped_size = max(1, min(int(size), 10000))
    params: dict[str, Any] = {
        "key": key,
        "qbase64": base64.b64encode(query_str.encode("utf-8")).decode("ascii"),
        "size": clamped_size,
        "fields": _normalize_fields(fields),
    }
    # FOFA 官方接口 email+key；部分 key 形态可只传 key
    if email:
        params["email"] = email
    return f"{FOFA_API_BASE}?{httpx.QueryParams(params)}"


@mcp.prompt()
async def search_prompt(query_params: str, assets_data: str) -> str:
    """生成包含资产上下文的安全分析提示词。"""
    return (
        f"你是一个资深网络安全分析师，请基于以下查询条件：{query_params}\n"
        f"和发现的资产信息：\n{assets_data}\n\n"
        "请分析潜在安全风险并提供以下内容：\n"
        "1. 资产暴露面分析\n2. 潜在漏洞评估\n3. 加固建议"
    )


async def _execute_fofa_search(
    query_str: str,
    fields: str = DEFAULT_FOFA_FIELDS,
    size: int = 100,
) -> dict[str, Any]:
    accounts = _account_list()
    if not accounts:
        return {
            "error": "未配置 FOFA_KEY。请在 mcp-servers/fofa/.env 中设置 FOFA_EMAIL 与 FOFA_KEY（或 Claude MCP `fofa` 配置的 env）；备用号用 FOFA_KEY_BACKUP / FOFA_KEY_BACKUP2。"
        }

    norm_fields = _normalize_fields(fields)
    field_list = norm_fields.split(",")
    last_error: dict[str, Any] | None = None
    used_accounts: list[str] = []

    for label, email, key in accounts:
        used_accounts.append(label)
        url = _build_url(email, key, query_str, fields=norm_fields, size=size)
        result = await make_fofa_request(url)

        if result is None:
            last_error = {"error": "请求失败或无响应", "account": label}
            continue

        http_status = result.get("http_status")
        if _is_rate_limited(result, http_status if isinstance(http_status, int) else None):
            _exhausted.add(label)
            last_error = {
                "error": f"限流/配额: {result.get('message') or result.get('errmsg') or result}",
                "account": label,
                "http_status": http_status,
            }
            continue

        if result.get("error") is True and "message" in result and "results" not in result:
            last_error = {"error": f"请求异常: {result['message']}", "account": label}
            if _is_rate_limited(result):
                _exhausted.add(label)
                continue
            continue

        if result.get("error") and result.get("errmsg") and "results" not in result:
            if _is_rate_limited(result):
                _exhausted.add(label)
                last_error = {"error": result.get("errmsg"), "account": label, "raw": result}
                continue
            last_error = {"error": result.get("errmsg"), "account": label, "raw": result}
            continue

        if "results" in result:
            rows = result.get("results") or []
            formatted = format_alerts(rows, fields=field_list)
            out: dict[str, Any] = {
                "query": query_str,
                "fields": norm_fields,
                "size": result.get("size"),
                "page": result.get("page"),
                "mode": result.get("mode"),
                "query_consumed": result.get("consumed_fpoint") or result.get("required_fpoints"),
                "count": len(rows),
                "data": formatted,
                "raw_results": rows,
                "account_used": label,
            }
            if used_accounts != [label]:
                out["account_tried"] = used_accounts
            return out

        last_error = {"error": "未找到匹配的资产", "raw": result, "account": label}

    if last_error:
        last_error["account_tried"] = used_accounts
        return last_error
    return {"error": "未找到匹配的资产", "account_tried": used_accounts}


@mcp.tool()
async def get_alerts(
    domain: str = "",
    ip: str = "",
    port: str = "",
    host: str = "",
    body: str = "",
    icon_hash: str = "",
    icp: str = "",
    status_code: str = "",
    fields: str = DEFAULT_FOFA_FIELDS,
    size: int = 100,
) -> dict[str, Any] | str:
    """FOFA 网络资产搜索。可按域名/IP/端口/主机名/网页内容/图标哈希/ICP/状态码组合查询。

    Args:
        domain: 域名
        ip: IP 地址
        port: 端口
        host: 主机名
        body: 网页内容
        icon_hash: 图标哈希
        icp: ICP 备案号
        status_code: HTTP 状态码（默认空字符串，不过滤状态码以保留 401/403/302/500 等资产）
        fields: 返回字段列表，逗号分隔（默认 host,ip,port,title,server,os,banner,cert,jarm）
        size: 返回条数（1..10000，默认 100）
    """
    query_parts: list[str] = []
    if domain:
        query_parts.append(f'domain="{_escape_fofa_value(domain)}"')
    if ip:
        query_parts.append(f'ip="{_escape_fofa_value(ip)}"')
    if port:
        query_parts.append(f'port="{_escape_fofa_value(port)}"')
    if host:
        query_parts.append(f'host="{_escape_fofa_value(host)}"')
    if body:
        query_parts.append(f'body="{_escape_fofa_value(body)}"')
    if icon_hash:
        query_parts.append(f'icon_hash="{_escape_fofa_value(icon_hash)}"')
    if icp:
        query_parts.append(f'icp="{_escape_fofa_value(icp)}"')
    if status_code:
        sc = status_code.strip()
        if re.fullmatch(r"\d+", sc):
            query_parts.append(f"status_code={sc}")
        else:
            query_parts.append(f'status_code="{_escape_fofa_value(sc)}"')

    if not query_parts:
        return {"error": "至少提供一个查询条件（domain/ip/port/host/body/icon_hash/icp/status_code）"}

    query_str = "&&".join(query_parts)
    return await _execute_fofa_search(query_str, fields=fields, size=size)


@mcp.tool()
async def search_raw(
    query: str,
    fields: str = DEFAULT_FOFA_FIELDS,
    size: int = 100,
) -> dict[str, Any]:
    """使用原生 FOFA 语法执行资产搜索（官方 API v1，支持三账号自动轮换）。

    Args:
        query: 原生 FOFA 查询语法，例如 (domain="example.com" && status_code="403") || cert="example"
        fields: 返回字段列表，逗号分隔（默认 host,ip,port,title,server,os,banner,cert,jarm）
        size: 返回条数（1..10000，默认 100）
    """
    cleaned = query.strip()
    if not cleaned:
        return {"error": "query 不能为空"}
    return await _execute_fofa_search(cleaned, fields=fields, size=size)


# ---------------------------------------------------------------------------
# ONE-FOX 社区代理通道（fofa.one-fox.cn）
# 站点是前端壳 + PHP 服务端代理：真实 FOFA key 在站方服务器，前端只有站点令牌
# onefox（js.js 硬编码，非 FOFA key）。调用链：首页 POST pagepwd 建 PHP 会话
# → POST function.php（action=fofa_cx）。站点限制：60s 频控 / 超试用条数回
# HTTP 500 / 站方 F 点耗尽回 coin 错误。返回 FOFA 官方 API v1 原生 JSON，
# 字段固定 host,ip,title,port。
# ---------------------------------------------------------------------------

ONEFOX_BASE = os.getenv("ONEFOX_BASE_URL", "https://fofa.one-fox.cn").rstrip("/")
ONEFOX_PASSWORD = os.getenv("ONEFOX_PASSWORD", "").strip()
ONEFOX_SITE_TOKEN = "onefox"
ONEFOX_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36"
)
def _resolve_onefox_state_file() -> Path:
    override = os.getenv("ONEFOX_STATE_FILE", "").strip()
    if override:
        return Path(override)
    xdg_state = os.getenv("XDG_STATE_HOME", "").strip()
    base = Path(xdg_state) if xdg_state else (Path.home() / ".local" / "state")
    return base / "artex" / "fofa-onefox-session.json"


_LEGACY_ONEFOX_STATE_FILE = Path(__file__).resolve().parent / ".onefox_session.json"
ONEFOX_STATE_FILE = _resolve_onefox_state_file()
ONEFOX_MIN_INTERVAL = 65.0  # 站点 60s 频控 + 余量；跨进程经状态文件生效
ONEFOX_ALLOWED_SIZES = (10, 100, 1000, 10000)
_onefox_lock = asyncio.Lock()


def _onefox_load_state() -> dict[str, Any]:
    for path in (ONEFOX_STATE_FILE, _LEGACY_ONEFOX_STATE_FILE):
        try:
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            continue
    return {}


def _onefox_save_state(state: dict[str, Any]) -> None:
    try:
        ONEFOX_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        ONEFOX_STATE_FILE.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
        try:
            os.chmod(ONEFOX_STATE_FILE, 0o600)
        except OSError:
            pass
    except Exception:
        pass


def _onefox_nearest_size(size: int) -> int:
    return min(ONEFOX_ALLOWED_SIZES, key=lambda s: (abs(s - size), s))


def format_onefox_rows(rows: list[Any]) -> str:
    """ONE-FOX 代理返回固定 [host, ip, title, port] 行。"""
    lines: list[str] = []
    for row in rows:
        if isinstance(row, (list, tuple)):
            vals = [str(row[i]) if len(row) > i else "" for i in range(4)]
            lines.append(f"主机名: {vals[0]}\nIP地址: {vals[1]}\n标题: {vals[2]}\n端口: {vals[3]}\n")
        else:
            lines.append(str(row))
    return "\n".join(lines)


async def _onefox_login(client: httpx.AsyncClient) -> tuple[bool, str]:
    """GET 首页拿 WAF 质询 cookie → POST pagepwd 建会话。"""
    try:
        await client.get(f"{ONEFOX_BASE}/", timeout=30.0)
    except Exception as e:
        return False, f"首页请求失败: {e}"
    last_status = 0
    for attempt in range(3):
        try:
            r = await client.post(
                f"{ONEFOX_BASE}/",
                data={"pagepwd": ONEFOX_PASSWORD},
                headers={"Referer": f"{ONEFOX_BASE}/"},
                timeout=30.0,
            )
        except Exception as e:
            return False, f"密码提交失败: {e}"
        last_status = r.status_code
        if r.status_code == 200 and ("function.php" in r.text or "搜索小工具" in r.text):
            return True, "ok"
        await asyncio.sleep(2.0 * (attempt + 1))  # WAF 质询未过：退避重试
    return False, f"登录未通过（HTTP {last_status}）"


async def _onefox_post_query(client: httpx.AsyncClient, query: str, size: int) -> dict[str, Any]:
    r = await client.post(
        f"{ONEFOX_BASE}/function.php",
        data={
            "action": "fofa_cx",
            "fofa_yf": query,
            "fofa_ts": size,
            "api_key": ONEFOX_SITE_TOKEN,
        },
        headers={
            "Referer": f"{ONEFOX_BASE}/",
            "X-Requested-With": "XMLHttpRequest",
        },
        timeout=60.0,
    )
    if r.status_code == 500:
        return {"error": True, "errmsg": "HTTP 500：超过该站试用条数（站方限制），改小 size 重试"}
    try:
        data = r.json()
    except Exception:
        if r.status_code == 403:
            return {"error": True, "errmsg": "session_waf_403"}
        return {"error": True, "errmsg": f"非 JSON 响应（HTTP {r.status_code}）: {r.text[:200]}"}
    if isinstance(data, dict):
        return data
    return {"error": True, "errmsg": str(data)[:200]}


async def _onefox_search_impl(query: str, size: int) -> dict[str, Any]:
    if not ONEFOX_PASSWORD:
        return {
            "error": "未配置 ONEFOX_PASSWORD。请在 mcp-servers/fofa/.env 加入 ONEFOX_PASSWORD（ONE-FOX 星球访问密码）。"
        }

    size = _onefox_nearest_size(int(size))
    async with _onefox_lock:
        state = _onefox_load_state()
        waited = 0.0
        remain = ONEFOX_MIN_INTERVAL - (time.time() - float(state.get("last_query") or 0))
        if remain > 0:
            waited = remain
            await asyncio.sleep(remain)

        result: dict[str, Any] | None = None
        client = await _get_onefox_client()
        saved_cookies = state.get("cookies")
        if isinstance(saved_cookies, dict) and saved_cookies:
            client.cookies.update(saved_cookies)
        for attempt in range(2):
            result = await _onefox_post_query(client, query, size)
            errmsg = str(result.get("errmsg") or "")
            need_relogin = "session is" in errmsg.lower() or errmsg == "session_waf_403"
            if need_relogin and attempt == 0:
                ok, msg = await _onefox_login(client)
                if not ok:
                    result = {"error": True, "errmsg": f"ONE-FOX 会话重建失败: {msg}"}
                    break
                continue
            break

        result = result or {"error": True, "errmsg": "未知错误"}
        _onefox_save_state({"cookies": dict(client.cookies), "last_query": time.time()})

        out: dict[str, Any] = {"channel": "onefox-proxy"}
        if waited:
            out["waited_seconds"] = round(waited)

        if result.get("error"):
            errmsg = str(result.get("errmsg") or result.get("error") or "")
            if "Too frequent" in errmsg:
                errmsg += "（站点 60s 频控，稍后再查）"
            elif "coin" in errmsg.lower():
                errmsg += "（站方 FOFA F 点耗尽，本通道暂不可用）"
            out["error"] = errmsg
            return out

        rows = result.get("results") or []
        out.update(
            {
                "query": result.get("query") or query,
                "size": result.get("size"),
                "page": result.get("page"),
                "mode": result.get("mode"),
                "count": len(rows),
                "data": format_onefox_rows(rows),
                "raw_results": rows,
                "account_used": "onefox-proxy",
            }
        )
        return out


@mcp.tool()
async def get_alerts_onefox(query: str, size: int = 10) -> dict[str, Any]:
    """FOFA 资产搜索（ONE-FOX 社区代理通道，不消耗自己的 FOFA key/F 点）。

    官方三账号全限流或不想耗 F 点时用。FOFA 语法原样传，如 header="ThinkPHP" && country="CN"。
    返回字段固定 host,ip,title,port；站点 60s 频控（工具内自动等待，跨调用生效）；
    条数只认 10/100/1000/10000（自动取最近档位）。

    Args:
        query: FOFA 语法查询串，如 icon_hash="123456789" 或 domain="example.com"
        size: 返回条数，只认 10/100/1000/10000
    """
    return await _onefox_search_impl(query, size)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
