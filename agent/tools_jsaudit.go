package agent

// js_audit：SPA/webpack 前端源码泄露审计领域工具（v0.4.59）。
//
// ## 为什么需要它
//
// 任务 18（Vue 站点）实测：worker 对前端只有 api-recon 的 JS 逆向前文，没有系统性
// 的 sourcemap 检测——`//# sourceMappingURL=x.js.map` 指向的 .map 若公开（webpack
// productionSourceMap 未关），sourcesContent 里含前端源码与路由/接口/潜在密钥。
// 仅公开前端 sourcemap（无密钥/无敏感逻辑泄露）属侦察线索（P5/Informative），应记入
// record_fact 驱动后续 API/越权测试；仅当还原出真实可用密钥或可验证敏感泄露时才上报 finding。
// 依赖模型"想起来"去 curl .map 不可靠——做成领域工具，一次调用出全链路结论。
//
// ## 检测链（脚本内实现，stdlib only）
//
// 1. 入口 HTML → 提取 <script src> / modulepreload；
// 2. 每个 JS：读尾部 sourceMappingURL（外链或 data:base64 内联）；无提示也探测
//    <js>.map 兜底；从 bundle 里再挖 hash 命名的 chunk（上限内入队）；
// 3. .map 是 JSON 且含 sources → 还原目录落盘（.vue/.env/config 计数），密钥与
//    接口/路由扫描（AKIA/私钥/JWT/AK-SK kv/内网段/URL/API path/router path）；
// 4. 每行一个 JSON 事件，summary 收尾——worker 照常 record_fact / report_finding。
//
// ## 设计原则（与 http_probe 同款）
//
// **只落脚本 + 组命令，不自己发请求**——流量录制、审批管控、审计全部经由 Bash
// 自动生效（http(s)_proxy 环境变量让 python urllib 走记录代理）。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// jsAuditScriptName 是前端源码审计脚本在 Agent 工作目录里的文件名。
const jsAuditScriptName = "js_audit.py"

const jsAuditScript = `#!/usr/bin/env python3
"""js_audit: SPA/webpack 前端源码泄露审计。

用法: python3 js_audit.py --out <outdir> [--ua <user-agent>] <url1> [url2 ...]
url 可以是入口 HTML（提取 <script src>）或 .js 文件本体。
每行输出一个 JSON 事件；最后一行 type=summary。仅标准库；
http(s)_proxy 环境变量自动生效（流量走记录代理）；证书校验关闭（同 curl -k）。
"""
import sys, os, json, re, math, base64, ssl, zlib, ipaddress, socket, urllib.request, urllib.parse

def _load_artex_guard():
    cands = []
    sd = os.environ.get("ARTEX_SKILL_DIR", "").strip()
    if sd:
        cands.append(os.path.join(sd, "_common"))
    cur = os.path.dirname(os.path.abspath(__file__))
    for _ in range(5):
        cands.append(os.path.join(cur, "skills", "_common"))
        cands.append(os.path.join(cur, "_common"))
        cur = os.path.dirname(cur)
    cands.append("/app/skills/_common")
    for p in cands:
        if os.path.isfile(os.path.join(p, "artex_guard.py")):
            if p not in sys.path:
                sys.path.insert(0, p)
            try:
                import artex_guard
                return artex_guard
            except Exception:
                pass
    return None

_GUARD = _load_artex_guard()
_META_HOSTS = {"metadata.google.internal", "metadata", "metadata.azure.internal"}
_META_NET = ipaddress.IPv4Network("169.254.0.0/16")

def _check_ssrf_url(raw_url):
    if _GUARD is not None:
        _GUARD.enforce_program_profile(raw_url, method="GET")
        return raw_url
    p = urllib.parse.urlparse((raw_url or "").strip())
    if (p.scheme or "").lower() not in ("http", "https") or not p.hostname:
        raise ValueError("SSRF Guard: invalid URL scheme or missing host")
    h = p.hostname.strip("[]").split("%")[0].lower()
    if h in _META_HOSTS:
        raise ValueError("SSRF Guard: metadata host blocked")
    allow_int = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS") == "1" or os.environ.get("ARTEX_ALLOW_PRIVATE_LAB") == "1"
    try:
        ips = [ipaddress.ip_address(h)]
    except ValueError:
        ips = []
        try:
            for info in socket.getaddrinfo(h, None):
                try:
                    ips.append(ipaddress.ip_address(info[4][0].split("%")[0]))
                except ValueError:
                    pass
        except OSError:
            if os.environ.get("ARTEX_STRICT_DNS") == "1":
                raise ValueError("SSRF Guard: strict DNS resolution failed")
    for ip in ips:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or str(ip) == "100.100.100.200":
            raise ValueError("SSRF Guard: link-local/metadata IP blocked")
        if isinstance(ip, ipaddress.IPv4Address) and (ip in _META_NET or ip in ipaddress.IPv4Network("0.0.0.0/8") or ip in ipaddress.IPv4Network("100.64.0.0/10")):
            raise ValueError("SSRF Guard: reserved/CGNAT IP blocked")
        if not allow_int and (ip.is_private or ip.is_loopback or getattr(ip, "is_reserved", False)):
            raise ValueError("SSRF Guard: private/loopback IP blocked")
    return raw_url

class _FallbackScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_ssrf_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

MAX_BYTES = 15_000_000
MAX_MAP_BYTES = 64_000_000
# 目标侧身份：UA 与平台 http_request / poc_scaffold 逐字节一致（Windows x64 Chrome/131
# 完整串），Accept 与 http_request 同为 */*；旧串缺 "(KHTML, like Gecko)"、版本只有两段，
# 是全网唯一、可被目标侧跨请求关联的指纹。
# Accept-Language / Accept-Encoding 是浏览器常规头，与 http_request 并不完全同形：
# http_request 不发 Accept-Language，Accept-Encoding 由 Go transport 自动补成 gzip。
# 这里按子资源抓取场景补齐 zh-CN 与 gzip/deflate，属于有意取舍（减少"同平台换工具"的
# 可区分度，而不是与 http_request 头集合逐字节相同）。
# Accept-Encoding 与 scheme 无关：Chrome 在 http/https 下都声明 br/zstd；stdlib 无法解码，
# 故只声明 gzip/deflate 并由 _decode 真解压——明文目标上同样存在这处残留差异，与 TLS 无关。
UA = {"User-Agent": os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Accept": "*/*",
      "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
      "Accept-Encoding": "gzip, deflate"}

# --ua 覆盖值：默认空，表示沿用上面的平台默认 UA。
# 只替换 User-Agent，Accept/Accept-Language/Accept-Encoding 保持原值——
# 换 UA 不应顺带改掉其余头，否则会制造新的头集不自洽。
UA_OVERRIDE = ""

def _headers():
    if not UA_OVERRIDE:
        return UA
    h = dict(UA)
    h["User-Agent"] = UA_OVERRIDE
    return h

_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE
_redir_handler = _GUARD.ScopedRedirectHandler() if _GUARD is not None else _FallbackScopedRedirectHandler()
_opener = urllib.request.build_opener(_redir_handler, urllib.request.HTTPSHandler(context=_ctx))

def _gunzip_all(raw, cap):
    # gzip 响应允许由多个成员拼接：decompressobj 只解第一个成员，其余留在 unused_data 里。
    # 逐个成员解到耗尽，输出有界（cap+1）；流未正常结束（如服务端只 flush 未 finish）时
    # 返回已解出的部分，与单次 decompress 的行为一致。
    out, rest = b"", raw
    while True:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out += d.decompress(rest, cap + 1 - len(out))
        except zlib.error:
            if out:
                return out      # 后续成员损坏：保留已解出的成员，不影响首个成员
            raise
        if len(out) > cap:
            return out[:cap + 1]
        if not d.eof or not d.unused_data:
            return out
        rest = d.unused_data

def _decode(raw, enc, cap):
    # 按 Content-Encoding 解压；解压后最多取 cap+1 字节（有界，防解压炸弹）。
    # 只声明 gzip/deflate：多值（如 "gzip, br"）、未知编码或数据损坏都无法还原，
    # 显式发 warn 事件再返回原始字节——不能让调用方把乱码当正文静默扫描。
    enc = (enc or "").strip().lower()
    if enc in ("", "identity"):
        return raw
    if enc in ("gzip", "x-gzip"):
        cands = (16 + zlib.MAX_WBITS,)
    elif enc == "deflate":
        # zlib 头流与"裸"deflate 流都有服务器在用，依次回落
        cands = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    elif enc == "br":
        for mod_name in ("brotli", "brotlicffi"):
            try:
                bmod = __import__(mod_name)
                return bmod.decompress(raw)[:cap + 1]
            except Exception:
                pass
        cands = ()
    elif enc == "zstd":
        try:
            import zstandard
            return zstandard.ZstdDecompressor().decompress(raw, max_output_size=cap + 1)
        except Exception:
            cands = ()
    else:
        cands = ()
    for wb in cands:
        try:
            if wb > zlib.MAX_WBITS:
                out = _gunzip_all(raw, cap)
            else:
                out = zlib.decompressobj(wb).decompress(raw, cap + 1)
        except zlib.error:
            continue
        if len(out) > cap:
            emit({"type": "warn", "where": "decode", "encoding": enc,
                  "note": "解压后超过读取上限，已截断到 %d 字节，后续扫描结果可能不完整" % cap})
        return out
    emit({"type": "warn", "where": "decode", "encoding": enc,
          "note": "响应体无法解压（未声明的编码或数据损坏），后续扫描结果可能无效"})
    return raw

def fetch(url, cap=MAX_BYTES):
    _check_ssrf_url(url)
    req = urllib.request.Request(url, headers=_headers())
    with _opener.open(req, timeout=45) as r:
        raw = r.read(cap + 1)
        return r.getcode(), _decode(raw, r.headers.get("Content-Encoding"), cap), r.geturl()

def emit(obj):
    print(json.dumps(obj, ensure_ascii=False))
    sys.stdout.flush()

SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
PRELOAD_RE = re.compile(r'<link[^>]+(?:modulepreload|preload)[^>]+href=["\']([^"\']+\.js[^"\']*)["\']', re.I)
SMU_RE = re.compile(r'[#@]\s*sourceMappingURL=([^\s\'"]+)')
URL_RE = re.compile(r'https?://[^\s"\'<>()\\{}\[\]]{4,120}')
API_RE = re.compile(r'["\'](/(?:api|v[0-9]|rest|gateway|service|prod-api|dev-api)[A-Za-z0-9_\-/.]{2,80})["\']')
ROUTER_RE = re.compile(r'path:\s*["\'](/[^"\']{1,60})["\']')
CHUNK_RE = re.compile(r'["\']([A-Za-z0-9_\-./]{2,100}?(?:[0-9a-f]{6,16}|-[A-Za-z0-9_-]{6,12})\.(?:js|mjs))["\']')
SECRET_PATTERNS = [
    ("private_key", re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
    ("aws_ak", re.compile(r'A(?:KI|SI)A[0-9A-Z]{16}')),
    ("aliyun_ak", re.compile(r'LTAI[0-9A-Za-z]{12,}')),
    ("akid", re.compile(r'AKID[A-Za-z0-9]{10,}')),
    ("jwt", re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.')),
    ("ak_sk_kv", re.compile(r'(?:access[_-]?key|secret[_-]?key|api[_-]?key|apikey|app[_-]?secret|client[_-]?secret|private[_-]?key|access[_-]?token)["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-/+=]{10,64})["\']', re.I)),
    ("internal_ip", re.compile(r'(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)')),
    # v0.4.93 扩充（能力域 #12）：云/第三方服务凭据与高熵赋值
    ("gcp_sa", re.compile(r'"type"\s*:\s*"service_account"|"private_key"\s*:\s*"-----BEGIN')),
    ("google_api_key", re.compile(r'AIza[0-9A-Za-z\-_]{35}')),
    ("stripe_live", re.compile(r'sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}')),
    ("sendgrid", re.compile(r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}')),
    ("github_pat", re.compile(r'ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{82}')),
    ("slack_token", re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}')),
    ("generic_secret_kv", re.compile(r'(?:password|passwd|pwd|secret|token|credential)s?["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-+/=!@#$%^&*]{12,})["\']', re.I)),
]

DOM_XSS_SOURCES_RE = re.compile(r'\b(?:(?:window\.)?location\.(?:search|hash|href|pathname)|document\.(?:URL|referrer|documentURI|cookie)|window\.name|new\s+URLSearchParams\b|URLSearchParams|postMessage|event\.data|(?:localStorage|sessionStorage)\.getItem|route\.(?:query|params)|useSearchParams\b)')
DOM_XSS_SINKS_RE = re.compile(r'(?:\.(?:innerHTML|outerHTML|srcdoc)\s*[+=]|\.(?:insertAdjacentHTML)\s*\(|document\.write(?:ln)?\s*\(|\b(?:eval|Function|setTimeout|setInterval)\s*\(|createContextualFragment\s*\(|dangerouslySetInnerHTML\s*[:=]|\bv-html\b|\.html\s*\(|\blocation(?:\.href)?\s*=)')
DOM_XSS_SANITIZER_RE = re.compile(r'\b(?:DOMPurify\.sanitize|sanitizeHtml|xss|escapeHtml|escapeHTML|encodeURIComponent|encodeURI|parseInt|parseFloat|Number|Boolean|createTextNode)\s*\(|\.(?:textContent|innerText)\s*=')
_JS_ASSIGN_RE = re.compile(r'^(?:const|let|var)\s+(\{[^}]+\}|\[[^\]]+\]|[A-Za-z_$][A-Za-z0-9_$.]*)\s*=\s*(.+)$', re.S)
_JS_REASSIGN_RE = re.compile(r'^([A-Za-z_$][A-Za-z0-9_$.]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\s*([+:]?=)\s*(.+)$', re.S)
_JS_FUNC_DEF_RE = re.compile(r'(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?function(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?)\(([^)]*)\)\s*(?:=>)?\s*\{', re.S)
_JS_IDENT_RE = re.compile(r'\b([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\b')

def _strip_js_comments_preserve_lines(text):
    out = []
    i = 0
    n = len(text)
    bt = chr(96)
    while i < n:
        ch = text[i]
        if ch in ('"', "'", bt):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\":
                    i += 1
                    if i < n:
                        out.append(text[i])
                    i += 1
                    continue
                if c == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                out.append(" ")
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                i += 2
                out.append(" ")
                continue
        out.append(ch)
        i += 1
    return "".join(out)

def _split_js_statements(clean_text):
    stmts = []
    n = len(clean_text)
    bt = chr(96)
    paren = 0
    bracket = 0
    brace_stack = []
    start = 0
    line = 1
    stmt_line = 1
    i = 0
    while i < n:
        ch = clean_text[i]
        if ch in ('"', "'", bt):
            q = ch
            i += 1
            while i < n:
                if clean_text[i] == "\n":
                    line += 1
                elif clean_text[i] == "\\":
                    i += 2
                    continue
                elif clean_text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "\n":
            line += 1
            if paren == 0 and bracket == 0 and "expr" not in brace_stack:
                seg = clean_text[start:i].strip()
                if seg:
                    stmts.append((stmt_line, start, seg))
                start = i + 1
                stmt_line = line
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            prev = clean_text[max(start, i - 32):i].rstrip()
            if prev.endswith(("const", "let", "var", "=", ":", ",", "(", "[", "return", "?", "=>")):
                # Arrow function body vs destructuring/object literal: "=>" opens block unless "(" omitted
                is_expr = not prev.endswith("=>")
            else:
                is_expr = False
            if is_expr or paren > 0 or bracket > 0:
                brace_stack.append("expr")
            else:
                brace_stack.append("stmt")
                seg = clean_text[start:i].strip()
                if seg:
                    stmts.append((stmt_line, start, seg))
                start = i + 1
                stmt_line = line
        elif ch == "}":
            kind = brace_stack.pop() if brace_stack else "stmt"
            if kind == "stmt" and paren == 0 and bracket == 0:
                seg = clean_text[start:i].strip()
                if seg:
                    stmts.append((stmt_line, start, seg))
                start = i + 1
                stmt_line = line
        elif ch == ";" and paren == 0 and bracket == 0 and "expr" not in brace_stack:
            seg = clean_text[start:i].strip()
            if seg:
                stmts.append((stmt_line, start, seg))
            start = i + 1
            stmt_line = line
        i += 1
    if start < n:
        seg = clean_text[start:n].strip()
        if seg:
            stmts.append((stmt_line, start, seg))
    return stmts

def _strip_sanitizer_calls(expr):
    if not expr:
        return expr
    out = expr
    while True:
        m = DOM_XSS_SANITIZER_RE.search(out)
        if not m:
            break
        tok = m.group(0)
        if not tok.endswith("("):
            # e.g. el.textContent = ... -> safe whole assignment
            return "__SAFE__"
        depth = 1
        j = m.end()
        n = len(out)
        while j < n and depth > 0:
            if out[j] == "(":
                depth += 1
            elif out[j] == ")":
                depth -= 1
            j += 1
        out = out[:m.start()] + " __SAFE__ " + out[j:]
    if ".replace(" in out and ("&lt;" in out or "\\u003c" in out):
        return "__SAFE__"
    return out

def _expr_taint(expr, tainted):
    if not expr:
        return None
    scrubbed = _strip_sanitizer_calls(expr)
    if scrubbed.strip() == "__SAFE__":
        return None
    m_src = DOM_XSS_SOURCES_RE.search(scrubbed)
    if m_src:
        src_tok = m_src.group(0)
        return (src_tok, [src_tok])
    # Template literal interpolation: only check ${...} expressions if backticks present
    bt = chr(96)
    search_space = scrubbed
    if bt in scrubbed:
        interps = re.findall(r'\$\{([^}]+)\}', scrubbed)
        if not interps:
            return None
        search_space = " ".join(interps)
    for m_id in _JS_IDENT_RE.finditer(search_space):
        ident = m_id.group(1)
        if ident == "__SAFE__":
            continue
        root = ident.split(".")[0]
        if ident in tainted:
            src_tok, trail = tainted[ident]
            return (src_tok, trail + [ident])
        if root in tainted:
            src_tok, trail = tainted[root]
            return (src_tok, trail + [ident])
    return None

def _ts_dom_xss_scan(text, src, max_hits=15):
    try:
        import tree_sitter
        import tree_sitter_javascript
        parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language()))
        src_bytes = text.encode("utf-8", errors="replace")
        root = parser.parse(src_bytes).root_node
    except Exception:
        return None

    def txt(n):
        return src_bytes[n.start_byte:n.end_byte].decode("utf-8", errors="replace")

    hits = []
    scope_stack = [{}]
    func_sinks = {}
    tainted_ret_funcs = set()
    seen = set()

    def _scope_view():
        merged = {}
        for fr in scope_stack:
            merged.update(fr)
        return merged

    def _collect_fn_sinks(node):
        fname = ""
        fn_node = None
        if node.type in ("function_declaration", "method_definition"):
            name_n = node.child_by_field_name("name")
            if name_n:
                fname = txt(name_n)
                fn_node = node
        elif node.type == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n and val_n and val_n.type in ("arrow_function", "function_expression"):
                fname = txt(name_n)
                fn_node = val_n
        if fname and fn_node is not None:
            params_n = fn_node.child_by_field_name("parameters") or fn_node.child_by_field_name("parameter")
            body_n = fn_node.child_by_field_name("body")
            if body_n is not None:
                body_txt = txt(body_n)
                if DOM_XSS_SOURCES_RE.search(body_txt) and ("return " in body_txt or fn_node.type == "arrow_function"):
                    tainted_ret_funcs.add(fname)
                if params_n is not None:
                    raw_params = re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", txt(params_n))
                    params = [raw_params[-1]] if params_n.type == "identifier" else [
                        re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", txt(p))[-1]
                        for p in params_n.children if re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", txt(p))
                    ]
                    for snk in DOM_XSS_SINKS_RE.finditer(body_txt):
                        tail = _strip_sanitizer_calls(body_txt[snk.start():min(len(body_txt), snk.end() + 120)])
                        for idx, pname in enumerate(params):
                            if re.search(r"\b" + re.escape(pname) + r"\b", tail):
                                func_sinks.setdefault(fname, []).append((idx, pname, snk.group(0)[:50]))
        for ch in node.children:
            _collect_fn_sinks(ch)

    _collect_fn_sinks(root)

    def _expr_taint_scoped(expr, view):
        ti = _expr_taint(expr, view)
        if ti is not None:
            return ti
        for rfn in tainted_ret_funcs:
            if re.search(r"\b" + re.escape(rfn) + r"\s*\(", expr):
                return (rfn + "()", [rfn + "()"])
        return None

    def _walk(node):
        if len(hits) >= max_hits:
            return
        nt = node.type
        ln = node.start_point[0] + 1
        st_txt = txt(node)
        pushed_scope = False
        if nt in ("function_declaration", "function_expression", "arrow_function", "method_definition", "statement_block"):
            scope_stack.append({})
            pushed_scope = True
        view = _scope_view()
        if nt in ("variable_declarator", "assignment_expression"):
            lhs_n = node.child_by_field_name("name") or node.child_by_field_name("left")
            rhs_n = node.child_by_field_name("value") or node.child_by_field_name("right")
            if lhs_n and rhs_n:
                lhs = txt(lhs_n).strip()
                rhs = txt(rhs_n).strip()
                tinfo = _expr_taint_scoped(rhs, view)
                if tinfo is not None:
                    for tok in re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", lhs)[:4]:
                        scope_stack[-1][tok] = tinfo
                elif _strip_sanitizer_calls(rhs).strip() == "__SAFE__":
                    scope_stack[-1].pop(lhs, None)
                view = _scope_view()
        if nt in ("assignment_expression", "call_expression", "jsx_attribute"):
            if not (DOM_XSS_SANITIZER_RE.search(st_txt) and re.search(r"\.(?:textContent|innerText)\s*=", st_txt)):
                for snk in DOM_XSS_SINKS_RE.finditer(st_txt):
                    rhs_arg = st_txt[snk.end():] if len(st_txt[snk.end():].strip()) > 0 else st_txt[snk.start():]
                    tinfo = _expr_taint_scoped(rhs_arg, view)
                    if tinfo is not None:
                        key = (ln, snk.group(0)[:40], tinfo[0])
                        if key not in seen:
                            seen.add(key)
                            hits.append({
                                "source": tinfo[0],
                                "sink": snk.group(0)[:60],
                                "flow": " -> ".join(tinfo[1][:6]),
                                "ast_backend": "tree_sitter_scoped",
                                "confidence": "high" if len(tinfo[1]) <= 3 else "medium",
                                "line": ln,
                                "file": src,
                                "excerpt": st_txt.replace("\n", " ")[:140],
                            })
            if nt == "call_expression" and func_sinks:
                fn_n = node.child_by_field_name("function")
                args_n = node.child_by_field_name("arguments")
                if fn_n and args_n and txt(fn_n) in func_sinks:
                    fname = txt(fn_n)
                    arg_nodes = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                    for p_idx, pname, sink_lbl in func_sinks[fname]:
                        if p_idx < len(arg_nodes):
                            tinfo = _expr_taint_scoped(txt(arg_nodes[p_idx]), view)
                            if tinfo is not None:
                                key = (ln, fname + ":" + sink_lbl, tinfo[0])
                                if key not in seen:
                                    seen.add(key)
                                    hits.append({
                                        "source": tinfo[0],
                                        "sink": fname + "(" + pname + ") -> " + sink_lbl,
                                        "flow": " -> ".join(tinfo[1][:5] + [fname]),
                                        "ast_backend": "tree_sitter_scoped",
                                        "confidence": "medium",
                                        "line": ln,
                                        "file": src,
                                        "excerpt": st_txt.replace("\n", " ")[:140],
                                    })
        for ch in node.children:
            _walk(ch)
        if pushed_scope:
            scope_stack.pop()

    _walk(root)
    return hits


def dom_xss_scan(text, src, max_hits=15):
    hits = []
    if not text or len(text) > 2500000:
        text = text[:2500000] if text else ""
    if not DOM_XSS_SOURCES_RE.search(text):
        return hits
    ts_hits = _ts_dom_xss_scan(text, src, max_hits=max_hits)
    if ts_hits is not None and len(ts_hits) > 0:
        return ts_hits[:max_hits]

    cleaned = _strip_js_comments_preserve_lines(text)
    stmts = _split_js_statements(cleaned)
    tainted = {}       # var -> (source_expr, [flow_chain])
    func_sinks = {}    # fname -> [(param_idx, param_name, sink_label)]
    seen = set()

    # Pass 1: detect helper functions whose parameters flow into a DOM sink
    for fm in _JS_FUNC_DEF_RE.finditer(cleaned):
        fname = fm.group(1) or fm.group(2) or fm.group(3)
        params = [p.strip().split("=")[0].strip() for p in (fm.group(4) or "").split(",") if p.strip()]
        if not fname or not params:
            continue
        body_start = fm.end()
        depth = 1
        k = body_start
        n_cl = len(cleaned)
        while k < n_cl and depth > 0 and k - body_start < 4000:
            if cleaned[k] == "{":
                depth += 1
            elif cleaned[k] == "}":
                depth -= 1
            k += 1
        fbody = cleaned[body_start:k]
        for snk in DOM_XSS_SINKS_RE.finditer(fbody):
            snk_tail = _strip_sanitizer_calls(fbody[snk.start():min(len(fbody), snk.end() + 120)])
            for idx, pname in enumerate(params):
                if re.search(r'\b' + re.escape(pname) + r'\b', snk_tail):
                    func_sinks.setdefault(fname, []).append((idx, pname, snk.group(0)[:50]))

    # Pass 2: intra-statement assignment propagation + sink checking
    for ln, pos, stmt in stmts:
        if len(stmt) > 1200:
            continue
        if DOM_XSS_SANITIZER_RE.search(stmt) and re.search(r'\.(?:textContent|innerText)\s*=', stmt):
            continue
        m_decl = _JS_ASSIGN_RE.match(stmt)
        if m_decl:
            lhs, rhs = m_decl.group(1).strip(), m_decl.group(2).strip()
            tinfo = _expr_taint(rhs, tainted)
            if tinfo is not None:
                if lhs.startswith("{") and lhs.endswith("}"):
                    for field in lhs[1:-1].split(","):
                        name = field.split(":")[-1].split("=")[0].strip()
                        if re.match(r'^[A-Za-z_$][A-Za-z0-9_$]*$', name):
                            tainted[name] = (tinfo[0], tinfo[1] + [name])
                elif lhs.startswith("[") and lhs.endswith("]"):
                    for field in lhs[1:-1].split(","):
                        name = field.split("=")[0].strip()
                        if re.match(r'^[A-Za-z_$][A-Za-z0-9_$]*$', name):
                            tainted[name] = (tinfo[0], tinfo[1] + [name])
                else:
                    tainted[lhs] = tinfo
            elif _strip_sanitizer_calls(rhs).strip() == "__SAFE__" and lhs in tainted:
                tainted.pop(lhs, None)

        m_assign = _JS_REASSIGN_RE.match(stmt)
        if m_assign and not m_decl:
            lhs, op, rhs = m_assign.group(1).strip(), m_assign.group(2), m_assign.group(3).strip()
            if not DOM_XSS_SINKS_RE.search(stmt):
                tinfo = _expr_taint(rhs, tainted)
                if tinfo is not None:
                    tainted[lhs] = tinfo
                elif op == "=" and _strip_sanitizer_calls(rhs).strip() == "__SAFE__":
                    tainted.pop(lhs, None)

        # Check direct & propagated sinks
        for snk in DOM_XSS_SINKS_RE.finditer(stmt):
            rhs_part = stmt[snk.start():]
            rhs_arg = stmt[snk.end():]
            tinfo = _expr_taint(rhs_arg if len(rhs_arg.strip()) > 0 else rhs_part, tainted)
            if tinfo is None:
                continue
            key = (ln, snk.group(0)[:40], tinfo[0])
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "source": tinfo[0],
                "sink": snk.group(0)[:60],
                "flow": " -> ".join(tinfo[1][:6]),
                "confidence": "high" if len(tinfo[1]) <= 3 else "medium",
                "line": ln,
                "file": src,
                "excerpt": stmt.replace("\n", " ")[:140],
            })
            if len(hits) >= max_hits:
                return hits

        # Check inter-procedural helper calls: helperSink(taintedVar)
        if func_sinks:
            for fname, plist in func_sinks.items():
                if fname + "(" not in stmt:
                    continue
                cm = re.search(r'\b' + re.escape(fname) + r'\s*\(([^)]+)\)', stmt)
                if not cm:
                    continue
                args = [a.strip() for a in cm.group(1).split(",")]
                for p_idx, pname, sink_lbl in plist:
                    if p_idx < len(args):
                        tinfo = _expr_taint(args[p_idx], tainted)
                        if tinfo is not None:
                            key = (ln, fname + ":" + sink_lbl, tinfo[0])
                            if key not in seen:
                                seen.add(key)
                                hits.append({
                                    "source": tinfo[0],
                                    "sink": fname + "(" + pname + ") -> " + sink_lbl,
                                    "flow": " -> ".join(tinfo[1][:5] + [fname]),
                                    "confidence": "medium",
                                    "line": ln,
                                    "file": src,
                                    "excerpt": stmt.replace("\n", " ")[:140],
                                })
                                if len(hits) >= max_hits:
                                    return hits
    return hits

_PLACEHOLDER_SECRET_RE = re.compile(
    r'(?:example|placeholder|your[_-]|changeme|replace[_-]?me|dummy|sample|test[_-]?key|xxxx|12345678|abcdef)',
    re.I,
)

def _shannon_entropy(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent

def secret_scan(text, src):
    hits = {}
    for label, pat in SECRET_PATTERNS:
        vals = []
        for m in pat.finditer(text):
            s = m.group(0)[:120]
            val = m.group(1) if m.lastindex and m.lastindex >= 1 else s
            if "AKIAIOSFODNN7EXAMPLE" in s or _PLACEHOLDER_SECRET_RE.search(val):
                continue
            if label in ("generic_secret_kv", "ak_sk_kv") and len(set(val)) < 6:
                continue
            if label == "generic_secret_kv" and _shannon_entropy(val) < 3.0:
                continue
            if s not in vals:
                vals.append(s)
                if len(vals) >= 10:
                    break
        if vals:
            hits[label] = vals[0] if len(vals) == 1 else vals
    if hits:
        emit({"type": "secrets", "source": src, "hits": hits,
              "note": "确认是真实凭据（能调通接口/解密数据）再升级报告，先 record_fact"})
    return len(hits)

def endpoint_scan(js, url, collector=None):
    def _ep_score(p):
        low = p.lower()
        s = 0
        for kw, w in (("auth", 15), ("login", 15), ("admin", 20), ("pay", 18), ("order", 15), ("user", 12), ("upload", 18), ("export", 16), ("proxy", 18), ("graphql", 15), ("config", 18), ("debug", 20)):
            if kw in low:
                s += w
        return (-s, p)
    urls = sorted(list(dict.fromkeys(URL_RE.findall(js))), key=_ep_score)[:60]
    apis = sorted(list(dict.fromkeys(API_RE.findall(js))), key=_ep_score)[:60]
    routes = sorted(list(dict.fromkeys(ROUTER_RE.findall(js))), key=_ep_score)[:40]
    if collector is not None:
        for u in urls:
            collector.append({"method": "GET", "url": u, "source": url})
        for p in apis + routes:
            collector.append({"method": "GET", "url": p, "source": url})
    if urls or apis or routes:
        emit({"type": "endpoints", "url": url, "urls": urls, "api_paths": apis, "router_paths": routes})
    return len(urls) + len(apis) + len(routes)

def _matched_block(s, end_brace_idx):
    depth = 0
    j = end_brace_idx
    while j >= 0:
        if s[j] == "}":
            depth += 1
        elif s[j] == "{":
            depth -= 1
            if depth == 0:
                return s[j:end_brace_idx + 1]
        j -= 1
    return ""

def _risk_score_js_url(u):
    low = u.lower()
    score = 10
    for kw, w in (
        ("auth", 25), ("login", 25), ("sso", 25), ("oauth", 25), ("token", 20),
        ("admin", 25), ("manage", 18), ("pay", 22), ("order", 18), ("checkout", 20),
        ("graphql", 20), ("api", 16), ("gateway", 18), ("config", 22), ("env", 20),
        ("secret", 25), ("webpack", 15), ("runtime", 15), ("manifest", 14),
        ("app.", 16), ("main.", 16), ("index.", 14),
    ):
        if kw in low:
            score += w
    for pen in ("vendor", "chunk-vendors", "node_modules", "polyfill", "jquery", "bootstrap", "lodash", "echarts", "antd", "element-ui", "moment"):
        if pen in low:
            score -= 30
    return score

def chunk_candidates(js, base, limit=500):
    out = []
    seen = set()
    parsed_b = urllib.parse.urlparse(base)
    origin = "%s://%s" % (parsed_b.scheme, parsed_b.netloc)
    def add_u(u):
        if u and u.startswith("http") and u not in seen and len(out) < limit:
            seen.add(u)
            out.append(u)
    for m in CHUNK_RE.findall(js):
        add_u(urllib.parse.urljoin(base, m))
    # Webpack chunk manifest maps: {...}[e]+".js" and __webpack_require__.u
    pubs = re.findall(r'(?:\.p|publicPath)\s*=\s*"([^"]*)"', js) or ["/assets/", "/static/js/", "/"]
    for m in re.finditer(r'\}\[[A-Za-z_$][A-Za-z0-9_$]*\]\s*\+\s*"\.js"', js):
        body = _matched_block(js, m.start())
        for cid, h in re.findall(r'([A-Za-z0-9_-]+):"([0-9a-fA-F]{6,16})"', body):
            for pp in pubs[:3]:
                prefix = pp if pp.startswith("http") else (origin + (pp if pp.startswith("/") else "/" + pp))
                if not prefix.endswith("/"):
                    prefix += "/"
                add_u("%s%s.%s.js" % (prefix, cid, h))
    # Vite __vite__mapDeps / asset chunk paths
    for fn in re.findall(r'"(assets/[^"\s]+\.js)"', js):
        add_u(urllib.parse.urljoin(origin + "/", fn))
    return out

def safe_name(src, i):
    # webpack:///./src/views/Login.vue -> src/views/Login.vue；防穿越，限制长度。
    p = urllib.parse.urlparse(src).path if "://" in src else src
    p = p.lstrip("/")
    p = re.sub(r"(\.\./)+", "_up/", p)
    parts = [re.sub(r'[<>:"|?*\x00-\x1f]', "_", seg) for seg in p.split("/") if seg and seg not in (".", "..")]
    name = os.path.join(*parts) if parts else ("file_%d" % i)
    if len(name) > 180:
        name = name[-180:]
    return "%04d_%s" % (i, name)

def write_sources(m, outdir, tag):
    sources = m.get("sources") or []
    contents = m.get("sourcesContent") or []
    written = 0
    vue = envf = 0
    for i, src in enumerate(sources):
        c = contents[i] if i < len(contents) and contents[i] else None
        low = src.lower()
        if low.endswith(".vue"):
            vue += 1
        if low.endswith(".env") or "config" in low and low.endswith((".ts", ".js")):
            envf += 1
        if c is None:
            continue
        rel = safe_name(src, i)
        path = os.path.join(outdir, tag, rel)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", errors="replace") as f:
                f.write(c)
            written += 1
            if written >= 300:
                break
        except OSError:
            continue
    return {"sources": len(sources), "with_content": sum(1 for c in contents if c), "written": written,
            "vue_files": vue, "env_or_config": envf}

def analyze_map(raw, js_url, map_url, outdir, tag):
    # 返回 (真实命中, 密钥命中数)：SPA fallback 会给 404 页回 200，"可达"≠"命中"。
    try:
        m = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        emit({"type": "sourcemap", "found": False, "js": js_url, "map_url": map_url,
              "note": "map 可达但不是 JSON"})
        return False, 0
    if not isinstance(m, dict):
        emit({"type": "sourcemap", "found": False, "js": js_url, "map_url": map_url,
              "note": "JSON 非对象"})
        return False, 0
    # Support indexed source maps (RFC / SourceMap v3 "sections") by merging section maps
    if "sources" not in m and isinstance(m.get("sections"), list):
        merged_sources, merged_contents = [], []
        for sec in m["sections"]:
            sub = sec.get("map") if isinstance(sec, dict) else None
            if isinstance(sub, dict):
                srcs = sub.get("sources") or []
                cnts = sub.get("sourcesContent") or []
                for idx, s in enumerate(srcs):
                    merged_sources.append(s)
                    merged_contents.append(cnts[idx] if idx < len(cnts) else None)
        if merged_sources:
            m = {"version": 3, "sources": merged_sources, "sourcesContent": merged_contents}
    if "sources" not in m:
        emit({"type": "sourcemap", "found": False, "js": js_url, "map_url": map_url,
              "note": "JSON 但无 sources 字段"})
        return False, 0
    info = write_sources(m, outdir, tag)
    try:
        with open(os.path.join(outdir, tag, "__map__.json"), "wb") as f:
            f.write(raw)
    except OSError:
        pass
    emit({"type": "sourcemap", "found": True, "js": js_url, "map_url": map_url, **info,
          "dir": os.path.join(outdir, tag),
          "note": "CWE-540 源码泄露：sourcesContent 即原始源码；.vue/.env 计数见上。"
                  "含真实密钥可报 critical；仅源码结构泄露报 high（L3）"})
    n = secret_scan(raw.decode("utf-8", "replace"), "map:" + map_url)
    return True, n

def audit_js(url, outdir, seen_dirs, state=None):
    try:
        code, body, final = fetch(url)
    except Exception as e:
        emit({"type": "js", "url": url, "error": str(e)[:120]})
        return 0, [], 0, 0
    js = body.decode("utf-8", "replace")
    emit({"type": "js", "url": final, "status": code, "bytes": len(body)})
    hits = secret_scan(js, "js:" + final)
    ep_coll = state["endpoints"] if state is not None else None
    n_ep = endpoint_scan(js, final, collector=ep_coll)
    dom_hits = dom_xss_scan(js, "js:" + final)
    if dom_hits:
        emit({"type": "dom_xss", "source": "js:" + final, "hits": dom_hits})
        if state is not None and len(state["dom_xss_candidates"]) < 100:
            state["dom_xss_candidates"].extend(dom_hits[:100 - len(state["dom_xss_candidates"])])
    if state is not None and len(state["sign_candidates"]) < 200:
        for m in SIGN_RE.finditer(js):
            if len(state["sign_candidates"]) >= 200:
                break
            ctx = js[max(0, m.start() - 50):m.end() + 80].replace("\n", " ")
            state["sign_candidates"].append({
                "keyword": m.group(1).lower(),
                "file": final,
                "line": _line_of(js, m.start()),
                "context": ctx[:160],
            })
    secrets_n = hits
    eps_n = 1 if n_ep else 0
    found = False
    total = hits
    m_smu = SMU_RE.search(js)
    tag = re.sub(r"[^A-Za-z0-9._-]", "_", urllib.parse.urlparse(final).path.replace("/", "_"))[-60:] or "js"
    if tag in seen_dirs:
        tag = tag + "_%d" % len(seen_dirs)
    seen_dirs.add(tag)
    if m_smu:
        mu = m_smu.group(1)
        if mu.startswith("data:application/json;base64,"):
            try:
                raw = base64.b64decode(mu.split(",", 1)[1])
                ok, total_s = analyze_map(raw, final, "(inline)", outdir, tag)
                total += total_s
                found = found or ok
            except Exception:
                pass
        else:
            map_url = urllib.parse.urljoin(final, mu)
            try:
                code, raw, _ = fetch(map_url, MAX_MAP_BYTES)
                if code == 200:
                    ok, total_s = analyze_map(raw, final, map_url, outdir, tag)
                    total += total_s
                    found = found or ok
                else:
                    emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                          "status": code})
            except Exception as e:
                emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                      "error": str(e)[:120]})
    if not found:
        map_url = final + ".map"
        try:
            code, raw, _ = fetch(map_url, MAX_MAP_BYTES)
            if code == 200:
                ok, total_s = analyze_map(raw, final, map_url, outdir, tag)
                total += total_s
                found = found or ok
            else:
                emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                      "status": code, "note": "无 sourceMappingURL 提示，兜底探测 <js>.map"})
        except Exception as e:
            emit({"type": "sourcemap", "found": False, "js": final, "map_url": map_url,
                  "error": str(e)[:120]})
    return (1 if found else 0), chunk_candidates(js, final), secrets_n + total, eps_n

MINI_EXT = (".js", ".json", ".wxml", ".wxss", ".wxs", ".html", ".ts", ".map", ".txt", ".yaml", ".yml")
MINI_PATTERNS = [
    ("app_secret", re.compile(r'(?i)(?:app[_-]?secret|appsecret)["\']?\s*[:=]\s*["\']([0-9a-f]{32})["\']')),
    ("wechat_appid", re.compile(r'wx[0-9a-f]{16}')),
    ("cloud_env", re.compile(r'(?i)\benv\s*:\s*["\']([a-zA-Z0-9][a-zA-Z0-9\-]{5,40})["\']')),
    ("cloud_fn", re.compile(r'wx\.cloud\.callFunction\s*\(\s*\{[^}]{0,200}?name\s*:\s*["\']([^"\']{1,80})["\']')),
    ("collection", re.compile(r'\.collection\s*\(\s*["\']([^"\']{1,80})["\']')),
    ("tencent_map_key", re.compile(r'[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}-[A-Z0-9]{4,6}')),
    ("webhook", re.compile(r'https://(?:qyapi\.weixin\.qq\.com|oapi\.dingtalk\.com|open\.feishu\.cn|hooks\.slack\.com)/[^\s"\'<>]{4,200}')),
]
WX_URL_RE = re.compile(r'wx\.(request|uploadFile|downloadFile|connectSocket)\s*\(\s*\{[^}]{0,400}?url\s*:\s*["\']([^"\']{4,300})["\']', re.S)
WEBVIEW_RE = re.compile(r'<web-view[^>]+src=["\']([^"\']+)["\']', re.I)
SIGN_RE = re.compile(r'(?i)\b(sign|signature|hmac|md5|sha1|sha256|encrypt|decrypt)\b')

def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1

def _mask(s):
    s = (s or "").strip()
    if len(s) <= 8:
        return s[:2] + "***" if len(s) > 2 else "***"
    return s[:4] + "*" * min(24, len(s) - 8) + s[-4:]

def dir_audit(root, appid, outdir, do_osv=True):
    """目录模式：扫描反编译/解包产物，输出 report.json/endpoints.txt/secrets.txt。"""
    endpoints = []
    seen_ep = set()
    secrets = []
    seen_sec = set()
    raw_auth_secrets = []
    seen_raw_sec = set()
    cloud = {"env": [], "functions": [], "collections": []}
    sign_candidates = []
    dom_xss_candidates = []
    routes = []
    files_scanned = 0

    def add_ep(method, url, rel, line):
        key = (method, url, rel, line)
        if key in seen_ep or len(endpoints) >= 1000:
            return
        seen_ep.add(key)
        endpoints.append({"method": method, "url": url, "file": rel, "line": line})

    def add_sec(typ, val, rel, line, ctx, raw_tok=None):
        key = (typ, val, rel, line)
        if key in seen_sec or len(secrets) >= 500:
            return
        seen_sec.add(key)
        secrets.append({"type": typ, "value": _mask(val), "file": rel, "line": line,
                        "context": (ctx or "")[:160]})
        tok = (raw_tok or val or "").strip()
        if tok and typ in ("jwt", "aws_ak", "aliyun_ak", "akid", "ak_sk_kv", "google_api_key",
                           "stripe_live", "sendgrid", "github_pat", "slack_token", "app_secret",
                           "generic_secret_kv"):
            rkey = (typ, tok)
            if rkey not in seen_raw_sec and len(raw_auth_secrets) < 200:
                seen_raw_sec.add(rkey)
                raw_auth_secrets.append({"type": typ, "value": tok, "file": rel, "line": line})

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in MINI_EXT:
                continue
            p = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(p) > 2_000_000:
                    continue
                text = open(p, "r", encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            files_scanned += 1
            rel = os.path.relpath(p, root).replace("\\", "/")
            for label, pat in SECRET_PATTERNS + MINI_PATTERNS:
                for m in pat.finditer(text):
                    val = m.group(0)
                    raw_tok = m.group(1) if (m.lastindex and m.lastindex >= 1 and m.group(1)) else val
                    ctx = text[max(0, m.start() - 40):m.end() + 40].replace("\n", " ").replace(val, _mask(val))
                    add_sec(label, val, rel, _line_of(text, m.start()), ctx, raw_tok=raw_tok)
            for m in WX_URL_RE.finditer(text):
                add_ep("WX_" + m.group(1).upper(), m.group(2), rel, _line_of(text, m.start()))
            for m in WEBVIEW_RE.finditer(text):
                add_ep("WEBVIEW", m.group(1), rel, _line_of(text, m.start()))
            for m in URL_RE.finditer(text):
                add_ep("URL", m.group(0), rel, _line_of(text, m.start()))
            for m in API_RE.finditer(text):
                add_ep("PATH", m.group(1), rel, _line_of(text, m.start()))
            for label, pat in MINI_PATTERNS:
                if label == "cloud_env":
                    for m in pat.finditer(text):
                        v = m.group(1)
                        if v not in cloud["env"] and len(cloud["env"]) < 20:
                            cloud["env"].append(v)
                elif label == "cloud_fn":
                    for m in pat.finditer(text):
                        v = m.group(1)
                        if v not in cloud["functions"] and len(cloud["functions"]) < 100:
                            cloud["functions"].append(v)
                elif label == "collection":
                    for m in pat.finditer(text):
                        v = m.group(1)
                        if v not in cloud["collections"] and len(cloud["collections"]) < 100:
                            cloud["collections"].append(v)
            for m in SIGN_RE.finditer(text):
                if len(sign_candidates) >= 200:
                    break
                ctx = text[max(0, m.start() - 50):m.end() + 80].replace("\n", " ")
                sign_candidates.append({"keyword": m.group(1).lower(), "file": rel,
                                        "line": _line_of(text, m.start()), "context": ctx[:160]})
            if len(dom_xss_candidates) < 100:
                dom_xss_candidates.extend(dom_xss_scan(text, rel, max_hits=10))
            if fn in ("app.json", "app-config.json"):
                try:
                    cfg = json.loads(text)
                    for pg in (cfg.get("pages") or []):
                        if pg not in routes:
                            routes.append(pg)
                    for sub in (cfg.get("subPackages") or cfg.get("subpackages") or []):
                        if isinstance(sub, dict):
                            rootp = (sub.get("root") or "").strip("/")
                            for pg in (sub.get("pages") or []):
                                full = (rootp + "/" + pg).strip("/") if rootp else pg
                                if full not in routes:
                                    routes.append(full)
                except Exception:
                    pass

    os.makedirs(outdir, exist_ok=True)
    report = {
        "appid": appid or "", "root": root, "files_scanned": files_scanned,
        "routes": routes[:500], "endpoints": endpoints, "secrets": secrets,
        "cloud": cloud, "sign_candidates": sign_candidates,
        "dom_xss_candidates": dom_xss_candidates[:100],
        "summary": {"routes": len(routes), "endpoints": len(endpoints),
                    "secrets": len(secrets), "cloud_env": len(cloud["env"]),
                    "cloud_functions": len(cloud["functions"]),
                    "collections": len(cloud["collections"]),
                    "sign_candidates": len(sign_candidates),
                    "dom_xss_candidates": len(dom_xss_candidates[:100])},
    }
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    if os.environ.get("ARTEX_RAW_AUTH_SIDECAR") == "1" and raw_auth_secrets:
        sidecar_path = os.path.join(outdir, "raw_auth_artifacts.json")
        fd = os.open(sidecar_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as sf:
            json.dump(raw_auth_secrets, sf, ensure_ascii=False)
    with open(os.path.join(outdir, "endpoints.txt"), "w", encoding="utf-8") as f:
        for e in endpoints:
            f.write("%s %s  # %s:%s\n" % (e["method"], e["url"], e["file"], e["line"]))
    with open(os.path.join(outdir, "secrets.txt"), "w", encoding="utf-8") as f:
        for s in secrets:
            f.write("%s %s  # %s:%s  %s\n" % (s["type"], s["value"], s["file"], s["line"], s["context"]))
    emit({"type": "miniapp_dir", "root": root, "files_scanned": files_scanned,
          "routes": len(routes), "endpoints": len(endpoints), "secrets": len(secrets),
          "cloud": cloud, "sign_candidates": len(sign_candidates), "out": outdir})
    if do_osv:
        osv_check(root)
    emit({"type": "summary", "mode": "dir", "out": outdir,
          "routes": len(routes), "endpoints": len(endpoints), "secrets": len(secrets),
          "next": "report.json/endpoints.txt/secrets.txt 已落盘；密钥先 record_fact 验证有效性，"
                  "接口批量 insert_assets(type=endpoint)，云环境/函数按 references/04 继续"})

def main():
    global UA_OVERRIDE
    args = sys.argv[1:]
    outdir = os.path.join(os.getcwd(), "jsmap")
    urls = []
    dirpath = ""
    appid = ""
    do_osv = True
    max_js = 250
    offset = 0
    i = 0
    while i < len(args):
        if args[i] == "--out" and i + 1 < len(args):
            outdir = args[i + 1]
            i += 2
            continue
        if args[i] == "--ua" and i + 1 < len(args):
            UA_OVERRIDE = args[i + 1]
            i += 2
            continue
        if args[i] == "--max-js" and i + 1 < len(args):
            try:
                max_js = max(1, int(args[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if args[i] == "--offset" and i + 1 < len(args):
            try:
                offset = max(0, int(args[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if args[i] == "--dir" and i + 1 < len(args):
            dirpath = args[i + 1]
            i += 2
            continue
        if args[i] == "--appid" and i + 1 < len(args):
            appid = args[i + 1]
            i += 2
            continue
        if args[i] == "--no-osv":
            do_osv = False
            i += 1
            continue
        urls.append(args[i])
        i += 1
    if dirpath:
        if not os.path.isdir(dirpath):
            emit({"type": "summary", "error": "目录不存在: %s" % dirpath})
            sys.exit(2)
        dir_audit(dirpath, appid, outdir, do_osv)
        return
    if not urls:
        emit({"type": "summary", "error": "没有给 URL"})
        return
    os.makedirs(outdir, exist_ok=True)
    html_queue, js_candidates, fetched, seen_dirs = [], [], set(), set()
    for u in urls:
        if u.endswith(".js") or ".js?" in u:
            if u not in js_candidates:
                js_candidates.append(u)
        else:
            if u not in html_queue:
                html_queue.append(u)
    maps = js_n = secrets_total = ep_total = 0
    for url in html_queue:
        if url in fetched:
            continue
        fetched.add(url)
        try:
            code, body, final = fetch(url)
        except Exception as e:
            emit({"type": "html", "url": url, "error": str(e)[:120]})
            continue
        html = body.decode("utf-8", "replace")
        emit({"type": "html", "url": final, "status": code, "bytes": len(body)})
        found = 0
        for m in SCRIPT_RE.findall(html) + PRELOAD_RE.findall(html):
            u = urllib.parse.urljoin(final, m)
            if u not in fetched and u not in js_candidates:
                js_candidates.append(u)
                found += 1
        emit({"type": "html_scripts", "url": final, "queued": found})

    js_seen = set(js_candidates)
    js_candidates.sort(key=lambda u: (-_risk_score_js_url(u), u))
    total_discovered = len(js_candidates)
    window = list(js_candidates[offset:offset + max_js])
    deferred = []
    state = {"endpoints": [], "dom_xss_candidates": [], "sign_candidates": []}
    idx = 0
    while idx < len(window) and js_n < max_js:
        url = window[idx]
        idx += 1
        if url in fetched:
            continue
        fetched.add(url)
        found_n, chunks, sec_n, ep_n = audit_js(url, outdir, seen_dirs, state=state)
        maps += found_n
        secrets_total += sec_n
        ep_total += ep_n
        js_n += 1
        for cu in chunks:
            if cu not in fetched and cu not in js_seen:
                js_seen.add(cu)
                total_discovered += 1
                if len(window) < max_js and _risk_score_js_url(cu) > 0:
                    window.append(cu)
                else:
                    deferred.append(cu)
    dedup_eps = []
    seen_ep_u = set()
    for ep in state["endpoints"]:
        eu = (ep.get("url") or "").strip()
        if eu and eu not in seen_ep_u:
            seen_ep_u.add(eu)
            dedup_eps.append(ep)
    target_origin = urls[0] if urls else ""
    url_report = {
        "target": target_origin,
        "js_audited": js_n,
        "sourcemaps_found": maps,
        "endpoints": dedup_eps[:1000],
        "dom_xss_candidates": state["dom_xss_candidates"][:100],
        "sign_candidates": state["sign_candidates"][:200],
        "summary": {
            "endpoints": len(dedup_eps[:1000]),
            "dom_xss_candidates": len(state["dom_xss_candidates"][:100]),
            "sign_candidates": len(state["sign_candidates"][:200]),
            "secret_signals": secrets_total,
        },
    }
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as rf:
        json.dump(url_report, rf, ensure_ascii=False, indent=2)
    with open(os.path.join(outdir, "endpoints.txt"), "w", encoding="utf-8") as ef:
        for ep in dedup_eps[:1000]:
            ef.write("%s %s\n" % (ep.get("method", "GET"), ep.get("url", "")))
    if do_osv:
        osv_check(outdir)
    next_offset = offset + len(window)
    has_more = (offset + max_js < total_discovered) or (len(deferred) > 0)
    emit({"type": "summary", "js_audited": js_n, "total_discovered": total_discovered,
          "offset": offset, "next_offset": next_offset, "has_more": has_more,
          "sourcemaps_found": maps,
          "secret_signals": secrets_total, "endpoint_signals": ep_total, "dir": outdir,
          "next": "sourcemap found=true 的站点按 CWE-540 报 high（含真实密钥 critical）；"
                  "接口/路由清单 record_fact；若 has_more=true 可传 offset=next_offset 分页续扫"})

def osv_check(dirpath):
    """v0.4.93（能力域 #12）：扫描还原源码里的 package.json/requirements.txt/go.mod/pom.xml，多生态批量查 OSV。"""
    deps = []
    for root, _, files in os.walk(dirpath):
        for fn in files:
            fpath = os.path.join(root, fn)
            try:
                if fn == "package.json":
                    pkg = json.load(open(fpath, encoding="utf-8"))
                    for sec in ("dependencies", "devDependencies"):
                        for name, ver in (pkg.get(sec) or {}).items():
                            ver = str(ver).lstrip("^~>=< ")
                            if ver and ver[0].isdigit():
                                deps.append({"ecosystem": "npm", "name": name, "version": ver})
                elif fn == "requirements.txt":
                    for line in open(fpath, encoding="utf-8", errors="replace"):
                        m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][^\s;#]*)", line)
                        if m:
                            deps.append({"ecosystem": "PyPI", "name": m.group(1), "version": m.group(2)})
                elif fn == "go.mod":
                    for line in open(fpath, encoding="utf-8", errors="replace"):
                        m = re.match(r"^\s*([a-zA-Z0-9_.\-/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", line)
                        if m:
                            deps.append({"ecosystem": "Go", "name": m.group(1), "version": m.group(2)})
                elif fn == "pom.xml":
                    txt = open(fpath, encoding="utf-8", errors="replace").read()
                    for g, a, v in re.findall(r"<dependency>.*?<groupId>([^<]+)</groupId>.*?<artifactId>([^<]+)</artifactId>.*?<version>([0-9][^<]+)</version>", txt, re.S):
                        deps.append({"ecosystem": "Maven", "name": f"{g.strip()}:{a.strip()}", "version": v.strip()})
            except Exception:
                continue
    deps = list({(d["ecosystem"], d["name"], d["version"]): d for d in deps}.values())
    if not deps:
        return
    hits = []
    for batch_start in range(0, len(deps), 150):
        batch = deps[batch_start:batch_start + 150]
        try:
            queries = [{"package": {"ecosystem": d["ecosystem"], "name": d["name"], "version": d["version"]}} for d in batch]
            req = urllib.request.Request(
                "https://api.osv.dev/v1/querybatch",
                data=json.dumps({"queries": queries}).encode(),
                headers={"Content-Type": "application/json"})
            if _GUARD is not None:
                resp_obj = _GUARD.guarded_urlopen(
                    req,
                    timeout=30,
                    method="POST",
                    profile={"allowed_hosts": ["api.osv.dev"]},
                )
            else:
                _check_ssrf_url("https://api.osv.dev/v1/querybatch")
                resp_obj = urllib.request.urlopen(req, timeout=30)
            r = json.load(resp_obj)
            results = r.get("results", [])
        except Exception as e:
            emit({"type": "warn", "message": "OSV 查询失败（不影响主流程）: %s" % e})
            return
        for d, res in zip(batch, results):
            for v in (res.get("vulns") or [])[:5]:
                hits.append({"package": d["name"], "version": d["version"],
                             "id": v.get("id"), "summary": (v.get("summary") or v.get("details") or "")[:120]})
    if hits:
        emit({"type": "osv_vulns", "count": len(hits), "checked": len(deps), "hits": hits,
              "note": "依赖版本命中 OSV 已知漏洞——确认组件确在目标运行时可达后按已知漏洞路径上报；先 record_fact"})
    else:
        emit({"type": "osv_clean", "checked": len(deps), "note": "依赖清单未命中 OSV 已知漏洞"})

if __name__ == "__main__":
    main()
`

// ensureJsAuditScript 幂等落盘审计脚本；失败返回空串（调用方退化为让模型手写）。
func (t *ToolSet) ensureJsAuditScript() string {
	if strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	// 每次覆盖写，不复用既有同名文件（理由同 ensureProbeScript）。
	p := filepath.Join(t.runDir, jsAuditScriptName)
	if err := os.WriteFile(p, []byte(jsAuditScript), 0o755); err != nil {
		return ""
	}
	return p
}

// jsAudit SPA/webpack 源码泄露审计：给入口 URL，返回一条可直接执行的命令。
func (t *ToolSet) jsAudit() actool.CoreTool {
	return readTool(
		"js_audit",
		"SPA/webpack 前端源码泄露审计（Vue/React 单页应用必跑）：给入口 URL（HTML 或 JS），"+
			"脚本自动提取 <script> 与 chunk、检测 sourceMappingURL 与 <js>.map 兜底探测、"+
			"还原 sourcesContent 原始源码落盘、扫描密钥（AK/SK/私钥/JWT/内网段）并抽取"+
			"接口与路由清单。本工具返回一条命令，交给 Bash 执行即可（流量录制/审批照常生效）。\n"+
			"结论口径：仅公开前端 sourcemap 且 secret_signals=0（无真实凭据/无内网敏感泄露）属侦察线索（P5/Informative），"+
			"请把提取的接口/路由/隐藏参数写入 record_fact 并继续按 api-security-testing 深挖；"+
			"仅当还原出真实可用凭据（能调通/有效密钥）或可验证的业务安全漏洞时才调用 report_finding。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "入口 URL 列表（入口 HTML 或具体 .js 文件）",
			},
			"offset": map[string]any{
				"type":        "integer",
				"description": "分页起始偏移（高风险脚本优先排序；若上轮 summary.has_more=true，可传 next_offset 续扫，默认 0）",
			},
			"max_js": map[string]any{
				"type":        "integer",
				"description": "本批最多审计的 JS 文件数（默认 250）",
			},
			"no_osv": map[string]any{
				"type":        "boolean",
				"description": "是否跳过 api.osv.dev 依赖漏洞查询（离线或纯内网环境设 true）",
			},
			"user_agent": str("自定义 User-Agent（可选；省略则沿用平台默认 Chrome/131 Windows。只替换 User-Agent，Accept/Accept-Language/Accept-Encoding 保持原值；仅可打印 ASCII，≤1024 字节）"),
		}, "urls"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs      []string `json:"urls"`
				Offset    int      `json:"offset"`
				MaxJS     int      `json:"max_js"`
				NoOSV     bool     `json:"no_osv"`
				UserAgent string   `json:"user_agent"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			ua, uaErr := normalizeToolUserAgent(a.UserAgent)
			if uaErr != nil {
				return actool.Errorf(uaErr.Error()), nil
			}
			urls := make([]string, 0, len(a.URLs))
			seen := map[string]bool{}
			for _, u := range a.URLs {
				u = strings.TrimSpace(u)
				if u == "" || seen[u] || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
					continue
				}
				seen[u] = true
				urls = append(urls, u)
			}
			if len(urls) == 0 {
				return actool.Errorf("urls 至少要有一个合法的 http(s) 绝对地址"), nil
			}
			if ok, reason := t.authorizeWebTargets(ctx, urls); !ok {
				return actool.Errorf("【范围安全拦截】" + reason), nil
			}
			for _, u := range urls {
				if err := verifyProxiedTargetIPs(ctx, t.taskID, u); err != nil {
					return actool.Errorf("【SSRF/代理 IP 校验拦截】" + err.Error()), nil
				}
			}
			script := t.ensureJsAuditScript()
			if script == "" {
				return actool.Errorf("js_audit 未启用: 本次 run 没有可用的工作目录"), nil
			}
			sortedURLs := append([]string(nil), urls...)
			sort.Strings(sortedURLs)
			sum := sha256.Sum256([]byte(strings.Join(sortedURLs, "\n")))
			out := filepath.Join(t.runDir, "jsmap-"+hex.EncodeToString(sum[:4]))
			if rt := t.CRSRuntime(); rt != nil {
				for _, u := range urls {
					rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: u, Source: "js_audit"})
				}
				// Do not ingest report.json pre-Bash before js_audit.py writes disk outputs;
				// track out_dir so post-Bash HarvestReconArtifacts ingests dom_xss_candidates and sign_candidates.
				rt.TrackJSAuditOutDir(out)
			}
			quoted := make([]string, len(urls))
			for i, u := range urls {
				quoted[i] = quoteShell(u)
			}
			extraFlags := ""
			if a.Offset > 0 {
				extraFlags += fmt.Sprintf(" --offset %d", a.Offset)
			}
			if a.MaxJS > 0 {
				extraFlags += fmt.Sprintf(" --max-js %d", a.MaxJS)
			}
			if a.NoOSV {
				extraFlags += " --no-osv"
			}
			if ua != "" {
				extraFlags += fmt.Sprintf(" --ua %s", quoteShell(ua))
			}
			cmd := fmt.Sprintf("python3 %s --out %s%s %s", quoteShell(script), quoteShell(out), extraFlags, strings.Join(quoted, " "))
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"out_dir":       out,
				"count":         len(urls),
				"note": "输出每行一个 JSON 事件（html/js/sourcemap/secrets/endpoints/warn/summary）。" +
					"若 sourcemap found=true 但 secret_signals=0（仅前端编译产物/框架源码，无真实凭据或敏感泄露），" +
					"不要直接报 high/medium——请将提取的 endpoints/路由/隐藏字段写入 record_fact 并转入 API 与越权深测；" +
					"仅当 secrets 命中真实可用凭据或据此挖出可验证漏洞时再调用 report_finding。",
			})
		})
}

// ingestJSAuditArtifactsToCRS ingests dom_xss_candidates, endpoints, and HMAC sign_candidates
// from a js_audit report.json into CRSRuntime and PrimitiveGraph.
func ingestJSAuditArtifactsToCRS(t *ToolSet, outDir string) (epCount, domCount, signCount int) {
	if t == nil || strings.TrimSpace(outDir) == "" {
		return 0, 0, 0
	}
	rt := t.CRSRuntime()
	if rt == nil {
		return 0, 0, 0
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		return 0, 0, 0
	}
	var doc struct {
		Target           string `json:"target"`
		Endpoints        []any  `json:"endpoints"`
		DomXSSCandidates []struct {
			Source     string `json:"source"`
			Sink       string `json:"sink"`
			Flow       string `json:"flow"`
			File       string `json:"file"`
			Line       int    `json:"line"`
			Confidence string `json:"confidence"`
			Excerpt    string `json:"excerpt"`
		} `json:"dom_xss_candidates"`
		SignCandidates []struct {
			Keyword string `json:"keyword"`
			File    string `json:"file"`
			Line    int    `json:"line"`
			Context string `json:"context"`
		} `json:"sign_candidates"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return 0, 0, 0
	}
	for _, item := range doc.Endpoints {
		switch v := item.(type) {
		case string:
			if rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: v, Source: "js_audit"}) {
				epCount++
			}
		case map[string]any:
			u, _ := v["url"].(string)
			m, _ := v["method"].(string)
			if m == "" {
				m = "GET"
			}
			if u != "" && rt.QueueEndpoint(CRSSeedEndpoint{Method: m, URL: u, Source: "js_audit"}) {
				epCount++
			}
		}
	}
	for _, dx := range doc.DomXSSCandidates {
		if rt.QueueHTTPSeed(CRSSeedPayload{
			Kind:      "http",
			SinkClass: "XSS",
			Method:    "GET",
			Path:      doc.Target,
			Param:     dx.Source,
			Pattern:   "<svg/onload=alert(1)>",
			Source:    "js_audit_dom_xss",
		}) {
			domCount++
		}
		t.persistPrimitive(0, Primitive{
			Class:      ClassXSS,
			Name:       fmt.Sprintf("JS DOM-XSS Candidate (%s -> %s)", dx.Source, dx.Sink),
			Confidence: "inferred",
			SourceNode: t.ownerNode,
			Context: map[string]any{
				"source_tool": "js_audit",
				"file":        dx.File,
				"line":        dx.Line,
				"flow":        dx.Flow,
				"excerpt":     truncateUTF8Bytes(dx.Excerpt, 256),
			},
		}, false)
	}
	for _, sc := range doc.SignCandidates {
		if rt.QueueHTTPSeed(CRSSeedPayload{
			Kind:      "http",
			SinkClass: "CRYPTO_WEAKNESS",
			Method:    "POST",
			Path:      doc.Target,
			Param:     sc.Keyword,
			Pattern:   truncateUTF8Bytes(sc.Context, 160),
			Source:    "js_audit_sign_candidate",
		}) {
			signCount++
		}
		if strings.Contains(strings.ToLower(sc.Keyword), "hmac") || strings.Contains(strings.ToLower(sc.Keyword), "sign") {
			t.persistPrimitive(0, Primitive{
				Class:      ClassCryptoWeakness,
				Name:       fmt.Sprintf("Client-Side Signing/HMAC Candidate (%s)", sc.Keyword),
				Confidence: "inferred",
				SourceNode: t.ownerNode,
				Context: map[string]any{
					"source_tool": "js_audit",
					"keyword":     sc.Keyword,
					"file":        sc.File,
					"line":        sc.Line,
					"context":     truncateUTF8Bytes(sc.Context, 256),
				},
			}, false)
		}
	}
	return epCount, domCount, signCount
}
