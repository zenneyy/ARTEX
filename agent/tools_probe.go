package agent

// http_probe：批量探活领域工具（v0.4.27）。
//
// ## 为什么需要它
//
// 任务 5 实测：Bash 占全部 tool_use 的 57%（6833 次），其中 curl 探活 2750 次、
// python3 胶水 2105 次——worker 逐条手写 curl，每个响应全文进对话（单意图均
// ≈300 万 input）。批量探活是最高频、最模式化的动作，值得一个领域工具：
// 一次调用 → 一条命令 → 每行一个紧凑 JSON（状态码/字节/title/server/类型/跳转/耗时），
// 既把 N 次 Bash 往返压成 1 次，也把响应体从「整页 HTML」压成「一行摘要」。
//
// ## 设计原则（与 auth_request / diff_responses 同款）
//
// **只落脚本 + 组命令，不自己发请求**——流量录制、审批管控、审计全部经由 Bash
// 自动生效，平台自己发请求会绕过整条管控链。
//
// 脚本幂等落盘（runDir/probe.sh），后续调用只传 URL 列表，命令保持最短。
// 不带 --noproxy：运行环境若有录制代理（http(s)_proxy 环境变量），curl 自动走
// 代理，流量照常进流量查看器；没有则直连，与手写 curl -k 行为一致。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// probeScriptName 是探活脚本在 Agent 工作目录里的文件名。
const probeScriptName = "probe.sh"

const httpProbeScript = `#!/usr/bin/env bash
# probe: 并发对每个 URL 输出一行紧凑 JSON（含 TLS SAN/安全性响应头/技术指纹线索）
ua_args=()
if [ "$1" = "--ua" ] && [ $# -ge 2 ]; then
  ua_args=(-A "$2")
  shift 2
fi
python3 - "${ua_args[@]}" -- "$@" <<'PYEOF'
import sys, json, re, ssl, socket, subprocess, ipaddress, os
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, urljoin

def _load_guard():
    cands = []
    sd = os.environ.get("ARTEX_SKILL_DIR", "").strip()
    if sd:
        cands.append(os.path.join(sd, "_common"))
    cur = os.path.abspath(".")
    for _ in range(5):
        cands.append(os.path.join(cur, "skills", "_common"))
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

_GUARD = _load_guard()
_META_HOSTS = {"metadata.google.internal", "metadata", "metadata.azure.internal"}
_META_NET = ipaddress.IPv4Network("169.254.0.0/16")

def _check_ssrf(u):
    if _GUARD is not None:
        _GUARD.enforce_program_profile(u, method="GET")
        return
    p = urlparse(u)
    if (p.scheme or "").lower() not in ("http", "https") or not p.hostname:
        raise ValueError("SSRF Guard: invalid URL")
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

raw_args = sys.argv[1:]
sep = raw_args.index("--") if "--" in raw_args else -1
if sep >= 0:
    ua_part, urls = raw_args[:sep], raw_args[sep+1:]
    ua = ua_part[1] if len(ua_part) >= 2 and ua_part[0] == "-A" else ""
else:
    ua, urls = "", raw_args

def probe_one(u):
    import tempfile
    fd_b, body = tempfile.mkstemp()
    fd_h, hdr = tempfile.mkstemp()
    os.close(fd_b); os.close(fd_h)
    code, bs, ms = "000", 0, 0
    title = srv = ct = loc = powered = csp = acao = ""
    tls_sans = []
    cur_u = u
    try:
        for _hop in range(6):
            _check_ssrf(cur_u)
            cmd = ["curl", "-sS", "-k", "--max-time", "12"]
            if ua:
                cmd.extend(["-A", ua])
            cmd.extend(["-w", "%{http_code} %{time_total}", "-o", body, "-D", hdr, cur_u])
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=16)
            parts = (p.stdout or "").strip().split()
            if len(parts) >= 2:
                code = parts[0]
                try: ms = int(float(parts[1]) * 1000)
                except Exception: pass
            loc = ""
            try:
                for line in open(hdr, encoding="utf-8", errors="replace"):
                    k = line.split(":", 1)
                    if len(k) == 2:
                        key, val = k[0].strip().lower(), k[1].strip()
                        if key == "server": srv = val[:80]
                        elif key == "content-type": ct = val[:80]
                        elif key == "location": loc = val[:200]
                        elif key == "x-powered-by": powered = val[:80]
                        elif key == "content-security-policy": csp = val[:120]
                        elif key == "access-control-allow-origin": acao = val[:80]
            except Exception:
                pass
            if code in ("301", "302", "303", "307", "308") and loc:
                cur_u = urljoin(cur_u, loc)
                continue
            break
        try:
            raw_b = open(body, "rb").read(131072)
            bs = os.path.getsize(body)
            s = raw_b.decode("utf-8", "replace")
            m = re.search(r"<title[^>]*>(.*?)</title>", s, re.S | re.I)
            if m:
                title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        except Exception:
            pass
        pu = urlparse(cur_u)
        if pu.scheme == "https" and pu.hostname:
            try:
                _check_ssrf(cur_u)
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_OPTIONAL
                with socket.create_connection((pu.hostname, pu.port or 443), timeout=4) as sock:
                    with ctx.wrap_socket(sock, server_hostname=pu.hostname) as ssock:
                        cert = ssock.getpeercert() or {}
                        tls_sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:16]
            except Exception:
                pass
    except Exception as exc:
        return json.dumps({"url": u, "status": "000", "bytes": 0, "time_ms": 0, "error": str(exc)[:160]}, ensure_ascii=False)
    finally:
        for f in (body, hdr):
            try: os.unlink(f)
            except Exception: pass
    out = {"url": u, "status": code, "bytes": bs, "time_ms": ms, "title": title, "server": srv, "content_type": ct, "redirect": loc}
    if powered: out["powered_by"] = powered
    if csp: out["csp"] = csp
    if acao: out["acao"] = acao
    if tls_sans: out["tls_sans"] = tls_sans
    return json.dumps(out, ensure_ascii=False)

import threading, time, random as _rand

_stealth_mode = (os.environ.get("ARTEX_STEALTH_MODE") or "off").strip().lower()
try:
    _stealth_conc = int(os.environ.get("ARTEX_STEALTH_MAX_CONCURRENT") or "0")
except ValueError:
    _stealth_conc = 0
try:
    _stealth_rps = float(os.environ.get("ARTEX_STEALTH_MAX_RPS") or "0")
except ValueError:
    _stealth_rps = 0.0
try:
    _stealth_jitter = int(os.environ.get("ARTEX_STEALTH_JITTER_PCT") or "0")
except ValueError:
    _stealth_jitter = 0

_max_workers = 12
if _stealth_mode != "off":
    _max_workers = max(1, min(12, _stealth_conc if _stealth_conc > 0 else 2))

_rate_lock = threading.Lock()
_last_req_ts = [0.0]

def _paced_probe(u):
    if _stealth_mode != "off" and _stealth_rps > 0:
        min_interval = 1.0 / _stealth_rps
        if _stealth_jitter > 0:
            pct = max(30, _stealth_jitter) / 100.0
            min_interval *= _rand.uniform(max(0.7, 1.0 - pct * 0.5), 1.0 + pct)
        with _rate_lock:
            now = time.monotonic()
            wait = _last_req_ts[0] + min_interval - now
            if wait > 0:
                time.sleep(min(wait, 5.0))
            _last_req_ts[0] = time.monotonic()
    return probe_one(u)

with ThreadPoolExecutor(max_workers=_max_workers) as ex:
    for line in ex.map(_paced_probe, urls):
        print(line, flush=True)
PYEOF
`

// ensureProbeScript 幂等落盘探活脚本；失败返回空串（调用方退化为让模型手写）。
func (t *ToolSet) ensureProbeScript() string {
	if strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	// 每次覆盖写，不复用既有同名文件：runDir 同时是模型写中间产物的目录，
	// 若模型先创建了同名文件，复用会让工具执行模型的脚本而不是平台脚本。
	p := filepath.Join(t.runDir, probeScriptName)
	if err := os.WriteFile(p, []byte(httpProbeScript), 0o755); err != nil {
		return ""
	}
	return p
}

// httpProbe 批量探活：给 URL 列表，返回一条可直接执行的 Bash 命令。
func (t *ToolSet) httpProbe() actool.CoreTool {
	return readTool(
		"http_probe",
		"批量 HTTP 探活（推荐替代逐条手写 curl）：一次探测一批 URL，每个 URL 输出一行紧凑 JSON"+
			"（status/bytes/time_ms/title/server/content_type/redirect）。\n"+
			"本工具返回一条 run_with_bash 命令，交给 Bash 执行即可（流量录制/审批照常生效）。"+
			"适合：批量确认未测 endpoint 存活、快速指纹（server/title/content_type）、"+
			"对照探测（同一路径多 host）。需要完整响应体做深入分析时仍用 curl 手工取，"+
			"本工具只给概要。",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "要探测的 URL 列表（1-200 个，绝对地址，并发执行）",
			},
			"user_agent": str("自定义 User-Agent（可选；省略则沿用 curl 默认 UA，行为不变。只覆盖 User-Agent 头，不改 Accept/Accept-Language/Accept-Encoding 等其它头；一次注入对整个重定向链生效；仅可打印 ASCII，≤1024 字节）"),
		}, "urls"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs      []string `json:"urls"`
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
				if len(urls) >= 200 {
					break
				}
			}
			if len(urls) == 0 {
				return actool.Errorf("urls 至少要有一个合法的 http(s) 绝对地址"), nil
			}
			if ok, reason := t.authorizeWebTargets(ctx, urls); !ok {
				return actool.Errorf("【范围安全拦截】" + reason), nil
			}
			script := t.ensureProbeScript()
			if script == "" {
				return actool.Errorf("http_probe 未启用: 本次 run 没有可用的工作目录"), nil
			}
			quoted := make([]string, len(urls))
			for i, u := range urls {
				quoted[i] = quoteShell(u)
			}
			cmd := fmt.Sprintf("bash %s %s", quoteShell(script), strings.Join(quoted, " "))
			if ua != "" {
				cmd = fmt.Sprintf("bash %s --ua %s %s", quoteShell(script), quoteShell(ua), strings.Join(quoted, " "))
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"count":         len(urls),
				"ingest_tool":   "http_probe",
				"note":          "输出每行一个 JSON：url/status/bytes/time_ms/title/server/content_type/redirect。执行后建议调用 cli_ingest_scan_output(tool=\"http_probe\", output_text=...) 将存活端点与服务端指纹自动入库并推送至 CRS/SBOM。",
			})
		})
}
