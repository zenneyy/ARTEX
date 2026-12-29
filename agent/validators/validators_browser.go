package validators

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// chromeCandidates 是无头浏览器的常见可执行名（Kali chromium / Debian
// chromium-browser / 官方 chrome）。找不到则浏览器断言跳过（反射证据维持 warn）。
var chromeCandidates = []string{
	"chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
	"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome-stable",
}

func artexDOMHookWithCanary(canary string) string {
	canaryJSON, _ := json.Marshal(canary)
	return `
const __ARTEX_CANARY = ` + string(canaryJSON) + `;
const __hasCanary = (v) => {
    const s = String(v || '');
    return __ARTEX_CANARY ? s.includes(__ARTEX_CANARY) : /<script|\bon(?:load|error|focus|toggle|mouse\w+|animationstart|begin|beforetoggle)\s*=|javascript:/i.test(s);
};
window.__artex_xss_sink = false;
window.__artex_sink_detail = '';
const _mark = (d) => { window.__artex_xss_sink = true; window.__artex_sink_detail = String(d || ''); };
const __domHasCanarySink = () => {
    if (!__ARTEX_CANARY) return true;
    try {
        for (const el of document.querySelectorAll('script,svg,img,details,input,iframe,object,a,[onload],[onerror],[onfocus],[ontoggle],[onanimationstart],[onbegin]')) {
            const oh = String(el.outerHTML || '');
            if (oh.includes(__ARTEX_CANARY)) {
                if (el.tagName === 'SCRIPT' && el.type && !/^(?:text\/javascript|application\/javascript|module)$/i.test(el.type)) continue;
                return true;
            }
        }
    } catch (_) {}
    return false;
};
for (const fn of ['alert','confirm','prompt']) {
    const orig = window[fn];
    window[fn] = function(...a){
        const arg = a.join(' ');
        if (__hasCanary(arg) || (arg === '1' && __domHasCanarySink())) { _mark('dialog:'+fn); }
        return orig ? orig.apply(this, a) : undefined;
    };
}
const _origEval = window.eval;
window.eval = function(s){ if (__hasCanary(s)) { _mark('eval'); } return _origEval.call(this, s); };
const _origFunction = window.Function;
window.Function = function(...a){ if (__hasCanary(a.join(' '))) { _mark('Function'); } return _origFunction.apply(this, a); };
for (const tfn of ['setTimeout', 'setInterval']) {
    const origT = window[tfn];
    window[tfn] = function(fn, ...rest){
        if (typeof fn === 'string' && __hasCanary(fn)) { _mark(tfn + ':string'); }
        return origT.call(this, fn, ...rest);
    };
}
for (const wfn of ['write', 'writeln']) {
    const origDocW = Document.prototype[wfn];
    if (origDocW) {
        Document.prototype[wfn] = function(...a){
            const txt = a.join('');
            if (/<script|\bon[a-z]+\s*=|javascript:/i.test(txt) && __hasCanary(txt)) { _mark('document.'+wfn); }
            return origDocW.apply(this, a);
        };
    }
}
for (const prop of ['innerHTML', 'outerHTML']) {
    const desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
    if (desc && desc.set) {
        Object.defineProperty(Element.prototype, prop, {
            configurable: true,
            get: desc.get,
            set(v) {
                const s = String(v || '');
                if (/<script|\bon[a-z]+\s*=|javascript:/i.test(s) && __hasCanary(s)) { _mark(prop); }
                return desc.set.call(this, v);
            }
        });
    }
}
const _origInsertAdj = Element.prototype.insertAdjacentHTML;
if (_origInsertAdj) {
    Element.prototype.insertAdjacentHTML = function(pos, htmlStr) {
        const s = String(htmlStr || '');
        if (/<script|\bon[a-z]+\s*=|javascript:/i.test(s) && __hasCanary(s)) { _mark('insertAdjacentHTML'); }
        return _origInsertAdj.call(this, pos, htmlStr);
    };
}
if (typeof Range !== 'undefined' && Range.prototype.createContextualFragment) {
    const _origCCF = Range.prototype.createContextualFragment;
    Range.prototype.createContextualFragment = function(htmlStr) {
        const s = String(htmlStr || '');
        if (/<script|\bon[a-z]+\s*=|javascript:/i.test(s) && __hasCanary(s)) { _mark('createContextualFragment'); }
        return _origCCF.call(this, htmlStr);
    };
}
if (typeof HTMLIFrameElement !== 'undefined') {
    const sdDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'srcdoc');
    if (sdDesc && sdDesc.set) {
        Object.defineProperty(HTMLIFrameElement.prototype, 'srcdoc', {
            configurable: true,
            get: sdDesc.get,
            set(v) {
                const s = String(v || '');
                if (/<script|\bon[a-z]+\s*=|javascript:/i.test(s) && __hasCanary(s)) { _mark('iframe.srcdoc'); }
                return sdDesc.set.call(this, v);
            }
        });
    }
    const srcDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'src');
    if (srcDesc && srcDesc.set) {
        Object.defineProperty(HTMLIFrameElement.prototype, 'src', {
            configurable: true,
            get: srcDesc.get,
            set(v) {
                const s = String(v || '');
                if (/^\s*javascript:/i.test(s) && __hasCanary(s)) { _mark('iframe.src'); }
                return srcDesc.set.call(this, v);
            }
        });
    }
}
if (typeof Location !== 'undefined') {
    for (const lfn of ['assign', 'replace']) {
        const origL = Location.prototype[lfn];
        if (origL) {
            try {
                Location.prototype[lfn] = function(u) {
                    const s = String(u || '');
                    if (/^\s*javascript:/i.test(s) && __hasCanary(s)) { _mark('location.' + lfn); }
                    return origL.call(this, u);
                };
            } catch (_) {}
        }
    }
    try {
        const hrefDesc = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
        if (hrefDesc && hrefDesc.set && hrefDesc.configurable) {
            Object.defineProperty(Location.prototype, 'href', {
                configurable: true,
                get: hrefDesc.get,
                set(v) {
                    const s = String(v || '');
                    if (/^\s*javascript:/i.test(s) && __hasCanary(s)) { _mark('location.href'); }
                    return hrefDesc.set.call(this, v);
                }
            });
        }
    } catch (_) {}
}
const _observeRoot = (root) => {
    if (!root) return;
    try {
        new MutationObserver((muts) => {
            for (const m of muts) {
                for (const n of m.addedNodes || []) {
                    if (n && n.nodeType === 1) {
                        const isExecScript = n.tagName === 'SCRIPT' && (!n.type || /^(?:text\/javascript|application\/javascript|module)$/i.test(n.type));
                        const hasOnAttr = Array.from(n.attributes || []).some(a => /^on[a-z]+$/i.test(a.name));
                        if (isExecScript || hasOnAttr) {
                            const oh = String(n.outerHTML || n.textContent || '');
                            if (__ARTEX_CANARY ? oh.includes(__ARTEX_CANARY) : (n.tagName !== 'SCRIPT' && !n.src)) {
                                _mark('dom_sink:' + n.tagName);
                            }
                        }
                    }
                }
            }
        }).observe(root, {childList: true, subtree: true});
    } catch (_) {}
};
const _origAttachShadow = Element.prototype.attachShadow;
if (_origAttachShadow) {
    Element.prototype.attachShadow = function(init) {
        const sr = _origAttachShadow.call(this, init);
        _observeRoot(sr);
        return sr;
    };
}
_observeRoot(document);
window.addEventListener('DOMContentLoaded', () => {
    if (document.documentElement) _observeRoot(document.documentElement);
});
`
}

func findChromePath() (string, bool) {
	for _, c := range chromeCandidates {
		if filepath.IsAbs(c) {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c, true
			}
			continue
		}
		names := []string{c}
		if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(c), ".exe") {
			names = []string{c + ".exe", c}
		}
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			if dir == "" {
				continue
			}
			for _, name := range names {
				p := filepath.Join(dir, name)
				st, err := os.Stat(p)
				if err != nil || st.IsDir() {
					continue
				}
				if runtime.GOOS == "windows" || st.Mode()&0o111 != 0 {
					return p, true
				}
			}
		}
	}
	return "", false
}

// ChromeAvailable reports whether headless Chromium/Chrome is available on the active runner or local host.
func ChromeAvailable() bool {
	if sandbox.ActiveRunner().IsRemote() {
		return true
	}
	_, ok := findChromePath()
	return ok
}

const remoteXSSDialogScript = `
import os, sys, json, ipaddress, socket, urllib.parse as _up
try:
    from playwright.sync_api import sync_playwright
except Exception as e:
    print(json.dumps({"skipped": True, "detail": f"playwright unavailable: {e}"}))
    sys.exit(0)
url = os.environ.get("PROBE_URL", "")
proxy = os.environ.get("PROXY_URL", "").strip()
probe_method = os.environ.get("PROBE_METHOD", "GET").strip().upper() or "GET"
probe_param_in = os.environ.get("PARAM_IN", "").strip().lower()
probe_param_name = os.environ.get("PARAM_NAME", "").strip()
probe_payload = os.environ.get("INJECT_PAYLOAD", "")
probe_canary = os.environ.get("PROBE_CANARY", "")
base_body_raw = os.environ.get("BASE_BODY", "")
headers_raw = os.environ.get("PROBE_HEADERS_JSON", "{}").strip()
allow_internal = os.environ.get("ARTEX_ALLOW_INTERNAL_TARGETS", "").strip() == "1" or os.environ.get("ARTEX_ALLOW_PRIVATE_LAB", "").strip() == "1"
def _is_disallowed_ip(ip):
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified

def _ssrf_blocked(req_url):
    try:
        pu = _up.urlparse(req_url)
        if pu.scheme in ("data", "about", "blob"):
            return False
        if pu.scheme not in ("http", "https"):
            return True
        if allow_internal or bool(proxy):
            return False
        host = (pu.hostname or "").strip().lower().rstrip(".")
        if not host or host in ("localhost", "metadata.google.internal", "metadata"):
            return True
        if host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
            return True
        try:
            ip = ipaddress.ip_address(host)
            return _is_disallowed_ip(ip)
        except ValueError:
            pass
        try:
            packed = socket.inet_aton(host)
            return _is_disallowed_ip(ipaddress.IPv4Address(packed))
        except OSError:
            pass
        if not proxy:
            try:
                infos = socket.getaddrinfo(host, None)
            except Exception:
                return True
            if not infos:
                return True
            for info in infos:
                addr = str(info[4][0]).split("%", 1)[0]
                try:
                    if _is_disallowed_ip(ipaddress.ip_address(addr)):
                        return True
                except ValueError:
                    return True
    except Exception:
        return True
    return False
def _set_nested_json(obj, path, val):
    parts = [p for p in str(path).split(".") if p]
    if len(parts) <= 1:
        obj[path] = val
        return
    cur = obj
    for seg in parts[:-1]:
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[seg] = nxt
        cur = nxt
    cur[parts[-1]] = val
def _merge_post_payload(is_json):
    if is_json:
        obj = {}
        if base_body_raw.strip():
            try:
                parsed = json.loads(base_body_raw)
                if isinstance(parsed, dict):
                    obj = parsed
            except Exception:
                obj = {}
        _set_nested_json(obj, probe_param_name, probe_payload)
        return json.dumps(obj)
    pairs = {}
    if base_body_raw.strip():
        try:
            for k, vs in _up.parse_qs(base_body_raw, keep_blank_values=True).items():
                pairs[k] = vs[0] if vs else ""
        except Exception:
            pairs = {}
    pairs[probe_param_name] = probe_payload
    return _up.urlencode(pairs)
extra_hdrs = {}
try:
    parsed_hdrs = json.loads(headers_raw)
    if isinstance(parsed_hdrs, dict):
        for k, v in parsed_hdrs.items():
            kl = str(k).strip().lower()
            if kl and kl not in ("host", "content-length", "connection"):
                extra_hdrs[str(k)] = str(v)
except Exception:
    extra_hdrs = {}
executed = False
sink_detail = ""
try:
    with sync_playwright() as p:
        launch_kw = {"headless": True, "args": ["--no-sandbox", "--disable-gpu"]}
        if proxy:
            launch_kw["proxy"] = {"server": proxy}
        browser = p.chromium.launch(**launch_kw)
        ctx_kw = {"ignore_https_errors": True}
        if extra_hdrs:
            ctx_kw["extra_http_headers"] = extra_hdrs
        ctx = browser.new_context(**ctx_kw)
        pg = ctx.new_page()
        _sent_post = {"done": False}
        def _intercept_route(route):
            if _ssrf_blocked(route.request.url):
                route.abort()
                return
            if probe_method == "POST" and probe_param_name and not _sent_post["done"] and route.request.resource_type == "document":
                _sent_post["done"] = True
                hdrs = dict(route.request.headers)
                for hk, hv in extra_hdrs.items():
                    hdrs[hk.lower()] = hv
                if probe_param_in == "json":
                    hdrs["content-type"] = "application/json"
                    pdata = _merge_post_payload(True)
                else:
                    hdrs["content-type"] = "application/x-www-form-urlencoded"
                    pdata = _merge_post_payload(False)
                route.continue_(method="POST", headers=hdrs, post_data=pdata)
                return
            route.continue_()
        ctx.route("**/*", _intercept_route)
        pg.add_init_script(f"""
            const __ARTEX_CANARY = {json.dumps(probe_canary)};
            const __hasCanary = (v) => {{
                const s = String(v || '');
                return __ARTEX_CANARY ? s.includes(__ARTEX_CANARY) : /<script|\\bon(?:load|error|focus|toggle|mouse\\w+|animationstart|begin|beforetoggle)\\s*=|javascript:/i.test(s);
            }};
            window.__artex_xss_sink = false;
            window.__artex_sink_detail = '';
            const _mark = (d) => {{ window.__artex_xss_sink = true; window.__artex_sink_detail = String(d || ''); }};
            const __domHasCanarySink = () => {{
                if (!__ARTEX_CANARY) return true;
                try {{
                    for (const el of document.querySelectorAll('script,svg,img,details,input,iframe,object,a,[onload],[onerror],[onfocus],[ontoggle],[onanimationstart],[onbegin]')) {{
                        const oh = String(el.outerHTML || '');
                        if (oh.includes(__ARTEX_CANARY)) {{
                            if (el.tagName === 'SCRIPT' && el.type && !/^(?:text\\/javascript|application\\/javascript|module)$/i.test(el.type)) continue;
                            return true;
                        }}
                    }}
                }} catch (_) {{}}
                return false;
            }};
            for (const fn of ['alert','confirm','prompt']) {{
                const orig = window[fn];
                window[fn] = function(...a){{
                    const arg = a.join(' ');
                    if (__hasCanary(arg) || (arg === '1' && __domHasCanarySink())) {{ _mark('dialog:'+fn); }}
                    return orig ? orig.apply(this, a) : undefined;
                }};
            }}
            for (const wfn of ['write', 'writeln']) {{
                const origW = Document.prototype[wfn];
                if (origW) {{
                    Document.prototype[wfn] = function(...args) {{ const s = args.join(''); if (/<script|\\bon[a-z]+\\s*=|javascript:/i.test(s) && __hasCanary(s)) {{ _mark('document.'+wfn); }} return origW.apply(this, args); }};
                }}
            }}
            const _origIAH = Element.prototype.insertAdjacentHTML;
            if (_origIAH) {{
                Element.prototype.insertAdjacentHTML = function(pos, html) {{ const s = String(html || ''); if (/<script|\\bon[a-z]+\\s*=|javascript:/i.test(s) && __hasCanary(s)) {{ _mark('insertAdjacentHTML'); }} return _origIAH.call(this, pos, html); }};
            }}
            if (typeof Range !== 'undefined' && Range.prototype.createContextualFragment) {{
                const _origCCF = Range.prototype.createContextualFragment;
                Range.prototype.createContextualFragment = function(html) {{ const s = String(html || ''); if (/<script|\\bon[a-z]+\\s*=|javascript:/i.test(s) && __hasCanary(s)) {{ _mark('createContextualFragment'); }} return _origCCF.call(this, html); }};
            }}
            if (typeof HTMLIFrameElement !== 'undefined') {{
                const sdDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'srcdoc');
                if (sdDesc && sdDesc.set) {{
                    Object.defineProperty(HTMLIFrameElement.prototype, 'srcdoc', {{
                        configurable: true, get: sdDesc.get,
                        set(v) {{ const s = String(v || ''); if (/<script|\\bon[a-z]+\\s*=|javascript:/i.test(s) && __hasCanary(s)) {{ _mark('iframe.srcdoc'); }} return sdDesc.set.call(this, v); }}
                    }});
                }}
                const srcDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'src');
                if (srcDesc && srcDesc.set) {{
                    Object.defineProperty(HTMLIFrameElement.prototype, 'src', {{
                        configurable: true, get: srcDesc.get,
                        set(v) {{ const s = String(v || ''); if (/^\\s*javascript:/i.test(s) && __hasCanary(s)) {{ _mark('iframe.src'); }} return srcDesc.set.call(this, v); }}
                    }});
                }}
            }}
            if (typeof Location !== 'undefined') {{
                for (const lfn of ['assign', 'replace']) {{
                    const origL = Location.prototype[lfn];
                    if (origL) {{
                        try {{
                            Location.prototype[lfn] = function(u) {{ const s = String(u || ''); if (/^\\s*javascript:/i.test(s) && __hasCanary(s)) {{ _mark('location.' + lfn); }} return origL.call(this, u); }};
                        }} catch (_) {{}}
                    }}
                }}
            }}
            const _origEval = window.eval;
            window.eval = function(s){{ if (__hasCanary(s)) {{ _mark('eval'); }} return _origEval.call(this, s); }};
            const _origFunction = window.Function;
            window.Function = function(...a){{ if (__hasCanary(a.join(' '))) {{ _mark('Function'); }} return _origFunction.apply(this, a); }};
            for (const tfn of ['setTimeout', 'setInterval']) {{
                const origT = window[tfn];
                window[tfn] = function(fn, ...rest){{
                    if (typeof fn === 'string' && __hasCanary(fn)) {{ _mark(tfn + ':string'); }}
                    return origT.call(this, fn, ...rest);
                }};
            }}
            for (const prop of ['innerHTML', 'outerHTML']) {{
                const desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
                if (desc && desc.set) {{
                    Object.defineProperty(Element.prototype, prop, {{
                        configurable: true, get: desc.get,
                        set(v) {{ const s = String(v || ''); if (/<script|\\bon[a-z]+\\s*=|javascript:/i.test(s) && __hasCanary(s)) {{ _mark(prop); }} return desc.set.call(this, v); }}
                    }});
                }}
            }}
            const _observeRoot = (root) => {{
                if (!root) return;
                try {{
                    new MutationObserver((muts) => {{
                        for (const m of muts) {{
                            for (const n of m.addedNodes || []) {{
                                if (n && n.nodeType === 1) {{
                                    const isExecScript = n.tagName === 'SCRIPT' && (!n.type || /^(?:text\\/javascript|application\\/javascript|module)$/i.test(n.type));
                                    const hasOnAttr = Array.from(n.attributes || []).some(a => /^on[a-z]+$/i.test(a.name));
                                    if (isExecScript || hasOnAttr) {{
                                        const oh = String(n.outerHTML || n.textContent || '');
                                        if (__ARTEX_CANARY ? oh.includes(__ARTEX_CANARY) : (n.tagName !== 'SCRIPT' && !n.src)) {{
                                            _mark('dom_sink:' + n.tagName);
                                        }}
                                    }}
                                }}
                            }}
                        }}
                    }}).observe(root, {{childList: true, subtree: true}});
                }} catch (_) {{}}
            }};
            const _origAttachShadow = Element.prototype.attachShadow;
            if (_origAttachShadow) {{
                Element.prototype.attachShadow = function(init) {{ const sr = _origAttachShadow.call(this, init); _observeRoot(sr); return sr; }};
            }}
            _observeRoot(document);
            window.addEventListener('DOMContentLoaded', () => {{ if (document.documentElement) _observeRoot(document.documentElement); }});
        """)
        dialog_msgs = []
        def on_dialog(d):
            nonlocal executed
            msg = str(getattr(d, "message", "") or "")
            dialog_msgs.append(msg)
            if not probe_canary or (probe_canary in msg):
                executed = True
            d.accept()
        pg.on("dialog", on_dialog)
        pg.goto(url, timeout=12000, wait_until="domcontentloaded")
        pg.wait_for_timeout(3000)
        try:
            if pg.evaluate("() => Boolean(window.__artex_xss_sink)"):
                executed = True
                sink_detail = str(pg.evaluate("() => String(window.__artex_sink_detail || '')"))
            else:
                for fr in pg.frames:
                    try:
                        if fr.evaluate("() => Boolean(window.__artex_xss_sink)"):
                            executed = True
                            sink_detail = str(fr.evaluate("() => String(window.__artex_sink_detail || '')"))
                            break
                    except Exception:
                        pass
                if not executed and dialog_msgs and probe_canary and any(m.strip() == "1" for m in dialog_msgs):
                    if pg.evaluate("() => typeof __domHasCanarySink === 'function' && __domHasCanarySink()"):
                        executed = True
        except Exception:
            pass
        browser.close()
    print(json.dumps({"executed": executed, "skipped": False, "detail": sink_detail}))
except Exception as e:
    print(json.dumps({"executed": executed, "skipped": not executed, "detail": str(e)[:200]}))
`

// BrowserExecResult 是浏览器执行断言的结果。
type BrowserExecResult struct {
	Executed bool   `json:"executed"` // alert() 弹窗真实触发 = payload 执行级证据
	Skipped  bool   `json:"skipped"`  // 本机无浏览器（或启动失败）= 断言跳过
	Detail   string `json:"detail"`
}

// BrowserExecRequest captures URL, method, auth headers, parameter transport and DOM fragment details for live XSS execution checks.
type BrowserExecRequest struct {
	ProbeURL string
	ProxyURL string
	Method   string
	ParamIn  string
	Param    string
	Payload  string
	Canary   string
	BaseBody string
	Headers  map[string]string
}

// ProbeBrowserExec keeps backward compatibility with single-URL GET XSS verification.
func ProbeBrowserExec(ctx context.Context, probeURL, proxyURL string) BrowserExecResult {
	return ProbeBrowserSpec(ctx, BrowserExecRequest{
		ProbeURL: probeURL,
		ProxyURL: proxyURL,
		Method:   "GET",
	})
}

func sanitizedExtraHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == "" || kl == "host" || kl == "content-length" || kl == "connection" {
			continue
		}
		out[strings.TrimSpace(k)] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ProbeBrowserSpec executes real headless verification across GET query, #fragment DOM XSS,
// and authenticated POST form/json bodies in both local chromedp and remote Playwright runners.
func ProbeBrowserSpec(ctx context.Context, req BrowserExecRequest) BrowserExecResult {
	probeURL := req.ProbeURL
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	paramIn := strings.ToLower(strings.TrimSpace(req.ParamIn))
	if paramIn == "fragment" || strings.HasPrefix(req.Param, "#") {
		if u, err := url.Parse(probeURL); err == nil {
			u.Fragment = req.Payload
			probeURL = u.String()
		}
	}
	extraHeaders := sanitizedExtraHeaders(req.Headers)
	canary := strings.TrimSpace(req.Canary)
	if sandbox.ActiveRunner().IsRemote() {
		return probeBrowserRemote(ctx, probeURL, req.ProxyURL, method, paramIn, req.Param, req.Payload, canary, req.BaseBody, extraHeaders)
	}
	chromePath, ok := findChromePath()
	if !ok {
		return BrowserExecResult{Skipped: true, Detail: "本机无 chromium/chrome，执行断言跳过（反射证据维持 warn）"}
	}
	allowInternal := config.AllowInternalTargets() ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1"
	enforceSSRF := strings.TrimSpace(req.ProxyURL) == "" && !allowInternal
	if enforceSSRF {
		if err := sandbox.ValidateExternalURL(ctx, probeURL, true, true); err != nil {
			return BrowserExecResult{Skipped: true, Detail: "浏览器目标被 SSRF 策略拦截: " + err.Error()}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("no-sandbox", true), // Kali/容器可能 root 运行
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.ExecPath(chromePath),
	)
	if req.ProxyURL != "" {
		opts = append(opts, chromedp.ProxyServer(req.ProxyURL))
	}

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	taskCtx, cancelTask := chromedp.NewContext(allocCtx)
	defer cancelTask()

	var executed atomic.Bool
	var dialogOne atomic.Bool
	dialogs := chromedp.Events(taskCtx, page.JavascriptDialogOpening)
	go func() {
		for ev, err := range dialogs {
			if err != nil {
				return
			}
			if strings.TrimSpace(ev.Message) == "1" {
				dialogOne.Store(true)
			}
			if canary == "" || strings.Contains(ev.Message, canary) {
				executed.Store(true)
			}
			_, _ = chromedp.Call(taskCtx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}()

	navURL := probeURL
	useFetchPost := method == http.MethodPost && req.Param != "" && (paramIn == "json" || paramIn == "form" || paramIn == "body" || paramIn == "")
	if useFetchPost || enforceSSRF {
		paused := chromedp.Events(taskCtx, fetch.RequestPaused)
		go func() {
			handled := false
			for ev, err := range paused {
				if err != nil {
					return
				}
				if enforceSSRF && ev.Request != nil {
					reqU := strings.TrimSpace(ev.Request.URL)
					if !strings.HasPrefix(reqU, "data:") && !strings.HasPrefix(reqU, "about:") && !strings.HasPrefix(reqU, "blob:") {
						if vErr := sandbox.ValidateExternalURL(taskCtx, reqU, true, true); vErr != nil {
							_, _ = chromedp.Call(taskCtx, fetch.FailRequest, fetch.FailRequestParams{
								RequestID:   ev.RequestID,
								ErrorReason: network.ErrorReasonBlockedByClient,
							})
							continue
						}
					}
				}
				if !useFetchPost || handled {
					_, _ = chromedp.Call(taskCtx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: ev.RequestID})
					continue
				}
				handled = true
				var hdrs []*fetch.HeaderEntry
				for hk, hv := range ev.Request.Headers {
					if strings.EqualFold(hk, "content-type") || strings.EqualFold(hk, "content-length") {
						continue
					}
					if vs, ok := hv.(string); ok {
						hdrs = append(hdrs, &fetch.HeaderEntry{Name: hk, Value: vs})
					}
				}
				for k, v := range extraHeaders {
					hdrs = append(hdrs, &fetch.HeaderEntry{Name: k, Value: v})
				}
				var postBytes []byte
				if paramIn == "json" {
					hdrs = append(hdrs, &fetch.HeaderEntry{Name: "Content-Type", Value: "application/json"})
					bodyMap := map[string]any{}
					if strings.TrimSpace(req.BaseBody) != "" {
						_ = json.Unmarshal([]byte(req.BaseBody), &bodyMap)
					}
					setNestedJSONField(bodyMap, req.Param, req.Payload)
					postBytes, _ = json.Marshal(bodyMap)
				} else {
					hdrs = append(hdrs, &fetch.HeaderEntry{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
					vals := url.Values{}
					if strings.TrimSpace(req.BaseBody) != "" {
						if parsed, perr := url.ParseQuery(req.BaseBody); perr == nil {
							vals = parsed
						}
					}
					vals.Set(req.Param, req.Payload)
					postBytes = []byte(vals.Encode())
				}
				_, _ = chromedp.Call(taskCtx, fetch.ContinueRequest, fetch.ContinueRequestParams{
					RequestID: ev.RequestID,
					Method:    http.MethodPost,
					Headers:   hdrs,
					PostData:  postBytes,
				})
				if !enforceSSRF {
					_, _ = chromedp.Call(taskCtx, fetch.Disable, cdp.Empty{})
				}
			}
		}()
	}

	cdpStep := func(fn func(context.Context) error) chromedp.Action[chromedp.Void] {
		return func(c context.Context, _ *chromedp.Target) (chromedp.Void, error) {
			return chromedp.Void{}, fn(c)
		}
	}
	steps := []chromedp.Action[chromedp.Void]{
		cdpStep(func(c context.Context) error {
			_, err := chromedp.Call(c, network.Enable, network.EnableParams{})
			return err
		}),
		cdpStep(func(c context.Context) error {
			_, err := chromedp.Call(c, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: artexDOMHookWithCanary(canary)})
			return err
		}),
	}
	if len(extraHeaders) > 0 {
		netHdrs := make(network.Headers, len(extraHeaders))
		for k, v := range extraHeaders {
			netHdrs[k] = v
		}
		steps = append(steps, cdpStep(func(c context.Context) error {
			_, err := chromedp.Call(c, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: netHdrs})
			return err
		}))
		if rawCookie := headerCI(extraHeaders, "Cookie"); rawCookie != "" {
			steps = append(steps, cdpStep(func(c context.Context) error {
				for _, part := range strings.Split(rawCookie, ";") {
					p := strings.TrimSpace(part)
					if eq := strings.IndexByte(p, '='); eq > 0 {
						ckName := strings.TrimSpace(p[:eq])
						ckVal := strings.TrimSpace(p[eq+1:])
						if ckName != "" {
							_, _ = chromedp.Call(c, network.SetCookie, network.SetCookieParams{
								Name:  ckName,
								Value: ckVal,
								URL:   probeURL,
							})
						}
					}
				}
				return nil
			}))
		}
	}
	if useFetchPost || enforceSSRF {
		steps = append(steps, cdpStep(func(c context.Context) error {
			var pats []*fetch.RequestPattern
			if !enforceSSRF {
				pats = []*fetch.RequestPattern{
					{ResourceType: network.ResourceTypeDocument, RequestStage: fetch.RequestStageRequest},
				}
			}
			_, err := chromedp.Call(c, fetch.Enable, fetch.EnableParams{
				Patterns: pats,
			})
			return err
		}))
	}
	steps = append(steps,
		chromedp.Navigate(navURL),
		chromedp.Sleep(3*time.Second),
	)

	navCtx, cancelNav := context.WithTimeout(taskCtx, 12*time.Second)
	evErr := chromedp.Do(navCtx, steps...)
	cancelNav()

	evalCtx, cancelEval := context.WithTimeout(taskCtx, 3*time.Second)
	defer cancelEval()
	sinkDetail, _ := chromedp.Run(evalCtx, chromedp.Evaluate[string](`(() => {
		if (window.__artex_xss_sink) return String(window.__artex_sink_detail || 'main');
		const seen = new Set();
		const walk = (w) => {
			if (!w || seen.has(w)) return '';
			seen.add(w);
			try {
				if (w.__artex_xss_sink) return String(w.__artex_sink_detail || 'frame');
				for (let i = 0; i < (w.frames ? w.frames.length : 0); i++) {
					const r = walk(w.frames[i]);
					if (r) return r;
				}
			} catch (_) {}
			return '';
		};
		return walk(window);
	})()`))
	if sinkDetail != "" {
		executed.Store(true)
	} else if !executed.Load() && dialogOne.Load() && canary != "" {
		hasCanaryDOM, _ := chromedp.Run(evalCtx, chromedp.Evaluate[bool](`(() => {
			const c = `+func() string { b, _ := json.Marshal(canary); return string(b) }()+`;
			try {
				for (const el of document.querySelectorAll('script,svg,img,details,input,iframe,object,a,[onload],[onerror],[onfocus],[ontoggle],[onanimationstart],[onbegin]')) {
					const oh = String(el.outerHTML || '');
					if (oh.includes(c)) {
						if (el.tagName === 'SCRIPT' && el.type && !/^(?:text\/javascript|application\/javascript|module)$/i.test(el.type)) continue;
						return true;
					}
				}
			} catch (_) {}
			return false;
		})()`))
		if hasCanaryDOM {
			executed.Store(true)
		}
	}
	if evErr != nil {
		if executed.Load() {
			return BrowserExecResult{Executed: true, Detail: "页面加载因弹窗中断，但 alert() / DOM sink 已真实触发"}
		}
		return BrowserExecResult{Skipped: true, Detail: "浏览器加载失败：" + trimErr(evErr) + "（执行断言跳过）"}
	}
	detail := verdictText(executed.Load(),
		"无头浏览器加载探针页面，alert() / DOM sink 真实触发——XSS 执行级证据",
		"页面已加载但未触发弹窗（payload 可能被 DOM 结构/CSP 拦截）",
	)
	if executed.Load() && sinkDetail != "" {
		detail += " (" + sinkDetail + ")"
	}
	return BrowserExecResult{
		Executed: executed.Load(),
		Detail:   detail,
	}
}

func probeBrowserRemote(ctx context.Context, probeURL, proxyURL, method, paramIn, paramName, injectedPayload, canary, baseBody string, extraHeaders map[string]string) BrowserExecResult {
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	hdrJSON := "{}"
	if len(extraHeaders) > 0 {
		if b, err := json.Marshal(extraHeaders); err == nil {
			hdrJSON = string(b)
		}
	}
	env := []string{
		"PROBE_URL=" + probeURL,
		"PROXY_URL=" + proxyURL,
		"PROBE_METHOD=" + method,
		"PARAM_IN=" + paramIn,
		"PARAM_NAME=" + paramName,
		"INJECT_PAYLOAD=" + injectedPayload,
		"PROBE_CANARY=" + canary,
		"BASE_BODY=" + baseBody,
		"PROBE_HEADERS_JSON=" + hdrJSON,
	}
	if config.AllowInternalTargets() || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" {
		env = append(env, "ARTEX_ALLOW_INTERNAL_TARGETS=1")
	}
	if config.AllowInternalTargets() || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1" {
		env = append(env, "ARTEX_ALLOW_PRIVATE_LAB=1")
	}
	out, err := sandbox.RunToolExec(rctx, sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args:    []string{"-c", remoteXSSDialogScript},
		Env:     env,
		Timeout: 20 * time.Second,
	})
	var parsed struct {
		Executed bool   `json:"executed"`
		Skipped  bool   `json:"skipped"`
		Detail   string `json:"detail"`
	}
	if jerr := json.Unmarshal(out, &parsed); jerr == nil {
		detail := parsed.Detail
		if detail == "" || parsed.Executed {
			base := verdictText(parsed.Executed,
				"无头浏览器加载探针页面，alert() / DOM sink 真实触发——XSS 执行级证据",
				"页面已加载但未触发弹窗（payload 可能被 DOM 结构/CSP 拦截）",
			)
			if detail != "" && parsed.Executed {
				detail = base + " (" + detail + ")"
			} else if detail == "" {
				detail = base
			}
		}
		return BrowserExecResult{Executed: parsed.Executed, Skipped: parsed.Skipped, Detail: detail}
	}
	if err != nil {
		return BrowserExecResult{Skipped: true, Detail: "远端浏览器断言失败：" + trimErr(err)}
	}
	return BrowserExecResult{Skipped: true, Detail: "远端浏览器响应无法解析"}
}

// trimErr 缩短 chromedp 错误文本。
func trimErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

func setNestedJSONField(root map[string]any, dottedPath, val string) {
	parts := strings.Split(dottedPath, ".")
	if len(parts) <= 1 {
		root[dottedPath] = val
		return
	}
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		seg := strings.TrimSpace(parts[i])
		if seg == "" {
			continue
		}
		nxt, ok := cur[seg].(map[string]any)
		if !ok || nxt == nil {
			nxt = map[string]any{}
			cur[seg] = nxt
		}
		cur = nxt
	}
	last := strings.TrimSpace(parts[len(parts)-1])
	if last == "" {
		last = dottedPath
	}
	cur[last] = val
}
