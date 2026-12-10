package validators

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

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

const artexDOMHookJS = `
window.__artex_xss_sink = false;
window.__artex_sink_detail = '';
const _mark = (d) => { window.__artex_xss_sink = true; window.__artex_sink_detail = d; };
for (const fn of ['alert','confirm','prompt']) {
    const orig = window[fn];
    window[fn] = function(...a){ _mark('dialog:'+fn); return orig ? orig.apply(this, a) : undefined; };
}
const _origEval = window.eval;
window.eval = function(s){ _mark('eval'); return _origEval.call(this, s); };
window.addEventListener('DOMContentLoaded', () => {
    new MutationObserver((muts) => {
        for (const m of muts) {
            for (const n of m.addedNodes || []) {
                if (n && n.nodeType === 1 && (n.tagName === 'SCRIPT' || n.hasAttribute?.('onload') || n.hasAttribute?.('onerror'))) {
                    _mark('dom_sink:' + n.tagName);
                }
            }
        }
    }).observe(document.documentElement || document, {childList: true, subtree: true});
});
`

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
import os, sys, json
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
headers_raw = os.environ.get("PROBE_HEADERS_JSON", "{}").strip()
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
        if probe_method == "POST" and probe_param_name:
            import urllib.parse as _up
            _sent_post = {"done": False}
            def _intercept_post(route):
                if not _sent_post["done"] and route.request.resource_type == "document":
                    _sent_post["done"] = True
                    hdrs = dict(route.request.headers)
                    for hk, hv in extra_hdrs.items():
                        hdrs[hk.lower()] = hv
                    if probe_param_in == "json":
                        hdrs["content-type"] = "application/json"
                        pdata = json.dumps({probe_param_name: probe_payload})
                    else:
                        hdrs["content-type"] = "application/x-www-form-urlencoded"
                        pdata = _up.urlencode({probe_param_name: probe_payload})
                    route.continue_(method="POST", headers=hdrs, post_data=pdata)
                    return
                route.continue_()
            pg.route("**/*", _intercept_post)
        pg.add_init_script("""
            window.__artex_xss_sink = false;
            window.__artex_sink_detail = '';
            const _mark = (d) => { window.__artex_xss_sink = true; window.__artex_sink_detail = d; };
            for (const fn of ['alert','confirm','prompt']) {
                const orig = window[fn];
                window[fn] = function(...a){ _mark('dialog:'+fn); return orig ? orig.apply(this, a) : undefined; };
            }
            const _origEval = window.eval;
            window.eval = function(s){ _mark('eval'); return _origEval.call(this, s); };
            window.addEventListener('DOMContentLoaded', () => {
                new MutationObserver((muts) => {
                    for (const m of muts) {
                        for (const n of m.addedNodes || []) {
                            if (n && n.nodeType === 1 && (n.tagName === 'SCRIPT' || n.hasAttribute?.('onload') || n.hasAttribute?.('onerror'))) {
                                _mark('dom_sink:' + n.tagName);
                            }
                        }
                    }
                }).observe(document.documentElement || document, {childList: true, subtree: true});
            });
        """)
        def on_dialog(d):
            nonlocal executed
            executed = True
            d.accept()
        pg.on("dialog", on_dialog)
        pg.goto(url, timeout=12000, wait_until="domcontentloaded")
        pg.wait_for_timeout(3000)
        try:
            if pg.evaluate("() => Boolean(window.__artex_xss_sink)"):
                executed = True
                sink_detail = str(pg.evaluate("() => String(window.__artex_sink_detail || '')"))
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
	if sandbox.ActiveRunner().IsRemote() {
		return probeBrowserRemote(ctx, probeURL, req.ProxyURL, method, paramIn, req.Param, req.Payload, extraHeaders)
	}
	chromePath, ok := findChromePath()
	if !ok {
		return BrowserExecResult{Skipped: true, Detail: "本机无 chromium/chrome，执行断言跳过（反射证据维持 warn）"}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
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
	dialogs := chromedp.Events(taskCtx, page.JavascriptDialogOpening)
	go func() {
		for _, err := range dialogs {
			if err != nil {
				return
			}
			executed.Store(true)
			_, _ = chromedp.Call(taskCtx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}()

	navURL := probeURL
	useFetchJSON := method == http.MethodPost && req.Param != "" && paramIn == "json"
	if useFetchJSON {
		paused := chromedp.Events(taskCtx, fetch.RequestPaused)
		go func() {
			handled := false
			for ev, err := range paused {
				if err != nil {
					return
				}
				if handled {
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
				hdrs = append(hdrs, &fetch.HeaderEntry{Name: "Content-Type", Value: "application/json"})
				for k, v := range extraHeaders {
					hdrs = append(hdrs, &fetch.HeaderEntry{Name: k, Value: v})
				}
				jsonBody, _ := json.Marshal(map[string]string{req.Param: req.Payload})
				_, _ = chromedp.Call(taskCtx, fetch.ContinueRequest, fetch.ContinueRequestParams{
					RequestID: ev.RequestID,
					Method:    http.MethodPost,
					Headers:   hdrs,
					PostData:  jsonBody,
				})
				_, _ = chromedp.Call(taskCtx, fetch.Disable, cdp.Empty{})
			}
		}()
	} else if method == http.MethodPost && req.Param != "" && (paramIn == "form" || paramIn == "body" || paramIn == "") {
		formHTML := `<!doctype html><html><body><form id="f" method="POST" action="` +
			html.EscapeString(probeURL) + `"><input type="hidden" name="` +
			html.EscapeString(req.Param) + `" value="` +
			html.EscapeString(req.Payload) + `"/></form><script>document.getElementById('f').submit();</script></body></html>`
		navURL = "data:text/html;charset=utf-8," + url.PathEscape(formHTML)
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
			_, err := chromedp.Call(c, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: artexDOMHookJS})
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
	}
	if useFetchJSON {
		steps = append(steps, cdpStep(func(c context.Context) error {
			_, err := chromedp.Call(c, fetch.Enable, fetch.EnableParams{
				Patterns: []*fetch.RequestPattern{
					{ResourceType: network.ResourceTypeDocument, RequestStage: fetch.RequestStageRequest},
				},
			})
			return err
		}))
	}
	steps = append(steps,
		chromedp.Navigate(navURL),
		chromedp.Sleep(3*time.Second),
	)

	evErr := chromedp.Do(taskCtx, steps...)
	sinkTriggered, _ := chromedp.Run(taskCtx, chromedp.Evaluate[bool](`Boolean(window.__artex_xss_sink)`))
	sinkDetail, _ := chromedp.Run(taskCtx, chromedp.Evaluate[string](`String(window.__artex_sink_detail || '')`))
	if sinkTriggered {
		executed.Store(true)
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

func probeBrowserRemote(ctx context.Context, probeURL, proxyURL, method, paramIn, paramName, injectedPayload string, extraHeaders map[string]string) BrowserExecResult {
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	hdrJSON := "{}"
	if len(extraHeaders) > 0 {
		if b, err := json.Marshal(extraHeaders); err == nil {
			hdrJSON = string(b)
		}
	}
	out, err := sandbox.RunToolExec(rctx, sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args:    []string{"-c", remoteXSSDialogScript},
		Env: []string{
			"PROBE_URL=" + probeURL,
			"PROXY_URL=" + proxyURL,
			"PROBE_METHOD=" + method,
			"PARAM_IN=" + paramIn,
			"PARAM_NAME=" + paramName,
			"INJECT_PAYLOAD=" + injectedPayload,
			"PROBE_HEADERS_JSON=" + hdrJSON,
		},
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
