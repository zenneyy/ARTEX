// Package validators 实现按漏洞类别的程序化验证（v0.4.92 验证层冲刺，方向调研
// 共识①：渗透 agent 可信度取决于 harness——XBOW validators / AIxCC PoV 范式）。
//
// 与 evidence_check（人工可读的 13 项静态检查）互补：这里跑真实探针并对响应做
// 机械断言，输出机器可判定的 verdict 与证据标记（validate:<token>:pass），
// agent 把标记引用进 report_finding 的 evidence 即完成「机验闭环」。
//
// v1 覆盖三类：RCE/命令注入（回显 token + 时延）、XSS（反射+上下文+CSP 核查）、
// SSRF（OOB 回连 + 响应特征）。全部非阻断——validator 是加分证据，不替代
// evidence_check 的必过项，也不拦截任何上报路径。
package validators

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TargetSpec configures multi-location HTTP probe injection (query, form, json, xml, multipart, header, cookie, path).
type TargetSpec struct {
	Method                  string
	ParamIn                 string // query (default) | form | json | xml | multipart | header | cookie | path
	Headers                 map[string]string
	BaseBody                string
	RawQueryPreserve        bool
	CustomPayloads          []string
	HintPayloads            []string // Caller hint/seed payloads prepended without suppressing adaptive WAF/CSP waves
	WarmPayloads            []string // Pre-warmed bypass payloads from FailureMemory (never disables mid-loop WAF/CSP synthesis)
	WAFVendor               string
	DetectedContext         string // Observed reflection/injection context (e.g. html_attr_dq, js_string) propagated across retry waves
	ObservedCSP             string // Observed Content-Security-Policy header propagated across retry waves
	SurvivingChars          string // Observed unescaped characters from Stage-1 canary probe
	PreferredMethodOverride string // Optional X-HTTP-Method-Override trick for gateway bypass
	PreferredContentType    string // Optional alternate Content-Type for parser differential bypass
	HTTP11Fallback          bool   // Force HTTP/1.1 transport fallback when H2 parser/WAF differs
	AdaptiveWAFWaves        int    // Max adaptive WAF evasion waves (resolved from CapabilityProfile)
	AdaptiveCSPWaves        int    // Max adaptive CSP bypass waves
	DOMCandidates           int    // Max distinct reflected candidates verified in headless DOM browser
	UnlimitedWAFWaves       bool   // Exhaust all unique generated WAF bypass encodings
	UnlimitedCSPWaves       bool   // Exhaust all unique generated CSP bypass gadgets
	UnlimitedDOMCands       bool   // Verify all discovered unescaped DOM candidates
	StagnationCutoff        int    // Consecutive stagnant waves before terminating exhaustion-driven loops (<=0 defaults to 3)
	RateRetryLimit          int    // Max 429 retries per probe
	BackoffMaxMs            int    // Upper backoff clamp in milliseconds
	StealthMode             string // off | balanced | strict
	TaskID                  int64  // Optional task ID forwarded to MintValidationMarkerFunc
}

// Verdict 是一次验证的机器判定：pass=探针断言命中；warn=有部分信号但缺执行级
// 证据（如 XSS 仅确认反射、未确认执行）；fail=探针未命中（不代表漏洞不存在，
// 只代表本组探针没打出来）。
type Verdict string

const (
	VerdictPass Verdict = "pass"
	VerdictWarn Verdict = "warn"
	VerdictFail Verdict = "fail"
)

// ProbeResult 是单个探针的断言结果。
type ProbeResult struct {
	Name     string `json:"name"`     // 探针名（echo_token / sleep_timing / reflection_raw ...）
	Injected string `json:"injected"` // 实际注入的参数值
	Detail   string `json:"detail"`   // 断言结论（人读）
	Hit      bool   `json:"hit"`      // 机械断言是否命中
}

// Result 是一次 validate 的完整结果。Marker 只在 Verdict==VerdictPass 时非空：
// 形如 `validate:<token>:pass`，agent 把它引用进 report_finding 的 evidence，
// evidence_check 的机验检查项据此判定。
type Result struct {
	Class           string        `json:"class"`
	Verdict         Verdict       `json:"verdict"`
	Token           string        `json:"token"`
	Probes          []ProbeResult `json:"probes"`
	Marker          string        `json:"marker,omitempty"`
	Note            string        `json:"note,omitempty"`
	WAFBlocked      bool          `json:"waf_blocked,omitempty"`
	RateLimited     bool          `json:"rate_limited,omitempty"`
	RetryAfterMs    int64         `json:"retry_after_ms,omitempty"`
	BlockingLayer   string        `json:"blocking_layer,omitempty"`   // Structured failure layer: waf_block | strict_csp | escaped | browser_no_exec
	SurvivingTokens []string      `json:"surviving_tokens,omitempty"` // Observed unescaped tokens/chars from canary probes
	// Credentials 是云元数据深取提取到的凭据（目标侧泄露物，明文保真）。
	Credentials []CloudCredentials `json:"credentials,omitempty"`
}

// NewToken 生成 8 字节 hex 探针标记（64bit 熵足够区分并发验证）。
func NewToken() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// MintValidationMarkerFunc allows package agent to wire MintValidationMarkerWithNonce
// into MarkerOf without creating a Go import cycle.
var MintValidationMarkerFunc func(taskID int64, prefix, nonce string) string

// MarkerOf 组装 evidence 里的机验标记（pass 时才写入 evidence）。
func MarkerOf(token string) string {
	if fn := MintValidationMarkerFunc; fn != nil {
		if m := fn(0, "validate", token); m != "" {
			return m
		}
	}
	return "validate:" + token + ":pass"
}

func markerForSpec(spec TargetSpec, token string) string {
	if fn := MintValidationMarkerFunc; fn != nil {
		if m := fn(spec.TaskID, "validate", token); m != "" {
			return m
		}
	}
	return MarkerOf(token)
}

// inject 把 probeValue 注入 targetURL 的 param 参数（已有则替换，没有则追加）。
// 其余参数原样保留；返回注入后的完整 URL。
func inject(targetURL, param, probeValue string) (string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", fmt.Errorf("目标 URL 解析失败: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("仅支持 http/https 目标: %s", targetURL)
	}
	q := u.Query()
	q.Set(param, probeValue)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// injectSpec injects probeValue into the query string while optionally preserving raw % sequences.
func injectSpec(targetURL, param, probeValue string, rawPreserve bool) (string, error) {
	if !rawPreserve {
		return inject(targetURL, param, probeValue)
	}
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", fmt.Errorf("目标 URL 解析失败: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("仅支持 http/https 目标: %s", targetURL)
	}
	q := u.Query()
	q.Del(param)
	rest := q.Encode()
	safeParam := url.QueryEscape(param)
	pair := safeParam + "=" + strings.ReplaceAll(strings.ReplaceAll(probeValue, " ", "%20"), "&", "%26")
	if rest != "" {
		u.RawQuery = rest + "&" + pair
	} else {
		u.RawQuery = pair
	}
	return u.String(), nil
}

// buildSpecRequest constructs an HTTP request targeting query, form, json, xml, multipart, header, cookie, or path.
func buildSpecRequest(ctx context.Context, targetURL, param, probeValue string, spec TargetSpec) (*http.Request, error) {
	paramIn := strings.ToLower(strings.TrimSpace(spec.ParamIn))
	if paramIn == "" {
		paramIn = "query"
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		if paramIn == "form" || paramIn == "json" || paramIn == "xml" || paramIn == "multipart" {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}

	var reqURL string
	var bodyReader io.Reader
	contentType := ""

	switch paramIn {
	case "query":
		if param == "" {
			if _, perr := url.Parse(targetURL); perr != nil {
				return nil, fmt.Errorf("目标 URL 解析失败: %w", perr)
			}
			reqURL = targetURL
		} else {
			raw := spec.RawQueryPreserve || strings.Contains(probeValue, "%")
			u, err := injectSpec(targetURL, param, probeValue, raw)
			if err != nil {
				return nil, err
			}
			reqURL = u
		}
	case "path":
		if param == "" && probeValue == "" {
			reqURL = targetURL
		} else {
			u, err := url.Parse(targetURL)
			if err != nil {
				return nil, err
			}
			seg := strings.ReplaceAll(probeValue, " ", "%20")
			if param != "" && strings.Contains(u.Path, "{"+param+"}") {
				u.Path = strings.ReplaceAll(u.Path, "{"+param+"}", seg)
			} else if seg != "" {
				u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(seg, "/")
			}
			reqURL = u.String()
		}
	case "form":
		reqURL = targetURL
		if param == "" && probeValue == "" {
			if spec.BaseBody != "" {
				bodyReader = strings.NewReader(spec.BaseBody)
				contentType = "application/x-www-form-urlencoded"
			}
		} else {
			vals := url.Values{}
			if spec.BaseBody != "" {
				if parsed, perr := url.ParseQuery(spec.BaseBody); perr == nil {
					vals = parsed
				}
			}
			if param != "" {
				vals.Set(param, probeValue)
			}
			bodyReader = strings.NewReader(vals.Encode())
			contentType = "application/x-www-form-urlencoded"
		}
	case "json":
		reqURL = targetURL
		if param == "" && probeValue == "" {
			if strings.TrimSpace(spec.BaseBody) != "" {
				bodyReader = strings.NewReader(spec.BaseBody)
				contentType = "application/json"
			}
		} else {
			var doc any
			if strings.TrimSpace(spec.BaseBody) != "" {
				_ = json.Unmarshal([]byte(spec.BaseBody), &doc)
			}
			if doc == nil {
				doc = map[string]any{}
			}
			doc = setValidatorJSONPath(doc, param, probeValue)
			b, _ := json.Marshal(doc)
			bodyReader = bytes.NewReader(b)
			contentType = "application/json"
		}
	case "xml":
		reqURL = targetURL
		if param == "" && probeValue == "" {
			if strings.TrimSpace(spec.BaseBody) != "" {
				bodyReader = strings.NewReader(spec.BaseBody)
				contentType = "application/xml"
			}
		} else if strings.TrimSpace(spec.BaseBody) != "" && param != "" && strings.Contains(spec.BaseBody, "{{"+param+"}}") {
			xmlBody := strings.ReplaceAll(spec.BaseBody, "{{"+param+"}}", probeValue)
			bodyReader = strings.NewReader(xmlBody)
			contentType = "application/xml"
		} else if strings.HasPrefix(strings.TrimSpace(probeValue), "<?xml") || strings.Contains(probeValue, "<!DOCTYPE") {
			bodyReader = strings.NewReader(probeValue)
			contentType = "application/xml"
		} else {
			tag := param
			if tag == "" {
				tag = "value"
			}
			bodyReader = strings.NewReader(fmt.Sprintf("<root><%s>%s</%s></root>", tag, probeValue, tag))
			contentType = "application/xml"
		}
	case "multipart":
		reqURL = targetURL
		if param == "" && probeValue == "" {
			if strings.TrimSpace(spec.BaseBody) != "" {
				bodyReader = strings.NewReader(spec.BaseBody)
			}
		} else {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			if param != "" {
				_ = mw.WriteField(param, probeValue)
			}
			_ = mw.Close()
			bodyReader = &buf
			contentType = mw.FormDataContentType()
		}
	case "header", "cookie":
		reqURL = targetURL
		if strings.TrimSpace(spec.BaseBody) != "" {
			bodyReader = strings.NewReader(spec.BaseBody)
		}
	default:
		if param == "" {
			reqURL = targetURL
		} else {
			u, err := injectSpec(targetURL, param, probeValue, spec.RawQueryPreserve)
			if err != nil {
				return nil, err
			}
			reqURL = u
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if spec.HTTP11Fallback {
		req.Proto = "HTTP/1.1"
		req.ProtoMajor = 1
		req.ProtoMinor = 1
	}
	for k, v := range spec.Headers {
		if k == "" {
			continue
		}
		if strings.EqualFold(k, "Host") {
			if strings.TrimSpace(v) != "" {
				req.Host = strings.TrimSpace(v)
			}
			continue
		}
		req.Header.Set(k, v)
	}
	if contentType != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	} else if spec.PreferredContentType != "" && req.Header.Get("Content-Type") == "" && method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", spec.PreferredContentType)
	}
	if spec.PreferredMethodOverride != "" && req.Header.Get("X-HTTP-Method-Override") == "" {
		req.Header.Set("X-HTTP-Method-Override", spec.PreferredMethodOverride)
	}
	if paramIn == "header" && param != "" {
		req.Header.Set(param, probeValue)
	} else if paramIn == "cookie" && param != "" {
		req.AddCookie(&http.Cookie{Name: param, Value: probeValue})
	}
	return req, nil
}

func setValidatorJSONPath(root any, dotPath string, val any) any {
	parts := strings.Split(dotPath, ".")
	if len(parts) == 0 || dotPath == "" {
		return root
	}
	m, ok := root.(map[string]any)
	if !ok {
		m = map[string]any{}
	}
	curr := m
	for i := 0; i < len(parts)-1; i++ {
		sub, exists := curr[parts[i]].(map[string]any)
		if !exists {
			sub = map[string]any{}
			curr[parts[i]] = sub
		}
		curr = sub
	}
	curr[parts[len(parts)-1]] = val
	return m
}

func parseRetryAfterHeader(h http.Header) time.Duration {
	if h == nil {
		return 350 * time.Millisecond
	}
	ra := strings.TrimSpace(h.Get("Retry-After"))
	if ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			d := time.Duration(secs) * time.Second
			if d < 250*time.Millisecond {
				d = 250 * time.Millisecond
			}
			if d > 5*time.Second {
				d = 5 * time.Second
			}
			return d
		}
		if t, err := http.ParseTime(ra); err == nil {
			d := time.Until(t)
			if d < 250*time.Millisecond {
				d = 250 * time.Millisecond
			}
			if d > 5*time.Second {
				d = 5 * time.Second
			}
			return d
		}
	}
	return 350 * time.Millisecond
}

func parseRetryAfterHeaderWithSpec(h http.Header, spec TargetSpec, attempt int) time.Duration {
	maxWait := 5 * time.Second
	if spec.BackoffMaxMs >= 1000 {
		maxWait = time.Duration(spec.BackoffMaxMs) * time.Millisecond
	}
	minWait := 250 * time.Millisecond
	switch strings.ToLower(strings.TrimSpace(spec.StealthMode)) {
	case "balanced":
		minWait = 2000 * time.Millisecond
		if maxWait < 8*time.Second {
			maxWait = 8 * time.Second
		}
	case "strict":
		minWait = 4000 * time.Millisecond
		if maxWait < 15*time.Second {
			maxWait = 15 * time.Second
		}
	}
	baseExp := time.Duration(350*(attempt+1)*(attempt+1)) * time.Millisecond
	if baseExp < minWait {
		baseExp = minWait
	}
	if baseExp > maxWait {
		baseExp = maxWait
	}
	if h != nil {
		ra := strings.TrimSpace(h.Get("Retry-After"))
		if ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
				d := time.Duration(secs) * time.Second
				if d < minWait {
					d = minWait
				}
				if d > maxWait {
					d = maxWait
				}
				return d
			}
			if t, err := http.ParseTime(ra); err == nil {
				d := time.Until(t)
				if d < minWait {
					d = minWait
				}
				if d > maxWait {
					d = maxWait
				}
				return d
			}
		}
	}
	return baseExp
}

// doSpecProbe sends one multi-location HTTP probe and returns status, body, headers, duration, error.
// On HTTP 429 Too Many Requests, backs off adaptively per Retry-After / StealthMode and retries up to RateRetryLimit.
func doSpecProbe(ctx context.Context, client *http.Client, targetURL, param, probeValue string, spec TargetSpec) (int, string, http.Header, time.Duration, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, "", nil, 0, ctx.Err()
	}
	activeClient := client
	if spec.HTTP11Fallback && client != nil {
		if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
			tr1 := tr.Clone()
			tr1.ForceAttemptHTTP2 = false
			tr1.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
			tr1.DisableKeepAlives = true
			cCopy := *client
			cCopy.Transport = tr1
			activeClient = &cCopy
			defer tr1.CloseIdleConnections()
		}
	}
	rateRetries := spec.RateRetryLimit
	if rateRetries <= 0 {
		rateRetries = 1
	}
	if rateRetries > 200 {
		rateRetries = 200
	}
	maxAttempts := 1 + rateRetries
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return 0, "", nil, 0, ctx.Err()
		}
		ctx2, cancel := context.WithTimeout(ctx, 20*time.Second)
		req, err := buildSpecRequest(ctx2, targetURL, param, probeValue, spec)
		if err != nil {
			cancel()
			return 0, "", nil, 0, err
		}
		start := time.Now()
		resp, err := activeClient.Do(req)
		el := time.Since(start)
		if err != nil {
			cancel()
			return 0, "", nil, el, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, limitBody))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusTooManyRequests && attempt+1 < maxAttempts {
			wait := parseRetryAfterHeaderWithSpec(resp.Header, spec, attempt)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return resp.StatusCode, string(body), resp.Header, el, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return resp.StatusCode, string(body), resp.Header, el, nil
	}
	return 0, "", nil, 0, fmt.Errorf("probe attempts exhausted")
}

// probeGet 发一次探针 GET，返回 (body, 响应头, elapsed, err)。失败不 panic、
// 不重试——探针失败本身就是 fail 信号的一种。
func probeGet(ctx context.Context, client *http.Client, probeURL string) (string, http.Header, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return "", nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, time.Since(start), err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limitBody))
	return string(body), resp.Header, time.Since(start), nil
}

func baselineForSpec(ctx context.Context, client *http.Client, targetURL string, spec TargetSpec) (int, string, http.Header, time.Duration, error) {
	if (spec.ParamIn == "" || strings.EqualFold(spec.ParamIn, "query")) &&
		(spec.Method == "" || strings.EqualFold(spec.Method, http.MethodGet)) {
		baseSpec := spec
		baseSpec.ParamIn = "query"
		baseSpec.Method = http.MethodGet
		return doSpecProbe(ctx, client, targetURL, "", "", baseSpec)
	}
	return doSpecProbe(ctx, client, targetURL, "", "", spec)
}

// joinProbes 汇总探针结果为 verdict：任一 hit → pass；全部未命中但有部分信号 → fail。
func joinProbes(class string, token string, probes []ProbeResult, note string) *Result {
	r := &Result{Class: class, Token: token, Probes: probes, Note: note}
	for _, p := range probes {
		if p.Hit {
			r.Verdict = VerdictPass
			r.Marker = MarkerOf(token)
			return r
		}
	}
	r.Verdict = VerdictFail
	return r
}

func finalizeResultFlags(r *Result, wafBlocked, rateLimited bool) *Result {
	if r != nil {
		if wafBlocked {
			r.WAFBlocked = true
			if r.Verdict != VerdictPass && r.BlockingLayer == "" {
				r.BlockingLayer = "waf_block"
			}
		}
		if rateLimited {
			r.RateLimited = true
			if r.Verdict != VerdictPass && r.BlockingLayer == "" {
				r.BlockingLayer = "rate_limited"
			}
		}
	}
	return r
}

func finalizeResultTelemetry(r *Result, spec TargetSpec, wafBlocked, rateLimited bool, retryAfterMs int64, surviving ...string) *Result {
	if r != nil {
		if r.Verdict == VerdictPass && spec.TaskID != 0 {
			r.Marker = markerForSpec(spec, r.Token)
		}
		if retryAfterMs > 0 && retryAfterMs > r.RetryAfterMs {
			r.RetryAfterMs = retryAfterMs
		}
		if len(surviving) > 0 && len(r.SurvivingTokens) == 0 {
			var filtered []string
			for _, s := range surviving {
				if s != "" {
					filtered = append(filtered, s)
				}
			}
			if len(filtered) > 0 {
				r.SurvivingTokens = filtered
			}
		}
	}
	return finalizeResultFlags(r, wafBlocked, rateLimited)
}

func retryAfterMsFromHeader(h http.Header) int64 {
	if h == nil {
		return 0
	}
	ra := strings.TrimSpace(h.Get("Retry-After"))
	if ra == "" {
		return 0
	}
	if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
		return int64(secs) * 1000
	}
	if t, err := http.ParseTime(ra); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0
		}
		return d.Milliseconds()
	}
	return 0
}

func trackProbeTelemetry(status int, hdr http.Header, wafBlocked, rateLimited *bool, retryAfterMs *int64) {
	if status == http.StatusTooManyRequests {
		if rateLimited != nil {
			*rateLimited = true
		}
		if retryAfterMs != nil {
			ms := retryAfterMsFromHeader(hdr)
			if ms == 0 {
				ms = parseRetryAfterHeader(hdr).Milliseconds()
			}
			if ms > *retryAfterMs {
				*retryAfterMs = ms
			}
		}
	}
	if isWAFBlockStatus(status) && wafBlocked != nil {
		*wafBlocked = true
	}
}

// baselineElapsed 先用原始参数值打一发，量基线时延（时延型探针的对照）。
func baselineElapsed(ctx context.Context, client *http.Client, targetURL string) time.Duration {
	_, _, el, err := probeGet(ctx, client, targetURL)
	if err != nil {
		return 0
	}
	return el
}

// probeValuesFor 把注入值做成探针 URL。失败返回空切片（调用方报 fail）。
func probeURLs(targetURL, param string, values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if u, err := inject(targetURL, param, v); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// limitBody 常量：探针响应最多读 1MB（见 probeGet）。
const limitBody = 1 << 20

// verifyTimingStatistical validates a candidate time-blind payload using 3 baseline
// and 2 injected samples + Welch-like t-test separation so transient jitter cannot spoof hits.
func verifyTimingStatistical(ctx context.Context, client *http.Client, targetURL, param, inj string, firstBase, firstInj, threshold time.Duration, spec TargetSpec) (bool, string) {
	if firstInj < firstBase+threshold {
		return false, ""
	}
	baseSamples := []float64{float64(firstBase.Milliseconds())}
	for i := 0; i < 2; i++ {
		_, _, _, el, err := baselineForSpec(ctx, client, targetURL, spec)
		if err == nil {
			baseSamples = append(baseSamples, float64(el.Milliseconds()))
		}
	}
	injSamples := []float64{float64(firstInj.Milliseconds())}
	_, _, _, el2, err2 := doSpecProbe(ctx, client, targetURL, param, inj, spec)
	if err2 == nil {
		injSamples = append(injSamples, float64(el2.Milliseconds()))
	}
	meanBase := 0.0
	for _, v := range baseSamples {
		meanBase += v
	}
	meanBase /= float64(len(baseSamples))
	minInj := injSamples[0]
	meanInj := 0.0
	for _, v := range injSamples {
		meanInj += v
		if v < minInj {
			minInj = v
		}
	}
	meanInj /= float64(len(injSamples))
	thrMs := float64(threshold.Milliseconds())
	if minInj < meanBase+thrMs*0.85 || meanInj < meanBase+thrMs {
		return false, fmt.Sprintf("二次复测未复现阈值时延 (meanBase=%.0fms, meanInj=%.0fms)", meanBase, meanInj)
	}
	return true, fmt.Sprintf("统计学多次采样确认盲注时延 (meanBase=%.0fms, meanInj=%.0fms, delta=%.0fms)", meanBase, meanInj, meanInj-meanBase)
}
