package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// totpCode 按 RFC 6238 生成当前时间窗的 6 位动态码（HMAC-SHA1，30s）。
// 只需支持标准登录场景：Base32 密钥（忽略空格与大小写）。
func totpCode(secret string, at time.Time) (string, error) {
	normalized := strings.TrimRight(strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", "")), "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return "", fmt.Errorf("TOTP 密钥不是合法的 Base32：%w", err)
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// authCheckResult 是登录自检的结果（不回显任何凭据）。
type authCheckResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Matched    bool   `json:"matched"` // 命中成功判定条件
	Detail     string `json:"detail"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	UsedTOTP   bool   `json:"used_totp,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// runAuthCheck 用任务配置的登录凭据发一次真实登录请求并判定是否成功。
// 判定规则与 worker prompt 里给的一致：SuccessStatus（0=不校验）与
// SuccessContains 都满足才算成功；都没配时以 2xx/3xx 作为成功。
// 返回详情时不带密码/TOTP/响应正文（只给状态码与命中说明）。
// proxyAddr / caCert 是平台出口（记录代理 / 代理池 / 全局代理）；空串=直连（测试）。
func runAuthCheck(cfg *db.TaskAuthConfig, proxyAddr, caCert string) authCheckResult {
	return runAuthCheckContext(context.Background(), cfg, proxyAddr, caCert)
}

func runAuthCheckContext(ctx context.Context, cfg *db.TaskAuthConfig, proxyAddr, caCert string) authCheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	res := authCheckResult{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	start := time.Now()
	if cfg == nil || !cfg.Enabled {
		res.Detail = "未配置登录凭据"
		return res
	}
	if err := sandbox.ValidateExternalURL(ctx, cfg.LoginURL, false, false); err != nil {
		res.Detail = "登录 URL 未通过安全校验：" + err.Error()
		return res
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.AuthMode))
	if mode == "" {
		mode = "form"
	}
	fields := map[string]string{}
	if mode == "form" || mode == "json" {
		fields[cfg.UsernameField] = cfg.Username
		fields[cfg.PasswordField] = cfg.Password
	}
	for k, v := range cfg.ExtraFields {
		fields[k] = v
	}
	if cfg.HasTOTP && (mode == "form" || mode == "json") {
		code, err := totpCode(cfg.TOTPSecret, time.Now())
		if err != nil {
			res.Detail = err.Error()
			return res
		}
		res.UsedTOTP = true
		// 动态码字段名未单独配置时按常见命名填 totp/code/otp。
		names := []string{"totp", "otp", "code"}
		for _, n := range names {
			if _, exists := fields[n]; !exists {
				fields[n] = code
				break
			}
		}
	}

	tr, ephemeralTr := proxyTransportWithFlag(proxyAddr, caCert)
	if ephemeralTr {
		defer tr.CloseIdleConnections()
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if err := sandbox.ValidateExternalURL(req.Context(), req.URL.String(), false, false); err != nil {
				return err
			}
			if len(via) > 0 {
				prev := via[len(via)-1]
				if !strings.EqualFold(req.URL.Host, prev.URL.Host) ||
					(strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https")) {
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
				}
			}
			return nil
		},
	}

	targetURL := cfg.LoginURL
	if mode == "form" && !strings.EqualFold(strings.TrimSpace(cfg.ContentType), "json") && !strings.EqualFold(cfg.Method, "GET") {
		var autoFields map[string]string
		targetURL, autoFields = agent.PrepareFormLoginContext(ctx, client, cfg.LoginURL, cfg.UsernameField, cfg.PasswordField, fields, cfg.Headers)
		for k, v := range autoFields {
			if _, exists := fields[k]; !exists {
				fields[k] = v
			}
		}
	}

	var req *http.Request
	var err error
	switch mode {
	case "basic":
		req, err = http.NewRequestWithContext(ctx, cfg.Method, targetURL, nil)
		if err == nil {
			if cfg.Token != "" && cfg.Username == "" {
				req.Header.Set("Authorization", "Basic "+cfg.Token)
			} else {
				req.SetBasicAuth(cfg.Username, cfg.Password)
			}
		}
	case "bearer":
		req, err = http.NewRequestWithContext(ctx, cfg.Method, targetURL, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
	case "cookie":
		req, err = http.NewRequestWithContext(ctx, cfg.Method, targetURL, nil)
		if err == nil {
			tok := cfg.Token
			if !strings.Contains(tok, "=") {
				tok = "session=" + tok
			}
			req.Header.Set("Cookie", tok)
		}
	default:
		if cfg.Method == "GET" {
			q := url.Values{}
			for k, v := range fields {
				q.Set(k, v)
			}
			u := targetURL
			if strings.Contains(u, "?") {
				u += "&" + q.Encode()
			} else {
				u += "?" + q.Encode()
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		} else if cfg.ContentType == "form" {
			form := url.Values{}
			for k, v := range fields {
				form.Set(k, v)
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(form.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			body, _ := json.Marshal(fields)
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
			}
		}
	}
	if err != nil {
		res.Detail = "构造登录请求失败：" + err.Error()
		return res
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", agent.DefaultTargetUserAgent)
	}
	if mode == "form" && strings.EqualFold(cfg.Method, http.MethodPost) {
		agent.ApplyFormBrowserHeaders(req, cfg.LoginURL)
	}
	resp, err := client.Do(req)
	res.ElapsedMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Detail = "登录请求失败：" + err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))

	formRejected := (mode == "form") && agent.LoginResponseRejected(resp.StatusCode, resp.Header, body, cfg.PasswordField)
	statusOK := cfg.SuccessStatus == 0 || resp.StatusCode == cfg.SuccessStatus
	if cfg.SuccessStatus == 0 {
		statusOK = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	containsOK := cfg.SuccessContains == "" || strings.Contains(string(body), cfg.SuccessContains)
	if formRejected && cfg.SuccessContains == "" && cfg.SuccessStatus == 0 {
		statusOK = false
	}
	res.Matched = statusOK && containsOK
	res.OK = res.Matched

	// Universal headless-browser fallback: when static HTTP form POST is rejected by
	// JS-populated fields, SPAs, WAF JS cookies, or 2-step SSO portals, retry once in
	// real headless Chromium via artex-runner without needing per-site HTML hacks.
	if mode == "form" && !res.OK && (formRejected || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		if pwRes, pwErr := agent.RunPlaywrightFormLogin(ctx, agent.PlaywrightFormLoginRequest{
			LoginURL:        cfg.LoginURL,
			Username:        cfg.Username,
			Password:        cfg.Password,
			UsernameField:   cfg.UsernameField,
			PasswordField:   cfg.PasswordField,
			SuccessContains: cfg.SuccessContains,
			Proxy:           proxyAddr,
			TimeoutMS:       22000,
		}); pwErr == nil && pwRes != nil {
			res.ElapsedMS = time.Since(start).Milliseconds()
			if pwRes.StatusCode > 0 {
				res.StatusCode = pwRes.StatusCode
			}
			if pwRes.OK {
				res.OK = true
				res.Matched = true
				res.Detail = pwRes.Detail
				return res
			}
			if pwRes.Detail != "" {
				res.Detail = pwRes.Detail
				return res
			}
		}
	}

	switch {
	case formRejected && !res.OK:
		hint := agent.ExtractLoginErrorHint(resp.Header, body)
		if hint != "" {
			res.Detail = fmt.Sprintf("登录未通过：HTTP %d 响应仍返回登录表单或鉴权错误（%s）", resp.StatusCode, hint)
		} else {
			res.Detail = fmt.Sprintf("登录未通过：HTTP %d 响应仍返回登录表单或鉴权错误（未完成认证）", resp.StatusCode)
		}
	case res.OK && cfg.SuccessStatus > 0:
		res.Detail = fmt.Sprintf("登录成功（HTTP %d，命中成功状态码）", resp.StatusCode)
	case res.OK && cfg.SuccessContains != "":
		res.Detail = fmt.Sprintf("登录成功（HTTP %d，响应包含判定串）", resp.StatusCode)
	case res.OK:
		res.Detail = fmt.Sprintf("登录成功（HTTP %d）", resp.StatusCode)
	default:
		parts := []string{fmt.Sprintf("HTTP %d", resp.StatusCode)}
		if cfg.SuccessStatus > 0 && resp.StatusCode != cfg.SuccessStatus {
			parts = append(parts, fmt.Sprintf("与期望状态码 %d 不符", cfg.SuccessStatus))
		}
		if cfg.SuccessContains != "" && !containsOK {
			parts = append(parts, "响应未包含判定串 "+strconv.Quote(cfg.SuccessContains))
		}
		res.Detail = "登录未通过：" + strings.Join(parts, "，")
	}
	return res
}

// taskAuthCheck 对任务配置的登录凭据做一次真实登录自检。
// POST /api/tasks/{id}/auth-check
func (s *Server) taskAuthCheck(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || s.m.PG() == nil {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, err := s.m.PG().GetTask(id)
	if err != nil || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if t.AuthConfig == nil || !t.AuthConfig.Enabled {
		writeErr(w, 400, "该任务未配置登录凭据")
		return
	}
	writeJSON(w, 200, runAuthCheckContext(r.Context(), t.AuthConfig, s.m.AuthenticatedProxyAddrForTask(id), s.m.ProxyCACert()))
}

var (
	sharedDirectProxyTransportOnce sync.Once
	sharedDirectProxyTransport     *http.Transport
)

func getSharedDirectProxyTransport() *http.Transport {
	sharedDirectProxyTransportOnce.Do(func() {
		sharedDirectProxyTransport = &http.Transport{
			DialContext:     sandbox.SSRFProtectedDialContext(false),
			MaxIdleConns:    32,
			IdleConnTimeout: 60 * time.Second,
		}
	})
	return sharedDirectProxyTransport
}

func proxyTransport(addr, caFile string) *http.Transport {
	tr, _ := proxyTransportWithFlag(addr, caFile)
	return tr
}

func proxyTransportWithFlag(addr, caFile string) (*http.Transport, bool) {
	addr = strings.TrimSpace(addr)
	caFile = strings.TrimSpace(caFile)
	if addr == "" && caFile == "" {
		return getSharedDirectProxyTransport(), false
	}
	tr := &http.Transport{
		DialContext:     sandbox.SSRFProtectedDialContext(false),
		MaxIdleConns:    8,
		IdleConnTimeout: 30 * time.Second,
	}
	if addr != "" {
		if !strings.Contains(addr, "://") {
			addr = "http://" + addr
		}
		if pu, err := url.Parse(addr); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	return tr, true
}
