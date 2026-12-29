package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

// PlaywrightFormLoginRequest holds inputs for universal headless-browser form authentication.
// Credentials are passed exclusively via stdin to the isolated runner, never in CLI arguments.
type PlaywrightFormLoginRequest struct {
	LoginURL        string `json:"login_url"`
	Username        string `json:"username"`
	Password        string `json:"password"`
	UsernameField   string `json:"username_field,omitempty"`
	PasswordField   string `json:"password_field,omitempty"`
	SuccessContains string `json:"success_contains,omitempty"`
	Proxy           string `json:"proxy,omitempty"`
	TimeoutMS       int    `json:"timeout_ms,omitempty"`
}

// PlaywrightFormLoginCookie mirrors Playwright's context.cookies() entry.
type PlaywrightFormLoginCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	HTTPOnly bool    `json:"httpOnly"`
	Secure   bool    `json:"secure"`
}

// PlaywrightFormLoginResult is the structured JSON outcome returned by playwright_form_login.py.
type PlaywrightFormLoginResult struct {
	OK          bool                        `json:"ok"`
	StatusCode  int                         `json:"status_code"`
	FinalURL    string                      `json:"final_url,omitempty"`
	Detail      string                      `json:"detail,omitempty"`
	ErrorHint   string                      `json:"error_hint,omitempty"`
	CookieCount int                         `json:"cookie_count,omitempty"`
	Cookies     []PlaywrightFormLoginCookie `json:"cookies,omitempty"`
}

// ToHTTPCookies converts Playwright cookies into standard net/http cookies for jar persistence.
func (r *PlaywrightFormLoginResult) ToHTTPCookies() []*http.Cookie {
	if r == nil || len(r.Cookies) == 0 {
		return nil
	}
	out := make([]*http.Cookie, 0, len(r.Cookies))
	for _, c := range r.Cookies {
		if strings.TrimSpace(c.Name) == "" {
			continue
		}
		hc := &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			HttpOnly: c.HTTPOnly,
			Secure:   c.Secure,
		}
		if c.Expires > 0 {
			hc.Expires = time.Unix(int64(c.Expires), 0)
		}
		out = append(out, hc)
	}
	return out
}

func resolvePlaywrightFormLoginScript() string {
	candidates := []string{}
	if sd := strings.TrimSpace(config.SkillDir()); sd != "" {
		candidates = append(candidates, filepath.Join(sd, "web-hunter", "scripts", "playwright_form_login.py"))
	}
	if sd := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); sd != "" {
		candidates = append(candidates, filepath.Join(sd, "web-hunter", "scripts", "playwright_form_login.py"))
	}
	candidates = append(candidates,
		filepath.Join("skills", "web-hunter", "scripts", "playwright_form_login.py"),
		filepath.Join("..", "skills", "web-hunter", "scripts", "playwright_form_login.py"),
		"/app/skills/web-hunter/scripts/playwright_form_login.py",
	)
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			if abs, aerr := filepath.Abs(p); aerr == nil {
				return abs
			}
			return p
		}
	}
	// In remote artex-runner deployments, /app/skills is mounted read-only inside the runner container.
	if sandbox.ActiveRunner().IsRemote() {
		return "/app/skills/web-hunter/scripts/playwright_form_login.py"
	}
	return ""
}

func validatePlaywrightProxyURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return "", fmt.Errorf("invalid proxy url: contains whitespace or control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("invalid proxy url %q", trimmed)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h", "socks4", "socks4a":
		return u.String(), nil
	default:
		return "", fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

func playwrightAllowsInternalTargets(ctx context.Context) bool {
	if config.AllowInternalTargets() ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1" {
		return true
	}
	if ctx != nil {
		if tid := RunInfoFrom(ctx).TaskID; tid > 0 {
			return TaskScopedBountyPolicy(tid).AllowPrivateLab
		}
	}
	return false
}

func buildPlaywrightFormLoginEnv(ctx context.Context, proxy string) []string {
	var env []string
	if pb := strings.TrimSpace(os.Getenv("PLAYWRIGHT_BROWSERS_PATH")); pb != "" {
		env = append(env, "PLAYWRIGHT_BROWSERS_PATH="+pb)
	}
	if sd := strings.TrimSpace(config.SkillDir()); sd != "" {
		env = append(env, "ARTEX_SKILL_DIR="+sd)
	} else if sd := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); sd != "" {
		env = append(env, "ARTEX_SKILL_DIR="+sd)
	}
	var tid int64
	if ctx != nil {
		tid = RunInfoFrom(ctx).TaskID
	}
	if tid > 0 {
		env = append(env, TaskScopedPythonEnv(tid)...)
		if prof := GetTaskProgramProfile(tid); prof != nil && !prof.IsZero() {
			if rawProf, err := json.Marshal(prof); err == nil {
				env = append(env, "ARTEX_PROGRAM_PROFILE_JSON="+string(rawProf))
			}
		}
	} else {
		if pj := strings.TrimSpace(os.Getenv("ARTEX_PROGRAM_PROFILE_JSON")); pj != "" {
			env = append(env, "ARTEX_PROGRAM_PROFILE_JSON="+pj)
		}
	}
	allowInternal := playwrightAllowsInternalTargets(ctx)
	if allowInternal {
		if !hasEnvKey(env, "ARTEX_ALLOW_INTERNAL_TARGETS") {
			env = append(env, "ARTEX_ALLOW_INTERNAL_TARGETS=1")
		}
		if !hasEnvKey(env, "ARTEX_PW_LOGIN_ALLOW_PRIVATE") {
			env = append(env, "ARTEX_PW_LOGIN_ALLOW_PRIVATE=1")
		}
	}
	if !allowInternal && !hasEnvKey(env, "ARTEX_STRICT_DNS") {
		if config.Snapshot().Config.Sandbox.FailClosedDNS || strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) == "1" {
			env = append(env, "ARTEX_STRICT_DNS=1")
		}
	}
	if proxy != "" {
		env = append(env, proxyEnv(proxy, "")...)
	}
	return env
}

// RunPlaywrightFormLogin executes universal headless Chromium form login through
// sandbox.ActiveRunner() so JS-rendered SPAs, dynamic hidden fields, WAF JS challenges,
// and 2-step login portals authenticate without per-site HTML hacks.
func RunPlaywrightFormLogin(ctx context.Context, req PlaywrightFormLoginRequest) (*PlaywrightFormLoginResult, error) {
	if strings.TrimSpace(req.LoginURL) == "" {
		return nil, fmt.Errorf("login_url is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	validProxy, err := validatePlaywrightProxyURL(req.Proxy)
	if err != nil {
		return nil, err
	}
	req.Proxy = validProxy
	blockPrivate := !playwrightAllowsInternalTargets(ctx)
	if err := sandbox.ValidateExternalURL(ctx, req.LoginURL, false, blockPrivate); err != nil {
		return nil, err
	}
	scriptPath := resolvePlaywrightFormLoginScript()
	if scriptPath == "" {
		return nil, fmt.Errorf("playwright_form_login.py not found")
	}
	if req.TimeoutMS <= 0 {
		req.TimeoutMS = 22000
	}
	stdinBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS+10000)*time.Millisecond)
	defer cancel()

	env := buildPlaywrightFormLoginEnv(ctx, req.Proxy)
	res, err := sandbox.ActiveRunner().Exec(execCtx, sandbox.ExecRequest{
		Program: resolvePythonBin(),
		Args:    []string{"-B", scriptPath},
		Stdin:   stdinBytes,
		Env:     env,
		Timeout: time.Duration(req.TimeoutMS+8000) * time.Millisecond,
	})
	if err != nil {
		return nil, fmt.Errorf("playwright login runner error: %w", err)
	}
	if res == nil {
		return nil, fmt.Errorf("playwright login returned empty result")
	}
	if res.TimedOut {
		return nil, fmt.Errorf("playwright login timed out")
	}
	out := strings.TrimSpace(res.Output)
	// Extract the last JSON object line in case Chromium/Playwright emitted warnings before stdout JSON.
	if idx := strings.LastIndex(out, "\n{"); idx >= 0 {
		out = strings.TrimSpace(out[idx+1:])
	}
	var parsed PlaywrightFormLoginResult
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		if res.Error != "" {
			return nil, fmt.Errorf("playwright login failed: %s", res.Error)
		}
		return nil, fmt.Errorf("playwright login unparseable output: %w", err)
	}
	return &parsed, nil
}
