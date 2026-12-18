package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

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
	if err := sandbox.ValidateExternalURL(ctx, req.LoginURL, false, true); err != nil {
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
	if ctx == nil {
		ctx = context.Background()
	}
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutMS+10000)*time.Millisecond)
	defer cancel()

	var env []string
	if pb := strings.TrimSpace(os.Getenv("PLAYWRIGHT_BROWSERS_PATH")); pb != "" {
		env = append(env, "PLAYWRIGHT_BROWSERS_PATH="+pb)
	}
	res, err := sandbox.ActiveRunner().Exec(execCtx, sandbox.ExecRequest{
		Program: "python3",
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
