package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/mcphttp"
)

func TestPhase4_CORSAndSecurityHeaders(t *testing.T) {
	BuildVersion = "v1.0.0"
	defer func() { BuildVersion = "dev" }()

	t.Setenv("ARTEX_CORS_ORIGINS", "https://console.artex.internal")
	handler := securityHeaders(cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})))

	// Untrusted origin gets zero ACAO header (no wildcard *), plus strict CSP/XFO/nosniff;
	// X-Forwarded-Proto without ARTEX_TRUST_PROXY=1 must NOT emit HSTS.
	reqEvil := httptest.NewRequest("GET", "/api/stats", nil)
	reqEvil.Header.Set("Origin", "https://attacker.example")
	reqEvil.Header.Set("X-Forwarded-Proto", "https")
	wEvil := httptest.NewRecorder()
	handler.ServeHTTP(wEvil, reqEvil)
	if acao := wEvil.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("expected empty ACAO on untrusted origin, got %q", acao)
	}
	csp := wEvil.Header().Get("Content-Security-Policy")
	if wEvil.Header().Get("X-Frame-Options") != "DENY" ||
		wEvil.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing security headers: %+v", wEvil.Header())
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("API CSP must not allow script-src 'unsafe-inline': %q", csp)
	}
	if hsts := wEvil.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Fatalf("expected spoofed X-Forwarded-Proto without ARTEX_TRUST_PROXY=1 not to trigger HSTS, got %q", hsts)
	}

	// With ARTEX_TRUST_PROXY=1, trusted TLS termination emits HSTS
	oldHSTS := tlsHSTS.Load()
	tlsHSTS.Store(true)
	defer tlsHSTS.Store(oldHSTS)
	t.Setenv("ARTEX_TRUST_PROXY", "1")
	t.Setenv("ARTEX_TRUSTED_PROXY_CIDRS", "192.0.2.0/24")
	wTrusted := httptest.NewRecorder()
	handler.ServeHTTP(wTrusted, reqEvil)
	if !strings.Contains(wTrusted.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("expected HSTS header when ARTEX_TRUST_PROXY=1, got %+v", wTrusted.Header())
	}

	// Preflight from untrusted origin gets 403
	reqOpt := httptest.NewRequest("OPTIONS", "/api/stats", nil)
	reqOpt.Header.Set("Origin", "https://attacker.example")
	wOpt := httptest.NewRecorder()
	handler.ServeHTTP(wOpt, reqOpt)
	if wOpt.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted CORS preflight, got %d", wOpt.Code)
	}

	// Explicit allowlisted origin is echoed cleanly
	reqOK := httptest.NewRequest("GET", "/api/stats", nil)
	reqOK.Header.Set("Origin", "https://console.artex.internal")
	wOK := httptest.NewRecorder()
	handler.ServeHTTP(wOK, reqOK)
	if got := wOK.Header().Get("Access-Control-Allow-Origin"); got != "https://console.artex.internal" {
		t.Fatalf("expected explicit allowed origin, got %q", got)
	}
}

func TestPhase4_RateLimiter_Cookies_SSETicket_And_SecurityAudit(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{
		jwtKey:     key,
		m:          &Manager{dir: t.TempDir()},
		setupToken: "setup-secret-token-12345",
		sseTickets: map[string]time.Time{},
		listenAddr: "127.0.0.1:8787",
		tlsEnabled: true,
	}

	// 1. Sliding-window rate limiter triggers lockout after 5 failures
	lim := s.limiter()
	now := time.Now()
	for i := 0; i < 5; i++ {
		if ok, _ := lim.allow("203.0.113.10", now); !ok {
			t.Fatalf("unexpected lockout before 5th failure (i=%d)", i)
		}
		lim.recordFailure("203.0.113.10", now)
	}
	if ok, retry := lim.allow("203.0.113.10", now); ok || retry <= 0 {
		t.Fatalf("expected lockout after 5 failures, got ok=%v retry=%d", ok, retry)
	}

	// 2. authLogout clears HttpOnly session cookie
	wLogout := httptest.NewRecorder()
	s.authLogout(wLogout, httptest.NewRequest("POST", "/api/auth/logout", nil))
	if !strings.Contains(strings.Join(wLogout.Header().Values("Set-Cookie"), ";"), "artex_session=;") {
		t.Fatalf("expected artex_session cleared by authLogout, got %v", wLogout.Header().Values("Set-Cookie"))
	}

	// 3. SSE ticket issuance & single-use validation via requireAuth
	jwtTok, err := signTestJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	reqTicket := httptest.NewRequest("POST", "/api/auth/sse-ticket", nil)
	reqTicket.Header.Set("Authorization", "Bearer "+jwtTok)
	wTicket := httptest.NewRecorder()
	s.authSSETicket(wTicket, reqTicket)
	if wTicket.Code != 200 {
		t.Fatalf("authSSETicket code=%d body=%s", wTicket.Code, wTicket.Body.String())
	}
	var ticketResp struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal(wTicket.Body.Bytes(), &ticketResp)
	if ticketResp.Ticket == "" {
		t.Fatalf("empty SSE ticket")
	}

	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	}))

	// Single use on SSE GET succeeds first time
	reqSSE := httptest.NewRequest("GET", "/api/logs/stream?ticket="+ticketResp.Ticket, nil)
	wSSE := httptest.NewRecorder()
	protected.ServeHTTP(wSSE, reqSSE)
	if wSSE.Code != 200 {
		t.Fatalf("expected 200 on first SSE ticket use, got %d (%s)", wSSE.Code, wSSE.Body.String())
	}

	// Reusing a consumed SSE ticket must be rejected (strictly single-use).
	wReuse := httptest.NewRecorder()
	protected.ServeHTTP(wReuse, httptest.NewRequest("GET", "/api/logs/stream?ticket="+ticketResp.Ticket, nil))
	if wReuse.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on SSE ticket reuse, got %d", wReuse.Code)
	}

	// Expired ticket is rejected with 401.
	s.authMu.Lock()
	s.sseTickets[ticketResp.Ticket] = time.Now().Add(-time.Second)
	s.authMu.Unlock()
	wExpired := httptest.NewRecorder()
	protected.ServeHTTP(wExpired, httptest.NewRequest("GET", "/api/logs/stream?ticket="+ticketResp.Ticket, nil))
	if wExpired.Code != 401 {
		t.Fatalf("expected 401 on expired SSE ticket, got %d", wExpired.Code)
	}

	// Legacy raw ?token=<jwt> query string is rejected
	wLegacy := httptest.NewRecorder()
	protected.ServeHTTP(wLegacy, httptest.NewRequest("GET", "/api/logs/stream?token="+jwtTok, nil))
	if wLegacy.Code != 401 {
		t.Fatalf("expected 401 when raw JWT passed in query string, got %d", wLegacy.Code)
	}

	// 4. Security audit endpoint returns posture and redacted events
	guard.RecordSecurityEvent("auth", "warn", "test Bearer "+jwtTok+" secret")
	reqAudit := httptest.NewRequest("GET", "/api/security/audit", nil)
	reqAudit.Header.Set("Authorization", "Bearer "+jwtTok)
	wAudit := httptest.NewRecorder()
	s.securityAudit(wAudit, reqAudit)
	if wAudit.Code != 200 {
		t.Fatalf("securityAudit code=%d", wAudit.Code)
	}
	if strings.Contains(wAudit.Body.String(), jwtTok) {
		t.Fatalf("JWT leaked unredacted in /api/security/audit response")
	}
}

func TestPhase4_WorkspaceSymlinkEscapeBlocked(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	outsideSecret := filepath.Join(base, "jwt.key")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideSecret, []byte("top-secret-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(workDir, "leak.key")
	if err := os.Symlink(outsideSecret, symPath); err != nil {
		t.Skipf("symlinks unsupported on platform: %v", err)
	}

	s := &Server{m: &Manager{dir: workDir}}
	if abs, ok := s.wsResolve("leak.key"); ok {
		t.Fatalf("expected wsResolve to block symlink pointing outside workDir, got %q", abs)
	}
	if abs, ok := s.wsResolve("../../jwt.key"); ok {
		t.Fatalf("expected wsResolve to block lexical traversal, got %q", abs)
	}
	// Normal file inside workDir still resolves cleanly
	if _, ok := s.wsResolve("tasks/1/notes.txt"); !ok {
		t.Fatalf("expected normal workspace path allowed")
	}
}

func TestPhase4_SkillZipSymlinkRejected(t *testing.T) {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)

	hMD := &zip.FileHeader{Name: "my-skill/SKILL.md", Method: zip.Deflate}
	hMD.SetMode(0o644)
	wMD, _ := zw.CreateHeader(hMD)
	_, _ = wMD.Write([]byte("---\nname: my-skill\ndescription: test\n---\nhi\n"))

	hSym := &zip.FileHeader{Name: "my-skill/secret_link", Method: zip.Store}
	hSym.SetMode(os.ModeSymlink | 0o777)
	wSym, _ := zw.CreateHeader(hSym)
	_, _ = wSym.Write([]byte("/etc/passwd"))
	_ = zw.Close()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreateFormFile("file", "skill.zip")
	_, _ = part.Write(zipBuf.Bytes())
	_ = mw.Close()

	req := httptest.NewRequest("POST", "/api/skills/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rr := httptest.NewRecorder()

	(&Server{skillDir: t.TempDir()}).fsUploadSkill(rr, req)
	if rr.Code != 400 {
		t.Fatalf("expected 400 rejecting zip symlink, got %d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "符号链接") {
		t.Fatalf("expected symlink error message, got %s", rr.Body.String())
	}
}

func TestPhase4_PlaywrightAndMCPSSRFGuards(t *testing.T) {
	s := &Server{
		skillDir:     t.TempDir(),
		controlPorts: []int{8787, 5432},
	}

	// Playwright rejects dangerous schemes & metadata/control ports before launching Python
	for _, badURL := range []string{
		"file:///etc/passwd",
		"javascript:alert(1)",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8787/api/health",
	} {
		req := httptest.NewRequest("POST", "/api/playwright/sessions", strings.NewReader(`{"url":"`+badURL+`"}`))
		rr := httptest.NewRecorder()
		s.pwCreateSession(rr, req)
		if rr.Code != 400 {
			t.Fatalf("expected Playwright URL %q rejected with 400, got %d (%s)", badURL, rr.Code, rr.Body.String())
		}
	}

	// MCP validator rejects metadata HTTP/SSE URLs and arbitrary stdio shells, allows Burp loopback + npx
	ctx := context.Background()
	if err := validateMCPServerConfig(ctx, &db.MCPServer{Name: "bad1", Transport: "http", URL: "http://169.254.169.254/"}, s.skillDir, 8787, 5432); err == nil {
		t.Fatalf("expected MCP metadata URL rejected")
	}
	if err := validateMCPServerConfig(ctx, &db.MCPServer{Name: "bad2", Transport: "stdio", Command: "/bin/bash"}, s.skillDir, 8787, 5432); err == nil {
		t.Fatalf("expected arbitrary stdio /bin/bash MCP rejected")
	}
	if err := validateMCPServerConfig(ctx, &db.MCPServer{Name: "burp", Transport: "sse", URL: "http://127.0.0.1:9876/sse"}, s.skillDir, 8787, 5432); err != nil {
		t.Fatalf("expected Burp MCP loopback URL allowed, got %v", err)
	}
	if err := validateMCPServerConfig(ctx, &db.MCPServer{Name: "pw", Transport: "stdio", Command: "npx"}, s.skillDir, 8787, 5432); err != nil {
		t.Fatalf("expected npx MCP allowed, got %v", err)
	}
	if _, err := mcphttp.New(ctx, "ssrf", "http://169.254.169.254/latest/meta-data/", nil, false); err == nil {
		t.Fatalf("expected mcphttp.New to block metadata endpoint before dial")
	}
}

func TestPhase5_LogSecretRedaction(t *testing.T) {
	config.RegisterSecret("super-secret-runner-token-xyz")
	raw := "connecting postgres://artex:pgpass123@db:5432/artex via http://artex:proxypw99@127.0.0.1:8788 auth=Bearer eyJhbGciOiJIUzI1NiJ9.payload123456.sig123456 key=sk-ant-api03-abcdef1234567890 tok=super-secret-runner-token-xyz"
	redacted := config.RedactSecrets(raw)

	for _, leaked := range []string{"pgpass123", "proxypw99", "eyJhbGciOiJIUzI1NiJ9.payload123456.sig123456", "sk-ant-api03-abcdef1234567890", "super-secret-runner-token-xyz"} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("RedactSecrets leaked %q in %q", leaked, redacted)
		}
	}
	if !strings.Contains(redacted, "****") {
		t.Fatalf("expected redaction mask markers in %q", redacted)
	}
}
