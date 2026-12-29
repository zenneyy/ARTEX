package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestSessionLoginAndHTTPRequestShareNetscapeJar(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			_ = r.ParseForm()
			if r.FormValue("username") != "alice" || r.FormValue("password") != "s3cr3t" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("bad creds"))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "tok-xyz-123", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/profile":
			c, err := r.Cookie("sid")
			if err != nil || c.Value != "tok-xyz-123" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("unauthenticated"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":"alice"}`))
		}
	}))
	defer srv.Close()

	workRoot := t.TempDir()
	runDir := filepath.Join(workRoot, "tasks", "42", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CleanupTaskSessions(42) })

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(42)
	ts.SetRunDir(runDir)
	if _, err := SetTaskBountyPolicy(42, guard.BountyScopePolicy{
		ProgramName:     "session-jar-test",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", err)
	}
	t.Cleanup(func() { CleanupTaskBountyGovernor(42) })

	// Explicitly authorized private lab target must pass without skipping
	loginIn, _ := json.Marshal(map[string]any{
		"session":  "alice_sess",
		"url":      srv.URL + "/login",
		"username": "alice",
		"password": "s3cr3t",
	})
	res, err := ts.sessionLogin().Call(context.Background(), loginIn, nil)
	if err != nil {
		t.Fatalf("session_login error: %v", err)
	}
	if res.IsError {
		t.Fatalf("session_login failed unexpectedly: %s", res.Flatten())
	}

	jarPath := filepath.Join(workRoot, "tasks", "42", "shared", "sessions", "alice_sess.jar")
	rawJar, err := os.ReadFile(jarPath)
	if err != nil {
		t.Fatalf("expected Netscape jar at %s: %v", jarPath, err)
	}
	if !strings.Contains(string(rawJar), "sid\ttok-xyz-123") {
		t.Fatalf("Netscape jar missing sid cookie: %s", string(rawJar))
	}

	// Second ToolSet (different intent i2, same task 42) must automatically reuse the cookie via http_request.
	ts2 := NewToolSet(nil, "worker")
	ts2.SetTaskID(42)
	ts2.SetRunDir(filepath.Join(workRoot, "tasks", "42", "i2"))
	reqIn, _ := json.Marshal(map[string]any{
		"url":     srv.URL + "/profile",
		"session": "alice_sess",
	})
	res2, err := ts2.httpRequest().Call(context.Background(), reqIn, nil)
	if err != nil {
		t.Fatalf("http_request error: %v", err)
	}
	if res2.IsError {
		t.Fatalf("http_request error: %s", res2.Flatten())
	}
	var out2 struct {
		StatusCode int    `json:"status_code"`
		Body       string `json:"body"`
		SessionJar string `json:"session_jar"`
	}
	if err := json.Unmarshal([]byte(res2.Flatten()), &out2); err != nil {
		t.Fatalf("decode http_request output: %v (%s)", err, res2.Flatten())
	}
	if out2.StatusCode != http.StatusOK || !strings.Contains(out2.Body, `"user":"alice"`) || out2.SessionJar != jarPath {
		t.Fatalf("unexpected http_request output via shared jar: %+v", out2)
	}

	// Verify fresh jarStore instance can read Netscape cookies from disk.
	freshJar := newJarStore(jarPath)
	cookies := freshJar.Cookies(reqURL(t, srv.URL+"/profile"))
	if len(cookies) == 0 || cookies[0].Name != "sid" || cookies[0].Value != "tok-xyz-123" {
		t.Fatalf("fresh jarStore failed to reload cookie: %+v", cookies)
	}
}

func reqURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSessionLoginFormPreflightCookiesHiddenAndRedirect(t *testing.T) {
	var seenSecondarySubmit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodGet {
				http.SetCookie(w, &http.Cookie{Name: "pre_sid", Value: "init-cookie-1", Path: "/"})
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form id="loginForm" method="post" action="/login">
						<input type="hidden" name="csrf_state" value="state-xyz"/>
						<input type="text" name="auth_uid"/>
						<input type="password" name="auth_pwd"/>
						<button type="submit" name="Senden" value="Anmelden">Anmelden</button>
						<button type="submit" name="start_eid" value="eid">ID</button>
					</form></body></html>`))
				return
			}
			_ = r.ParseForm()
			if r.PostForm.Get("start_eid") != "" {
				seenSecondarySubmit = true
			}
			cPre, err := r.Cookie("pre_sid")
			if err != nil || cPre.Value != "init-cookie-1" ||
				r.PostForm.Get("csrf_state") != "state-xyz" ||
				r.PostForm.Get("Senden") != "Anmelden" ||
				r.PostForm.Get("auth_uid") != "alice" ||
				r.PostForm.Get("auth_pwd") != "goodpass" {
				w.Header().Set("X-Stdportal-Error", "AUTHENTICATION_REQUIRED")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<form id="loginForm"><input type="password" name="auth_pwd"/></form>`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "auth_sid", Value: "logged-in-999", Path: "/"})
			http.Redirect(w, r, "/dashboard", http.StatusFound)
		case "/dashboard":
			cAuth, err := r.Cookie("auth_sid")
			if err != nil || cAuth.Value != "logged-in-999" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("missing auth cookie"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Welcome Alice"))
		}
	}))
	defer srv.Close()

	workRoot := t.TempDir()
	runDir := filepath.Join(workRoot, "tasks", "43", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CleanupTaskSessions(43) })

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(43)
	ts.SetRunDir(runDir)
	if _, err := SetTaskBountyPolicy(43, guard.BountyScopePolicy{
		ProgramName:     "form-preflight-test",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	t.Cleanup(func() { CleanupTaskBountyGovernor(43) })

	// Valid credentials: GET preflight -> POST hidden+cookie -> 302 Set-Cookie -> /dashboard
	loginIn, _ := json.Marshal(map[string]any{
		"session":    "portal_sess",
		"url":        srv.URL + "/login",
		"user_field": "auth_uid",
		"pass_field": "auth_pwd",
		"username":   "alice",
		"password":   "goodpass",
	})
	res, err := ts.sessionLogin().Call(context.Background(), loginIn, nil)
	if err != nil || res.IsError {
		t.Fatalf("session_login valid portal failed: err=%v out=%s", err, res.Flatten())
	}
	var out struct {
		Status        int      `json:"status"`
		Authenticated bool     `json:"authenticated"`
		CookieNames   []string `json:"cookie_names"`
		Body          string   `json:"body"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if seenSecondarySubmit {
		t.Fatal("secondary submit button should not be submitted")
	}
	if !out.Authenticated || out.Status != http.StatusOK || !strings.Contains(out.Body, "Welcome Alice") {
		t.Fatalf("expected authenticated dashboard after 302 redirect, got: %+v", out)
	}
	hasAuthCookie := false
	for _, n := range out.CookieNames {
		if n == "auth_sid" {
			hasAuthCookie = true
		}
	}
	if !hasAuthCookie {
		t.Fatalf("expected auth_sid cookie captured across 302 redirect, got %+v", out.CookieNames)
	}

	// Bad credentials returning HTTP 200 login form + X-Stdportal-Error must report authenticated=false
	badIn, _ := json.Marshal(map[string]any{
		"session":    "portal_bad",
		"url":        srv.URL + "/login",
		"user_field": "auth_uid",
		"pass_field": "auth_pwd",
		"username":   "alice",
		"password":   "wrong",
	})
	resBad, err := ts.sessionLogin().Call(context.Background(), badIn, nil)
	if err != nil || resBad.IsError {
		t.Fatalf("session_login bad call error: %v %s", err, resBad.Flatten())
	}
	var badOut struct {
		Authenticated bool `json:"authenticated"`
		Rerendered    bool `json:"login_form_rerendered"`
	}
	if err := json.Unmarshal([]byte(resBad.Flatten()), &badOut); err != nil {
		t.Fatalf("decode bad output: %v", err)
	}
	if badOut.Authenticated || !badOut.Rerendered {
		t.Fatalf("expected failed form login to report authenticated=false & login_form_rerendered=true, got: %+v", badOut)
	}
}

func TestSessionLoginUTF8SafeSnippetAndDryRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("汉", 1500)))
	}))
	defer srv.Close()

	workRoot := t.TempDir()
	runDir := filepath.Join(workRoot, "tasks", "44", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { CleanupTaskSessions(44) })

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(44)
	ts.SetRunDir(runDir)
	if _, err := SetTaskBountyPolicy(44, guard.BountyScopePolicy{
		ProgramName:     "session-utf8-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	t.Cleanup(func() { CleanupTaskBountyGovernor(44) })

	prevCfg := RuntimeConfigSnapshot()
	SetRuntimeConfig(&RuntimeConfig{TruncateLimit: 100})
	defer SetRuntimeConfig(prevCfg)

	loginIn, _ := json.Marshal(map[string]any{
		"session":  "utf8_sess",
		"url":      srv.URL + "/login",
		"username": "alice",
		"password": "pw",
	})
	res, err := ts.sessionLogin().Call(context.Background(), loginIn, nil)
	if err != nil || res.IsError {
		t.Fatalf("session_login failed: err=%v out=%s", err, res.Flatten())
	}
	var out struct {
		Body string `json:"body"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !utf8.ValidString(out.Body) {
		t.Fatalf("session_login body snippet split UTF-8 rune: %q", out.Body)
	}

	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeDryRun})
	dryRes, err := ts.sessionLogin().Call(context.Background(), loginIn, nil)
	if err != nil {
		t.Fatalf("dryRun session_login err: %v", err)
	}
	if !dryRes.IsError || !strings.Contains(dryRes.Flatten(), "dry-run") {
		t.Fatalf("expected dry-run to block POST session_login, got: %s", dryRes.Flatten())
	}
}
