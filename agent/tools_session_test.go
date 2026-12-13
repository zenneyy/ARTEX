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
