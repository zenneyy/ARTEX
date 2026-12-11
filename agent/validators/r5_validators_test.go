package validators

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunXSS_StrictCSPContinuesBypassProbes(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "script-src 'self' https://cdn.jsdelivr.net; object-src 'none'")
		_, _ = w.Write([]byte("<html><body>echo:" + q + "</body></html>"))
	}))
	defer srv.Close()

	res := RunXSS(context.Background(), srv.Client(), srv.URL+"/?q=1", "q", "tok123")
	if res == nil {
		t.Fatal("expected non-nil Result")
	}
	if res.Verdict != "warn" {
		t.Fatalf("strict CSP without browser execution should yield warn, got %q (%s)", res.Verdict, res.Note)
	}
	// Stage-1 context canary + initial payload + CSP bypass gadget candidates (>= 3 requests).
	if got := hits.Load(); got < 3 {
		t.Fatalf("expected RunXSS to continue probing CSP bypass candidates, got only %d requests", got)
	}
}

func TestStrictCSP_DirectiveOverrideAndNormalizedNoSQLDiff(t *testing.T) {
	if !strictCSP("default-src 'none'; script-src 'self' 'nonce-abc123'") {
		t.Fatal("expected script-src with nonce to be strict")
	}
	if strictCSP("default-src 'none'; script-src 'self' 'unsafe-inline'") {
		t.Fatal("expected script-src 'unsafe-inline' to override default-src 'none' and not be strict")
	}
	if !strictCSP("default-src 'none'; script-src 'strict-dynamic' 'unsafe-inline'") {
		t.Fatal("expected strict-dynamic to neutralize unsafe-inline")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		rawQ := r.URL.RawQuery
		if strings.Contains(rawQ, "%5B%24ne%5D") || strings.Contains(rawQ, "[$ne]") {
			_, _ = w.Write([]byte(`{"ts":"2026-12-11T10:00:00Z","rows":[{"user":"alice"},{"user":"bob"},{"user":"charlie"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"ts":"2026-12-11T10:00:01Z","rows":[]}`))
	}))
	defer srv.Close()

	res := RunSQLi(context.Background(), srv.Client(), srv.URL+"/?user=alice", "user", "toknosql")
	if res == nil || res.Verdict != VerdictPass {
		t.Fatalf("expected NoSQL operator diff to pass, got %+v", res)
	}
}

func TestRunHTTPDesyncCRLF_CleanServerDoesNotFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res := RunHTTPDesyncCRLF(context.Background(), srv.Client(), srv.URL+"/?v=1", "v", "tokcrlf")
	if res == nil {
		t.Fatal("expected non-nil Result")
	}
	if res.Verdict == "pass" {
		t.Fatalf("clean server should not trigger CRLF/desync pass: %+v", res)
	}
}
