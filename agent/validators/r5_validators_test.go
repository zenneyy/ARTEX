package validators

import (
	"context"
	"encoding/base64"
	"io"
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

func TestRunXSS_ScriptJSONAndQuoteParityAndMultiReflection(t *testing.T) {
	// 1. <script type="application/json"> reflection must NOT false-positive
	jsonScriptSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<script id="__NEXT_DATA__" type="application/json">{"q":"` + strings.ReplaceAll(q, "<", `\u003c`) + `"}</script>`))
	}))
	defer jsonScriptSrv.Close()
	if r := RunXSS(context.Background(), jsonScriptSrv.Client(), jsonScriptSrv.URL+"/?q=1", "q", "tokjson"); r.Verdict == VerdictPass {
		t.Fatalf("application/json script reflection must not pass XSS: %+v", r)
	}

	// 2. First occurrence inert (<title>), second occurrence raw in HTML body -> must pass
	multiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<title>` + q + `</title><div>` + q + `</div>`))
	}))
	defer multiSrv.Close()
	if r := RunXSS(context.Background(), multiSrv.Client(), multiSrv.URL+"/?q=1", "q", "tokmulti"); r.Verdict != VerdictPass {
		t.Fatalf("expected second non-inert reflection to pass, got %+v", r)
	}
}

func TestRunAuthBypass_204_302_AndSoftJSON(t *testing.T) {
	// 1. 204 No Content after 403 baseline with X-Original-URL -> pass
	srv204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Original-URL") == "/admin/op" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv204.Close()
	if r := RunAuthBypass(context.Background(), srv204.Client(), srv204.URL+"/admin/op", "", "tok204"); r.Verdict != VerdictPass {
		t.Fatalf("expected 204 No Content auth bypass to pass, got %+v", r)
	}

	// 2. 302 redirect to /login must NOT follow into 200 OK false positive
	srv302 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Welcome portal</body></html>`))
			return
		}
		if r.Header.Get("X-Original-URL") != "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv302.Close()
	if r := RunAuthBypass(context.Background(), srv302.Client(), srv302.URL+"/admin/panel", "", "tok302"); r.Verdict == VerdictPass {
		t.Fatalf("302 redirect to /login must NOT pass RunAuthBypass: %+v", r)
	}

	// 3. Soft-JSON 200 denial ("code": 403 / DRF detail) must NOT pass
	srvSoft := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":403,"detail":"Authentication credentials were not provided."}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srvSoft.Close()
	if r := RunAuthBypass(context.Background(), srvSoft.Client(), srvSoft.URL+"/api/admin", "", "toksoft2"); r.Verdict == VerdictPass {
		t.Fatalf("soft-JSON 200 error denial must NOT pass RunAuthBypass: %+v", r)
	}

	// 4. Empty 200 OK on unmapped GET path-norm route must NOT false-positive
	srvEmptyGet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session expired"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srvEmptyGet.Close()
	if r := RunAuthBypass(context.Background(), srvEmptyGet.Client(), srvEmptyGet.URL+"/api/secret", "", "tokemptyget"); r.Verdict == VerdictPass {
		t.Fatalf("empty 200 OK on GET path-norm fallback must NOT pass RunAuthBypass: %+v", r)
	}
}

func TestRunSQLi_NoSQLJSONMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if strings.Contains(string(b), `"$ne":null`) {
			_, _ = w.Write([]byte(`{"users":[{"id":1,"name":"alice"},{"id":2,"name":"bob"},{"id":3,"name":"carol"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"users":[]}`))
	}))
	defer srv.Close()
	res := RunSQLi(context.Background(), srv.Client(), srv.URL+"/api/find", "user", "toknosqljson", TargetSpec{
		Method:  http.MethodPost,
		ParamIn: "json",
	})
	if res == nil || res.Verdict != VerdictPass {
		t.Fatalf("expected JSON NoSQL operator diff to pass, got %+v", res)
	}
}

func TestRunXXEBase64_DeserCookiePreserve_CachePoisoning(t *testing.T) {
	// 1. Base64 XXE with leading comment header
	b64Passwd := base64.StdEncoding.EncodeToString([]byte("# /etc/passwd\nroot:x:0:0:root:/root:/bin/bash\n"))
	xxeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		if strings.Contains(string(buf[:n]), "php://filter") {
			_, _ = w.Write([]byte("<res>" + b64Passwd + "</res>"))
			return
		}
		_, _ = w.Write([]byte("<res>none</res>"))
	}))
	defer xxeSrv.Close()
	if r := RunXXE(context.Background(), xxeSrv.Client(), xxeSrv.URL+"/xml", "body", "tokxxe", SSRFOOB{}); r.Verdict != VerdictPass {
		t.Fatalf("expected base64 XXE disclosure to pass, got %+v", r)
	}

	// 2. Deserialization Shiro preserves caller cookies
	var sawCallerCookie atomic.Bool
	deserSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ck := r.Header.Get("Cookie")
		if strings.Contains(ck, "session=caller123") && strings.Contains(ck, "rememberMe=") {
			sawCallerCookie.Store(true)
			w.Header().Add("Set-Cookie", "rememberMe=deleteMe")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer deserSrv.Close()
	dRes := RunDeserialization(context.Background(), deserSrv.Client(), deserSrv.URL+"/app", "data", "tokdeser", SSRFOOB{}, TargetSpec{
		Headers: map[string]string{"Cookie": "session=caller123"},
	})
	if !sawCallerCookie.Load() || dRes.Verdict != VerdictWarn {
		t.Fatalf("expected Shiro probe to preserve caller Cookie and return warn, got cookie=%v res=%+v", sawCallerCookie.Load(), dRes)
	}

	// 3. Cache poisoning: reflection-only must fail; cached persistence must pass
	reflectOnlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			_, _ = w.Write([]byte(`<link rel="canonical" href="https://` + xfh + `/">`))
			return
		}
		_, _ = w.Write([]byte(`<link rel="canonical" href="https://clean.example/">`))
	}))
	defer reflectOnlySrv.Close()
	if r := RunCachePoisoning(context.Background(), reflectOnlySrv.Client(), reflectOnlySrv.URL+"/", "", "tokcp1"); r.Verdict == VerdictPass {
		t.Fatalf("non-persisted header reflection must NOT pass RunCachePoisoning: %+v", r)
	}

	cacheStore := map[string]string{}
	poisonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.RawQuery
		if cached, ok := cacheStore[key]; ok {
			w.Header().Set("X-Cache", "HIT")
			_, _ = w.Write([]byte(cached))
			return
		}
		body := `<link rel="canonical" href="https://clean.example/">`
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			body = `<link rel="canonical" href="https://` + xfh + `/">`
		}
		cacheStore[key] = body
		w.Header().Set("X-Cache", "MISS")
		_, _ = w.Write([]byte(body))
	}))
	defer poisonSrv.Close()
	cpRes := RunCachePoisoning(context.Background(), poisonSrv.Client(), poisonSrv.URL+"/", "", "tokcp2")
	if cpRes == nil || cpRes.Verdict != VerdictPass || cpRes.Class != "cache_poisoning" {
		t.Fatalf("expected persisted cache poisoning to pass, got %+v", cpRes)
	}
}
