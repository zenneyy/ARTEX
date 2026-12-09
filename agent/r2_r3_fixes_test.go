package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/payload"
)

func TestFailureMemorySanitizeCrossTaskDirective(t *testing.T) {
	raw := "Blocked at https://secret.example.com/admin/users?token=abc with Authorization: Bearer topsecret123"
	got := sanitizeCrossTaskDirective(raw)
	if strings.Contains(got, "https://secret.example.com") || strings.Contains(got, "topsecret123") {
		t.Fatalf("expected cross-task directive sanitized, got %q", got)
	}
	if !strings.Contains(got, "<target-url>") || !strings.Contains(got, "<redacted>") {
		t.Fatalf("expected placeholder sanitization markers, got %q", got)
	}
}

func TestValidatorsGenericWAFSQLiAnd429Flags(t *testing.T) {
	cands := payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
		VulnClass: "sqli",
		WAFVendor: "generic",
		Nonce:     "t99",
		BaseValue: "1",
	})
	foundWAF := false
	for _, c := range cands {
		if strings.Contains(c.Technique, "waf_bypass") {
			foundWAF = true
			break
		}
	}
	if !foundWAF {
		t.Fatalf("expected sqli generic WAF vendor to synthesize WAF bypass payloads, got %+v", cands)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "127.0.0.1") || r.Header.Get("Origin") != "" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("rate limited"))
	}))
	defer srv.Close()

	ctx := context.Background()
	rCORS := validators.RunCORS(ctx, srv.Client(), srv.URL, "q", "tok")
	if !rCORS.RateLimited || !rCORS.WAFBlocked {
		t.Fatalf("RunCORS 429 expected RateLimited=true WAFBlocked=true, got %+v", rCORS)
	}
	rCRLF := validators.RunHTTPDesyncCRLF(ctx, srv.Client(), srv.URL+"?q=1", "q", "tok")
	if !rCRLF.RateLimited || !rCRLF.WAFBlocked {
		t.Fatalf("RunHTTPDesyncCRLF 429 expected RateLimited=true WAFBlocked=true, got %+v", rCRLF)
	}
}
