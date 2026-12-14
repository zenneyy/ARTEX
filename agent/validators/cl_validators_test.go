package validators

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCL_RunXSSWarmPayloadsDoNotSuppressMidLoopWAFAndCSPSynthesis(t *testing.T) {
	var sawWAFWave atomic.Bool
	var sawCSPWave atomic.Bool
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		q := r.URL.Query().Get("q")
		// Rate limit the very first baseline probe once to prove baselineForSpec 429 retry works cleanly.
		if n == 1 && q == "pxtok123q\"'<>" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
			return
		}
		if strings.Contains(q, "<svg/onload=") {
			// Simulate WAF blocking standard payload, triggering mid-loop adaptive WAF wave
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Blocked by Cloudflare WAF"))
			return
		}
		if strings.Contains(strings.ToLower(q), "onerror=") || strings.Contains(strings.ToLower(q), "ontoggle=") {
			sawWAFWave.Store(true)
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<div>" + q + "</div>"))
			return
		}
		if strings.Contains(strings.ToLower(q), "iframe") || strings.Contains(strings.ToLower(q), "srcdoc") {
			sawCSPWave.Store(true)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<div>safe</div>"))
	}))
	defer srv.Close()

	spec := TargetSpec{
		WarmPayloads:     []string{"<svg/onload=alert(1)>pxtok123"},
		WAFVendor:        "cloudflare",
		AdaptiveWAFWaves: 4,
		AdaptiveCSPWaves: 3,
		RateRetryLimit:   2,
	}
	res := RunXSS(context.Background(), srv.Client(), srv.URL+"/?q=1", "q", "tok123", XSSOptions{
		Browser: false,
		Spec:    &spec,
	})
	if res == nil {
		t.Fatal("expected non-nil RunXSS result")
	}
	if !sawWAFWave.Load() || !sawCSPWave.Load() {
		t.Fatalf("expected WarmPayloads NOT to suppress WAF (%v) or CSP (%v) waves; probes=%+v",
			sawWAFWave.Load(), sawCSPWave.Load(), res.Probes)
	}
}

func TestCL_BaselineForSpecRetries429(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
			return
		}
		_, _ = w.Write([]byte("ok baseline"))
	}))
	defer srv.Close()

	st, body, _, _, err := baselineForSpec(context.Background(), srv.Client(), srv.URL+"/?q=1", TargetSpec{
		RateRetryLimit: 3,
	})
	if err != nil || st != http.StatusOK || body != "ok baseline" {
		t.Fatalf("expected baselineForSpec to retry 429 and succeed, got st=%d body=%q err=%v (calls=%d)", st, body, err, calls.Load())
	}
}
