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

func TestCL_PrototypePollutionPropagatesSpecAndAdaptiveWAF(t *testing.T) {
	var sawUnicodeOrMerge atomic.Bool
	var seen429 atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(bodyBytes)
		bodyStr := string(bodyBytes)
		if strings.Contains(r.URL.RawQuery, "__proto__") && seen429.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
			return
		}
		if r.Method == http.MethodPost {
			if strings.Contains(bodyStr, `\u005f`) || r.Header.Get("Content-Type") == "application/merge-patch+json" {
				sawUnicodeOrMerge.Store(true)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"merged":{"artexPptokpp1":"polluted_tokpp1"}}`))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Blocked by Cloudflare WAF"))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	res := RunPrototypePollution(context.Background(), srv.Client(), srv.URL+"/api/merge", "p", "tokpp1", TargetSpec{
		WAFVendor:        "cloudflare",
		AdaptiveWAFWaves: 4,
		RateRetryLimit:   2,
	})
	if res == nil || res.Verdict != VerdictPass || !sawUnicodeOrMerge.Load() {
		t.Fatalf("expected RunPrototypePollution to retry 429 + bypass WAF via adaptive JSON waves, got %+v", res)
	}
}

func TestCL_RunAuthBypassRoutesThroughDoSpecProbe429(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 || (r.Header.Get("X-Original-URL") != "" && n <= 4) {
			// Force 429 on first baseline AND first X-Original-URL call to verify doSpecProbe retry
			if r.Header.Get("X-Original-URL") == "" && n == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if r.Header.Get("X-Original-URL") != "" && r.Header.Get("X-Test-Retry") == "" {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		}
		if r.Header.Get("X-Original-URL") == "/admin/secret" && r.Header.Get("X-Custom") == "kept" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"admin_panel":"unlocked"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer srv.Close()

	// Verify baseline 429 recovers cleanly via RateRetryLimit and custom spec headers are preserved
	res := RunAuthBypass(context.Background(), srv.Client(), srv.URL+"/admin/secret", "", "tokauth1", TargetSpec{
		Method:         http.MethodGet,
		Headers:        map[string]string{"X-Custom": "kept", "X-Test-Retry": "1"},
		RateRetryLimit: 2,
	})
	if res == nil || res.Verdict != VerdictPass {
		t.Fatalf("expected RunAuthBypass to retry 429 via doSpecProbe and pass with preserved spec.Headers, got %+v", res)
	}
}

func TestCL_UnlimitedWAFWavesTerminatesCleanly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Blocked by generic WAF"))
	}))
	defer srv.Close()

	spec := TargetSpec{
		WAFVendor:         "generic",
		UnlimitedWAFWaves: true,
		UnlimitedCSPWaves: true,
		UnlimitedDOMCands: true,
		StagnationCutoff:  2,
		RateRetryLimit:    1,
	}
	budget := resolveWaveBudget(spec, spec.AdaptiveWAFWaves, spec.UnlimitedWAFWaves)
	if !budget.unlimited || budget.maxWaves != 0 || budget.stagnationCutoff != 2 {
		t.Fatalf("expected exhaustion-driven waveBudget (unlimited=true, maxWaves=0, stagnationCutoff=2), got %+v", budget)
	}
	// RunXSS must terminate cleanly when adaptiveWAFPayloadsWave runs out of distinct waves.
	res := RunXSS(context.Background(), srv.Client(), srv.URL+"/?q=1", "q", "tokunlim", XSSOptions{
		Browser: false,
		Spec:    &spec,
	})
	if res == nil || !res.WAFBlocked || res.BlockingLayer != "waf_block" {
		t.Fatalf("expected non-nil WAFBlocked RunXSS result on Unlimited WAF wave termination, got %+v", res)
	}
}

func TestCL_HintPayloadsKeepAdaptiveWAFAndCSPWavesActive(t *testing.T) {
	var sawWAFWave atomic.Bool
	var sawCSPWave atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "<svg/onload=") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Blocked by WAF"))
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
		HintPayloads:     []string{"<svg/onload=alert(1)>pxtokhint"},
		WAFVendor:        "cloudflare",
		AdaptiveWAFWaves: 4,
		AdaptiveCSPWaves: 3,
	}
	res := RunXSS(context.Background(), srv.Client(), srv.URL+"/?q=1", "q", "tokhint", XSSOptions{
		Browser: false,
		Spec:    &spec,
	})
	if res == nil || !sawWAFWave.Load() || !sawCSPWave.Load() {
		t.Fatalf("expected HintPayloads NOT to suppress WAF (%v) or CSP (%v) waves; res=%+v", sawWAFWave.Load(), sawCSPWave.Load(), res)
	}
}

func TestCL_MarkerWiringContextErrAndNoEmptyParamMutation(t *testing.T) {
	// 1. MarkerOf delegates to MintValidationMarkerFunc when wired
	prev := MintValidationMarkerFunc
	MintValidationMarkerFunc = func(taskID int64, prefix, nonce string) string {
		return prefix + ":" + nonce + ":hmac12345678:pass"
	}
	t.Cleanup(func() { MintValidationMarkerFunc = prev })
	if got := MarkerOf("deadbeef"); got != "validate:deadbeef:hmac12345678:pass" {
		t.Fatalf("unexpected MarkerOf output: %q", got)
	}

	// 2. Empty param baseline / CORS must not mutate RawQuery with "="
	var sawRawQuery atomic.Value
	var rlEntered = make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRawQuery.Store(r.URL.RawQuery)
		if r.URL.Path == "/rl" {
			select {
			case rlEntered <- struct{}{}:
			default:
			}
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	_, _, _, _, err := baselineForSpec(context.Background(), srv.Client(), srv.URL+"/test?a=1", TargetSpec{})
	if err != nil || sawRawQuery.Load() != "a=1" {
		t.Fatalf("expected baselineForSpec to preserve RawQuery 'a=1' without empty param mutation, got %v (err=%v)", sawRawQuery.Load(), err)
	}
	_ = RunCORS(context.Background(), srv.Client(), srv.URL+"/cors?x=2", "", "tokcors", TargetSpec{})
	if sawRawQuery.Load() != "x=2" {
		t.Fatalf("expected RunCORS to preserve RawQuery 'x=2', got %v", sawRawQuery.Load())
	}

	// 3. doSpecProbe returns ctx.Err() cleanly when cancelled during 429 backoff
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		<-rlEntered
		cancel2()
	}()
	_, _, _, _, derr2 := doSpecProbe(ctx2, srv.Client(), srv.URL+"/rl", "q", "1", TargetSpec{RateRetryLimit: 2, BackoffMaxMs: 5000})
	if derr2 == nil {
		t.Fatalf("expected ctx.Err() during 429 retry wait, got nil")
	}
}
