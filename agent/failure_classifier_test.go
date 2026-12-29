package agent

import (
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestClassifyFailureAndBlackboardDirectives(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		status     int
		headers    map[string]string
		body       string
		wantClass  FailureClass
		wantVendor string
	}{
		{
			name:       "cloudflare waf block",
			status:     403,
			headers:    map[string]string{"CF-Ray": "abc123"},
			body:       "Attention Required! | Cloudflare",
			wantClass:  FailWAFBlock,
			wantVendor: "cloudflare",
		},
		{
			name:      "rate limit with retry after",
			status:    429,
			headers:   map[string]string{"Retry-After": "7"},
			body:      "Too Many Requests",
			wantClass: FailRateLimited,
		},
		{
			name:      "auth stale",
			status:    401,
			body:      "JWT expired",
			wantClass: FailAuthStale,
		},
		{
			name:      "content type reject",
			status:    415,
			body:      "Unsupported Media Type",
			wantClass: FailContentTypeReject,
		},
		{
			name:      "schema reject",
			status:    422,
			body:      "validation error: missing required property email",
			wantClass: FailSchemaReject,
		},
		{
			name:      "scope violation never rotates",
			status:    403,
			body:      "Bounty RoE 拦截: private IP 127.0.0.1 disallowed by RoE policy",
			wantClass: FailScopeBlock,
		},
	}

	for _, tc := range cases {
		fc := ClassifyFailure(tc.status, tc.headers, tc.body)
		if fc.Class != tc.wantClass {
			t.Fatalf("%s: got class %q, want %q", tc.name, fc.Class, tc.wantClass)
		}
		if tc.wantVendor != "" && fc.WAFVendor != tc.wantVendor {
			t.Fatalf("%s: got vendor %q, want %q", tc.name, fc.WAFVendor, tc.wantVendor)
		}
		if tc.wantClass == FailScopeBlock && len(fc.Pivots) != 0 {
			t.Fatalf("%s: scope block must never emit evasion pivots", tc.name)
		}
	}

	tb := NewTaskBlackboard(99501)
	tb.RecordFailure(ClassifyFailure(403, map[string]string{"CF-Ray": "xyz"}, "Attention Required"))
	snap := tb.ComputeSnapshot(NewPrimitiveGraph())
	if len(snap.RecentFailures) != 1 || snap.RecentFailures[0].WAFVendor != "cloudflare" {
		t.Fatalf("expected RecentFailures captured on blackboard snapshot, got %+v", snap.RecentFailures)
	}
	if len(snap.AdaptationDirectives) == 0 {
		t.Fatal("expected non-empty AdaptationDirectives on blackboard snapshot")
	}

	// Verify structured Guard [BLOCK_META], new domain classes, and WinningBypass propagation
	guardScope := ClassifyFailure(0, nil, "【ARTEX 平台管控·非目标防御】原因：out of scope [BLOCK_META class=scope_or_roe_block recoverable=false]")
	if guardScope.Class != FailScopeBlock || len(guardScope.Pivots) != 0 {
		t.Fatalf("expected FailScopeBlock with zero pivots from Guard metadata, got %+v", guardScope)
	}
	guardTool := ClassifyFailure(0, nil, "【ARTEX 平台管控·非目标防御】原因：burp down [BLOCK_META class=burp_or_tool_unavailable recoverable=true]")
	if guardTool.Class != FailToolUnavailable || len(guardTool.Pivots) == 0 {
		t.Fatalf("expected FailToolUnavailable from recoverable Guard metadata, got %+v", guardTool)
	}
	if cls := ClassifyFailure(403, nil, "Checking your browser __cf_chl_managed").Class; cls != FailFingerprintBlock {
		t.Fatalf("expected FailFingerprintBlock, got %q", cls)
	}
	if cls := ClassifyFailure(0, nil, "BUILD_FAILURE: error: 'Size' undeclared").Class; cls != FailBuildError {
		t.Fatalf("expected FailBuildError, got %q", cls)
	}
	if cls := ClassifyFailure(0, nil, "SSL pinning detected in CertificatePinner").Class; cls != FailMobileHookBlocked {
		t.Fatalf("expected FailMobileHookBlocked, got %q", cls)
	}

	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            "api.example.com",
		WAFVendor:       "cloudflare",
		EndpointPattern: "/v1/orders",
		ToolName:        "http_request",
		Class:           FailWAFBlock,
		Success:         false,
		Technique:       "plain-json",
		Directive:       "rotate header/encoding",
	})
	tb.RecordBreakthrough("api.example.com", "cloudflare", "/v1/orders", "http_request", "unicode-hdr", "unicode_fullwidth", "application/merge-patch+json", "X-Original-URL: /v1/orders", "socks5://node2", "Chrome-131-macOS")
	sum := tb.QueryHostIntelligence("api.example.com", "/v1/orders")
	if len(sum.WinningBypasses) == 0 || sum.WinningBypasses[0].HeaderTrick != "X-Original-URL: /v1/orders" {
		t.Fatalf("expected WinningBypass stored and queryable, got %+v", sum)
	}
	if prompt := tb.RenderFailureIntelligencePrompt("api.example.com"); prompt == "" {
		t.Fatal("expected non-empty RenderFailureIntelligencePrompt")
	}
}

func TestClassifyFailure_StatusScopedRateLimitAndAuthErrors(t *testing.T) {
	t.Parallel()
	if got := ClassifyFailure(200, nil, "API rate limit exceeded in docs; invalid api key sample; unauthorized wording"); got.Class != FailNone {
		t.Fatalf("expected 200 OK text not to false-trip failure classifier, got %+v", got)
	}
	if got := ClassifyFailure(429, nil, "API rate limit exceeded"); got.Class != FailRateLimited {
		t.Fatalf("expected 429 rate limit to classify FailRateLimited, got %+v", got)
	}
	if got := ClassifyFailure(401, nil, "unauthorized session"); got.Class != FailAuthStale {
		t.Fatalf("expected 401 unauthorized to classify FailAuthStale, got %+v", got)
	}
	if got := ClassifyFailure(401, nil, "authentication_error: invalid api key"); got.Class != FailAuthStale {
		t.Fatalf("expected target 401 authentication_error without provider marker to classify FailAuthStale, got %+v", got)
	}
	if got := ClassifyFailure(401, nil, `{"type":"authentication_error","error":"invalid_api_key"}`); got.Class != FailProviderQuota {
		t.Fatalf("expected provider 401 invalid_api_key to classify FailProviderQuota, got %+v", got)
	}
}

func TestTargetGuard_Exemptions503AndConcurrentWait(t *testing.T) {
	tid := int64(987710)
	RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthBalanced)
	RegisterTaskProgramProfile(tid, &db.ProgramProfile{Platform: "custom", Handle: "tg", RPS: 25.0})
	defer func() {
		CleanupTaskTargetGuards(tid)
		RegisterTaskProgramProfile(tid, nil)
		RegisterTaskCapability(tid, 0, "")
	}()

	hostURL := "https://exempt-guard.example.com/login"
	// WAF 403, CSRF 403, and CAPTCHA human challenge must NOT trip IsHostAuthLocked
	if locked := RecordTargetGuardSignal(tid, hostURL, 403, FailWAFBlock, 0, "account locked waf block"); locked || IsHostAuthLocked(tid, hostURL) {
		t.Fatalf("WAF block 403 must not trigger auth lockout")
	}
	if locked := RecordTargetGuardSignal(tid, hostURL, 403, FailNone, 0, "missing csrf token"); locked || IsHostAuthLocked(tid, hostURL) {
		t.Fatalf("CSRF 403 must not trigger auth lockout")
	}
	if locked := RecordTargetGuardSignal(tid, hostURL, 403, FailHumanChallenge, 0, "verify captcha account locked"); locked || IsHostAuthLocked(tid, hostURL) {
		t.Fatalf("FailHumanChallenge must not trigger auth lockout")
	}
	if !IsHostHumanChallenged(tid, hostURL) {
		t.Fatalf("expected IsHostHumanChallenged=true after FailHumanChallenge")
	}

	// Plain 503 maintenance should not trip AIMD; Cloudflare/guard 503 should
	rpsHost := "https://rps-guard.example.com/api"
	RecordTargetGuardSignal(tid, rpsHost, 503, FailNone, 0, "service maintenance retry")
	st := guardStateFor(tid, rpsHost)
	st.mu.Lock()
	afterPlain503 := st.aimdRPS
	st.mu.Unlock()
	if afterPlain503 != 0 {
		t.Fatalf("plain 503 must not trip AIMD, got aimdRPS=%v", afterPlain503)
	}
	RecordTargetGuardSignal(tid, rpsHost, 503, FailNone, 0, "Checking your browser before accessing")
	st.mu.Lock()
	afterWAF503 := st.aimdRPS
	st.mu.Unlock()
	if afterWAF503 <= 0 {
		t.Fatalf("guard 503 must trip AIMD, got aimdRPS=%v", afterWAF503)
	}

	// AIMD recovery respects ProgramProfile.RPS > 12.0 when stealth is turned off with guard forced or high target RPS
	st.mu.Lock()
	st.aimdRPS = 20.0
	st.mu.Unlock()
	RegisterTaskCapability(tid, db.CapabilityLevelFiniteMax, db.StealthOff)
	RecordTargetGuardSuccess(tid, rpsHost)
	// Under StealthOff, GuardModeAuto keeps guard off; switch back to Balanced for active WaitTargetGuard race test
	RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthBalanced)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			WaitTargetGuard(t.Context(), tid, rpsHost)
		}()
	}
	wg.Wait()

	CleanupTaskTargetGuards(tid)
	prefix := "987710|"
	targetHostGuards.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && len(ks) >= len(prefix) && ks[:len(prefix)] == prefix {
			t.Fatalf("expected CleanupTaskTargetGuards to purge %s", ks)
		}
		return true
	})
}

func TestLoginBreaker_HalfOpenLeaseAndContextClassification(t *testing.T) {
	resetLoginBreakers()
	defer resetLoginBreakers()

	if got := classifyLoginOutcomeWithContext(403, nil, "Checking your browser __cf_chl_managed"); got != "neutral" {
		t.Fatalf("CF 403 outcome = %q, want neutral", got)
	}
	if got := classifyLoginOutcomeWithContext(403, nil, "invalid csrf token"); got != "neutral" {
		t.Fatalf("CSRF 403 outcome = %q, want neutral", got)
	}
	if got := classifyLoginOutcomeWithContext(401, nil, "bad password"); got != "failure" {
		t.Fatalf("401 outcome = %q, want failure", got)
	}

	now := time.Unix(1_700_000_000, 0)
	loginBreakerNow = func() time.Time { return now }
	defer func() { loginBreakerNow = time.Now }()

	key, hash := loginBreakerKey(7711, 1, 0, "alice", "secret")
	loginBreakerRecordFailure(key, hash, 401)
	loginBreakerRecordFailure(key, hash, 401)
	if locked, _ := loginBreakerCheck(key, hash); !locked {
		t.Fatalf("expected login breaker locked after 2 failures")
	}

	// Advance past lock TTL: first check gets single-flight half-open lease, concurrent second check is blocked
	now = now.Add(loginBreakerLockTTL + time.Second)
	if locked, _ := loginBreakerCheck(key, hash); locked {
		t.Fatalf("expected first half-open probe caller to pass")
	}
	if locked, msg := loginBreakerCheck(key, hash); !locked || msg == "" {
		t.Fatalf("expected concurrent second half-open caller to be blocked by lease, got locked=%v msg=%q", locked, msg)
	}

	CleanupTaskLoginBreakers(7711)
	if locked, _ := loginBreakerCheck(key, hash); locked {
		t.Fatalf("expected CleanupTaskLoginBreakers to clear task 7711 state")
	}
}
