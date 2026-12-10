package agent

import "testing"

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
