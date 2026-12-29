package intercept

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPhase2_DefaultEnabledTools_And_CustomWildcard(t *testing.T) {
	ic := &Interceptor{
		enabledTools: map[string]bool{},
	}
	for _, tool := range defaultEnabledTools {
		ic.enabledTools[tool] = true
	}

	expected := []string{
		"Bash", "Read", "WebFetch", "job_start",
		"poc_scaffold", "build_ingest_project", "build_compile_instrumented",
		"web_rscan", "web_crawl_spa", "custom_billing_probe", "custom_scan",
	}
	for _, name := range expected {
		if !ic.IsToolEnabled(name) {
			t.Fatalf("expected tool %q to be enabled in default intercept coverage", name)
		}
	}
	if ic.IsToolEnabled("unlisted_random_tool") {
		t.Fatalf("unexpected unlisted tool matched")
	}

	// Verify wildcard modes: mcp__*, all_mutating, *
	icMCP := New(nil)
	icMCP.SeedInMemoryForTest(nil, []string{"mcp__*", "all_mutating"})
	if !icMCP.IsToolEnabled("mcp__burp__scan") || !icMCP.IsToolEnabled("http_request") {
		t.Fatal("expected mcp__* and all_mutating to match")
	}
	if icMCP.IsToolEnabled("Read") {
		t.Fatal("all_mutating should not match pure local Read")
	}
	icAll := New(nil)
	icAll.SeedInMemoryForTest(nil, []string{"*"})
	if !icAll.IsToolEnabled("anything_at_all") {
		t.Fatal("expected '*' to match any non-empty tool name")
	}
}

func TestInterceptProfileTimeoutSplitAndRuleSorting(t *testing.T) {
	ic := New(nil)
	ic.SetRulesInMemory([]db.InterceptRule{
		{ID: 10, Name: "low", Enabled: true, Priority: 1, MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "allow"},
		{ID: 2, Name: "high", Enabled: true, Priority: 100, MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "deny"},
	})
	dec, hit := ic.Match("Bash", []byte(`{}`))
	if !hit || dec.Action != "deny" || dec.RuleName != "high" {
		t.Fatalf("expected highest priority rule first, got hit=%v dec=%+v", hit, dec)
	}

	// Autonomous profile allows in-scope target probe timeouts while keeping host_safety fail-closed.
	ctxAuto := WithInterceptProfile(context.Background(), InterceptProfileAutonomous)
	allowProbe, _, _ := ic.resolveAskTimeoutOutcome(ctxAuto, Decision{RuleName: "target-fuzz-ask", Message: "confirm payload probe"}, "http_request", nil)
	if !allowProbe {
		t.Fatal("expected autonomous profile to allow in-scope target_probe on timeout")
	}
	allowHost, _, _ := ic.resolveAskTimeoutOutcome(ctxAuto, Decision{RuleName: "[蜜罐反制] quarantine", Message: "untrusted exec"}, "Bash", nil)
	if allowHost {
		t.Fatal("expected host_safety/honeypot rule to remain fail-closed deny even in autonomous profile")
	}

	// Verify atomic JudgeConfig cache hit and Invalidate() reset.
	cfg := JudgeConfig{Enabled: true, TimeoutSeconds: 90, FailAction: "deny", AskTimeoutAction: "deny", AskDefaultTimeoutSeconds: 120}
	ic.judgeCfg.Store(&cfg)
	if got := ic.judgeCfg.Load(); got == nil || got.TimeoutSeconds != 90 {
		t.Fatal("expected cached JudgeConfig stored")
	}
	ic.Invalidate()
	if ic.judgeCfg.Load() != nil {
		t.Fatal("expected Invalidate() to clear cached JudgeConfig")
	}
}
