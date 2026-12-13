package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestF1_HexStrikeBridgeRouteBlocksTraversalAndEncoding(t *testing.T) {
	blocked := []string{
		"/api/tools/../command",
		"/api/tools/../files/read",
		"/api/tools/../python/exec",
		"/api/tools/%2e%2e/command",
		"/api/tools/%252e%252e/command",
		"/api/tools/katana?next=/api/command",
		"/api/tools/katana#frag",
		`/api/tools/..\command`,
	}
	for _, ep := range blocked {
		if _, err := validateHexStrikeBridgeRoute(ep); err == nil {
			t.Fatalf("expected traversal/smuggling route %q to be blocked", ep)
		}
	}
	if got, err := validateHexStrikeBridgeRoute("/api/tools/katana"); err != nil || got != "/api/tools/katana" {
		t.Fatalf("expected clean /api/tools/katana to pass, got %q err=%v", got, err)
	}
}

func TestF1_ResolveConfinedHexStrikePathWithPathPolicyBlocksRootPaths(t *testing.T) {
	tmp := t.TempDir()
	ctx := guard.WithPathPolicy(context.Background(), guard.DefaultTaskPathPolicy(tmp, tmp, "", "", ""))
	for _, bad := range []string{"/etc/passwd", `\Windows\System32\drivers\etc\hosts`, "../outside.bin"} {
		if got, err := resolveConfinedHexStrikePath(ctx, tmp, bad); err == nil {
			t.Fatalf("expected %q to be blocked with PathPolicy active, got %q", bad, got)
		}
	}
	okFile := filepath.Join(tmp, "sample.bin")
	if err := os.WriteFile(okFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveConfinedHexStrikePath(ctx, tmp, "sample.bin"); err != nil {
		t.Fatalf("expected in-dir relative path to pass: %v", err)
	}
}

func TestF1_TasklessDialerEnforcesScopeAndBaselineURLPreflight(t *testing.T) {
	// Ensure taskID == 0 enforces CheckIPScope when AllowPrivateLab is false.
	prevPol, _ := GetTaskBountySnapshot(0)
	t.Cleanup(func() { _, _ = SetTaskBountyPolicy(0, prevPol) })

	if _, err := SetTaskBountyPolicy(0, guard.BountyScopePolicy{
		ProgramName:        "StrictSolo",
		InScopeDomains:     []string{"example.com"},
		DisallowPrivateIPs: true,
		AllowPrivateLab:    false,
	}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret_internal"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "pentest")
	client, err := ts.buildHTTPClient(nil, true, true, 5e9)
	if err != nil {
		t.Fatalf("buildHTTPClient failed: %v", err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatalf("expected taskID == 0 client to block loopback dial when AllowPrivateLab=false")
	}

	// Validate baseline_url preflight rejection on validate_finding
	valTool := ts.validateFinding()
	rawIn, _ := json.Marshal(map[string]any{
		"vulnclass":       "oauth_logic_race",
		"url":             "https://example.com/api/me",
		"baseline_url":    srv.URL,
		"expect_contains": "secret_internal",
	})
	res, err := valTool.Call(context.Background(), rawIn, nil)
	if err != nil {
		t.Fatalf("unexpected execute err: %v", err)
	}
	if !res.IsError && !strings.Contains(res.Flatten(), "rejected") {
		t.Fatalf("expected baseline_url to be rejected by scope/SSRF guard, got: %s", res.Flatten())
	}
}

func TestF2_BlackboardChainsOpenWorldGoalClasses(t *testing.T) {
	tb := NewTaskBlackboard(999501)
	pg := NewPrimitiveGraph()
	pg.Register(Primitive{
		ID:         "p-web3-1",
		Class:      ClassWeb3DeFi,
		Name:       "Flashloan Price Oracle Manipulation",
		Confidence: "verified",
	})
	pg.Register(Primitive{
		ID:         "p-custom-1",
		Class:      PrimitiveClass("GRAPHQL_BATCH_BYPASS"),
		Name:       "Unthrottled MFA Batch Bypass",
		Confidence: "confirmed",
	})
	snap := tb.ComputeSnapshot(pg)
	foundWeb3, foundCustom := false, false
	for _, ch := range snap.ReadyChains {
		if ch.GoalPrimitive.ID == "p-web3-1" {
			foundWeb3 = true
		}
		if ch.GoalPrimitive.ID == "p-custom-1" {
			foundCustom = true
		}
	}
	if !foundWeb3 || !foundCustom {
		t.Fatalf("expected open-world goal classes in ReadyChains (web3=%v custom=%v), got %d chains", foundWeb3, foundCustom, len(snap.ReadyChains))
	}

	// Verify Pass-2 compositional chaining INTO custom open-world classes (INFO_LEAK -> CUSTOM_ZERO_DAY_PARSER)
	pg2 := NewPrimitiveGraph()
	pg2.Register(Primitive{
		ID:         "p-leak-2",
		Class:      ClassInfoLeak,
		AssetID:    101,
		Name:       "Internal Pointer & Config Leak",
		Confidence: "verified",
		Context:    map[string]any{"host": "api.example.com"},
		Yields:     []Capability{{Type: "memory_leak", Key: "heap_base"}},
	})
	pg2.Register(Primitive{
		ID:         "p-open-goal-2",
		Class:      PrimitiveClass("CUSTOM_ZERO_DAY_PARSER"),
		AssetID:    101,
		Name:       "Zero-Day Parser State Confusion",
		Confidence: "verified",
		Context:    map[string]any{"host": "api.example.com"},
		Requires:   []Requirement{{Type: "memory_leak", Key: "heap_base"}},
	})
	snap2 := NewTaskBlackboard(999509).ComputeSnapshot(pg2)
	chainedToCustom := false
	for _, ch := range snap2.ReadyChains {
		if ch.GoalPrimitive.ID == "p-open-goal-2" && len(ch.Steps) >= 2 && ch.Steps[0].ID == "p-leak-2" {
			chainedToCustom = true
			break
		}
	}
	if !chainedToCustom {
		t.Fatalf("expected Pass-2 compositional chain INFO_LEAK -> CUSTOM_ZERO_DAY_PARSER, got: %+v", snap2.ReadyChains)
	}
}

func TestF3_PlannerRendersCRSBreakthroughTrigger(t *testing.T) {
	txt := renderTriggers(&db.ExplorationStore{}, []TriggerEvent{{
		Kind:   "crs_breakthrough",
		Detail: "host=api.example.com bypassed cloudflare via double_url_encode",
	}})
	if !strings.Contains(txt, "闭环突破广播") || !strings.Contains(txt, "double_url_encode") {
		t.Fatalf("expected crs_breakthrough trigger to render detail cleanly, got: %s", txt)
	}

	// Verify TaskBlackboard tracks ConsecutiveBlocks before RecordBreakthrough and isolates WinningBypass per endpoint.
	tbFail := NewTaskBlackboard(999510)
	if sum0 := tbFail.QueryHostIntelligence("api.example.com", "/login"); sum0.ConsecutiveBlocks != 0 {
		t.Fatalf("expected 0 consecutive blocks initially, got %d", sum0.ConsecutiveBlocks)
	}
	tbFail.RecordAttemptOutcome(AttemptOutcome{
		Host:            "api.example.com",
		WAFVendor:       "cloudflare",
		EndpointPattern: "/login",
		ToolName:        "http_request",
		Class:           FailWAFBlock,
		Success:         false,
	})
	if sumBlk := tbFail.QueryHostIntelligence("api.example.com", "/login"); sumBlk.ConsecutiveBlocks == 0 {
		t.Fatal("expected ConsecutiveBlocks > 0 after WAF block outcome")
	}
	tbFail.RecordBreakthrough("api.example.com", "cloudflare", "/login", "http_request", "double_url_encode", "double_url_encode", "application/json", "X-Original-URL", "", "")
	if pol := tbFail.ActiveBypassPolicyForEndpoint("api.example.com", "/login"); pol == nil || pol.ContentType != "application/json" {
		t.Fatalf("expected active bypass policy recorded for /login, got %+v", pol)
	}
	if other := tbFail.ActiveBypassPolicyForEndpoint("api.example.com", "/unrelated"); other != nil {
		t.Fatalf("bypass policy must NOT bleed to unrelated endpoint on same host, got %+v", other)
	}
}

func TestF4_BurpCheckpointPersistsPollerStateAndWebSocketToolMounted(t *testing.T) {
	tmp := t.TempDir()
	rt := NewCRSRuntime(999502, nil)
	rt.SetWorkRoot(tmp)
	rt.TrackBurpScan("scan-abc")
	rt.TrackBurpCollaborator("collab-xyz")
	rt.burpMu.Lock()
	rt.burpHistoryOffset = 120
	if rt.burpSeenIssues == nil {
		rt.burpSeenIssues = map[string]bool{}
	}
	rt.burpSeenIssues["issue:https://example.com/a|SQLi"] = true
	rt.burpMu.Unlock()
	if err := rt.writeCheckpointLockedSafe(); err != nil {
		t.Fatalf("writeCheckpointLockedSafe: %v", err)
	}

	rt2 := NewCRSRuntime(999502, nil)
	rt2.SetWorkRoot(tmp)
	rt2.RestoreFromCheckpoint(nil, nil)
	rt2.burpMu.Lock()
	defer rt2.burpMu.Unlock()
	if rt2.burpHistoryOffset != 120 || len(rt2.burpScanIDs) != 1 || len(rt2.burpCollabIDs) != 1 || !rt2.burpSeenIssues["issue:https://example.com/a|SQLi"] {
		t.Fatalf("expected Burp poller state restored from checkpoint, got offset=%d scans=%v collabs=%v seen=%v",
			rt2.burpHistoryOffset, rt2.burpScanIDs, rt2.burpCollabIDs, rt2.burpSeenIssues)
	}

	ts := NewToolSet(nil, "pentest")
	foundWS := false
	for _, tl := range ts.PentestTools() {
		if tl.Name() == "web_burp_send_websocket" {
			foundWS = true
			break
		}
	}
	if !foundWS {
		t.Fatalf("expected web_burp_send_websocket mounted in PentestTools()")
	}
	// Negative control: CRLF header injection must be rejected cleanly by web_burp_send_websocket
	wsTool := ts.webBurpSendWebSocket()
	crlfIn, _ := json.Marshal(map[string]any{
		"url":     "ws://127.0.0.1:9999/ws",
		"message": "hi",
		"headers": map[string]string{"X-Test": "ok\r\nX-Injected: evil"},
	})
	crlfRes, crlfErr := wsTool.Call(context.Background(), crlfIn, nil)
	if crlfErr == nil && !crlfRes.IsError && !strings.Contains(strings.ToLower(crlfRes.Flatten()), "crlf") && !strings.Contains(strings.ToLower(crlfRes.Flatten()), "invalid") {
		t.Fatalf("expected CRLF WS header to be rejected, got: %s", crlfRes.Flatten())
	}
}

func TestF5_SoloFindingsPersistAcrossTurnsAndHostfixPromptRenders(t *testing.T) {
	tmp := t.TempDir()
	ts1 := NewToolSet(nil, "pentest")
	ts1.SetRunDir(tmp)
	rep1 := ts1.addFinding()
	in1, _ := json.Marshal(map[string]any{
		"vulnclass": "SSRF",
		"name":      "Metadata Exposure",
		"severity":  "high",
		"summary":   "Confirmed SSRF to metadata endpoint",
		"evidence": "Request:\nGET http://target.example.com/fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\nHost: target.example.com\n\nResponse:\nHTTP/1.1 200 OK\nContent-Type: text/plain\nami-id: ami-0123456789abcdef\nsha256: abcdef1234567890abcdef1234567890",
	})
	if res, err := rep1.Call(context.Background(), in1, nil); err != nil || res.IsError {
		t.Fatalf("turn 1 report_finding failed: err=%v res=%+v", err, res)
	}

	// Simulate fresh ChatAgent turn with new ToolSet pointing to same sessionWorkDir
	ts2 := NewToolSet(nil, "pentest")
	ts2.SetRunDir(tmp)
	listRes, err := ts2.listFindings().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || listRes.IsError {
		t.Fatalf("turn 2 list_findings failed: err=%v res=%+v", err, listRes)
	}
	if !strings.Contains(listRes.Flatten(), "solo-1") || !strings.Contains(listRes.Flatten(), "Metadata Exposure") {
		t.Fatalf("expected turn 2 list_findings to reload solo_findings.jsonl, got: %s", listRes.Flatten())
	}
	if res2, err := ts2.addFinding().Call(context.Background(), in1, nil); err != nil || res2.IsError || !strings.Contains(res2.Flatten(), "solo-2") {
		t.Fatalf("expected monotonic solo-2 ID on turn 2, got err=%v res=%s", err, res2.Flatten())
	}

	// Verify hostfix and planreview system prompts render cleanly without raw placeholders
	rendered := chatSystem("hostfix", tmp, filepath.Join(tmp, "sessions", "s1"))
	if strings.Contains(rendered, "{{.WorkDir}}") || !strings.Contains(rendered, "hostfix") {
		t.Fatalf("expected hostfix prompt to render cleanly without literal {{.WorkDir}}, got: %s", rendered[:min(len(rendered), 300)])
	}
	planRendered := planReviewSystem("planreview", "Verify GoalPlaceholder Substitution", tmp, tmp)
	if strings.Contains(planRendered, "{{.Goal}}") || !strings.Contains(planRendered, "Verify GoalPlaceholder Substitution") {
		t.Fatalf("expected planReviewSystem to substitute {{.Goal}}, got: %s", planRendered[:min(len(planRendered), 300)])
	}
}
