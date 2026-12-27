package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAll18AgentsMaxDepthParity(t *testing.T) {
	ts := NewToolSet(nil, "")
	toMap := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, k := range list {
			m[k] = true
		}
		return m
	}

	// 1. BuiltinToolSeeds includes all 8 CRS specialists (including worker_chaining) and dynamic specialist schema.
	seedMap := map[string]map[string]bool{}
	for _, sd := range BuiltinToolSeeds() {
		seedMap[sd.Key] = toMap(sd.Agents)
	}
	for _, roleKey := range SpecialistAgentKeys() {
		if !seedMap["request_human_browser_clearance"][roleKey] {
			t.Errorf("expected request_human_browser_clearance seed to include %s", roleKey)
		}
	}
	for _, roleKey := range []string{"worker_bypass", "worker_payload_crafter", "worker_chaining"} {
		if !seedMap["bypass_probe_oracle"][roleKey] {
			t.Errorf("expected bypass_probe_oracle seed to include %s", roleKey)
		}
	}
	if !strings.Contains(FormatSpecialistSchemaDescription(), "chaining") {
		t.Errorf("expected FormatSpecialistSchemaDescription to advertise chaining dynamically")
	}
	if !strings.Contains(FormatSpecialistSchemaDescription(), "extension_auditor") {
		t.Errorf("expected FormatSpecialistSchemaDescription to advertise extension_auditor dynamically")
	}

	// 2. RoleExploitArchitect has zero duplicate tool registrations.
	archSeen := map[string]int{}
	for _, tool := range ts.SpecialistTools(RoleExploitArchitect) {
		archSeen[tool.Name()]++
		if archSeen[tool.Name()] > 1 {
			t.Errorf("duplicate tool %q in RoleExploitArchitect", tool.Name())
		}
	}

	// 3. Cross-domain tool parity on specialists.
	checkHasTools := func(name string, got map[string]bool, want ...string) {
		t.Helper()
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s missing expected deep tool %q", name, w)
			}
		}
	}
	specKeys := SpecialistToolKeys()
	checkHasTools("RoleStaticResearch", toMap(specKeys["worker_static_research"]), "bypass_probe_oracle", "api_recon_harvest_static", "post_exploit_handoff")
	checkHasTools("RoleFuzzer", toMap(specKeys["worker_fuzzer"]), "web_crawl_state_graph", "web_pivot_cloud_ssrf", "payment_security_audit", "smart_contract_audit", "miniapp_audit")
	checkHasTools("RoleDebuggerTriage", toMap(specKeys["worker_debugger_triage"]), "bypass_probe_oracle", "diff_responses", "mobile_frida_hook", "mobile_dynamic_crawl_and_fuzz", "post_exploit_handoff")
	checkHasTools("RoleBypassSpecialist", toMap(specKeys["worker_bypass"]), "job_start", "listener_start", "c2_payload", "sast_scan", "cpg_analyze_root_cause")
	checkHasTools("RolePayloadCrafter", toMap(specKeys["worker_payload_crafter"]), "forge_find_gadgets", "forge_concolic_solve_path", "forge_model_heap_layout", "forge_synthesize_pov", "cpg_scan_taint_paths", "job_start")
	checkHasTools("RoleExtensionAuditor", toMap(specKeys["worker_extension"]), "ext_browser_matrix", "ext_acquire_and_audit", "ext_dynamic_probe", "ext_craft_ipc_fuzz", "bypass_probe_oracle", "payload_craft_adaptive", "request_human_browser_clearance")

	// 4. Pentest, Retester, MainAgent, PlanReview interactive depth.
	namesOf := func(ts []string) map[string]bool { return toMap(ts) }
	_ = namesOf
	toolNames := func(list interface{ }) []string { return nil }
	_ = toolNames

	pentestMap := map[string]bool{}
	for _, tl := range ts.PentestTools() {
		pentestMap[tl.Name()] = true
	}
	checkHasTools("PentestTools", pentestMap, "blackboard_get_state", "resolve_exploit_chains", "fuzz_param", "web_test_auth_matrix", "web_test_race_condition", "web_crawl_state_graph", "js_audit", "mobile_frida_hook", "cpg_scan_taint_paths")

	retesterMap := map[string]bool{}
	for _, tl := range ts.RetesterTools() {
		retesterMap[tl.Name()] = true
	}
	checkHasTools("RetesterTools", retesterMap, "web_test_auth_matrix", "web_test_race_condition", "mobile_frida_hook", "cloud_audit_surface", "diff_responses", "audit_finding", "save_evidence")

	mainMap := map[string]bool{}
	for _, tl := range ts.MainAgentTools() {
		mainMap[tl.Name()] = true
	}
	checkHasTools("MainAgentTools", mainMap, "blackboard_get_state", "resolve_exploit_chains", "cloud_audit_surface", "mobile_device_manage", "job_start")

	prMap := map[string]bool{}
	for _, tl := range ts.PlanReviewTools() {
		prMap[tl.Name()] = true
	}
	checkHasTools("PlanReviewTools", prMap, "blackboard_get_state", "resolve_exploit_chains", "search_all_worker_traces", "list_companies", "lookup_platform_taxonomy")

	// 5. Glob & Grep & MultiEdit are restored to workers (defaultToolsExcept()).
	defTools := map[string]bool{}
	for _, tl := range defaultToolsExcept() {
		defTools[tl.Name()] = true
	}
	checkHasTools("Worker defaultToolsExcept()", defTools, "Glob", "Grep", "MultiEdit")

	// 6. Active offensive tools are protected in versatileExplorationTools.
	for _, tk := range []string{"bypass_probe_oracle", "fuzz_param", "web_rscan", "mobile_dynamic_crawl_and_fuzz", "api_fuzz_inject_seed", "cli_run_adapted"} {
		if !versatileExplorationTools[tk] {
			t.Errorf("expected %q in versatileExplorationTools", tk)
		}
	}

	// 7. Wrap-up turn defaults expanded for deep exploitation writeback.
	if WrapupTurnsDefault("worker") < 16 || WrapupTurnsDefault("pentest") < 16 || WrapupTurnsDefault("retester") < 12 {
		t.Errorf("unexpected low wrap-up turn defaults: worker=%d pentest=%d retester=%d",
			WrapupTurnsDefault("worker"), WrapupTurnsDefault("pentest"), WrapupTurnsDefault("retester"))
	}

	// 8. Host-scoped FailureIntelligence prioritizes the intent's target host.
	const taskID int64 = 99887766
	tb := GetTaskBlackboard(taskID)
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:      "other.example",
		WAFVendor: "akamai",
		Success:   true,
		Technique: "chunked_smuggle",
	})
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:      "api.target.example",
		WAFVendor: "cloudflare",
		Success:   true,
		Technique: "json_unicode",
		Encoding:  "unicode_escape",
	})
	rawPayload, _ := json.Marshal(map[string]any{"summary": "test sqli", "url": "https://api.target.example/v1/users"})
	intent := &db.Node{ID: 1, Payload: rawPayload}
	fi := renderIntentFailureIntel(taskID, nil, intent)
	if fi == "" {
		t.Fatal("expected non-empty host-scoped failure intelligence")
	}

	// 9. RoleChaining specialist routing vs Binary RoleExploitArchitect routing.
	specKeys["worker_chaining"] = toMapList(specKeys["worker_chaining"])
	checkHasTools("RoleChaining", toMap(specKeys["worker_chaining"]),
		"forge_verify_chain_pov", "resolve_exploit_chains", "web_test_auth_matrix", "web_pivot_cloud_ssrf", "request_human_browser_clearance")
	if got := ReadyChainSpecialist(ExploitChain{
		GoalPrimitive: Primitive{Class: ClassAuthBypass, Name: "CORS+IDOR ATO"},
	}); got != RoleChaining {
		t.Fatalf("expected Web/API chain to route to RoleChaining, got %s", got)
	}
	if got := ReadyChainSpecialist(ExploitChain{
		GoalPrimitive: Primitive{Class: ClassCodeExecution, Requires: []Requirement{{Type: "ARBITRARY_WRITE", Key: "SAVED_RIP"}}},
	}); got != RoleExploitArchitect {
		t.Fatalf("expected binary chain to route to RoleExploitArchitect, got %s", got)
	}

	// 10. buildPrimitiveFromFinding preserves HTTP method, endpoint, param & waf_bypass hints.
	prim := ts.buildPrimitiveFromFinding("xss", "Reflected Search", "GET https://app.example.com/search?q=1", "parameter=q waf_bypass=json_unicode", db.SeverityHigh, 0, 10, 20, nil)
	if prim.Context["method"] != "GET" || prim.Context["endpoint"] != "/search" || prim.Context["param"] != "q" || prim.Context["waf_bypass"] != "json_unicode" {
		t.Fatalf("unexpected primitive HTTP context hints: %+v", prim.Context)
	}

	// 11. FailHumanChallenge classifies Turnstile/CAPTCHA gates separately and triggers Computer Use hook cleanly.
	fc := ClassifyFailure(200, nil, `<html><div class="cf-turnstile">Verify you are human</div></html>`)
	if fc.Class != FailHumanChallenge {
		t.Fatalf("expected FailHumanChallenge, got %s", fc.Class)
	}
	var hookCalled bool
	var capturedURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") == "cf_clearance=ok" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("OK_CLEARED"))
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte("Please verify you are human (CAPTCHA required)"))
	}))
	defer srv.Close()

	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	SetHumanBrowserClearanceHook(func(_ context.Context, req HumanClearanceRequest) (HumanClearanceResult, error) {
		hookCalled = true
		capturedURL = req.URL
		GetTaskCRSRuntime(req.TaskID, nil).RecordAuthArtifact(CRSAuthArtifact{
			Kind: "cookie", Header: "Cookie", Value: "cf_clearance=ok", PrincipalTier: "user",
		})
		return HumanClearanceResult{ChallengeID: "c1", Opened: true, Resolved: true, URL: req.URL, WorkerRole: req.WorkerRole}, nil
	})
	defer SetHumanBrowserClearanceHook(nil)

	tsLive := NewToolSet(nil, "worker_bypass")
	tsLive.SetTaskID(887766)
	res, err := tsLive.httpRequest().Call(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/protected"}`), nil)
	if err != nil {
		t.Fatalf("http_request failed: %v", err)
	}
	if !hookCalled || !strings.Contains(capturedURL, "/protected") || !strings.Contains(res.Flatten(), "OK_CLEARED") {
		t.Fatalf("expected human clearance hook + cleared replay, hook=%v url=%q out=%s", hookCalled, capturedURL, res.Flatten())
	}

	// 12. bypass_probe_oracle custom_probes + payload_craft_adaptive custom_candidates work offline with zero PATT dependency.
	bpRes, bpErr := tsLive.bypassProbeOracle().Call(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/search","probe_mode":"atomic_profile","custom_probes":[{"id":"cp1","label":"custom_hpp","method":"GET","param_in":"hpp","payload":"axtest"}]}`), nil)
	if bpErr != nil || !strings.Contains(bpRes.Flatten(), "atomic") {
		t.Fatalf("atomic_profile bypass_probe_oracle failed: err=%v out=%s", bpErr, bpRes.Flatten())
	}
	pcRes, pcErr := tsLive.payloadCraftAdaptive().Call(context.Background(), json.RawMessage(`{"vuln_class":"custom_graphql","include_patt":false,"blocked_tokens":["__schema"],"custom_candidates":["{ __typename }","{ __schema { types { name } } }"]}`), nil)
	if pcErr != nil || !strings.Contains(pcRes.Flatten(), "__typename") {
		t.Fatalf("payload_craft_adaptive failed: err=%v out=%s", pcErr, pcRes.Flatten())
	}

	// 13. Browser extension CRS queue + breakthrough strategy + specialist routing.
	rtExt := GetTaskCRSRuntime(887767, nil)
	rtExt.QueueExtensionTarget(CRSExtensionTarget{
		Path:           "/tmp/demo.crx",
		Name:           "DemoExt",
		ManifestVer:    3,
		BrowserEngines: []string{"chromium", "firefox"},
		Source:         "unit_test",
	})
	if len(rtExt.PeekExtensionTargets()) == 0 {
		t.Fatal("expected queued extension target in CRSRuntime")
	}
	if summary := rtExt.ReconQueuesSummary(); summary["pending_extension_targets"] < 1 {
		t.Fatalf("expected pending_extension_targets >= 1, got %+v", summary)
	}
	foundExtBreakthrough := false
	for _, b := range BreakthroughStrategyCatalog() {
		if b.Key == "pivot_to_browser_extension_audit" && b.Specialist == string(RoleExtensionAuditor) {
			foundExtBreakthrough = true
			break
		}
	}
	if !foundExtBreakthrough {
		t.Fatal("expected pivot_to_browser_extension_audit in BreakthroughStrategyCatalog")
	}
}

func toMapList(in []string) []string { return in }
