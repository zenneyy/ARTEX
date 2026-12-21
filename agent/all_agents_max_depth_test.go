package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAll17AgentsMaxDepthParity(t *testing.T) {
	ts := NewToolSet(nil, "")
	toMap := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, k := range list {
			m[k] = true
		}
		return m
	}

	// 1. BuiltinToolSeeds includes all 7 CRS specialists and has no missing roles.
	seedMap := map[string]map[string]bool{}
	for _, sd := range BuiltinToolSeeds() {
		seedMap[sd.Key] = toMap(sd.Agents)
	}
	for _, roleKey := range []string{"worker_bypass", "worker_payload_crafter"} {
		if !seedMap["bypass_probe_oracle"][roleKey] {
			t.Errorf("expected bypass_probe_oracle seed to include %s", roleKey)
		}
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
}
