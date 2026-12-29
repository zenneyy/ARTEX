package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestResolveSpecialist_Explicit(t *testing.T) {
	cases := []struct {
		specialist string
		expected   SpecialistRole
	}{
		{"fuzzer", RoleFuzzer},
		{"static_research", RoleStaticResearch},
		{"debugger_triage", RoleDebuggerTriage},
		{"exploit_architect", RoleExploitArchitect},
		{"recon", RoleRecon},
		{"chaining", RoleChaining},
		{"extension_auditor", RoleExtensionAuditor},
		{"general", RoleGeneral},
		{"FUZZER", RoleFuzzer},
		{" ReCon ", RoleRecon},
	}

	for _, tc := range cases {
		payload, _ := json.Marshal(map[string]any{
			"summary":    "arbitrary task description",
			"specialist": tc.specialist,
		})
		node := &db.Node{
			ID:      101,
			Payload: payload,
		}

		got := ResolveSpecialist(node)
		if got != tc.expected {
			t.Errorf("For specialist=%q, expected role=%s, got=%s", tc.specialist, tc.expected, got)
		}
	}
}

func TestResolveSpecialist_Heuristics(t *testing.T) {
	cases := []struct {
		summary  string
		expected SpecialistRole
	}{
		{"Fuzz target binary with libfuzzer and AddressSanitizer harness", RoleFuzzer},
		{"Generate initial corpus and tokens dictionary to break plateau", RoleFuzzer},
		{"Perform CPG taint analysis tracking source to sink in parser.c", RoleStaticResearch},
		{"Review AST for unsafe dataflow and missing bounds check", RoleStaticResearch},
		{"Attach headless gdb to examine crash core dump and check if rip is controlled", RoleDebuggerTriage},
		{"Triage SEGV signal and inspect register state under lldb", RoleDebuggerTriage},
		{"Find ROP gadgets and solve Z3 SMT constraints for PoV script", RoleExploitArchitect},
		{"Synthesize weaponized proof-of-vulnerability payload avoiding bad chars", RoleExploitArchitect},
		{"Run subdomain brute force and port scan on target perimeter", RoleRecon},
		{"Crawl and spider web application to discover API endpoints", RoleRecon},
		{"Run web_rscan harmless canary probe for XSS and DOM-XSS via wayback snapshots", RoleRecon},
		{"Pivot cloud metadata SSRF against IMDS endpoint", RoleRecon},
		{"Extract Tree-Sitter semantic slice for interprocedural hypothesis and stage VFS patch", RoleStaticResearch},
		{"Compile MSan and UBSan sanitizer matrix for Jazzer JVM target with sancov bitmap", RoleFuzzer},
		{"Run backward slice on ASan crash stack with normalize_trace", RoleDebuggerTriage},
		{"Run angr concolic path solve and deterministic_pov verification with confirm xss", RoleExploitArchitect},
		{"Audit Chrome MV3 browser extension crx manifest content script and chrome.runtime.onMessageExternal IPC", RoleExtensionAuditor},
		{"Generic exploratory penetration testing round", RoleGeneral},
	}

	for _, tc := range cases {
		payload, _ := json.Marshal(map[string]any{
			"summary": tc.summary,
		})
		node := &db.Node{
			ID:      201,
			Payload: payload,
		}

		got := ResolveSpecialist(node)
		if got != tc.expected {
			t.Errorf("For summary=%q, expected role=%s, got=%s", tc.summary, tc.expected, got)
		}
	}
}

func TestResolveSpecialist_NilAndEmpty(t *testing.T) {
	if got := ResolveSpecialist(nil); got != RoleGeneral {
		t.Errorf("Expected RoleGeneral for nil node, got %s", got)
	}

	emptyNode := &db.Node{ID: 1, Payload: []byte{}}
	if got := ResolveSpecialist(emptyNode); got != RoleGeneral {
		t.Errorf("Expected RoleGeneral for empty payload, got %s", got)
	}

	invalidNode := &db.Node{ID: 1, Payload: []byte("{not-valid-json")}
	if got := ResolveSpecialist(invalidNode); got != RoleGeneral {
		t.Errorf("Expected RoleGeneral for invalid json, got %s", got)
	}
}

func TestSpecialistTools_Filtering(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")

	toolNames := func(tools []any) map[string]bool {
		m := make(map[string]bool)
		for _, toolObj := range tools {
			if tool, ok := toolObj.(interface{ Name() string }); ok {
				m[tool.Name()] = true
			}
		}
		return m
	}

	// 1. RoleFuzzer
	fuzzerTools := ts.SpecialistTools(RoleFuzzer)
	var fuzzerAny []any
	for _, t := range fuzzerTools {
		fuzzerAny = append(fuzzerAny, t)
	}
	fMap := toolNames(fuzzerAny)
	if !fMap["fuzz_start_daemon"] || !fMap["fuzz_generate_harness"] || !fMap["fuzz_inject_seed"] {
		t.Errorf("RoleFuzzer missing critical fuzzing tools: %+v", fMap)
	}
	if fMap["forge_find_gadgets"] || fMap["cpg_scan_taint_paths"] {
		t.Errorf("RoleFuzzer has tools outside its domain: %+v", fMap)
	}

	// 2. RoleExploitArchitect
	exploitTools := ts.SpecialistTools(RoleExploitArchitect)
	var exploitAny []any
	for _, t := range exploitTools {
		exploitAny = append(exploitAny, t)
	}
	eMap := toolNames(exploitAny)
	if !eMap["forge_find_gadgets"] || !eMap["forge_solve_constraints"] || !eMap["forge_synthesize_pov"] || !eMap["cpg_scan_taint_paths"] {
		t.Errorf("RoleExploitArchitect missing expected tools: %+v", eMap)
	}
	if eMap["fuzz_start_daemon"] {
		t.Errorf("RoleExploitArchitect has tools outside its domain: %+v", eMap)
	}

	// 3. RoleStaticResearch
	staticTools := ts.SpecialistTools(RoleStaticResearch)
	var staticAny []any
	for _, t := range staticTools {
		staticAny = append(staticAny, t)
	}
	sMap := toolNames(staticAny)
	if !sMap["cpg_scan_taint_paths"] {
		t.Errorf("RoleStaticResearch missing cpg_scan_taint_paths: %+v", sMap)
	}
	if sMap["fuzz_start_daemon"] || sMap["forge_find_gadgets"] {
		t.Errorf("RoleStaticResearch has tools outside its domain: %+v", sMap)
	}

	// 4. RoleDebuggerTriage
	debuggerTools := ts.SpecialistTools(RoleDebuggerTriage)
	var debuggerAny []any
	for _, t := range debuggerTools {
		debuggerAny = append(debuggerAny, t)
	}
	dMap := toolNames(debuggerAny)
	if !dMap["debugger_triage_binary"] || !dMap["fuzz_triage_crash"] || !dMap["forge_find_gadgets"] {
		t.Errorf("RoleDebuggerTriage missing debugger/weaponization tools: %+v", dMap)
	}
	if dMap["insert_assets"] || dMap["fuzz_start_daemon"] {
		t.Errorf("RoleDebuggerTriage has tools outside its domain: %+v", dMap)
	}

	// 5. RoleRecon
	reconTools := ts.SpecialistTools(RoleRecon)
	var reconAny []any
	for _, t := range reconTools {
		reconAny = append(reconAny, t)
	}
	rMap := toolNames(reconAny)
	if !rMap["insert_assets"] || !rMap["list_assets"] {
		t.Errorf("RoleRecon missing asset tools: %+v", rMap)
	}
	if rMap["fuzz_start_daemon"] || rMap["forge_find_gadgets"] {
		t.Errorf("RoleRecon has tools outside its domain: %+v", rMap)
	}

	// 6. RoleGeneral (should equal full WorkerTools)
	generalTools := ts.SpecialistTools(RoleGeneral)
	if len(generalTools) != len(ts.WorkerTools()) {
		t.Errorf("RoleGeneral expected %d tools, got %d", len(ts.WorkerTools()), len(generalTools))
	}
}

func TestSpecialistSystem_Rendering(t *testing.T) {
	roles := []SpecialistRole{
		RoleRecon,
		RoleStaticResearch,
		RoleFuzzer,
		RoleDebuggerTriage,
		RoleExploitArchitect,
		RoleGeneral,
	}

	for _, role := range roles {
		rendered := SpecialistSystem(role, "127.0.0.1:8080", "ca.pem", "/data", "/run/dir")
		if !strings.Contains(rendered, "/run/dir") {
			t.Errorf("Rendered prompt for role %s missing runDir", role)
		}
		if !strings.Contains(rendered, "中间产物输出规约") {
			t.Errorf("Rendered prompt for role %s missing artifact spec", role)
		}
		if len(rendered) < 100 {
			t.Errorf("Rendered prompt for role %s suspiciously short: %d chars", role, len(rendered))
		}
	}
}

func TestSpecialistProfileCatalog(t *testing.T) {
	catalog := AllSpecialists()
	if len(catalog) != 10 {
		t.Fatalf("Expected 10 specialist profiles, got %d", len(catalog))
	}

	for role, prof := range catalog {
		if prof.Role != role {
			t.Errorf("Profile role mismatch: key=%s, prof.Role=%s", role, prof.Role)
		}
		if prof.Name == "" {
			t.Errorf("Profile %s missing Name", role)
		}
		if prof.DefaultTmpl == "" {
			t.Errorf("Profile %s missing DefaultTmpl", role)
		}
	}
}

func TestSpecialistAllowedTools_Sync(t *testing.T) {
	ts := NewToolSet(nil, "sync-test")
	catalog := AllSpecialists()

	for role, prof := range catalog {
		if role == RoleGeneral {
			continue
		}
		tools := ts.SpecialistTools(role)
		actual := make(map[string]bool, len(tools))
		for _, tool := range tools {
			actual[tool.Name()] = true
		}

		declared := make(map[string]bool, len(prof.AllowedToolNames))
		for _, name := range prof.AllowedToolNames {
			declared[name] = true
			if !actual[name] {
				t.Errorf("role %s declares AllowedToolNames entry %q missing from SpecialistTools()", role, name)
			}
		}

		for name := range actual {
			if !declared[name] {
				t.Errorf("role %s exposes tool %q in SpecialistTools() missing from AllSpecialists().AllowedToolNames", role, name)
			}
		}
	}
}

func TestPlannerDefaultTmpl_CapabilityAwareness(t *testing.T) {
	requiredCues := []string{
		"web_rscan",
		"DOM-XSS",
		"Wayback",
		"web_crawl_spa",
		"web_crawl_state_graph",
		"web_test_auth_matrix",
		"web_test_race_condition",
		"web_pivot_cloud_ssrf",
		"cpg_extract_semantic_slice",
		"vfs_stage_patch",
		"remediation_benchmark_patch",
		"fuzz_build_sanitizer_matrix",
		"java_synthesize_jazzer_harness",
		"fuzz_normalize_trace",
		"forge_concolic_solve_path",
		"forge_model_heap_layout",
		"sandbox_verify_deterministic_pov",
		"report_generate_aixcc_package",
	}

	for _, cue := range requiredCues {
		if !strings.Contains(plannerDefaultTmpl, cue) {
			t.Errorf("plannerDefaultTmpl missing capability cue %q", cue)
		}
	}
}

func TestSpecialistKBRecordAndScopePolicySeparation(t *testing.T) {
	ts := NewToolSet(nil, "specialist-kb-scope")
	for _, role := range []SpecialistRole{RoleRecon, RoleExploitArchitect} {
		for _, tool := range ts.SpecialistTools(role) {
			if tool.Name() == "bounty_set_scope_policy" {
				t.Fatalf("role %s must not expose bounty_set_scope_policy", role)
			}
		}
	}
	catalog := AllSpecialists()
	for role, prof := range catalog {
		if role == RoleGeneral {
			continue
		}
		hasKBSearch := false
		hasKBRecord := false
		for _, name := range prof.AllowedToolNames {
			if name == "kb_search" {
				hasKBSearch = true
			}
			if name == "kb_record" {
				hasKBRecord = true
			}
		}
		if hasKBSearch && !hasKBRecord {
			t.Fatalf("role %s exposes kb_search without kb_record", role)
		}
	}
}
