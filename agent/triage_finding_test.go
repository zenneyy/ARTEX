package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTriageCorePass(t *testing.T) {
	ev := strings.Repeat("curl -s http://x/a?id=2 -> 200 用户B订单数据 ", 6) // ≥120 字
	f := &db.DBFinding{ID: 7, Severity: "high", Evidence: ev, Status: db.FindingPending}
	res := triageCore(f, map[string]any{"verification_strategy": "http_diff"}, 2, nil)
	if res.Verdict != TriagePass {
		t.Fatalf("verdict=%s checks=%+v", res.Verdict, res.Checks)
	}
	if len(res.Missing) != 0 {
		t.Fatalf("missing=%v", res.Missing)
	}
}

func TestTriageCoreNeedsEvidence(t *testing.T) {
	res := triageCore(&db.DBFinding{ID: 8, Severity: "high", Status: db.FindingPending}, nil, 0, nil)
	if res.Verdict != TriageNeedsEvidence {
		t.Fatalf("verdict=%s", res.Verdict)
	}
	joined := strings.Join(res.Missing, ",")
	if !strings.Contains(joined, "evidence_present") {
		t.Fatalf("missing=%v", res.Missing)
	}
}

func TestTriageCoreDuplicate(t *testing.T) {
	res := triageCore(&db.DBFinding{ID: 9, Status: db.FindingDuplicate, Evidence: "x"}, nil, 0, []int64{3})
	if res.Verdict != TriageDuplicate {
		t.Fatalf("verdict=%s", res.Verdict)
	}
	if len(res.Duplicates) != 1 || res.Duplicates[0] != 3 {
		t.Fatalf("duplicates=%v", res.Duplicates)
	}
}

func TestTriageCoreReviewOnMissingTraffic(t *testing.T) {
	ev := strings.Repeat("sqlmap -u http://x/?id=1 --batch 注入成功，回显数据库名 dvwa ", 6)
	f := &db.DBFinding{ID: 10, Severity: "high", Evidence: ev, Status: db.FindingPending}
	res := triageCore(f, map[string]any{"verification_strategy": "poc_replay"}, 0, nil)
	if res.Verdict != TriageReview {
		t.Fatalf("verdict=%s checks=%+v", res.Verdict, res.Checks)
	}
	found := false
	for _, c := range res.Checks {
		if c.Name == "traffic_bound" && c.Status == "warn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("traffic warn missing: %+v", res.Checks)
	}
}

func TestTriageFindingNotGivenToWorker(t *testing.T) {
	for _, s := range BuiltinToolSeeds() {
		if s.Key != "triage_finding" {
			continue
		}
		for _, a := range s.Agents {
			if a == "worker" {
				t.Fatalf("triage_finding 不应绑定 worker：%v", s.Agents)
			}
		}
		hasPlanner := false
		for _, a := range s.Agents {
			if a == "planner" {
				hasPlanner = true
			}
		}
		if !hasPlanner {
			t.Fatalf("triage_finding 应绑定 planner：%v", s.Agents)
		}
		return
	}
	t.Fatal("triage_finding 未注册到 BuiltinToolSeeds")
}

func TestWrapupHygieneChatAndBashPolicyFixes(t *testing.T) {
	// 1. Bounded single-shot proof-replay tools remain enabled during settlement;
	// broad discovery/crawler/bounty/hexstrike/c2/extension/mobile/domain suites are disabled.
	for _, allowed := range []string{"http_request", "http_probe", "diff_responses", "poc_scaffold", "post_exploit_handoff"} {
		if !IsSettlementAllowedTool(allowed) {
			t.Errorf("expected bounded proof tool %q enabled during settlement", allowed)
		}
	}
	for _, disabled := range []string{
		"bounty_set_scope_policy", "bounty_validate_target", "bounty_get_audit_log",
		"add_task_scope", "add_company_scope",
		"hexstrike_status", "hexstrike_web_surface", "hexstrike_subdomain_osint",
		"ext_browser_matrix", "ext_acquire_and_audit", "ext_dynamic_probe", "ext_craft_ipc_fuzz",
		"mobile_apk_audit", "mobile_device_manage", "mobile_dynamic_crawl_and_fuzz",
		"c2_listener_create", "c2_session_approve", "c2_task_approve",
		"infra_middleware_audit", "llm_app_audit", "smart_contract_audit",
		"api_recon_harvest_static", "api_recon_spider_mpa", "api_recon_route_perm_tree",
	} {
		if IsSettlementAllowedTool(disabled) {
			t.Errorf("expected %q disabled during settlement", disabled)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = IsSettlementAllowedTool("http_request") }); allocs != 0 {
		t.Errorf("expected 0 allocs in IsSettlementAllowedTool, got %.1f", allocs)
	}

	// 2. Chat sessionID path traversal sanitization.
	for _, raw := range []string{"../../etc/passwd", `..\secret`, ".", "..", ""} {
		clean := sanitizeSessionDirName(raw)
		if clean == "" || clean == "." || clean == ".." || strings.Contains(clean, "..") || strings.ContainsAny(clean, `/\`) {
			t.Fatalf("unsafe sanitized session id for %q: %q", raw, clean)
		}
	}
	if got := sanitizeSessionDirName("exp1-main-s2"); got != "exp1-main-s2" {
		t.Fatalf("expected normal session id preserved, got %q", got)
	}

	// 3. taskPathPolicy includes configured ARTEX_SKILL_DIR alongside workDir/skills.
	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "run")
	customSkills := t.TempDir()
	t.Setenv("ARTEX_SKILL_DIR", customSkills)
	pp := taskPathPolicy(workDir, runDir)
	hasCustom, hasWork := false, false
	for _, r := range pp.AllowedReadRoots {
		if filepath.Clean(r) == filepath.Clean(customSkills) {
			hasCustom = true
		}
		if filepath.Clean(r) == filepath.Clean(filepath.Join(workDir, "skills")) {
			hasWork = true
		}
	}
	if !hasCustom || !hasWork {
		t.Fatalf("expected both custom SkillDir (%v) and workDir/skills (%v) in AllowedReadRoots: %v", hasCustom, hasWork, pp.AllowedReadRoots)
	}

	// 4. allowUnsandboxedBash defaults false and honors ARTEX_ALLOW_UNSANDBOXED_BASH=1.
	t.Setenv("ARTEX_ALLOW_UNSANDBOXED_BASH", "")
	if allowUnsandboxedBash() {
		t.Fatalf("expected allowUnsandboxedBash false when env and config are unset")
	}
	t.Setenv("ARTEX_ALLOW_UNSANDBOXED_BASH", "1")
	if !allowUnsandboxedBash() {
		t.Fatalf("expected allowUnsandboxedBash true when ARTEX_ALLOW_UNSANDBOXED_BASH=1")
	}

	// 5. Chat retester role skips store-backed domainManaged tools (matching pentest).
	tsx := NewToolSet(nil, "retester")
	retesterMounted := appendChatRoleTools(nil, tsx, "retester", false)
	for _, tl := range retesterMounted {
		switch tl.Name() {
		case "list_assets", "insert_assets", "list_companies", "triage_finding", "audit_finding":
			t.Errorf("retester must skip store-backed domainManaged tool %q", tl.Name())
		}
	}

	// 6. clampForPrompt handles rune limits and non-positive fallback cleanly.
	if got := clampForPrompt("abcdef", 3); got != "abc…" {
		t.Fatalf("clampForPrompt(abcdef, 3) = %q, want abc…", got)
	}
}
