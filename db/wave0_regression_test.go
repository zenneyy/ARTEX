package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func TestEvaluateAssetGateAllowVsExplicitBlock(t *testing.T) {
	builtinGov := AssetInterceptRule{
		ID:      1,
		Enabled: true,
		Action:  "block",
		Kind:    "fuzzy_domain",
		Pattern: ".gov",
		Builtin: true,
	}
	explicitBlock := AssetInterceptRule{
		ID:      2,
		Enabled: true,
		Action:  "block",
		Kind:    "exact_domain",
		Pattern: "banned.agency.gov",
		Builtin: false,
	}
	taskAllow := AssetInterceptRule{
		ID:      3,
		Enabled: true,
		Action:  "allow",
		Kind:    "fuzzy_domain",
		Pattern: ".agency.gov",
	}

	// Task allow overrides Builtin default block.
	if dec := EvaluateAssetGate([]AssetInterceptRule{builtinGov}, []AssetInterceptRule{taskAllow}, []string{"portal.agency.gov"}, nil, nil); !dec.Allowed {
		t.Fatalf("expected task allow to override builtin block, got rejected: %s", dec.Reason)
	}
	// Explicit (!Builtin) block beats allow.
	if dec := EvaluateAssetGate([]AssetInterceptRule{builtinGov, explicitBlock}, []AssetInterceptRule{taskAllow}, []string{"banned.agency.gov"}, nil, nil); dec.Allowed {
		t.Fatalf("expected explicit non-builtin block to beat task allow")
	}
	// Unlisted target rejected when active allow list exists.
	if dec := EvaluateAssetGate([]AssetInterceptRule{builtinGov}, []AssetInterceptRule{taskAllow}, []string{"other.example.com"}, nil, nil); dec.Allowed {
		t.Fatalf("expected unlisted domain to be rejected by active allowlist")
	}

	// Repeated CIDR parsing exercises the lock-free cache for IPv4 & IPv6.
	cidrRule := AssetInterceptRule{ID: 4, Enabled: true, Action: "block", Kind: "cidr", Pattern: "2001:db8::/32"}
	for i := 0; i < 4; i++ {
		if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{cidrRule}, nil, []string{"2001:db8::1"}, nil); !ok {
			t.Fatalf("iteration %d: expected IPv6 CIDR hit", i)
		}
	}
}

func TestParseCompanyScopeInternalTargetsAndBounds(t *testing.T) {
	restore := config.Snapshot()
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			*s = *restore
		})
	})

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.InternalTargets = false
		s.Config.InternalTargets = false
		s.Config.Guard.AllowIMDS = false
		s.Config.Guard.AllowCGNAT = false
	})
	if _, err := ParseScopeLine("10.0.0.0/8"); err == nil {
		t.Fatalf("expected 10.0.0.0/8 rejected when AllowInternalTargets=false")
	}
	if _, err := ParseScopeInput(ScopeInput{Kind: "domain", Value: "intranet"}); err == nil {
		t.Fatalf("expected single-label host rejected when AllowInternalTargets=false")
	}

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.InternalTargets = true
		s.Config.InternalTargets = true
	})
	if got, err := ParseScopeLine("10.0.0.0/8"); err != nil || got.Kind != "cidr" {
		t.Fatalf("expected 10.0.0.0/8 allowed with InternalTargets=true, got %+v err=%v", got, err)
	}
	if got, err := ParseScopeInput(ScopeInput{Kind: "domain", Value: "intranet"}); err != nil || got.Kind != "domain" || got.Domain != "intranet" {
		t.Fatalf("expected single-label host allowed with InternalTargets=true, got %+v err=%v", got, err)
	}
	if _, err := ParseScopeLine("0.0.0.0/0"); err == nil {
		t.Fatalf("expected /0 still rejected even with InternalTargets=true")
	}
	if _, err := ParseScopeLine("com"); err == nil {
		t.Fatalf("expected bare ICANN TLD rejected even with InternalTargets=true")
	}
}

func TestProgramTaxonomyStrictGateAndExceptional(t *testing.T) {
	if sev, ok := NormalizeAllowedSeverity("Exceptional"); !ok || sev != SeverityExceptional {
		t.Fatalf("NormalizeAllowedSeverity(Exceptional)=(%q,%v), want (%q,true)", sev, ok, SeverityExceptional)
	}
	pp := ProgramProfile{
		Platform:          "intigriti",
		MinReportSeverity: "Exceptional",
		AllowedSeverities: []string{"exceptional", "critical", "high"},
	}
	if err := pp.Normalize(); err != nil {
		t.Fatalf("ProgramProfile.Normalize: %v", err)
	}
	if pp.MinReportSeverity != SeverityExceptional {
		t.Fatalf("MinReportSeverity=%q want %q", pp.MinReportSeverity, SeverityExceptional)
	}

	// Non-strict mode skips rigid structural/language gates while preserving anti-leak gates.
	ppNonStrict := &ProgramProfile{Platform: "hackerone", StrictTaxonomy: false}
	if issues := ValidateUniversalTriageReport(ppNonStrict, "free-form summary of confirmed IDOR", ReportLangEN, nil, nil); len(issues) != 0 {
		t.Fatalf("non-strict report expected 0 heading/structure issues, got %v", issues)
	}
	if issues := ValidateUniversalTriageReport(ppNonStrict, "free-form summary ![proof](artifact:42)", ReportLangEN, nil, nil); len(issues) == 0 {
		t.Fatalf("anti-leak gate must fire even when StrictTaxonomy=false")
	}

	// Strict mode enforces structural sections.
	ppStrict := &ProgramProfile{Platform: "hackerone", StrictTaxonomy: true}
	if issues := ValidateUniversalTriageReport(ppStrict, "free-form summary without headings", ReportLangEN, nil, nil); len(issues) == 0 {
		t.Fatalf("strict report expected heading validation issues, got none")
	}
}

func TestOpenMCPEnvMapAndMaskFailClosed(t *testing.T) {
	nested := json.RawMessage(`{"TOKEN":"secret-token-123456","NESTED":{"KEY":"nested-9999"}}`)
	masked := MaskEnvJSON(nested)
	if strings.Contains(string(masked), "secret-token-123456") || strings.Contains(string(masked), "nested-9999") {
		t.Fatalf("MaskEnvJSON leaked plaintext: %s", masked)
	}
	if !strings.Contains(string(masked), `"NESTED"`) || !strings.Contains(string(masked), `"KEY"`) {
		t.Fatalf("MaskEnvJSON dropped nested structure: %s", masked)
	}

	// Unsealed ciphertext without cipher must fail closed instead of leaking vault:v1:...
	secretCipherMu.RLock()
	origSeal, origOpen := sealSecretFn, openSecretFn
	secretCipherMu.RUnlock()
	RegisterSecretCipher(nil, nil)
	t.Cleanup(func() { RegisterSecretCipher(origSeal, origOpen) })

	sealedRaw := json.RawMessage(`{"API_KEY":"vault:v1:deadbeef"}`)
	if _, _, _, err := openMCPEnvMap(sealedRaw); err == nil {
		t.Fatalf("expected error decrypting sealed MCP env without cipher")
	}
}

func TestQueryLimitInterceptAndAuthPromptHelpers(t *testing.T) {
	restore := config.Snapshot()
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			*s = *restore
		})
	})
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.DB.QueryLimitDefault = 42
	})
	if got := resolveQueryLimit(0, 100, 500); got != 42 {
		t.Fatalf("resolveQueryLimit(0)=%d, want config default 42", got)
	}
	if got := resolveQueryLimit(999, 100, 500); got != 500 {
		t.Fatalf("resolveQueryLimit(999)=%d, want hardMax 500", got)
	}
	if got := resolveQueryLimit(999, 100, 0); got != 999 {
		t.Fatalf("resolveQueryLimit(hardMax=0)=%d, want 999", got)
	}

	if act, k, p, _, err := normalizeTaskInterceptRule("", "exact_domain", "bad\x00.example.com", "note"); err != nil || act != "block" || k != "exact_domain" || strings.Contains(p, "\x00") {
		t.Fatalf("normalizeTaskInterceptRule default unexpected: act=%q k=%q p=%q err=%v", act, k, p, err)
	}
	if _, _, _, _, err := normalizeTaskInterceptRule("bypass", "exact_domain", "example.com", ""); err == nil {
		t.Fatalf("expected invalid action to be rejected")
	}
	if _, _, _, _, err := normalizeTaskInterceptRule("allow", "unknown_kind", "example.com", ""); err == nil {
		t.Fatalf("expected invalid kind to be rejected")
	}

	auth := &TaskAuthConfig{
		Enabled:  true,
		LoginURL: "https://api.example/auth",
		AuthMode: "bearer",
		Token:    "tok_live_abc",
		HasToken: true,
	}
	block := auth.PromptBlock()
	if !strings.Contains(block, "bearer") || !strings.Contains(block, "tok_live_abc") {
		t.Fatalf("PromptBlock missing auth_mode or token:\n%s", block)
	}

	if got := escapeLike(`a\b%c_d`); got != `a\\b\%c\_d` {
		t.Fatalf("escapeLike unexpected: %q", got)
	}
}

func TestUpdateFindingMetadataIDvsNodeIDNoCollision(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("finding metadata collision check", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascade(task.ID, true, true)

	exp := d.Exploration(task.ExplorationID)
	f1, err := exp.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "xss", Name: "f1", Severity: SeverityMedium, Summary: "s1", Evidence: "e1", Worker: "w",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateFindingMetadataByID(context.Background(), f1.FindingID, FindingMetadataPatch{Title: "renamed-by-id", Severity: SeverityHigh}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetFinding(f1.FindingID)
	if err != nil || got == nil || got.Name != "renamed-by-id" || got.Severity != SeverityHigh {
		t.Fatalf("UpdateFindingMetadataByID mismatch: %+v err=%v", got, err)
	}
	// Passing FindingID to ByNodeID must NOT mutate f1 when no row has node_id == f1.FindingID.
	if f1.NodeID != f1.FindingID {
		if err := d.UpdateFindingMetadataByNodeID(context.Background(), f1.FindingID, FindingMetadataPatch{Title: "should-not-hit"}); err != nil {
			t.Fatal(err)
		}
		got2, _ := d.GetFinding(f1.FindingID)
		if got2.Name != "renamed-by-id" {
			t.Fatalf("ByNodeID collided on finding.id! got name=%q", got2.Name)
		}
	}
}

func TestWorkerVariantSkillInheritanceAndSuppression(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	suffix := time.Now().UnixNano()
	agentKey := fmt.Sprintf("worker_test_%d", suffix)
	var agentID int64
	if err := d.QueryRow(`INSERT INTO agents(key, name, role, builtin) VALUES($1,$1,'worker',false) RETURNING id`, agentKey).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM agents WHERE id=$1`, agentID) })

	workerAg, err := d.GetAgentByKey("worker")
	if err != nil || workerAg == nil {
		t.Fatal(err)
	}
	testSkill := fmt.Sprintf("__inherit_skill_%d__", suffix)
	if err := d.ToggleSkillVisibility(workerAg.ID, testSkill, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteSkillVisibility(testSkill) })

	names, err := d.AgentSkillNames(agentID)
	if err != nil {
		t.Fatal(err)
	}
	hasSkill := false
	for _, n := range names {
		if n == testSkill {
			hasSkill = true
		}
	}
	if !hasSkill {
		t.Fatalf("expected %s to inherit %q from worker, got %v", agentKey, testSkill, names)
	}

	if err := d.ToggleSkillVisibility(agentID, testSkill, false); err != nil {
		t.Fatal(err)
	}
	namesAfter, err := d.AgentSkillNames(agentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range namesAfter {
		if n == testSkill {
			t.Fatalf("expected suppressed skill %q omitted for %s, got %v", testSkill, agentKey, namesAfter)
		}
	}
}

func TestSyncExplorationProgressPreservesIdleRounds(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	taskID := fmt.Sprintf("sync-progress-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = d.DeleteTaskProgress(taskID) })
	if _, err := d.RecordTaskProgress(taskID, 1, 5, 1, 2); err != nil {
		t.Fatal(err)
	}
	if idle, err := d.RecordTaskProgress(taskID, 2, 5, 1, 2); err != nil || idle != 1 {
		t.Fatalf("expected idle=1 after idle round 2, got %d err=%v", idle, err)
	}
	if err := d.SyncExplorationProgress(taskID, 7, 1, 2); err != nil {
		t.Fatal(err)
	}
	p, err := d.GetTaskProgress(taskID)
	if err != nil || p == nil || p.IdleRounds != 1 || p.FactCount != 7 {
		t.Fatalf("SyncExplorationProgress altered idle_rounds or missed fact update: %+v err=%v", p, err)
	}
}

func TestProgramProfileConfigLimitOverridesAndUnlimited(t *testing.T) {
	restore := config.Snapshot()
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			*s = *restore
		})
	})

	intPtr := func(v int) *int { return &v }
	// 0 = explicit unlimited for scope, RPS, concurrent, item runes.
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.ProgramProfile = config.ProgramProfileConfig{
			ProgramMaxScope:      intPtr(0),
			ProgramMaxRPS:        intPtr(0),
			ProgramMaxConcurrent: intPtr(0),
			ProgramMaxItemRunes:  intPtr(0),
		}
	})
	unlimited := ProgramProfile{
		Scope:         []string{strings.Repeat("a", ProgramProfileMaxItemRunes+500) + ".example.com"},
		RPS:           float64(ProgramProfileMaxRPS + 5000),
		MaxConcurrent: ProgramProfileMaxConcurrent + 500,
	}
	if err := unlimited.Normalize(); err != nil {
		t.Fatalf("expected 0=unlimited config overrides to accept unconstrained profile, got %v", err)
	}

	// Explicit tight ceiling overrides package defaults.
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.ProgramProfile = config.ProgramProfileConfig{
			ProgramMaxRPS:        intPtr(25),
			ProgramMaxConcurrent: intPtr(10),
		}
	})
	if err := (&ProgramProfile{RPS: 26}).Normalize(); err == nil {
		t.Fatalf("expected rps=26 rejected when ProgramMaxRPS=25")
	}
	if err := (&ProgramProfile{MaxConcurrent: 11}).Normalize(); err == nil {
		t.Fatalf("expected max_concurrent=11 rejected when ProgramMaxConcurrent=10")
	}
	if err := (&ProgramProfile{RPS: 25, MaxConcurrent: 10}).Normalize(); err != nil {
		t.Fatalf("expected rps=25/max_concurrent=10 accepted, got %v", err)
	}
}

func TestBuiltinTargetHTTPAndSchemaTrgmMigration(t *testing.T) {
	// Target HTTP DELETE / path / PoC rules must remain judge + allow-on-timeout in the seed source.
	targetRules := []string{
		"[内置] curl / wget 发送 DELETE 请求",
		"[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
		"[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
		"[内置] 批量清空 / 清除接口路径",
		"[内置] 删除类接口路径",
	}
	byName := make(map[string]builtinRule, len(builtinInterceptRules))
	for _, r := range builtinInterceptRules {
		byName[r.name] = r
	}
	for _, name := range targetRules {
		r, ok := byName[name]
		if !ok {
			t.Fatalf("missing builtin target rule %q", name)
		}
		if r.action != "judge" || r.timeoutAction != "allow" || !r.timeoutEnabled {
			t.Fatalf("target rule %q must be judge+timeout_allow, got action=%q te=%v ta=%q", name, r.action, r.timeoutEnabled, r.timeoutAction)
		}
	}
	if deleteEndpointPathPattern != builtinRulePattern("[内置] 删除类接口路径") {
		t.Fatalf("deleteEndpointPathPattern drifted from builtinInterceptRules")
	}
	if !strings.Contains(schemaSQL, "idx_kb_entries_trgm") || !strings.Contains(schemaSQL, "EXCEPTION WHEN OTHERS") {
		t.Fatalf("schema.sql missing optional pg_trgm GIN index block")
	}
}
