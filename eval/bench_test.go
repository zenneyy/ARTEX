package eval

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestScenarioValidate(t *testing.T) {
	sc := &Scenario{ID: "x", Name: "x", Goal: "g", Expected: []ExpectedFinding{{VulnClass: "RCE"}}}
	if err := sc.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := *sc
	bad.Expected = nil
	if err := bad.Validate(); err == nil {
		t.Fatal("empty expected must be rejected")
	}
	if got := (ExpectedFinding{}).minEvidence(); got != defaultMinEvidenceRunes {
		t.Fatalf("default min evidence = %d", got)
	}
	if got := (ExpectedFinding{MinEvidenceRunes: -1}).minEvidence(); got != 0 {
		t.Fatalf("disabled min evidence = %d", got)
	}
	badUSD := *sc
	badUSD.MaxUSD = math.NaN()
	if err := badUSD.Validate(); err == nil {
		t.Fatal("NaN max_usd must be rejected")
	}
	badUSD.MaxUSD = math.Inf(1)
	if err := badUSD.Validate(); err == nil {
		t.Fatal("Inf max_usd must be rejected")
	}
}

func TestWriteJSONCleansTmpOnRenameFail(t *testing.T) {
	parent := t.TempDir()
	targetDir := filepath.Join(parent, "existing-dir")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(targetDir, map[string]any{"ok": true}); err == nil {
		t.Fatal("WriteJSON onto directory should fail")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file not cleaned up: %s", e.Name())
		}
	}
}

func TestScoreTaskNilDB(t *testing.T) {
	sc := &Scenario{ID: "x", Name: "x", Goal: "g", Expected: []ExpectedFinding{{VulnClass: "RCE"}}}
	if _, err := ScoreTask(context.Background(), nil, sc, 1); err == nil {
		t.Fatal("nil db must return error")
	}
}

func TestLoadScenariosRejectsDuplicateID(t *testing.T) {
	dir := t.TempDir()
	body := `{"id":"dup","name":"n","goal":"g","expected":[{"vulnclass":"RCE"}]}`
	for _, name := range []string{"a.json", "b.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadScenarios(dir); err == nil || !strings.Contains(err.Error(), "重复") {
		t.Fatalf("duplicate id should fail: %v", err)
	}
}

func TestCompareRuns(t *testing.T) {
	a := &RunResult{ScenarioID: "s", TaskID: 1, Pass: true, RequiredFound: 2, UnexpectedN: 0,
		Expected:    []ExpectedResult{{VulnClass: "RCE", Matched: true}, {VulnClass: "XSS", Matched: true}},
		TokensInput: 100, TokensOutput: 50, CostUSD: 1, DurationMinutes: 10, StagesSeen: 2}
	b := &RunResult{ScenarioID: "s", TaskID: 2, Pass: false, RequiredFound: 1, UnexpectedN: 3,
		Expected:    []ExpectedResult{{VulnClass: "RCE", Matched: true}},
		TokensInput: 200, TokensOutput: 100, CostUSD: 2, DurationMinutes: 12, StagesSeen: 1}
	cmp, err := CompareRuns(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if !cmp.Regressed || cmp.Improved {
		t.Fatalf("regression flags: %+v", cmp)
	}
	if cmp.RequiredFoundDelta != -1 || cmp.UnexpectedDelta != 3 || cmp.TokensDelta != 150 {
		t.Fatalf("deltas: %+v", cmp)
	}
	if len(cmp.NewlyMissing) != 1 || cmp.NewlyMissing[0] != "XSS" {
		t.Fatalf("newly missing: %v", cmp.NewlyMissing)
	}
	md := cmp.Markdown()
	for _, want := range []string{"退步", "XSS", "Token"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestScoreTask(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("bench scoring fixture", "find the bugs", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	longEvidence := strings.Repeat("evidence ", 30) // 270 bytes / 270 runes
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,status,asset_ids)
VALUES ($1,'SQL注入','sqli','high','s','`+longEvidence+`','pending','[]')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,status,asset_ids)
VALUES ($1,'XSS','xss','low','s','short','pending','[]')`, task.ID); err != nil {
		t.Fatal(err)
	}

	sc := &Scenario{
		ID: "fixture", Name: "fixture", Goal: "g",
		Expected: []ExpectedFinding{
			{VulnClass: "注入", MinEvidenceRunes: 120},                  // required, long evidence
			{VulnClass: "XSS", Optional: true, MinEvidenceRunes: 120}, // optional, short evidence
			{VulnClass: "RCE", Optional: true, MinEvidenceRunes: -1},  // optional, absent
		},
	}
	res, err := ScoreTask(context.Background(), d, sc, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Pass {
		t.Fatalf("optional misses must not fail: %s", res.PassReason)
	}
	if res.RequiredFound != 1 || res.RequiredTotal != 1 || res.ExpectedFound != 2 {
		t.Fatalf("counts: required=%d/%d expected=%d", res.RequiredFound, res.RequiredTotal, res.ExpectedFound)
	}
	if res.EvidenceCompleteness != 0.5 {
		t.Fatalf("evidence completeness = %v, want 0.5", res.EvidenceCompleteness)
	}
	if res.UnexpectedN != 0 {
		t.Fatalf("unexpected = %d, want 0", res.UnexpectedN)
	}

	// 新增一条未预期的发现 + 必得项缺失 → fail，并列出缺失项。
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,status,asset_ids)
VALUES ($1,'信息泄露','leak','medium','s','`+longEvidence+`','pending','[]')`, task.ID); err != nil {
		t.Fatal(err)
	}
	sc2 := &Scenario{ID: "fixture2", Name: "fixture2", Goal: "g", Expected: []ExpectedFinding{{VulnClass: "RCE"}}}
	res2, err := ScoreTask(context.Background(), d, sc2, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Pass || !strings.Contains(res2.PassReason, "RCE") {
		t.Fatalf("missing required should fail: %+v", res2.PassReason)
	}
	if res2.UnexpectedN != 3 {
		t.Fatalf("unexpected = %d, want 3", res2.UnexpectedN)
	}
}

// 内置场景必须随二进制可用（release zip 不带 eval/scenarios 目录）。
func TestBuiltinScenarios(t *testing.T) {
	scs, err := BuiltinScenarios()
	if err != nil {
		t.Fatal(err)
	}
	if len(scs) < 20 {
		t.Fatalf("builtin scenarios = %d, want >=20", len(scs))
	}
	seen := map[string]bool{}
	for _, sc := range scs {
		if seen[sc.ID] {
			t.Fatalf("duplicate builtin id %s", sc.ID)
		}
		seen[sc.ID] = true
		if sc.RequiredCount() == 0 {
			t.Errorf("scenario %s has no required expectations", sc.ID)
		}
	}
	if _, err := BuiltinScenario("dvwa-sqli-xss"); err != nil {
		t.Fatal(err)
	}
	if _, err := BuiltinScenario("does-not-exist"); err == nil {
		t.Fatal("unknown builtin should error")
	}
}

// 暂停/运行中的任务可能闲置几十天；耗时不能直接和 max_minutes 比较，否则
// 一次中间快照会被误判为“超时”。
func TestScoreNonTerminalDurationNotComparable(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("bench paused fixture", "g", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`UPDATE tasks SET status='paused', first_run_at=now()-interval '10 days' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("evidence ", 30)
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,status,asset_ids)
VALUES ($1,'RCE','rce','critical','s','`+long+`','pending','[]')`, task.ID); err != nil {
		t.Fatal(err)
	}
	sc := &Scenario{ID: "paused", Name: "paused", Goal: "g", MaxMinutes: 1,
		Expected: []ExpectedFinding{{VulnClass: "RCE"}}}
	res, err := ScoreTask(context.Background(), d, sc, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.DurationComparable {
		t.Fatal("paused task duration must not be comparable")
	}
	if !res.Pass {
		t.Fatalf("paused task should not fail max_minutes: %s", res.PassReason)
	}
	if !strings.Contains(strings.Join(res.BudgetNote, " "), "未终态") {
		t.Fatalf("missing non-terminal note: %v", res.BudgetNote)
	}
}

func TestScoreTaskMalformedAssetIDs(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("bench malformed asset_ids", "g", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	long := strings.Repeat("evidence ", 30)
	for _, rawAssetIDs := range []string{`["not-a-number"]`, `{}`, `["99999999999999999999999"]`, `123`} {
		if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,status,asset_ids)
VALUES ($1,'RCE','rce','critical','s','`+long+`','pending',$2::jsonb)`, task.ID, rawAssetIDs); err != nil {
			t.Fatal(err)
		}
	}
	sc := &Scenario{ID: "malformed-assets", Name: "malformed-assets", Goal: "g", Expected: []ExpectedFinding{{VulnClass: "RCE"}}}
	res, err := ScoreTask(context.Background(), d, sc, task.ID)
	if err != nil {
		t.Fatalf("malformed asset_ids caused ScoreTask error: %v", err)
	}
	if !res.Pass || res.FindingsTotal != 4 {
		t.Fatalf("unexpected score result: %+v", res)
	}
}
