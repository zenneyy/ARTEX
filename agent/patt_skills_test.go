package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/payload"
)

func TestPATTCatalogAndToolsWiredAcrossAgents(t *testing.T) {
	ts := NewToolSet(nil, "test-worker")

	checkHas := func(label string, tools []string) {
		t.Helper()
		m := map[string]bool{}
		for _, name := range tools {
			m[name] = true
		}
		for _, want := range []string{"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists"} {
			if !m[want] {
				t.Errorf("%s missing %q", label, want)
			}
		}
	}

	namesOf := func(list interface{}) []string { return nil }
	_ = namesOf

	collect := func(tools []string) []string { return tools }
	_ = collect

	var workerNames []string
	for _, ct := range ts.WorkerTools() {
		workerNames = append(workerNames, ct.Name())
	}
	checkHas("WorkerTools", workerNames)

	var plannerNames []string
	for _, ct := range ts.PlannerTools() {
		plannerNames = append(plannerNames, ct.Name())
	}
	checkHas("PlannerTools", plannerNames)

	var mainNames []string
	for _, ct := range ts.MainAgentTools() {
		mainNames = append(mainNames, ct.Name())
	}
	checkHas("MainAgentTools", mainNames)

	var pentestNames []string
	for _, ct := range ts.PentestTools() {
		pentestNames = append(pentestNames, ct.Name())
	}
	checkHas("PentestTools", pentestNames)

	for _, role := range []SpecialistRole{
		RoleRecon,
		RoleStaticResearch,
		RoleFuzzer,
		RoleDebuggerTriage,
		RoleExploitArchitect,
		RoleGeneral,
	} {
		var spNames []string
		for _, ct := range ts.SpecialistTools(role) {
			spNames = append(spNames, ct.Name())
		}
		checkHas("Specialist:"+string(role), spNames)
	}
}

func TestPATTToolsEndToEndWithTempCorpus(t *testing.T) {
	dir := t.TempDir()
	docPath := filepath.Join(dir, "XSS Injection", "README.md")
	wlPath := filepath.Join(dir, "XSS Injection", "Intruders", "waf_bypass.txt")
	if err := os.MkdirAll(filepath.Dir(wlPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(docPath, []byte("# XSS\n\n## Details Tag\n<details open ontoggle=confirm(1)>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, []byte("<details open ontoggle=confirm(1)>\n<svg onload=alert(1)>\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	prev := PATTRepoDir()
	SetPATTRepoDir(dir)
	defer SetPATTRepoDir(prev)

	ts := NewToolSet(nil, "test-worker")

	res, err := ts.payloadCorpusSearch().Call(context.Background(), json.RawMessage(`{"query":"ontoggle"}`), nil)
	if err != nil {
		t.Fatalf("payload_corpus_search err: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "XSS Injection") || !strings.Contains(out, `"available":true`) {
		t.Fatalf("unexpected search output: %s", out)
	}

	resWL, err := ts.payloadCorpusWordlists().Call(context.Background(), json.RawMessage(`{"category":"XSS Injection"}`), nil)
	if err != nil {
		t.Fatalf("payload_corpus_wordlists err: %v", err)
	}
	if !strings.Contains(resWL.Flatten(), "waf_bypass.txt") {
		t.Fatalf("expected waf_bypass.txt in wordlists output: %s", resWL.Flatten())
	}

	resGet, err := ts.payloadCorpusGet().Call(context.Background(), json.RawMessage(`{"rel_path":"XSS Injection/README.md","start_line":1,"limit_lines":20}`), nil)
	if err != nil {
		t.Fatalf("payload_corpus_get err: %v", err)
	}
	if !strings.Contains(resGet.Flatten(), "Details Tag") {
		t.Fatalf("expected Details Tag content: %s", resGet.Flatten())
	}
}

func TestOODAWAFAndCSPDirectivesPointToDeepSkills(t *testing.T) {
	eng := NewOODALoopEngine()
	snap := BlackboardSnapshot{
		Stagnation: StagnationTelemetry{
			IsPlateaued:               true,
			ConsecutiveStagnantRounds: 3,
			StagnationScore:           1.0,
		},
		RecentFailures: []FailureClassification{
			{Class: FailWAFBlock},
		},
	}
	dec := eng.EvaluateForTaskWithPatchState(42, snap, 0, 0, 0, 0)
	if !strings.Contains(dec.SuggestedGoal, "payload_corpus_search") || !strings.Contains(dec.SuggestedGoal, "payload-craft-and-waf-bypass") {
		t.Fatalf("expected PATT/payload guidance on WAF block plateau, got goal=%q reasoning=%q", dec.SuggestedGoal, dec.Reasoning)
	}
}

type fakePayloadLabStore struct {
	lastTaskID int64
}

func (f *fakePayloadLabStore) PayloadBuild(_ context.Context, taskID int64, _ payload.BuildInput) (map[string]any, error) {
	f.lastTaskID = taskID
	return map[string]any{"ok": true, "task_id": taskID}, nil
}

func (f *fakePayloadLabStore) PayloadBuilds(_ context.Context, _ int64) ([]db.PayloadBuild, error) {
	return nil, nil
}

func TestPayloadGenerateEnforcesOwnTaskID(t *testing.T) {
	prev := payloadLab
	fake := &fakePayloadLabStore{}
	SetPayloadLabStore(fake)
	defer SetPayloadLabStore(prev)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(777)

	in := json.RawMessage(`{"template":"php-eval","task_id":999}`)
	res, err := ts.payloadGenerate().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("payload_generate err: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected error: %s", res.Flatten())
	}
	if fake.lastTaskID != 777 {
		t.Fatalf("expected PayloadBuild to enforce t.taskID=777, got %d (cross-task override leaked)", fake.lastTaskID)
	}
}

func TestPATTUnlimitedSearchLimitAndUTF8Truncate(t *testing.T) {
	dir := t.TempDir()
	var doc strings.Builder
	doc.WriteString("# Large Corpus\n")
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&doc, "## Bypass Section %02d\n`<svg onload=alert(%d)>` 中文边界测试\n", i, i)
	}
	docPath := filepath.Join(dir, "XSS Injection", "README.md")
	if err := os.MkdirAll(filepath.Dir(docPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(docPath, []byte(doc.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	prev := PATTRepoDir()
	SetPATTRepoDir(dir)
	defer SetPATTRepoDir(prev)

	const taskID int64 = 99862
	RegisterTaskCapability(taskID, db.CapabilityLevelUnlimited, db.StealthOff)
	defer RegisterTaskCapability(taskID, 0, "")

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)

	res, err := ts.payloadCorpusSearch().Call(context.Background(), json.RawMessage(`{"query":"svg"}`), nil)
	if err != nil {
		t.Fatalf("payload_corpus_search err: %v", err)
	}
	var out struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, res.Flatten())
	}
	if out.Count < 60 {
		t.Fatalf("expected uncapped PATTSearchLimit to return >=60 hits in unlimited mode, got %d", out.Count)
	}

	prevCfg := RuntimeConfigSnapshot()
	SetRuntimeConfig(&RuntimeConfig{TruncateLimit: 40})
	defer SetRuntimeConfig(prevCfg)

	resGet, err := ts.payloadCorpusGet().Call(context.Background(), json.RawMessage(`{"rel_path":"XSS Injection/README.md","start_line":1,"limit_lines":40}`), nil)
	if err != nil {
		t.Fatalf("payload_corpus_get err: %v", err)
	}
	var getOut struct {
		Content   string `json:"content"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(resGet.Flatten()), &getOut); err != nil {
		t.Fatalf("decode getOut: %v", err)
	}
	if !getOut.Truncated || len(getOut.Content) > 40 {
		t.Fatalf("expected payload_corpus_get to respect EffectiveTruncateLimit=40, got truncated=%v len=%d", getOut.Truncated, len(getOut.Content))
	}
}
