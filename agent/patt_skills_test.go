package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

	namesOf := func(list interface{ }) []string { return nil }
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
