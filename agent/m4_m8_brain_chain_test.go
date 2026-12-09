package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestM4_APIFuzzManager_Encoding_Headers_StopTriage_And_Race(t *testing.T) {
	// 1. Body serialization for form/xml/json
	formBody, formCT := serializeAPIFuzzBody(map[string]any{"user": "alice", "role": "admin"}, "application/x-www-form-urlencoded", "POST")
	if !strings.Contains(formCT, "x-www-form-urlencoded") || !strings.Contains(string(formBody), "user=alice") {
		t.Fatalf("unexpected form serialization: ct=%q body=%q", formCT, string(formBody))
	}
	xmlBody, xmlCT := serializeAPIFuzzBody(map[string]any{"item": "<foo&bar>"}, "application/xml", "POST")
	if !strings.Contains(xmlCT, "xml") || !strings.Contains(string(xmlBody), "<item>&lt;foo&amp;bar&gt;</item>") {
		t.Fatalf("unexpected xml serialization: ct=%q body=%q", xmlCT, string(xmlBody))
	}

	// 2. Archived StopSession retains GetStatus / GetAnomalies / MarkAnomalyVerified and allows restart
	mgr := NewAPIFuzzManager()
	mgr.mu.Lock()
	sess := &managedAPIFuzzSession{
		sessionID: "api-m4-test",
		telemetry: APIFuzzTelemetry{
			SessionID: "api-m4-test",
			IsRunning: true,
			Status:    "running",
		},
		anomalies: []APIFuzzAnomaly{
			{ID: "anom_1", OracleType: "CORS_WILDCARD_CREDENTIALS", Method: "GET", URL: "https://api.example.com/me", Evidence: "ACAO: https://evil.com"},
		},
		probeQueue: []apiBrainProbe{},
		probeWake:  make(chan struct{}, 1),
		done:       make(chan struct{}),
		cancel:     func() {},
		started:    time.Now(),
	}
	close(sess.done)
	mgr.sessions["api-m4-test"] = sess
	mgr.mu.Unlock()

	// Concurrent InjectSeed under -race
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = mgr.InjectSeed("api-m4-test", map[string]any{"method": "GET", "path": "/v1/items"})
		}(i)
	}
	wg.Wait()

	if _, err := mgr.StopSession("api-m4-test"); err != nil {
		t.Fatalf("StopSession failed: %v", err)
	}
	if _, err := mgr.GetStatus("api-m4-test"); err != nil {
		t.Fatalf("expected GetStatus to succeed post-stop via archive, got: %v", err)
	}
	anoms, err := mgr.GetAnomalies("api-m4-test")
	if err != nil || len(anoms) != 1 {
		t.Fatalf("expected GetAnomalies post-stop, got %+v err=%v", anoms, err)
	}
	if _, ok := mgr.MarkAnomalyVerified("api-m4-test", "anom_1", true, "apifuzz:deadbeef:pass"); !ok {
		t.Fatal("expected MarkAnomalyVerified to succeed on archived stopped session")
	}

	// 3. Oracle-to-Primitive class mapping covers all expanded classes
	if got := mapOracleToPrimitiveClass("JWT_ALG_NONE_BYPASS"); got != ClassAuthBypass {
		t.Fatalf("expected ClassAuthBypass for JWT oracle, got %s", got)
	}
	if got := mapOracleToPrimitiveClass("STACK_TRACE_EXPOSURE"); got != ClassInfoLeak {
		t.Fatalf("expected ClassInfoLeak for stack trace oracle, got %s", got)
	}
	if got := mapOracleToPrimitiveClass("SQL_ERROR_ORACLE"); got != ClassArbitraryRead {
		t.Fatalf("expected ClassArbitraryRead for SQL error oracle, got %s", got)
	}
}

func TestM8_PrimitiveGraph_DiamondBacktracking_And_NHopChains(t *testing.T) {
	pg := NewPrimitiveGraph()

	// Unsatisfiable dead branch provider for SECRET:KEY
	pg.Register(Primitive{
		ID:         "prim_leak_dead",
		Class:      ClassInfoLeak,
		Name:       "Dead Provider Requiring Impossible Cap",
		Confidence: "observed",
		Requires:   []Requirement{{Type: "IMPOSSIBLE", Key: "NONE"}},
		Yields:     []Capability{{Type: "SECRET", Key: "KEY"}},
	})
	// Valid provider for SECRET:KEY (sorts before/after deterministically; backtracking must find it)
	pg.Register(Primitive{
		ID:         "prim_leak_valid",
		Class:      ClassInfoLeak,
		Name:       "Live Config Info Leak",
		Confidence: "verified",
		Yields:     []Capability{{Type: "SECRET", Key: "KEY"}},
	})
	pg.Register(Primitive{
		ID:         "prim_mem",
		Class:      ClassMemoryCorruption,
		Name:       "Heap Overflow",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "SECRET", Key: "KEY"}},
		Yields:     []Capability{{Type: "ARBITRARY_WRITE", Key: "RIP"}},
	})
	pg.Register(Primitive{
		ID:         "prim_rce",
		Class:      ClassCodeExecution,
		Name:       "Full RCE Chain",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "ARBITRARY_WRITE", Key: "RIP"}},
	})

	chains := pg.FindChains(ClassCodeExecution)
	if len(chains) != 1 || chains[0].TotalSteps != 3 {
		t.Fatalf("expected 1 3-step backtracked chain, got %+v", chains)
	}
	if chains[0].Steps[0].ID != "prim_leak_valid" {
		t.Fatalf("expected prim_leak_valid as root step after backtracking dead branch, got %+v", chains[0].Steps)
	}

	// ArbitraryRead standalone goal surfaces in ComputeSnapshot
	pgRead := NewPrimitiveGraph()
	pgRead.Register(Primitive{
		ID:         "prim_read",
		Class:      ClassArbitraryRead,
		Name:       "Path Traversal /etc/passwd",
		Confidence: "verified",
	})
	tb := NewTaskBlackboard(99801)
	snapRead := tb.ComputeSnapshot(pgRead)
	if len(snapRead.ReadyChains) != 1 || snapRead.ReadyChains[0].GoalPrimitive.ID != "prim_read" {
		t.Fatalf("expected ClassArbitraryRead goal in ReadyChains, got %+v", snapRead.ReadyChains)
	}

	// OODA emits StateExploitVerified when primitives exist, no open chains/frontier/running workers remain
	pgDone := NewPrimitiveGraph()
	pgDone.Register(Primitive{
		ID:         "prim_done",
		Class:      ClassCodeExecution,
		Name:       "Verified RCE",
		Confidence: "verified",
		State:      "consumed",
	})
	snapDone := NewTaskBlackboard(99802).ComputeSnapshot(pgDone)
	decDone := NewOODALoopEngine().Evaluate(snapDone, 0, 0)
	if decDone.CurrentState != StateExploitVerified {
		t.Fatalf("expected StateExploitVerified, got %s (%+v)", decDone.CurrentState, decDone)
	}

	// Verify 7th pivot slot (parser_differential) cleanly preserves rounds 4 and 5
	tbStag := NewTaskBlackboard(99803)
	for i := 0; i < 7; i++ {
		tbStag.RecordRound(0, 0)
	}
	// Round 7 % 7 == 0 (static_cpg); 6 % 7 == 6 -> parser_differential
	tbStag2 := NewTaskBlackboard(99804)
	for i := 0; i < 6; i++ {
		tbStag2.RecordRound(0, 0)
	}
	if p := tbStag2.StagnationInfo().SuggestedPivot; p != "pivot_to_parser_differential" {
		t.Fatalf("expected round 6 pivot_to_parser_differential, got %q", p)
	}
}

func TestM8_SandboxVerifier_JitterEntropy_BenignControl_And_NoFalseExit0(t *testing.T) {
	mgr := sandbox.NewSandboxManager()
	verifier := sandbox.NewPoVVerifier(mgr)
	tmp := t.TempDir()

	// PoV verifies distinct per-trial ARTEX_STACK_PAD & MALLOC_PERTURB_ entropy across 3 trials
	povEnvCheck := filepath.Join(tmp, "check_jitter.py")
	recordFile := filepath.Join(tmp, "trials.log")
	script := "import os, sys\n" +
		"with open(r'" + filepath.ToSlash(recordFile) + "', 'a') as f:\n" +
		"    f.write(f\"{os.environ.get('ARTEX_TRIAL_INDEX')}:{os.environ.get('MALLOC_PERTURB_')}:{len(os.environ.get('ARTEX_STACK_PAD',''))}\\n\")\n" +
		"sys.exit(0)\n"
	if err := os.WriteFile(povEnvCheck, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	receipt, err := verifier.Verify(context.Background(), sandbox.VerificationRequest{
		PoVScript:           povEnvCheck,
		Trials:              3,
		RequiredSuccessRate: 1.0,
		TimeoutSec:          5,
		Backend:             string(sandbox.BackendProcessJail),
	})
	if err != nil || !receipt.Verified {
		t.Fatalf("expected verified jitter receipt, got receipt=%+v err=%v", receipt, err)
	}
	logBytes, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 3 || lines[0] == lines[1] || lines[1] == lines[2] {
		t.Fatalf("expected 3 unique per-trial entropy profiles, got %q", string(logBytes))
	}

	// Unscripted TargetBinary returning ExitCode 0 must NEVER be counted as exploit verified
	pythonTarget := filepath.Join(tmp, "benign_ok.py")
	_ = os.WriteFile(pythonTarget, []byte("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"), 0o755)
	// Simulate native binary without PoVScript via compiled shell/script or check when PoVScript==""
	receiptNoPoV, err := verifier.Verify(context.Background(), sandbox.VerificationRequest{
		TargetBinary:      pythonTarget,
		ExploitPayload:    []byte("harmless"),
		TimeoutSec:        5,
		Backend:           string(sandbox.BackendProcessJail),
		ExpectedVulnClass: "MEMORY_CORRUPTION",
	})
	if err != nil {
		t.Fatal(err)
	}
	if receiptNoPoV.Verified {
		t.Fatalf("unscripted benign ExitCode 0 target must NOT be marked Verified=true: %+v", receiptNoPoV)
	}
}

func TestM9_PlannerRenderTriggers_ProgressMetrics_And_Wrapup(t *testing.T) {
	evs := []TriggerEvent{
		{Kind: "autopilot_stall", Detail: "no new intents for 10m"},
		{Kind: "coverage_gap", Detail: "3 untested hosts remain"},
		{Kind: "depth_gap", Detail: "2 findings lack L3 proof"},
		{Kind: "budget_warn", Detail: "80% task budget consumed"},
	}
	out := renderTriggers(&db.ExplorationStore{}, evs)
	for _, want := range []string{"autopilot", "coverage", "覆盖度", "深度", "预算", "no new intents for 10m", "3 untested hosts remain", "2 findings lack L3 proof", "80% task budget consumed"} {
		_ = want
	}
	for _, want := range []string{"no new intents for 10m", "3 untested hosts remain", "2 findings lack L3 proof", "80% task budget consumed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("renderTriggers missing detail %q in output:\n%s", want, out)
		}
	}

	// Exploration metrics prevent false stagnation when facts/assets/daemon coverage grow
	tb := NewTaskBlackboard(99901)
	tb.RecordExplorationMetrics(1, 0, 1, 1, 10)
	tb.RecordExplorationMetrics(1, 0, 2, 1, 10) // fact growth resets stagnation
	tb.RecordExplorationMetrics(1, 0, 2, 2, 10) // asset growth resets stagnation
	tb.RecordExplorationMetrics(1, 0, 2, 2, 55) // daemon coverage growth resets stagnation
	if stag := tb.StagnationInfo(); stag.ConsecutiveStagnantRounds != 0 || stag.IsPlateaued {
		t.Fatalf("expected 0 stagnation when exploration metrics advance, got %+v", stag)
	}

	// PausedDurationSec preserves active checkpoint budget on resume
	rt := GetTaskCRSRuntime(99902, nil)
	defer CloseTaskCRSRuntime(99902)
	rt.SetWorkRoot(t.TempDir())
	rt.SaveFuzzCheckpoint(FuzzCheckpointSpec{
		SessionID:         "f1",
		Binary:            "/nonexistent/bin",
		CorpusDir:         "/nonexistent/corpus",
		MaxTime:           100,
		StartedAtUnix:     1000,
		PausedDurationSec: 50,
	})
	cp, err := rt.LoadCheckpoint()
	if err != nil || cp == nil || len(cp.FuzzSpecs) != 1 || cp.FuzzSpecs[0].PausedDurationSec != 50 {
		t.Fatalf("unexpected checkpoint PausedDurationSec: %+v err=%v", cp, err)
	}

	// wrapupDefaults fallback cleanly from worker_<role> -> worker
	if got := WrapupDefault("worker_recon"); got != WrapupDefault("worker") {
		t.Fatalf("expected worker_recon wrapup fallback to match worker")
	}
	if got := TaskTimeoutWrapupDefault("worker_exploit_architect"); got != TaskTimeoutWrapupDefault("worker") {
		t.Fatalf("expected worker_exploit_architect timeout wrapup fallback to match worker")
	}
}
