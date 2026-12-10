package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestHybridL1_SingleInsertPrimitiveAndVerifiedNotify(t *testing.T) {
	taskID := int64(99301)
	defer CloseTaskCRSRuntime(taskID)

	rt := GetTaskCRSRuntime(taskID, nil)
	var (
		mu     sync.Mutex
		events []string
	)
	rt.SetEventNotifier(func(kind, detail string) {
		mu.Lock()
		events = append(events, kind+":"+detail)
		mu.Unlock()
	})

	ts := NewToolSet(nil, "worker_test")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)

	p := ts.persistPrimitive(12, Primitive{
		Class:      ClassSSRFPivot,
		Name:       "OAST SSRF Confirmed",
		Confidence: "verified",
		Yields:     []Capability{{Type: "OOB_CALLBACK", Key: "SSRF_OAST", Value: "tok_abc"}},
	}, true)
	if p.ID == "" {
		t.Fatal("expected generated primitive ID")
	}

	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, ev := range events {
		if strings.HasPrefix(ev, "crs_primitive_verified:") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected crs_primitive_verified event on verified persistPrimitive, got %v", events)
	}
}

func TestHybridL2_ReconHarvestScopeFilterAndApiContract(t *testing.T) {
	taskID := int64(99302)
	defer CloseTaskCRSRuntime(taskID)

	tmpDir := t.TempDir()
	jsmapDir := filepath.Join(tmpDir, "i1", "jsmap")
	cmdOutDir := filepath.Join(tmpDir, "cmd-output")
	if err := os.MkdirAll(jsmapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cmdOutDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Valid in-scope report + out-of-scope CDN noise
	repBytes := []byte(`{
		"target": "https://api.example.com",
		"discovered_endpoints": [
			{"method": "POST", "url": "https://api.example.com/v1/admin/export"},
			{"method": "GET", "url": "https://cdn.thirdparty.net/tracker.js"}
		],
		"auth_artifacts": {
			"jwt_tokens": ["eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.sig"]
		},
		"technologies": ["Spring Boot"]
	}`)
	if err := os.WriteFile(filepath.Join(jsmapDir, "report.json"), repBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// File inside skipped cmd-output directory must never be harvested
	if err := os.WriteFile(filepath.Join(cmdOutDir, "report.json"), []byte(`{"endpoints":["https://api.example.com/should-skip"]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	rt := GetTaskCRSRuntime(taskID, nil)
	addEp, addAuth, addTech := rt.HarvestReconArtifacts(tmpDir, func(rawURL string) bool {
		return strings.Contains(rawURL, "api.example.com")
	})
	if addEp != 1 || addAuth != 1 || addTech != 1 {
		t.Fatalf("unexpected harvest counts: ep=%d auth=%d tech=%d", addEp, addAuth, addTech)
	}

	// Repeating harvest with unchanged mtime+size is O(1) idempotent
	addEp2, addAuth2, addTech2 := rt.HarvestReconArtifacts(tmpDir, func(rawURL string) bool {
		return strings.Contains(rawURL, "api.example.com")
	})
	if addEp2 != 0 || addAuth2 != 0 || addTech2 != 0 {
		t.Fatalf("expected O(1) mtime cache skip on repeat harvest, got %d/%d/%d", addEp2, addAuth2, addTech2)
	}

	eps := rt.SnapshotEndpoints()
	if len(eps) != 1 || eps[0].URL != "https://api.example.com/v1/admin/export" {
		t.Fatalf("expected only scope-filtered api.example.com endpoint, got %+v", eps)
	}

	if priorities := correlateTechPriorities(rt.PeekTechFingerprints()); len(priorities) == 0 {
		t.Fatal("expected Spring Boot tech priority cue")
	}

	// Verify expanded dimensions are registered cleanly in DimensionOrder & CoverageMatrix
	if got := IntentDimension("", "HTTP request smuggling via ..;/ path normalization"); got != dimParserDiff {
		t.Fatalf("expected dimParserDiff, got %q", got)
	}
	if got := IntentDimension("", "Heap UAF crash from ASan"); got != dimMemory {
		t.Fatalf("expected dimMemory, got %q", got)
	}

	// Test api_contract scope-filtered endpoint ingestion
	_, _ = SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:    "ExampleScope",
		InScopeDomains: []string{"api.example.com"},
	})
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "recon_test")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)
	swagger := `{
		"openapi": "3.0.0",
		"servers": [{"url": "https://api.example.com"}],
		"paths": {
			"/v2/users/export": {
				"get": {"summary": "Export users", "parameters": [{"name": "limit", "in": "query"}]}
			}
		}
	}`
	inRaw, _ := json.Marshal(map[string]any{"contract_json": swagger})
	res, err := ts.apiContract().Call(context.Background(), inRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	outText := res.Flatten()
	if !strings.Contains(outText, "/v2/users/export") {
		t.Fatalf("unexpected api_contract output: %s", outText)
	}
	if len(rt.SnapshotEndpoints()) < 2 {
		t.Fatalf("expected api_contract to enqueue /v2/users/export into CRSRuntime, got %+v", rt.SnapshotEndpoints())
	}
}

func TestHybridL3_ValidatorsSeedPlanesAndOODAHardPlateau(t *testing.T) {
	// 1. Strict binary vs HTTP seed plane separation in forwardStaticSinksToFuzzers
	taskID := int64(99303)
	defer CloseTaskCRSRuntime(taskID)

	rt := GetTaskCRSRuntime(taskID, nil)
	ts := NewToolSet(nil, "static_test")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)

	fwd := forwardStaticSinksToFuzzers(ts, "taint_spec",
		[]string{"db.Query(userInput)", "memcpy(dst, src, len)"},
		[]string{"SQL_SINK", "strcpy"},
		[]string{"/api/v1/orders"},
	)
	if len(fwd) == 0 {
		t.Fatal("expected static sinks to queue into CRS seed planes")
	}
	binSeeds := rt.DrainBinarySeeds(10)
	httpSeeds := rt.DrainHTTPSeeds(10)
	if len(binSeeds) == 0 || len(httpSeeds) == 0 {
		t.Fatalf("expected separated binary (%d) and http (%d) seed queues", len(binSeeds), len(httpSeeds))
	}
	for _, bs := range binSeeds {
		if bs.Kind != "binary" || strings.Contains(string(bs.RawBytes), "db.Query") {
			t.Fatalf("binary plane contaminated with HTTP sink: %+v", bs)
		}
	}
	for _, hs := range httpSeeds {
		if hs.Kind != "http" || hs.Path != "/api/v1/orders" {
			t.Fatalf("http plane malformed or missing endpoint: %+v", hs)
		}
	}

	// 2. OODA hard plateau unblock even when runningCount > 0 at ConsecutiveStagnantRounds >= 5
	tb := GetTaskBlackboard(taskID)
	for i := 0; i < 6; i++ {
		tb.RecordRound(1, 0)
	}
	snap := tb.ComputeSnapshot(rt.PG)
	dec := NewOODALoopEngine().EvaluateForTask(taskID, snap, 1, 2)
	if dec.CurrentState != StatePlateauBreaking {
		t.Fatalf("expected hard plateau unblock at >=5 stagnant rounds even with active intents, got %s", dec.CurrentState)
	}

	// 3. Expanded Cairn programmatic validators (SSTI & Path Traversal)
	reDynMul := regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("q")
		if m := reDynMul.FindStringSubmatch(p); len(m) == 3 {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			_, _ = w.Write([]byte("rendered=" + strconv.Itoa(a*b)))
			return
		}
		if strings.Contains(p, "etc/passwd") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	sstiRes := validators.RunSSTI(context.Background(), srv.Client(), srv.URL+"?q=1", "q", "tok1")
	if sstiRes.Verdict != validators.VerdictPass || sstiRes.Marker == "" {
		t.Fatalf("expected RunSSTI pass, got %+v", sstiRes)
	}
	travRes := validators.RunTraversal(context.Background(), srv.Client(), srv.URL+"?q=1", "q", "tok2")
	if travRes.Verdict != validators.VerdictPass || travRes.Marker == "" {
		t.Fatalf("expected RunTraversal pass, got %+v", travRes)
	}

	// 4. Validate toWSLPath keeps Driller corpus & out directories clean on Windows
	wslOut := toWSLPath(`C:\Users\snave\Music\ARTEX\driller_out`)
	if !strings.HasPrefix(wslOut, "/mnt/c/") && !strings.HasPrefix(wslOut, "/") {
		t.Fatalf("unexpected toWSLPath result: %s", wslOut)
	}
}

func TestHybridL4_MitigatedConsumedAndLoopSafeChains(t *testing.T) {
	taskID := int64(99304)
	defer CloseTaskCRSRuntime(taskID)

	pg := NewPrimitiveGraph()
	leak := pg.Register(Primitive{
		Class:      ClassInfoLeak,
		Name:       "Heap ASLR Pointer Leak",
		Confidence: "verified",
		Yields:     []Capability{{Type: "BASE_ADDRESS", Key: "LIBC_BASE", Value: "0x7f0000"}},
	})
	uaf := pg.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "Parser UAF Write",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "BASE_ADDRESS", Key: "LIBC_BASE"}},
		Yields:     []Capability{{Type: "PRIMITIVE", Key: "ARBITRARY_WRITE", Value: "got"}},
	})
	rceGoal := pg.Register(Primitive{
		Class:      ClassCodeExecution,
		Name:       "Control Flow Hijack RCE",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "PRIMITIVE", Key: "ARBITRARY_WRITE"}},
	})
	mitigatedRCE := pg.Register(Primitive{
		Class:      ClassCodeExecution,
		Name:       "Patched Stack Overflow",
		Confidence: "verified",
		State:      "mitigated",
	})

	// Mitigated primitives must not appear in FindChains or AvailableCapabilities
	chains := pg.FindChains(ClassCodeExecution)
	for _, ch := range chains {
		if ch.GoalPrimitive.ID == mitigatedRCE.ID {
			t.Fatalf("mitigated primitive must never produce a chain: %+v", ch)
		}
	}
	if len(chains) != 1 || chains[0].GoalPrimitive.ID != rceGoal.ID {
		t.Fatalf("expected 1 active chain toward rceGoal (%s), got %+v", rceGoal.ID, chains)
	}

	// Settling/consuming top-level goal removes it from ReadyChains while keeping its Yields intact for downstream use
	pg.UpdateState(uaf.ID, "consumed")
	caps := pg.AvailableCapabilities()
	if _, ok := caps["PRIMITIVE:ARBITRARY_WRITE"]; !ok {
		t.Fatalf("consumed intermediate %s must retain Yields for downstream chains, caps=%+v", leak.ID, caps)
	}

	tb := GetTaskBlackboard(taskID)
	tb.MarkChainSettled(rceGoal.ID)
	snap := tb.ComputeSnapshot(pg)
	for _, rc := range snap.ReadyChains {
		if rc.GoalPrimitive.ID == rceGoal.ID {
			t.Fatalf("settled chain %s must not remain in ReadyChains (prevents infinite re-dispatch loop)", rceGoal.ID)
		}
	}

	// Explicit single-hop ReadyChain must NOT suppress compositional InfoLeak -> MemoryCorruption synthesis
	pg2 := NewPrimitiveGraph()
	authDirect := pg2.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "Direct Admin Token Bypass",
		Confidence: "verified",
	})
	compLeak := pg2.Register(Primitive{
		Class:      ClassInfoLeak,
		Name:       "Unlinked ASLR Info Leak",
		Confidence: "verified",
	})
	compMem := pg2.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "Unlinked Heap Overflow",
		Confidence: "verified",
	})
	tb2 := NewTaskBlackboard(taskID + 100)
	defer CloseTaskCRSRuntime(taskID + 100)
	snap2 := tb2.ComputeSnapshot(pg2)
	sawAuth := false
	sawCompMem := false
	for _, rc := range snap2.ReadyChains {
		if rc.GoalPrimitive.ID == authDirect.ID {
			sawAuth = true
		}
		if rc.GoalPrimitive.ID == compMem.ID && len(rc.Steps) == 2 && rc.Steps[0].ID == compLeak.ID {
			sawCompMem = true
		}
	}
	if !sawAuth || !sawCompMem {
		t.Fatalf("expected both explicit authDirect (%v) and compositional compLeak->compMem (%v) in ReadyChains, got %+v",
			sawAuth, sawCompMem, snap2.ReadyChains)
	}
}

func TestHybridL5_CheckpointRecoveryAndPrematureStopGuard(t *testing.T) {
	taskID := int64(99305)
	defer CloseTaskCRSRuntime(taskID)

	tmpRoot := t.TempDir()
	rt := GetTaskCRSRuntime(taskID, nil)
	rt.SetWorkRoot(tmpRoot)

	// Checkpoint writes config without raw passwords/cookies
	rt.QueueEndpoint(CRSSeedEndpoint{Method: "POST", URL: "https://api.example.com/checkout", Source: "crawl"})
	rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "jwt", PrincipalTier: "admin", Header: "Authorization", Value: "Bearer secret-raw-jwt"})
	rt.SaveFuzzCheckpoint(FuzzCheckpointSpec{
		SessionID:  "fz_ckpt",
		Binary:     "/bin/target",
		CorpusDir:  tmpRoot,
		Engine:     "libfuzzer",
		MaxTime:    300,
		PlateauSec: 45,
	})

	cpPath := filepath.Join(tmpRoot, "shared", "crs_checkpoint.json")
	raw, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("expected checkpoint written to %s: %v", cpPath, err)
	}
	if strings.Contains(string(raw), "secret-raw-jwt") {
		t.Fatal("checkpoint persisted raw secret token; must store only credential-free AuthProfileRefs")
	}

	// Verify Layer 1 Premature-Stop Guard blocks completion with NON-EMPTY rejection when
	// CRS queues or unsettled high-impact ReadyChains exist (even without PostgreSQL ExplorationStore),
	// and enforces dimMemory gaps + attempted-intent-only waivers.
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)
	pg := rt.PG
	if pg == nil {
		pg = NewPrimitiveGraph()
		ts.SetPrimitiveGraph(pg)
	}
	if !rt.HasPendingWork() {
		t.Fatal("expected rt.HasPendingWork() true when pending endpoints are queued")
	}
	if blockMsg := ts.checkCompletionObligations(context.Background()); !strings.Contains(blockMsg, "CRS") {
		t.Fatalf("expected non-empty CRS obligation block while endpoint queued, got: %q", blockMsg)
	}
	rt.DrainEndpoints(10)
	if rt.HasPendingWork() {
		t.Fatal("expected rt.HasPendingWork() false after queues drained and no running sessions")
	}

	// Register an unsettled ClassCodeExecution ReadyChain and confirm non-empty rejection
	rcePrim := pg.Register(Primitive{
		Class:      ClassCodeExecution,
		Name:       "Unexploited Command Execution Primitive",
		Confidence: "verified",
	})
	if blockMsg := ts.checkCompletionObligations(context.Background()); !strings.Contains(blockMsg, rcePrim.Name) {
		t.Fatalf("expected non-empty ReadyChain obligation block for %s, got: %q", rcePrim.Name, blockMsg)
	}

	// Final deadline clock must override pending obligations cleanly
	finalCtx := WithTaskClock(context.Background(), TaskClock{DeadlineUnix: 1, Final: true})
	if msg := ts.checkCompletionObligations(finalCtx); msg != "" {
		t.Fatalf("expected Final taskClock to allow settlement, got: %s", msg)
	}

	// Settling the ReadyChain clears the obligation
	GetTaskBlackboard(taskID).MarkChainSettled(rcePrim.ID)
	if msg := ts.checkCompletionObligations(context.Background()); msg != "" {
		t.Fatalf("expected settled ReadyChain to clear obligations, got: %q", msg)
	}

	// dimMemory gap must trigger coverage obligation on service/binary assets
	memGapMatrix := &CoverageMatrix{
		TopGaps: []CoverageGap{
			{AssetType: "binary", Dimension: dimMemory, Untested: 2, Samples: []string{"/usr/local/bin/parser"}},
		},
	}
	if msg := checkCoverageGapObligation(memGapMatrix); msg == "" || !strings.Contains(msg, "binary") {
		t.Fatalf("expected dimMemory coverage gap obligation for binary asset, got: %q", msg)
	}

	// Keyword waiver ("阻塞"/"无法验证") must NOT bypass L3/L4 validation without a real attempted/blocked intent
	shallowNode := &db.Node{ID: 42, Kind: db.KindFinding, Payload: []byte(`{"vulnclass":"sqli"}`)}
	if isShallowFindingWaived(shallowNode, "因无法验证阻塞跳过", nil, nil) {
		t.Fatal("expected keyword-only shallow waiver to be rejected when no exploitation intent/reflection attempted")
	}
	realBlockedRef := []db.IntentReflection{
		{IntentID: 77, Dimension: dimInjection, TerminalState: "exhausted", TerminalReason: "WAF 持续阻塞", ToolCalls: 4},
	}
	if !isShallowFindingWaived(shallowNode, "因外部约束阻塞无法验证", nil, realBlockedRef) {
		t.Fatal("expected shallow waiver to be accepted when an exhausted exploitation reflection with ToolCalls>0 exists")
	}
}
