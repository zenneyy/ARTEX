package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestClosedLoop_CRSRuntimeWakeupAndPause(t *testing.T) {
	taskID := int64(99201)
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

	// 1. FuzzManager crash & stagnation fire non-blocking coalesced planner wakeups + crash primitive registration
	seedFile := filepath.Join(t.TempDir(), "crash_input.bin")
	_, fzCancel := context.WithCancel(context.Background())
	defer fzCancel()
	rt.FuzzMgr.mu.Lock()
	rt.FuzzMgr.sessions["fz_1"] = &managedFuzzSession{
		sessionID: "fz_1",
		cancel:    fzCancel,
		eventCh:   make(chan map[string]any, 16),
		done:      make(chan struct{}),
		latestTelemetry: &FuzzTelemetry{
			SessionID: "fz_1",
			IsRunning: true,
		},
	}
	rt.FuzzMgr.mu.Unlock()

	rt.FuzzMgr.processEvent("fz_1", map[string]any{
		"event":            "CRASH_DETECTED",
		"crash_type":       "heap-buffer-overflow",
		"fault_address":    "0x41414141",
		"trace_excerpt":    "ERROR: AddressSanitizer: heap-buffer-overflow at parse_hdr+0x10",
		"crash_input_path": seedFile,
	})
	rt.FuzzMgr.processEvent("fz_1", map[string]any{
		"event":              "STAGNATION_EVENT",
		"stagnation_seconds": 35.0,
		"corpus_dir":         "/tmp/corpus",
	})

	// Give async crash ingestion goroutine a moment to register candidate primitive
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(rt.PG.List()) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(rt.PG.List()) == 0 {
		t.Fatalf("expected CRASH_DETECTED to auto-register observed Primitive on PG")
	}

	// 2. APIFuzzManager anomaly + stagnation emit distinct events
	_, apCancel := context.WithCancel(context.Background())
	defer apCancel()
	apSess := &managedAPIFuzzSession{
		sessionID:        "api_1",
		baseURL:          "http://127.0.0.1:1",
		cancel:           apCancel,
		done:             make(chan struct{}),
		anomalyByDedup:   make(map[string]int),
		baselineByEP:     make(map[string]int),
		baselineBodies:   make(map[string]string),
		ownerByPath:      make(map[string]*apiOwnerRecord),
		anonBlocked:      make(map[string]bool),
		authFailsByRole:  make(map[string]int),
		telemetry:        APIFuzzTelemetry{SessionID: "api_1", IsRunning: true, Status: "running"},
	}
	rt.APIFuzzMgr.mu.Lock()
	rt.APIFuzzMgr.sessions["api_1"] = apSess
	rt.APIFuzzMgr.mu.Unlock()

	rt.APIFuzzMgr.recordAnomaly(apSess, apiBrainProbe{EndpointID: "GET:/v1/users"}, "GET", "http://127.0.0.1/v1/users", "/v1/users", 500, 200, 10, "sqli_5xx_leak", "high", "psqlexception", `{"error":"PSQLException"}`)

	mu.Lock()
	gotCount := len(events)
	gotJoined := strings.Join(events, "\n")
	events = nil
	mu.Unlock()

	if gotCount < 3 || !strings.Contains(gotJoined, "crs_fuzz_crash:") || !strings.Contains(gotJoined, "crs_fuzz_stagnation:") || !strings.Contains(gotJoined, "crs_api_anomaly:") {
		t.Fatalf("expected crash, stagnation, and api_anomaly wakeups, got (%d): %s", gotCount, gotJoined)
	}

	// 3. PauseTaskCRSDaemons must suppress teardown wakeups while preserving PrimitiveGraph
	PauseTaskCRSDaemons(taskID)
	rt.FuzzMgr.processEvent("fz_1", map[string]any{"event": "STAGNATION_EVENT", "stagnation_seconds": 99.0})
	rt.APIFuzzMgr.recordAnomaly(apSess, apiBrainProbe{EndpointID: "GET:/v1/other"}, "GET", "http://127.0.0.1/v1/other", "/v1/other", 500, 200, 5, "sqli_5xx_leak", "high", "ora", `ORA-00933`)

	mu.Lock()
	pausedEvents := len(events)
	mu.Unlock()
	if pausedEvents != 0 {
		t.Fatalf("expected 0 events while paused/suppressing teardown, got %d", pausedEvents)
	}
	if len(rt.PG.List()) == 0 {
		t.Fatalf("expected PauseTaskCRSDaemons to preserve registered PG primitives")
	}

	// 4. ResumeTaskCRSDaemons restores event wakeups cleanly
	ResumeTaskCRSDaemons(taskID)
	rt.EmitEvent("crs_api_stagnation", "resume_chk", "session=api_1 resumed")
	mu.Lock()
	resumedEvents := len(events)
	mu.Unlock()
	if resumedEvents != 1 {
		t.Fatalf("expected resumed event emission to work, got %d events", resumedEvents)
	}
}

func TestClosedLoop_UnifiedVerifierMarkersAndVariants(t *testing.T) {
	markers := []struct {
		marker string
		want   string
	}{
		{"validate:a1b2c3d4:pass", "validate:a1b2c3d4:pass"},
		{"povverify:deadbeef:pass", "povverify:deadbeef:pass"},
		{"burpverify:0123abcd:pass", "burpverify:0123abcd:pass"},
		{"apifuzz:feedface:pass", "apifuzz:feedface:pass"},
		{"no valid marker here", ""},
	}
	for _, tc := range markers {
		if got := ValidateMarkerFromEvidence("proof output " + tc.marker + " end"); got != tc.want {
			t.Errorf("ValidateMarkerFromEvidence(%q) = %q, want %q", tc.marker, got, tc.want)
		}
	}

	// ToolOutputLedger accepts verbatim copied validation_marker line from verifier JSON output
	ledger := NewToolOutputLedger()
	toolOut := `{"verified":true,"validation_marker":"povverify:cafebabe:pass","oracle_status":"crash_reproduced"}`
	ledger.Add(toolOut)
	evidence := `"validation_marker":"povverify:cafebabe:pass"`
	matched, total := ledger.VerifyEvidence(evidence)
	if matched != 1 || total != 1 {
		t.Fatalf("expected ToolOutputLedger to verify copied marker line verbatim, got matched=%d total=%d", matched, total)
	}

	// Binary/C++ tech-stack fallback in variantCandidates (when rootDomain=="" and simhash==0)
	origSim := SimilarEndpointsFn
	origTech := SimilarTechEndpointsFn
	origInfo := FindingAssetInfoFn
	origEnabled := VariantIntentsEnabledFn
	defer func() {
		SimilarEndpointsFn = origSim
		SimilarTechEndpointsFn = origTech
		FindingAssetInfoFn = origInfo
		VariantIntentsEnabledFn = origEnabled
	}()

	var techCalled bool
	SimilarEndpointsFn = func(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]db.Asset, error) {
		return nil, nil
	}
	SimilarTechEndpointsFn = func(taskID int64, techs []string, excludeID int64, limit int) ([]db.Asset, error) {
		techCalled = true
		return []db.Asset{{ID: 77, Domain: "sibling-parser-bin", Technologies: []string{"C", "libpng"}}}, nil
	}
	cands := variantCandidates(42, "", 0, []string{"C", "libpng"}, 10)
	if !techCalled || len(cands) != 1 || cands[0].kind != "tech_stack" || cands[0].asset.ID != 77 {
		t.Fatalf("expected binary tech_stack fallback variant candidate #77, got techCalled=%v cands=%+v", techCalled, cands)
	}
}

func TestClosedLoop_RecordRoundIsolationAndSixWayOODA(t *testing.T) {
	taskID := int64(99202)
	defer CloseTaskCRSRuntime(taskID)

	ts := NewToolSet(nil, "planner-isolation")
	ts.SetTaskID(taskID)
	rt := GetTaskCRSRuntime(taskID, nil)
	ts.AttachCRSRuntime(rt)

	tb := GetTaskBlackboard(taskID)
	tb.ResetStagnation()

	// Calling graphOverviewData multiple times (like Worker startups) MUST NOT inflate stagnation!
	for i := 0; i < 6; i++ {
		_ = ts.graphOverviewData()
	}
	if stag := tb.StagnationInfo(); stag.ConsecutiveStagnantRounds != 0 || stag.IsPlateaued {
		t.Fatalf("graphOverviewData inflated stagnation unexpectedly: %+v", stag)
	}

	// recordPlanningRound increments strictly once per real planning round
	for i := 1; i <= 5; i++ {
		ov := ts.graphOverviewData()
		ts.recordPlanningRound(ov)
		stag := tb.StagnationInfo()
		if stag.ConsecutiveStagnantRounds != i {
			t.Fatalf("round %d: expected ConsecutiveStagnantRounds=%d, got %d", i, i, stag.ConsecutiveStagnantRounds)
		}
		if i == 4 && stag.SuggestedPivot != "pivot_to_burp_manual_repeater_and_oob" {
			t.Fatalf("round 4 must keep pivot_to_burp_manual_repeater_and_oob, got %q", stag.SuggestedPivot)
		}
		if i == 5 && stag.SuggestedPivot != "pivot_to_api_fuzzbrain" {
			t.Fatalf("round 5 must schedule pivot_to_api_fuzzbrain, got %q", stag.SuggestedPivot)
		}
	}

	// EvaluateForTask redirects Web/API campaigns away from concolic_angr to pivot_to_api_fuzzbrain
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"openapi":"3.0.3","paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"ok":true}`) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, _ = SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:        "closed-loop-ooda",
		InScopeDomains:     []string{"127.0.0.1"},
		DisallowPrivateIPs: false,
	})
	defer CleanupTaskBountyGovernor(taskID)

	tmpDir := t.TempDir()
	harnessFile := filepath.Join(tmpDir, "harness.json")
	_ = writeSharedGroupFile(harnessFile, []byte(`{"base_url":"`+srv.URL+`","targets":[{"endpoint_id":"GET:/health","method":"GET","path":"/health"}]}`))
	ts.SetRunDir(filepath.Join(tmpDir, "tasks", "99202", "i1"))
	if _, err := ts.apiFuzzStartDaemon().Call(context.Background(), json.RawMessage(`{"harness_path":`+mustJSON(harnessFile)+`,"session_id":"ooda_api_s1","max_requests":30,"max_time":10}`), nil); err != nil {
		t.Fatalf("apiFuzzStartDaemon failed: %v", err)
	}
	defer func() { _, _ = rt.APIFuzzMgr.StopSession("ooda_api_s1") }()

	snap := tb.ComputeSnapshot(rt.PG)
	snap.Stagnation.IsPlateaued = true
	snap.Stagnation.SuggestedPivot = "pivot_to_concolic_angr"
	dec := NewOODALoopEngine().EvaluateForTask(taskID, snap, 0, 0)
	if dec.BreakthroughAction != "pivot_to_api_fuzzbrain" || dec.TargetSpecialist != RoleFuzzer {
		t.Fatalf("expected EvaluateForTask to redirect API target stagnation to pivot_to_api_fuzzbrain -> RoleFuzzer, got %+v", dec)
	}

	// Test direct breakthrough seed injection + static sink handoff into active APIFuzzMgr session
	var injected atomic.Int32
	if inj := injectBreakthroughSeeds(taskID, "pivot_to_api_fuzzbrain", []string{"/v2/internal"}); len(inj) == 0 {
		t.Fatalf("expected injectBreakthroughSeeds to push seeds into live APIFuzzMgr session")
	} else {
		injected.Add(1)
	}
	fwd := forwardStaticSinksToFuzzers(ts, "cpg_scan_taint_paths", []string{"cmd_exec"}, []string{"system"}, []string{"/api/exec"})
	if len(fwd) == 0 || injected.Load() == 0 {
		t.Fatalf("expected forwardStaticSinksToFuzzers to push tainted endpoint into active APIFuzzMgr session, got %+v", fwd)
	}
}

func TestClosedLoop_SettlementExclusions(t *testing.T) {
	mustDisabled := []string{
		"fuzz_start_daemon",
		"fuzz_start_protocol_daemon",
		"fuzz_inject_seed",
		"fuzz_cmp_mutate",
		"api_ingest_surface",
		"api_synthesize_viable_harness",
		"api_fuzz_start_daemon",
		"api_fuzz_inject_seed",
		"web_burp_active_scan",
		"web_burp_send_intruder",
		"web_crawl_spa",
		"web_test_auth_matrix",
		"c2_listener_start",
		"c2_task",
		"validate_finding",
	}
	for _, name := range mustDisabled {
		if IsSettlementAllowedTool(name) {
			t.Errorf("expected tool %q to be disabled during hard budget settlement", name)
		}
	}

	mustAllowed := []string{
		"fuzz_status_daemon",
		"fuzz_stop_daemon",
		"fuzz_triage_crash",
		"fuzz_dedup_crashes",
		"api_fuzz_status_daemon",
		"api_fuzz_stop_daemon",
		"api_fuzz_triage_anomaly",
		"web_burp_verify_issue",
		"sandbox_verify_deterministic_pov",
		"report_finding",
		"record_fact",
		"record_primitive",
	}
	for _, name := range mustAllowed {
		if !IsSettlementAllowedTool(name) {
			t.Errorf("expected triage/settlement tool %q to remain enabled during wrapup", name)
		}
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
