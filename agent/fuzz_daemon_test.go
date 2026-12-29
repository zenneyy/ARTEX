package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFuzzManager_Lifecycle(t *testing.T) {
	mgr := NewFuzzManager()

	// List sessions should be empty
	sessions := mgr.ListSessions()
	if len(sessions) != 0 {
		t.Fatalf("Expected 0 sessions, got %d", len(sessions))
	}

	// GetStatus on nonexistent session should error
	_, err := mgr.GetStatus("nonexistent")
	if err == nil {
		t.Fatal("Expected error for nonexistent session")
	}

	// InjectSeed on nonexistent session should error
	_, err = mgr.InjectSeed("nonexistent", []byte("test"), "")
	if err == nil {
		t.Fatal("Expected error for nonexistent session")
	}

	// StopSession on nonexistent session should error
	_, err = mgr.StopSession("nonexistent")
	if err == nil {
		t.Fatal("Expected error for nonexistent session")
	}
}

func TestFuzzManager_SeedInjection(t *testing.T) {
	mgr := NewFuzzManager()
	corpusDir := t.TempDir()

	// Start a session with a dummy binary that just sleeps
	// (we can't actually run a fuzzer in tests, but we can test injection logic)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create a dummy script that sleeps
	dummyScript := filepath.Join(t.TempDir(), "dummy_fuzzer.py")
	err := os.WriteFile(dummyScript, []byte(`
import sys, time
time.sleep(30)
`), 0o644)
	if err != nil {
		t.Fatal(err)
	}

	tel, err := mgr.StartSession(ctx, "test_sess_1", "python", corpusDir, "libfuzzer", "", 10, 5, "", []string{dummyScript})
	if err != nil {
		t.Fatalf("Failed to start session: %v", err)
	}
	if tel.SessionID != "test_sess_1" {
		t.Errorf("Expected session_id=test_sess_1, got %s", tel.SessionID)
	}

	// Duplicate session should fail
	_, err = mgr.StartSession(ctx, "test_sess_1", "python", corpusDir, "libfuzzer", "", 10, 5, "", nil)
	if err == nil {
		t.Fatal("Expected error for duplicate session ID")
	}

	// Give it a moment to start
	time.Sleep(500 * time.Millisecond)

	// Inject a seed
	seedData := []byte("AAAA\x00BBBB\xff\xff")
	result, err := mgr.InjectSeed("test_sess_1", seedData, "test_inject")
	if err != nil {
		t.Fatalf("Seed injection failed: %v", err)
	}
	if result["status"] != "injected" {
		t.Errorf("Expected status=injected, got %v", result["status"])
	}
	seedPath, _ := result["seed_path"].(string)
	if seedPath == "" {
		t.Fatal("Missing seed_path in injection result")
	}

	// Verify the seed was written
	written, err := os.ReadFile(seedPath)
	if err != nil {
		t.Fatalf("Failed to read injected seed: %v", err)
	}
	if string(written) != string(seedData) {
		t.Errorf("Seed content mismatch: got %q, want %q", written, seedData)
	}

	// Get status
	status, err := mgr.GetStatus("test_sess_1")
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if status.SeedsInjected != 1 {
		t.Errorf("Expected 1 seed injected, got %d", status.SeedsInjected)
	}

	// List sessions
	sessions := mgr.ListSessions()
	if len(sessions) != 1 {
		t.Fatalf("Expected 1 session, got %d", len(sessions))
	}

	// Stop the session
	summary, err := mgr.StopSession("test_sess_1")
	if err != nil {
		t.Fatalf("StopSession failed: %v", err)
	}
	if summary.Status != "stopped" {
		t.Errorf("Expected status=stopped, got %s", summary.Status)
	}

	// Session should no longer exist
	sessions = mgr.ListSessions()
	if len(sessions) != 0 {
		t.Errorf("Expected 0 sessions after stop, got %d", len(sessions))
	}
}

func TestFuzzTelemetryTypes(t *testing.T) {
	// Verify FuzzTelemetry serializes to JSON correctly
	tel := FuzzTelemetry{
		SessionID:       "test_123",
		IsRunning:       true,
		PID:             12345,
		Engine:          "libfuzzer",
		RuntimeSeconds:  42.5,
		TotalExecs:      100000,
		ExecsPerSec:     2500,
		CurrentCoverage: 350,
		PeakFeatures:    800,
		CorpusCount:     120,
		RSSMB:           64,
		IsStagnated:     false,
		SecsSinceNewCov: 5.2,
		CovRatePerSec:   1.5,
		SeedsInjected:   3,
		CrashesFound:    1,
	}

	data, err := json.Marshal(tel)
	if err != nil {
		t.Fatalf("Failed to marshal FuzzTelemetry: %v", err)
	}

	var decoded FuzzTelemetry
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal FuzzTelemetry: %v", err)
	}

	if decoded.SessionID != "test_123" {
		t.Errorf("SessionID mismatch: got %s", decoded.SessionID)
	}
	if decoded.CurrentCoverage != 350 {
		t.Errorf("CurrentCoverage mismatch: got %d", decoded.CurrentCoverage)
	}
	if decoded.ExecsPerSec != 2500 {
		t.Errorf("ExecsPerSec mismatch: got %d", decoded.ExecsPerSec)
	}
}

func TestFuzzCrashEventSerialization(t *testing.T) {
	crash := FuzzCrash{
		Event:          "CRASH_DETECTED",
		CrashType:      "heap-use-after-free",
		FaultAddress:   "0x602000000010",
		TraceExcerpt:   "ERROR: AddressSanitizer: heap-use-after-free...",
		CrashInputPath: "/tmp/crash-abc123",
		Timestamp:      "2026-11-29T22:00:00Z",
	}

	data, err := json.Marshal(crash)
	if err != nil {
		t.Fatalf("Failed to marshal FuzzCrash: %v", err)
	}

	var decoded FuzzCrash
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal FuzzCrash: %v", err)
	}

	if decoded.CrashType != "heap-use-after-free" {
		t.Errorf("CrashType mismatch: got %s", decoded.CrashType)
	}
	if decoded.FaultAddress != "0x602000000010" {
		t.Errorf("FaultAddress mismatch: got %s", decoded.FaultAddress)
	}
}

func TestFuzzDaemonTool_StartDaemon(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	mgr := NewFuzzManager()
	ts.SetFuzzManager(mgr)
	tool := ts.fuzzStartDaemon()

	if tool.Name() != "fuzz_start_daemon" {
		t.Errorf("Expected tool name fuzz_start_daemon, got %s", tool.Name())
	}

	// Verify tool description is non-empty
	if tool.Description() == "" {
		t.Error("Tool description should not be empty")
	}
}

func TestFuzzDaemonTool_StatusDaemon(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	mgr := NewFuzzManager()
	ts.SetFuzzManager(mgr)
	tool := ts.fuzzStatusDaemon()

	ctx := context.Background()

	// Status on nonexistent session
	inJSON, _ := json.Marshal(map[string]any{"session_id": "doesnt_exist"})
	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode: %v; raw=%s", err, res.Flatten())
	}

	// Should report an error for nonexistent session
	if _, hasErr := out["error"]; !hasErr {
		t.Error("Expected error for nonexistent session")
	}
}

func TestFuzzDaemonTool_InjectSeed(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	mgr := NewFuzzManager()
	ts.SetFuzzManager(mgr)
	tool := ts.fuzzInjectSeed()

	ctx := context.Background()

	// Inject without seed data should error
	inJSON, _ := json.Marshal(map[string]any{"session_id": "test"})
	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	if _, hasErr := out["error"]; !hasErr {
		t.Error("Expected error when no seed data provided")
	}

	// Inject with valid hex
	testHex := hex.EncodeToString([]byte("test_payload"))
	inJSON, _ = json.Marshal(map[string]any{
		"session_id": "nonexistent",
		"seed_hex":   testHex,
		"label":      "test",
	})
	res, err = tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	// Should error because session doesn't exist, not because of input parsing
	if errMsg, _ := out["error"].(string); errMsg == "" {
		t.Error("Expected session-not-found error")
	}
}

func TestFuzzDaemonTool_StopDaemon(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	mgr := NewFuzzManager()
	ts.SetFuzzManager(mgr)
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.fuzzStopDaemon()

	if tool.Name() != "fuzz_stop_daemon" {
		t.Errorf("Expected tool name fuzz_stop_daemon, got %s", tool.Name())
	}

	ctx := context.Background()
	inJSON, _ := json.Marshal(map[string]any{"session_id": "doesnt_exist"})
	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	if _, hasErr := out["error"]; !hasErr {
		t.Error("Expected error for nonexistent session")
	}
}

func TestFuzzDaemonTool_ListSessions(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	mgr := NewFuzzManager()
	ts.SetFuzzManager(mgr)
	tool := ts.fuzzListSessions()

	ctx := context.Background()
	inJSON, _ := json.Marshal(map[string]any{})
	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode: %v", err)
	}

	count, _ := out["count"].(float64)
	if int(count) != 0 {
		t.Errorf("Expected 0 sessions, got %v", count)
	}
}

func TestFuzzDaemonTool_CorpusForge(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	tool := ts.fuzzCorpusForge()

	if tool.Name() != "fuzz_corpus_forge" {
		t.Errorf("Expected tool name fuzz_corpus_forge, got %s", tool.Name())
	}

	ctx := context.Background()
	tmpDir := t.TempDir()

	inJSON, _ := json.Marshal(map[string]any{
		"out_dir": tmpDir,
		"proto":   "json",
		"tokens":  []string{"secret", "admin"},
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", out)
	}

	corpusCount, _ := out["corpus_count"].(float64)
	if int(corpusCount) == 0 {
		t.Error("Expected nonzero corpus count")
	}

	// Verify corpus dir and dict file were created
	corpusDir := filepath.Join(tmpDir, "corpus")
	entries, err := os.ReadDir(corpusDir)
	if err != nil {
		t.Fatalf("Failed to read corpus dir: %v", err)
	}
	if len(entries) == 0 {
		t.Error("Expected seed files in corpus dir")
	}

	dictFile := filepath.Join(tmpDir, "tokens.dict")
	if _, err := os.Stat(dictFile); os.IsNotExist(err) {
		t.Error("Expected tokens.dict to exist")
	}
}

func TestFuzzDaemonPythonScript_Parsable(t *testing.T) {
	// Verify the Python daemon script can at least be parsed without syntax errors
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "fuzz_daemon.py")
	if _, err := os.Stat(scriptPath); os.IsNotExist(err) {
		t.Skip("fuzz_daemon.py not found in working directory")
	}

	// python -c "import ast; ast.parse(open('...').read())"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, resolvePythonBin(), "-c",
		"import ast; ast.parse(open(r'"+scriptPath+"').read()); print('OK')").CombinedOutput()
	if err != nil {
		t.Fatalf("fuzz_daemon.py has syntax errors: %v\n%s", err, out)
	}
	if string(out) == "" || string(out)[:2] != "OK" {
		t.Errorf("Unexpected parse output: %s", out)
	}
}

func TestFuzzManager_ProcessEvent_Crash(t *testing.T) {
	mgr := NewFuzzManager()

	// Manually create a session for event processing testing
	sess := &managedFuzzSession{
		sessionID: "evt_test",
		started:   time.Now(),
		eventCh:   make(chan map[string]any, 64),
		done:      make(chan struct{}),
		latestTelemetry: &FuzzTelemetry{
			SessionID: "evt_test",
			IsRunning: true,
		},
	}

	mgr.mu.Lock()
	mgr.sessions["evt_test"] = sess
	mgr.mu.Unlock()

	// Simulate a crash event
	crashEvt := map[string]any{
		"event":            "CRASH_DETECTED",
		"crash_type":       "heap-buffer-overflow",
		"fault_address":    "0x7fff12340000",
		"trace_excerpt":    "ERROR: AddressSanitizer: heap-buffer-overflow...",
		"crash_input_path": "/tmp/crash-deadbeef",
		"timestamp":        "2026-11-29T22:00:00Z",
	}
	mgr.processEvent("evt_test", crashEvt)

	sess.mu.Lock()
	if len(sess.crashes) != 1 {
		t.Fatalf("Expected 1 crash, got %d", len(sess.crashes))
	}
	c := sess.crashes[0]
	if c.CrashType != "heap-buffer-overflow" {
		t.Errorf("CrashType: got %s", c.CrashType)
	}
	if c.FaultAddress != "0x7fff12340000" {
		t.Errorf("FaultAddress: got %s", c.FaultAddress)
	}
	if sess.latestTelemetry.CrashesFound != 1 {
		t.Errorf("CrashesFound: got %d", sess.latestTelemetry.CrashesFound)
	}
	sess.mu.Unlock()

	// Simulate a stagnation event
	stagEvt := map[string]any{
		"event":              "STAGNATION_EVENT",
		"stagnation_seconds": float64(65),
		"corpus_dir":         "/tmp/corpus",
		"timestamp":          "2026-11-29T22:01:00Z",
		"last_coverage":      map[string]any{"edge_cov": float64(142)},
	}
	mgr.processEvent("evt_test", stagEvt)

	sess.mu.Lock()
	if len(sess.stagnationEvents) != 1 {
		t.Fatalf("Expected 1 stagnation event, got %d", len(sess.stagnationEvents))
	}
	if sess.latestTelemetry.IsStagnated != true {
		t.Error("Expected IsStagnated=true")
	}
	sess.mu.Unlock()

	// Simulate a telemetry update
	telEvt := map[string]any{
		"is_running":       true,
		"total_execs":      float64(50000),
		"execs_per_sec":    float64(1500),
		"current_coverage": float64(200),
		"peak_features":    float64(500),
		"corpus_count":     float64(80),
		"rss_mb":           float64(48),
	}
	mgr.processEvent("evt_test", telEvt)

	sess.mu.Lock()
	if sess.latestTelemetry.TotalExecs != 50000 {
		t.Errorf("TotalExecs: got %d", sess.latestTelemetry.TotalExecs)
	}
	if sess.latestTelemetry.CurrentCoverage != 200 {
		t.Errorf("CurrentCoverage: got %d", sess.latestTelemetry.CurrentCoverage)
	}
	if sess.latestTelemetry.ExecsPerSec != 1500 {
		t.Errorf("ExecsPerSec: got %d", sess.latestTelemetry.ExecsPerSec)
	}
	sess.mu.Unlock()

	// Simulate stop event
	stopEvt := map[string]any{
		"status":           "stopped",
		"is_running":       false,
		"exit_code":        float64(0),
		"total_execs":      float64(100000),
		"current_coverage": float64(300),
		"coverage_progression": map[string]any{
			"initial_edges": float64(0),
			"final_edges":   float64(300),
		},
	}
	mgr.processEvent("evt_test", stopEvt)

	sess.mu.Lock()
	if sess.finalSummary == nil {
		t.Fatal("Expected finalSummary to be set")
	}
	if sess.finalSummary.Status != "stopped" {
		t.Errorf("Summary Status: got %s", sess.finalSummary.Status)
	}
	if sess.finalSummary.CoverageProgression == nil {
		t.Error("Expected coverage_progression in summary")
	}
	sess.mu.Unlock()
}

func TestWorkerTools_IncludesFuzzDaemon(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expectedTools := map[string]bool{
		"fuzz_start_daemon":  false,
		"fuzz_status_daemon": false,
		"fuzz_inject_seed":   false,
		"fuzz_stop_daemon":   false,
		"fuzz_list_sessions": false,
		"fuzz_corpus_forge":  false,
	}

	for _, tool := range tools {
		if _, ok := expectedTools[tool.Name()]; ok {
			expectedTools[tool.Name()] = true
		}
	}

	for name, found := range expectedTools {
		if !found {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestFuzzStopDaemon_DrillerCRSIntegrationAndUTF8Safe(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	mgr := NewFuzzManager()
	ts.SetFuzzManager(mgr)
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	rt := GetTaskCRSRuntime(998803, nil)
	defer CloseTaskCRSRuntime(998803)
	ts.taskID = 998803
	ts.AttachCRSRuntime(rt)

	tmpDir := t.TempDir()
	corpusDir := filepath.Join(tmpDir, "corpus")
	_ = os.MkdirAll(corpusDir, 0o755)
	dummyBin := filepath.Join(tmpDir, "target_bin")
	_ = os.WriteFile(dummyBin, []byte("\x7fELF"), 0o755)
	crashSeed := filepath.Join(tmpDir, "crash-1")
	_ = os.WriteFile(crashSeed, []byte("CRASH_PAYLOAD"), 0o644)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dummyScript := filepath.Join(tmpDir, "sleep.py")
	_ = os.WriteFile(dummyScript, []byte("import time; time.sleep(30)\n"), 0o644)
	if _, err := mgr.StartSession(ctx, "sess_driller", "python", corpusDir, "libfuzzer", "", 10, 5, "", []string{dummyScript}); err != nil {
		t.Fatalf("StartSession failed: %v", err)
	}
	// Inject synthetic crash & stagnation event directly
	mgr.processEvent("sess_driller", map[string]any{
		"event":            "CRASH_DETECTED",
		"crash_type":       "heap-buffer-overflow",
		"fault_address":    "0x1234",
		"trace_excerpt":    "错误" + strings.Repeat("x", 600),
		"crash_input_path": crashSeed,
	})
	mgr.processEvent("sess_driller", map[string]any{
		"event":              "STAGNATION_EVENT",
		"stagnation_seconds": float64(60),
		"corpus_dir":         corpusDir,
	})

	res, err := ts.fuzzStopDaemon().Call(context.Background(), json.RawMessage(`{"session_id":"sess_driller"}`), nil)
	if err != nil {
		t.Fatalf("fuzzStopDaemon Call failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if out["driller_queued"] != true {
		t.Fatalf("expected driller_queued=true on stagnated stop, got: %+v", out)
	}
	if len(rt.DrainBinarySeeds(4)) == 0 {
		t.Fatal("expected crash seed queued into CRSRuntime binary seed plane")
	}
	if len(rt.DrainBinaryTargets(4)) == 0 {
		t.Fatal("expected stalled binary target queued for Driller analysis")
	}
}
