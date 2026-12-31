package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestPlan1B_CRSRuntime_APIFuzzPrimitiveCallback(t *testing.T) {
	const taskID int64 = 99401
	CloseTaskCRSRuntime(taskID)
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

	_, apCancel := context.WithCancel(context.Background())
	defer apCancel()
	apSess := &managedAPIFuzzSession{
		sessionID:       "api_cb_1",
		baseURL:         "http://127.0.0.1:1",
		cancel:          apCancel,
		done:            make(chan struct{}),
		anomalyByDedup:  make(map[string]int),
		baselineByEP:    make(map[string]int),
		baselineBodies:  make(map[string]string),
		ownerByPath:     make(map[string]*apiOwnerRecord),
		anonBlocked:     make(map[string]bool),
		authFailsByRole: make(map[string]int),
		telemetry:       APIFuzzTelemetry{SessionID: "api_cb_1", IsRunning: true, Status: "running"},
	}
	rt.APIFuzzMgr.mu.Lock()
	rt.APIFuzzMgr.sessions["api_cb_1"] = apSess
	rt.APIFuzzMgr.mu.Unlock()

	rt.APIFuzzMgr.recordAnomaly(
		apSess,
		apiBrainProbe{EndpointID: "POST:/v1/admin/import"},
		"POST",
		"http://127.0.0.1/v1/admin/import",
		"/v1/admin/import",
		500, 200, 12,
		"sqli_5xx_leak", "high", "psqlexception",
		`{"error":"PSQLException"}`,
	)

	prims := rt.PG.List()
	if len(prims) == 0 {
		t.Fatalf("expected high API fuzz anomaly to register in rt.PG")
	}

	mu.Lock()
	joined := strings.Join(events, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "crs_primitive_verified:") {
		t.Fatalf("expected crs_primitive_verified event from APIFuzzMgr primitive callback, got:\n%s", joined)
	}
}

func TestPlan1B_CRSCheckpoint_APIFuzzBrainStateAndCrashClustersRoundTrip(t *testing.T) {
	const taskID int64 = 99402
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)
	TaskCrashRegistry(taskID).Reset()
	defer TaskCrashRegistry(taskID).Reset()

	workRoot := t.TempDir()
	harnessPath := filepath.Join(workRoot, "harness.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orders":
			if r.Method == http.MethodPost {
				_, _ = io.WriteString(w, `{"id":"ord-77","owner":"alice"}`)
				return
			}
		case "/validate":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"detail":[{"loc":["body","currency"],"msg":"field required"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	_, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:        "plan1b-checkpoint-test",
		InScopeDomains:     []string{"127.0.0.1"},
		DisallowPrivateIPs: false,
	})
	if err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	harnessDoc := map[string]any{
		"base_url": srv.URL,
		"sessions": map[string]any{
			"primary": "user_a",
			"roles":   []string{"user_a", "anon"},
		},
		"targets": []map[string]any{
			{
				"endpoint_id": "POST:/orders",
				"method":      "POST",
				"path":        "/orders",
				"body":        map[string]any{"item": "book"},
			},
			{
				"endpoint_id": "POST:/validate",
				"method":      "POST",
				"path":        "/validate",
				"body":        map[string]any{"amount": 10},
			},
		},
	}
	hb, _ := json.Marshal(harnessDoc)
	if err := os.WriteFile(harnessPath, hb, 0o644); err != nil {
		t.Fatalf("write harness: %v", err)
	}

	rt := GetTaskCRSRuntime(taskID, nil)
	rt.SetWorkRoot(workRoot)
	rt.SetTargetSinksJSON(filepath.Join(workRoot, "target_sinks.json"))

	// Seed TaskCrashRegistry with a cluster
	reg := TaskCrashRegistry(taskID)
	cl, isNew := registerFallbackCrashCluster(reg, FuzzCrash{
		CrashType:    "heap-buffer-overflow",
		FaultAddress: "0xdeadbeef",
	})
	if !isNew || cl == nil {
		t.Fatalf("expected initial crash cluster")
	}

	// Start a live API FuzzBrain session and let it produce requests + state
	authFn := func(_ context.Context, _ string, _ string) (bool, func(), string) {
		return true, func() {}, ""
	}
	const origMaxReq = 40
	_, err = rt.APIFuzzMgr.StartSession(rt.Context(), APIFuzzStartRequest{
		SessionID:   "cp_api_1",
		TaskID:      taskID,
		RunDir:      workRoot,
		HarnessPath: harnessPath,
		BaseURL:     srv.URL,
		MaxRequests: origMaxReq,
		MaxTimeSec:  60,
		PlateauSec:  30,
		Workers:     2,
	}, authFn, nil)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}

	// Wait briefly until at least some requests complete
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		tel, _ := rt.APIFuzzMgr.GetStatus("cp_api_1")
		if tel != nil && (tel.TotalRequests >= 3 || !tel.IsRunning) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Inject a synthetic anomaly + save checkpoint while pausing cleanly
	rt.APIFuzzMgr.mu.RLock()
	sess := rt.APIFuzzMgr.sessions["cp_api_1"]
	if sess == nil {
		sess = rt.APIFuzzMgr.stopped["cp_api_1"]
	}
	rt.APIFuzzMgr.mu.RUnlock()
	if sess != nil {
		rt.APIFuzzMgr.recordAnomaly(sess, apiBrainProbe{EndpointID: "POST:/orders"}, "POST", srv.URL+"/orders", "/orders", 500, 200, 5, "sqli_5xx_leak", "high", "sig1", "SQL syntax")
	}

	rt.SaveAPIFuzzCheckpoint(APIFuzzCheckpointSpec{
		SessionID:   "cp_api_1",
		HarnessPath: harnessPath,
		BaseURL:     srv.URL,
		MaxRequests: origMaxReq,
		MaxTimeSec:  60,
		PlateauSec:  30,
		Workers:     2,
	})
	rt.PauseDaemons()

	cp, err := rt.LoadCheckpoint()
	if err != nil || cp == nil {
		t.Fatalf("LoadCheckpoint failed: err=%v cp=%v", err, cp)
	}
	if len(cp.CrashClusters) != 1 || cp.CrashClusters[0].CrashType != "heap-buffer-overflow" {
		t.Fatalf("expected crash cluster persisted in checkpoint, got %+v", cp.CrashClusters)
	}
	if cp.TargetSinksJSON != filepath.Join(workRoot, "target_sinks.json") {
		t.Fatalf("expected TargetSinksJSON persisted, got %q", cp.TargetSinksJSON)
	}
	if len(cp.APIFuzzSpecs) != 1 {
		t.Fatalf("expected 1 APIFuzzCheckpointSpec, got %d", len(cp.APIFuzzSpecs))
	}
	apiSpec := cp.APIFuzzSpecs[0]
	if len(apiSpec.Anomalies) == 0 {
		t.Fatalf("expected anomalies persisted in APIFuzzCheckpointSpec")
	}
	if apiSpec.ConsumedRequests <= 0 {
		t.Fatalf("expected ConsumedRequests > 0, got %d", apiSpec.ConsumedRequests)
	}
	if apiSpec.BrainState == nil || len(apiSpec.BrainState.SeenShapes) == 0 {
		t.Fatalf("expected BrainState with SeenShapes persisted, got %+v", apiSpec.BrainState)
	}

	// Simulate fresh restart: reset in-memory registry and close old runtime
	CloseTaskCRSRuntime(taskID)
	TaskCrashRegistry(taskID).Reset()
	if len(TaskCrashRegistry(taskID).GetClusters()) != 0 {
		t.Fatalf("expected empty crash registry before restore")
	}

	rt2 := GetTaskCRSRuntime(taskID, nil)
	rt2.SetWorkRoot(workRoot)
	// Test offline/archived restore (authFn=nil) preserves clusters, anomalies, brainState, TargetSinksJSON
	rt2.RestoreFromCheckpoint(nil, nil)

	if rt2.TargetSinksJSON() != filepath.Join(workRoot, "target_sinks.json") {
		t.Fatalf("expected TargetSinksJSON restored, got %q", rt2.TargetSinksJSON())
	}
	restoredClusters := TaskCrashRegistry(taskID).GetClusters()
	if len(restoredClusters) != 1 || restoredClusters[0].FaultSite != "0xdeadbeef" {
		t.Fatalf("expected crash cluster restored into TaskCrashRegistry, got %+v", restoredClusters)
	}
	anoms, aErr := rt2.APIFuzzMgr.GetAnomalies("cp_api_1")
	if aErr != nil || len(anoms) == 0 {
		t.Fatalf("expected anomalies restored on archived session, err=%v anoms=%+v", aErr, anoms)
	}
	st, _, consumed, ok := rt2.APIFuzzMgr.CachedSessionSnapshot("cp_api_1")
	if !ok || st == nil || len(st.SeenShapes) == 0 || consumed != apiSpec.ConsumedRequests {
		t.Fatalf("expected brainState & consumed requests restored, ok=%v st=%+v consumed=%d", ok, st, consumed)
	}

	// Verify 2-cycle live restore preserves original MaxRequests total budget without double-subtracting ConsumedRequests
	if apiSpec.ConsumedRequests < origMaxReq {
		CloseTaskCRSRuntime(taskID)
		rt3 := GetTaskCRSRuntime(taskID, nil)
		rt3.SetWorkRoot(workRoot)
		_, restoredAPI := rt3.RestoreFromCheckpoint(authFn, nil)
		if restoredAPI != 1 {
			t.Fatalf("expected restoredAPI=1 on live restore, got %d", restoredAPI)
		}
		if rSpec, exists := rt3.apiCheckpoints["cp_api_1"]; !exists || rSpec.MaxRequests != origMaxReq || rSpec.ConsumedRequests != apiSpec.ConsumedRequests {
			t.Fatalf("expected MaxRequests=%d ConsumedRequests=%d preserved on restore, got %+v", origMaxReq, apiSpec.ConsumedRequests, rSpec)
		}
		anoms3, _ := rt3.APIFuzzMgr.GetAnomalies("cp_api_1")
		if len(anoms3) == 0 {
			t.Fatalf("expected restored anomalies carried into restarted session")
		}

		// Wait briefly for cycle-2 progress, then pause & checkpoint a 2nd time
		deadline2 := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline2) {
			tel2, _ := rt3.APIFuzzMgr.GetStatus("cp_api_1")
			if tel2 != nil && (tel2.TotalRequests > apiSpec.ConsumedRequests || !tel2.IsRunning) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		rt3.PauseDaemons()
		cp2, err2 := rt3.LoadCheckpoint()
		if err2 != nil || cp2 == nil || len(cp2.APIFuzzSpecs) != 1 {
			t.Fatalf("LoadCheckpoint cycle 2 failed: err=%v cp=%+v", err2, cp2)
		}
		spec2 := cp2.APIFuzzSpecs[0]
		if spec2.MaxRequests != origMaxReq {
			t.Fatalf("cycle 2 MaxRequests mutated to %d, want original budget %d", spec2.MaxRequests, origMaxReq)
		}
		if spec2.ConsumedRequests < apiSpec.ConsumedRequests {
			t.Fatalf("cycle 2 ConsumedRequests regressed: %d < %d", spec2.ConsumedRequests, apiSpec.ConsumedRequests)
		}

		// Cycle 3 restore must still use original MaxRequests - cumulative ConsumedRequests
		if spec2.ConsumedRequests < origMaxReq {
			CloseTaskCRSRuntime(taskID)
			rt4 := GetTaskCRSRuntime(taskID, nil)
			rt4.SetWorkRoot(workRoot)
			_, restoredAPI3 := rt4.RestoreFromCheckpoint(authFn, nil)
			if restoredAPI3 != 1 {
				t.Fatalf("expected restoredAPI=1 on cycle 3 restore, got %d", restoredAPI3)
			}
			if rSpec4, exists := rt4.apiCheckpoints["cp_api_1"]; !exists || rSpec4.MaxRequests != origMaxReq || rSpec4.ConsumedRequests != spec2.ConsumedRequests {
				t.Fatalf("cycle 3 expected MaxRequests=%d ConsumedRequests=%d, got %+v", origMaxReq, spec2.ConsumedRequests, rSpec4)
			}
			rt4.StopAllDaemonsCleanly()
		} else {
			rt3.StopAllDaemonsCleanly()
		}
	}
}

func TestPlan1B_JSAuditPostBashIngest(t *testing.T) {
	const taskID int64 = 99403
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)

	taskDir := t.TempDir()
	runDir := filepath.Join(taskDir, "runs", "r1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetRunDir(runDir)
	rt := GetTaskCRSRuntime(taskID, nil)
	ts.AttachCRSRuntime(rt)

	// 1. Pre-Bash js_audit call must NOT ingest missing report.json prematurely, and must track out_dir
	in, _ := json.Marshal(map[string]any{"urls": []string{"https://203.0.113.55/app.js"}, "no_osv": true})
	res, err := ts.jsAudit().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("js_audit failed: err=%v out=%s", err, res.Flatten())
	}
	outMap := toolResultJSON(t, res)
	outDir, _ := outMap["out_dir"].(string)
	if outDir == "" {
		t.Fatalf("expected out_dir in js_audit response")
	}
	if len(rt.PG.List()) != 0 {
		t.Fatalf("expected 0 primitives pre-Bash, got %d", len(rt.PG.List()))
	}
	if len(rt.DrainHTTPSeeds(10)) != 0 {
		t.Fatalf("expected 0 HTTP seeds pre-Bash")
	}

	// 2. Simulate Bash finishing js_audit.py and writing report.json to outDir
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	reportJSON := `{
		"target": "https://203.0.113.55/",
		"endpoints": [{"method": "POST", "url": "https://203.0.113.55/api/sign"}],
		"dom_xss_candidates": [{"source": "location.search", "sink": "innerHTML", "flow": "location.search -> innerHTML", "file": "app.js", "line": 17, "excerpt": "el.innerHTML = q"}],
		"sign_candidates": [{"keyword": "hmac_sign", "file": "sign.js", "line": 9, "context": "CryptoJS.HmacSHA256(payload, key)"}]
	}`
	if err := os.WriteFile(filepath.Join(outDir, "report.json"), []byte(reportJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Post-Bash HarvestReconArtifacts ingests endpoints, dom_xss_candidates, and sign_candidates
	addEp, _, _ := rt.HarvestReconArtifacts(taskDir, nil)
	if addEp != 1 {
		t.Fatalf("expected 1 new endpoint harvested post-Bash, got %d", addEp)
	}
	seeds := rt.DrainHTTPSeeds(10)
	if len(seeds) < 2 {
		t.Fatalf("expected >=2 HTTP seeds (XSS + CRYPTO_WEAKNESS) harvested post-Bash, got %+v", seeds)
	}
	prims := rt.PG.List()
	if len(prims) < 2 {
		t.Fatalf("expected >=2 primitives (ClassXSS + ClassCryptoWeakness) in PG post-Bash, got %+v", prims)
	}
}

func TestPlan1B_ClassifyStaticSink_NativeLanguages(t *testing.T) {
	cases := []struct {
		raw       string
		lang      string
		wantClass string
	}{
		{"system(user_cmd)", "c", "CMDI"},
		{"popen(buf, \"r\")", "cpp", "CMDI"},
		{"Command::new(user_arg)", "rust", "CMDI"},
		{"exec.Command(bin, arg)", "go", "CMDI"},
		{"os.Open(userPath)", "go", "TRAVERSAL"},
		{"snprintf(buf, n, fmt)", "c", "MEMORY"},
	}
	for _, tc := range cases {
		pl, cls, tmpl := classifyStaticSink(tc.raw, tc.lang)
		if pl != "binary" || tmpl != "" || cls != tc.wantClass {
			t.Fatalf("classifyStaticSink(%q, %q) = (%q, %q, %q), want (binary, %q, \"\")", tc.raw, tc.lang, pl, cls, tmpl, tc.wantClass)
		}
	}

	const taskID int64 = 99404
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)

	rt := GetTaskCRSRuntime(taskID, nil)
	ts := NewToolSet(nil, "static-c-test")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)

	binFile := filepath.Join(t.TempDir(), "target_elf")
	_ = os.WriteFile(binFile, []byte{0x7f, 'E', 'L', 'F'}, 0o755)

	fwd := forwardStaticSinksToFuzzersWithLang(ts, "cpg_scan_taint_paths", "c", nil, []string{"system(cmd)", "memcpy(dst, src, sz)"}, nil, binFile)
	if len(fwd) < 2 {
		t.Fatalf("expected binary target + harness synthesis directives, got %+v", fwd)
	}
	if gotHTTP := rt.DrainHTTPSeeds(10); len(gotHTTP) != 0 {
		t.Fatalf("native C sinks must NOT emit HTTP seeds, got %+v", gotHTTP)
	}
	if gotBinSeeds := rt.DrainBinarySeeds(10); len(gotBinSeeds) != 0 {
		t.Fatalf("native C sinks must NOT queue raw C snippet RawBytes seeds, got %+v", gotBinSeeds)
	}
	gotTargets := rt.DrainBinaryTargets(10)
	if len(gotTargets) != 1 || gotTargets[0].Path != binFile {
		t.Fatalf("expected CRSBinaryTarget queued for %s, got %+v", binFile, gotTargets)
	}
	hasDirective := false
	for _, entry := range fwd {
		if entry["engine"] == "harness_synthesis_directive" && entry["recommended_tool"] == "build_synthesize_viable_harness" {
			hasDirective = true
		}
	}
	if !hasDirective {
		t.Fatalf("expected harness_synthesis_directive in forwarded output: %+v", fwd)
	}
}

func TestPlan1B_ConcolicHeapDissectAndCPGTargetSinks(t *testing.T) {
	const taskID int64 = 99405
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)

	tmpDir := t.TempDir()
	ts := NewToolSet(nil, "worker-forge")
	ts.SetTaskID(taskID)
	ts.SetRunDir(tmpDir)
	rt := GetTaskCRSRuntime(taskID, nil)
	ts.AttachCRSRuntime(rt)

	// 1. forge_model_heap_layout exposes --glibc-version, --bits, --solve-overflow
	heapRes, err := ts.forgeModelHeapLayout().Call(context.Background(), json.RawMessage(`{
		"allocations": [32, 64],
		"src_idx": 0,
		"dst_idx": 1,
		"glibc_version": "2.35",
		"bits": 32,
		"solve_overflow": true
	}`), nil)
	if err != nil {
		t.Fatalf("forge_model_heap_layout failed: %v", err)
	}
	heapMap := toolResultJSON(t, heapRes)
	if heapMap["status"] != "success" {
		t.Fatalf("expected heap layout success, got %+v", heapMap)
	}
	heapSim, _ := heapMap["heap_simulation"].(map[string]any)
	if bits, _ := heapSim["bits"].(float64); int(bits) != 32 {
		t.Fatalf("expected heap_simulation.bits=32, got %v (full=%+v)", heapSim["bits"], heapMap)
	}
	if _, hasOverflow := heapSim["int_overflow_32_sample"]; !hasOverflow {
		t.Fatalf("expected int_overflow_32_sample when solve_overflow=true, got %+v", heapSim)
	}
	if am, _ := heapSim["allocator_model"].(map[string]any); am == nil || am["glibc_version"] != "2.35" {
		t.Fatalf("expected glibc_version=2.35 in allocator_model, got %+v", heapSim["allocator_model"])
	}

	// 2. forge_concolic_solve_path allows target_sinks without find_addr/corpus_dir and enforces PathPolicy on target_sinks / coverage_bitmap
	pp := guard.DefaultTaskPathPolicy(tmpDir, tmpDir, "", "", "")
	ppCtx := guard.WithPathPolicy(context.Background(), pp)
	fakeBin := filepath.Join(tmpDir, "vuln_bin")
	_ = os.WriteFile(fakeBin, []byte("MZdummy"), 0o755)

	outsideSinks := filepath.Join(t.TempDir(), "outside_sinks.json")
	_ = os.WriteFile(outsideSinks, []byte(`{"target_sinks":[]}`), 0o644)
	badRes, err := ts.forgeConcolicSolvePath().Call(ppCtx, json.RawMessage(`{
		"binary": "`+filepath.ToSlash(fakeBin)+`",
		"target_sinks": "`+filepath.ToSlash(outsideSinks)+`"
	}`), nil)
	if err != nil {
		t.Fatalf("concolic call error: %v", err)
	}
	if !strings.Contains(badRes.Flatten(), "隔离") && !strings.Contains(badRes.Flatten(), "PathPolicy") && !strings.Contains(badRes.Flatten(), "拒绝") && !strings.Contains(badRes.Flatten(), "error") {
		t.Fatalf("expected PathPolicy block on outside target_sinks, got: %s", badRes.Flatten())
	}

	// When target_sinks and coverage_bitmap are confined and valid, validation passes (angr execution itself may report missing angr or error cleanly, NOT "must provide find_addr")
	validSinks := filepath.Join(tmpDir, "target_sinks.json")
	_ = os.WriteFile(validSinks, []byte(`{"target_sinks":[{"addr":"0x401200","vuln_class":"MEMORY_CORRUPTION"}]}`), 0o644)
	validCov := filepath.Join(tmpDir, "cov.json")
	_ = os.WriteFile(validCov, []byte(`{"covered_pcs":["0x401000"],"frontier_blocks":["0x401100"]}`), 0o644)
	okRes, err := ts.forgeConcolicSolvePath().Call(ppCtx, json.RawMessage(`{
		"binary": "`+filepath.ToSlash(fakeBin)+`",
		"target_sinks": "`+filepath.ToSlash(validSinks)+`",
		"coverage_bitmap": "`+filepath.ToSlash(validCov)+`"
	}`), nil)
	if err != nil {
		t.Fatalf("concolic call error: %v", err)
	}
	if strings.Contains(okRes.Flatten(), "must provide find_addr") {
		t.Fatalf("target_sinks must satisfy concolic input guard without find_addr/corpus_dir: %s", okRes.Flatten())
	}

	// 3. forge_dissect_binary_crash accepts optional address (entry fallback) and asset_id
	if ccPath, err := exec.LookPath("gcc"); err == nil && ccPath != "" {
		src := filepath.Join(tmpDir, "mini.c")
		elfBin := filepath.Join(tmpDir, "mini_elf")
		_ = os.WriteFile(src, []byte(`int main(void){return 0;}`), 0o644)
		if exec.Command(ccPath, src, "-o", elfBin).Run() == nil {
			dRes, dErr := ts.forgeDissectBinaryCrash().Call(ppCtx, json.RawMessage(`{
				"binary": "`+filepath.ToSlash(elfBin)+`",
				"asset_id": 77
			}`), nil)
			if dErr != nil {
				t.Fatalf("forge_dissect_binary_crash error: %v", dErr)
			}
			dMap := toolResultJSON(t, dRes)
			if st, _ := dMap["status"].(string); st == "success" {
				found := false
				for _, p := range rt.PG.List() {
					if p.AssetID == 77 {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected asset_id=77 recorded on dissected primitive")
				}
			}
		}
	}

	// 4. cpg_find_interprocedural_taint wires --binary & --target-sinks-json and stores target_sinks.json on CRSRuntime
	cSrcDir := filepath.Join(tmpDir, "proj")
	_ = os.MkdirAll(cSrcDir, 0o755)
	_ = os.WriteFile(filepath.Join(cSrcDir, "app.c"), []byte(`#include <string.h>
void vuln(const char *s){ char b[8]; strcpy(b, s); }
int main(int argc, char **argv){ if(argc>1) vuln(argv[1]); return 0; }
`), 0o644)
	cgPath := filepath.Join(tmpDir, "cg.json")
	if _, err := ts.cpgBuildWholeProgramGraph().Call(ppCtx, json.RawMessage(`{"project_dir":"`+filepath.ToSlash(cSrcDir)+`","out_json":"`+filepath.ToSlash(cgPath)+`"}`), nil); err != nil {
		t.Fatalf("cpg_build_whole_program_graph: %v", err)
	}
	tsOut := filepath.Join(tmpDir, "cpg_target_sinks.json")
	cpgRes, err := ts.cpgFindInterproceduralTaint().Call(ppCtx, json.RawMessage(`{
		"call_graph": "`+filepath.ToSlash(cgPath)+`",
		"binary": "`+filepath.ToSlash(fakeBin)+`",
		"target_sinks_json": "`+filepath.ToSlash(tsOut)+`"
	}`), nil)
	if err != nil {
		t.Fatalf("cpg_find_interprocedural_taint: %v", err)
	}
	cpgMap := toolResultJSON(t, cpgRes)
	if cpgMap["status"] == "success" {
		if rt.TargetSinksJSON() != tsOut {
			t.Fatalf("expected CRSRuntime.TargetSinksJSON() == %q, got %q", tsOut, rt.TargetSinksJSON())
		}
		if _, stErr := os.Stat(tsOut); stErr != nil {
			t.Fatalf("expected target_sinks_json written at %q: %v", tsOut, stErr)
		}
	}
}

func TestPlan1B_AnalyzeRootCauseConfinement_And_IngestCrashAsync(t *testing.T) {
	const taskID int64 = 99406
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)
	TaskCrashRegistry(taskID).Reset()
	defer TaskCrashRegistry(taskID).Reset()

	workDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideSrc := filepath.Join(outsideDir, "outside.c")
	_ = os.WriteFile(outsideSrc, []byte("int f(char *p){ char b[4]; return p[0]; }\n"), 0o644)

	pp := guard.DefaultTaskPathPolicy(workDir, workDir, "", "", "")
	ppCtx := guard.WithPathPolicy(context.Background(), pp)
	reg := TaskCrashRegistry(taskID)

	// 1. AnalyzeRootCause rejects path outside PathPolicy
	if _, err := reg.AnalyzeRootCause(ppCtx, outsideSrc, 1, "heap-buffer-overflow", "p"); err == nil {
		t.Fatalf("expected AnalyzeRootCause to reject outside PathPolicy file %q", outsideSrc)
	}

	// 2. AnalyzeRootCause succeeds on confined file
	confinedSrc := filepath.Join(workDir, "vuln.c")
	_ = os.WriteFile(confinedSrc, []byte(`#include <string.h>
void parse(const char *in) {
    int n = strlen(in);
    char dst[16];
    memcpy(dst, in, n);
}
`), 0o644)
	rc, err := reg.AnalyzeRootCause(ppCtx, confinedSrc, 5, "stack-buffer-overflow", "n")
	if err != nil || rc == nil || rc.Status != "success" {
		t.Fatalf("expected confined AnalyzeRootCause success, err=%v rc=%+v", err, rc)
	}

	// 3. ingestCrashAsync attaches root-cause slice onto CrashCluster and Primitive.Context
	rt := GetTaskCRSRuntime(taskID, nil)
	rt.SetWorkRoot(workDir)
	seedFile := filepath.Join(workDir, "crash_seed.bin")
	_ = os.WriteFile(seedFile, []byte("AAAA"), 0o644)

	trace := "ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff00000010\n" +
		"WRITE of size 32 at 0x7fff00000010 thread T0\n" +
		"    #0 0x555555555200 in parse " + confinedSrc + ":5:5\n"

	rt.ingestCrashAsync("fz_rc_1", FuzzCrash{
		CrashType:      "stack-buffer-overflow",
		FaultAddress:   "0x7fff00000010",
		TraceExcerpt:   trace,
		CrashInputPath: seedFile,
	})

	clusters := TaskCrashRegistry(taskID).GetClusters()
	if len(clusters) != 1 || clusters[0].RootCause == nil || clusters[0].RootCause.Status != "success" {
		t.Fatalf("expected RootCause attached to crash cluster, got %+v", clusters)
	}
	prims := rt.PG.List()
	if len(prims) != 1 {
		t.Fatalf("expected 1 primitive registered, got %d", len(prims))
	}
	if prims[0].Context["root_cause_file"] != confinedSrc {
		t.Fatalf("expected root_cause_file=%q in primitive context, got %+v", confinedSrc, prims[0].Context)
	}
}

func TestPlan1B_BuildSynthesizeViableHarness_AutoQueuesBinaryTarget(t *testing.T) {
	const taskID int64 = 99407
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)

	tmpDir := t.TempDir()
	incDir := filepath.Join(tmpDir, "include")
	srcDir := filepath.Join(tmpDir, "src")
	_ = os.MkdirAll(incDir, 0o755)
	_ = os.MkdirAll(srcDir, 0o755)

	headerPath := filepath.Join(incDir, "pkt.h")
	sourcePath := filepath.Join(srcDir, "pkt.c")
	_ = os.WriteFile(headerPath, []byte("#ifndef PKT_H\n#define PKT_H\n#include <stddef.h>\n#include <stdint.h>\nint parse_pkt(const uint8_t *data, size_t sz);\n#endif\n"), 0o644)
	_ = os.WriteFile(sourcePath, []byte("#include \"pkt.h\"\n#include <string.h>\nint parse_pkt(const uint8_t *data, size_t sz){ if(sz<4)return -1; char b[32]; size_t n=sz>28?28:sz; memcpy(b,data,n); return 0; }\n"), 0o644)

	ts := NewToolSet(nil, "worker-build")
	ts.SetTaskID(taskID)
	ts.SetRunDir(tmpDir)
	rt := GetTaskCRSRuntime(taskID, nil)
	ts.AttachCRSRuntime(rt)

	outDir := filepath.Join(tmpDir, "fuzz_out")
	in, _ := json.Marshal(map[string]any{
		"project_dir":       tmpDir,
		"func_name":         "parse_pkt",
		"header":            headerPath,
		"extra_sources":     []string{sourcePath},
		"verify_viability":  true,
		"max_repair_rounds": 3,
		"out_dir":           outDir,
	})
	res, err := ts.buildSynthesizeViableHarness().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("buildSynthesizeViableHarness: %v", err)
	}
	outMap := toolResultJSON(t, res)
	if outMap["status"] != "success" {
		t.Skipf("compiler/libFuzzer unavailable in this env (status=%v, out=%s)", outMap["status"], res.Flatten())
	}
	viab, _ := outMap["viability"].(map[string]any)
	if iv, _ := viab["is_viable"].(bool); iv {
		if q, _ := outMap["queued_to_crs"].(bool); !q {
			t.Fatalf("expected queued_to_crs=true for viable binary, got %+v", outMap)
		}
		targets := rt.DrainBinaryTargets(10)
		if len(targets) != 1 || targets[0].Source != "build_synthesize_viable_harness" {
			t.Fatalf("expected compiled viable binary queued in CRSRuntime, got %+v", targets)
		}
	}
}

func TestPlan1B_EmitStaticFindingsToCRS_NativeCLangBinaryPlaneOnly(t *testing.T) {
	const taskID int64 = 99408
	CloseTaskCRSRuntime(taskID)
	defer CloseTaskCRSRuntime(taskID)

	rt := GetTaskCRSRuntime(taskID, nil)
	ts := NewToolSet(nil, "static-c-emit-test")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)

	for _, tc := range []struct {
		ruleID string
		sink   string
	}{
		{ruleID: "c-cmdi", sink: "system(user_cmd)"},
		{ruleID: "c-path", sink: "fopen(user_path, \"r\")"},
		{ruleID: "c-ssrf", sink: "curl_easy_perform(curl_handle)"},
	} {
		fwd := emitStaticFindingsToCRS(
			ts,
			"sast_scan",
			"c",
			tc.ruleID,
			"src/net.c",
			42,
			"recv(fd, buf, n, 0)",
			tc.sink,
			[]string{"/api/exec"},
			"len < 64",
			false,
			"C sink candidate",
		)
		if len(fwd) == 0 {
			t.Fatalf("expected harness_synthesis_directive for %s (%s)", tc.ruleID, tc.sink)
		}
		for _, item := range fwd {
			if item["engine"] != "harness_synthesis_directive" || item["plane"] != "binary" || item["language"] != "c" {
				t.Fatalf("expected binary-plane harness_synthesis_directive for lang=c (%s), got %+v", tc.sink, item)
			}
		}
	}
	if httpSeeds := rt.DrainHTTPSeeds(20); len(httpSeeds) != 0 {
		t.Fatalf("lang=c sinks must never emit HTTP seeds, got %+v", httpSeeds)
	}
	if eps := rt.DrainEndpoints(20); len(eps) != 0 {
		t.Fatalf("lang=c sinks must never queue HTTP endpoints, got %+v", eps)
	}
	if binSeeds := rt.DrainBinarySeeds(20); len(binSeeds) == 0 {
		t.Fatalf("expected binary seeds queued from emitStaticFindingsToCRS for native C sinks")
	}
	if got := inferPatchVariantLang([]string{"src/net.c", "include/net.h"}); got != "c" {
		t.Fatalf("inferPatchVariantLang single native lang = %q, want c", got)
	}
	if got := inferPatchVariantLang([]string{"src/net.c", "src/parser.cpp"}); !isNativeBinaryLang(got) {
		t.Fatalf("inferPatchVariantLang mixed native langs = %q, want native lang", got)
	}
	if got := inferPatchVariantLang([]string{"src/net.c", "app/views.py"}); got != "" {
		t.Fatalf("inferPatchVariantLang mixed native+web = %q, want empty", got)
	}
}
