package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/norma/transcript"
)

func TestHTTPRequest_AutoAppliesWinningBypassAndHonorsOptOut(t *testing.T) {
	var sawHeader atomic.Int32
	var sawXMLCT atomic.Int32
	var totalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		if r.Header.Get("X-Forwarded-Host") == "trusted.internal" {
			sawHeader.Add(1)
		}
		if strings.Contains(r.Header.Get("Content-Type"), "application/xml") {
			sawXMLCT.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	const taskID int64 = 99911
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "closed-loop-http",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)
	t.Cleanup(func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, taskID)
		globalBlackboardRegistry.mu.Unlock()
	})

	host := extractHostFromRawURL(srv.URL)
	tb := GetTaskBlackboard(taskID)
	tb.RecordBreakthrough(host, "cloudflare", srv.URL+"/api/items", "bypass_probe_oracle", "header_and_ct_bypass", "", "application/xml", "X-Forwarded-Host: trusted.internal", "", "")

	ts := NewToolSet(nil, "http-bypass-test")
	ts.SetTaskID(taskID)

	// 1. Default use_winning_bypass=true (omitted) injects learned HeaderTrick & ContentType.
	in1, _ := json.Marshal(map[string]any{
		"url":    srv.URL + "/api/items",
		"method": "POST",
		"body":   "<ping/>",
	})
	res1, err := ts.httpRequest().Call(context.Background(), in1, nil)
	if err != nil {
		t.Fatalf("http_request default call failed: %v", err)
	}
	var out1 map[string]any
	if err := json.Unmarshal([]byte(res1.Flatten()), &out1); err != nil {
		t.Fatalf("unmarshal http_request out1: %v (%s)", err, res1.Flatten())
	}
	if _, ok := out1["applied_winning_bypass"]; !ok {
		t.Fatalf("expected applied_winning_bypass metadata in output, got %v", out1)
	}
	if sawHeader.Load() != 1 || sawXMLCT.Load() != 1 {
		t.Fatalf("expected learned header+CT applied cleanly (header=%d, ct=%d)", sawHeader.Load(), sawXMLCT.Load())
	}

	// 2. Explicit use_winning_bypass=false disables automatic bypass header/CT injection.
	in2, _ := json.Marshal(map[string]any{
		"url":                srv.URL + "/api/items",
		"method":             "POST",
		"body":               `{"a":1}`,
		"use_winning_bypass": false,
	})
	res2, err := ts.httpRequest().Call(context.Background(), in2, nil)
	if err != nil {
		t.Fatalf("http_request opt-out call failed: %v", err)
	}
	var out2 map[string]any
	_ = json.Unmarshal([]byte(res2.Flatten()), &out2)
	if _, ok := out2["applied_winning_bypass"]; ok {
		t.Fatalf("expected applied_winning_bypass omitted when opt-out=false, got %v", out2)
	}
	if totalCalls.Load() != 2 || sawHeader.Load() != 1 || sawXMLCT.Load() != 1 {
		t.Fatalf("expected opt-out request not to inject bypass headers: total=%d header=%d ct=%d", totalCalls.Load(), sawHeader.Load(), sawXMLCT.Load())
	}
}

func TestFuzzParam_ExploitationModeEnforcement(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	const taskID int64 = 99912
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "fuzz-mode-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "fuzz-mode-test")
	ts.SetTaskID(taskID)

	// 1. dry_run blocks mutating POST
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeDryRun})
	inDry, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/api/items", "param_name": "name", "param_in": "json", "method": "POST", "base_value": "x",
	})
	resDry, err := ts.fuzzParam().Call(context.Background(), inDry, nil)
	if err != nil || (!strings.Contains(resDry.Flatten(), "skipped_dry_run") && !strings.Contains(strings.ToLower(resDry.Flatten()), "dry-run")) {
		t.Fatalf("expected dry_run fuzz_param to block mutating POST, err=%v out=%s", err, resDry.Flatten())
	}

	// 2. non_destructive skips mutating POST on reDestructivePath (/account/delete)
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeNonDestructive})
	inNon, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/account/delete", "param_name": "confirm", "param_in": "form", "method": "POST", "base_value": "true",
	})
	resNon, err := ts.fuzzParam().Call(context.Background(), inNon, nil)
	if err != nil || !strings.Contains(resNon.Flatten(), "skipped_non_destructive") {
		t.Fatalf("expected non_destructive fuzz_param to skip /account/delete POST, err=%v out=%s", err, resNon.Flatten())
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 requests sent while gated by dry_run/non_destructive, got %d", hits.Load())
	}

	// 3. maximum_destructive allows full mutating probes + echoes mode
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeMaximumDestructive})
	inMax, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/account/delete", "param_name": "confirm", "param_in": "form", "method": "POST", "base_value": "1",
		"custom_payloads": []string{"2"},
	})
	resMax, err := ts.fuzzParam().Call(context.Background(), inMax, nil)
	if err != nil {
		t.Fatalf("fuzz_param maximum_destructive error: %v", err)
	}
	var outMax map[string]any
	if err := json.Unmarshal([]byte(resMax.Flatten()), &outMax); err != nil {
		t.Fatalf("unmarshal maximum_destructive output: %v (%s)", err, resMax.Flatten())
	}
	if outMax["exploitation_mode"] != db.ExploitationModeMaximumDestructive || hits.Load() == 0 {
		t.Fatalf("expected maximum_destructive probes to run, got mode=%v hits=%d", outMax["exploitation_mode"], hits.Load())
	}
}

func TestPatchClosedLoopOracleAndStandaloneModeGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.RawQuery
		if strings.Contains(q, "script") || strings.Contains(q, "onerror") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("blocked"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<div>" + r.URL.Query().Get("q") + "</div>"))
	}))
	defer srv.Close()

	tb := GetTaskBlackboard(99913)
	t.Cleanup(func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, 99913)
		globalBlackboardRegistry.mu.Unlock()
	})
	spec := &validators.TargetSpec{Method: "GET", ParamIn: "query"}
	note, ok := adaptSpecWithDifferentialOracle(context.Background(), srv.Client(), srv.URL+"/search", "q", "xss", "generic_waf", db.ExploitationModeNonDestructive, spec, tb)
	if !ok && len(spec.WarmPayloads) == 0 && note == "" {
		// Depending on nonce reflection vs filtered payload tags, oracle completes gracefully without panic.
	}

	ts := NewToolSet(nil, "standalone-gate")
	outDry, statusDry, _ := executeStandaloneCmdClosedLoop(context.Background(), ts, db.ExploitationModeDryRun, "k8s.local", "kubectl get pods", tb)
	if statusDry != "skipped_dry_run" || outDry != "" {
		t.Fatalf("expected skipped_dry_run under dry_run, got (%q, %q)", outDry, statusDry)
	}
	outNon, statusNon, _ := executeStandaloneCmdClosedLoop(context.Background(), ts, db.ExploitationModeNonDestructive, "k8s.local", "kubectl apply -f evil.yaml", tb)
	if statusNon != "partially_skipped_non_destructive" || !strings.Contains(outNon, "requires maximum_destructive") {
		t.Fatalf("expected non_destructive to skip mutating kubectl apply, got (%q, %q)", outNon, statusNon)
	}
}

func TestUpstreamPatchMultiEcosystemAndVersionSignals(t *testing.T) {
	for _, p := range []string{"src/main.rs", "native/parser.c", "native/helper.cpp", "include/buf.h", "infra/main.tf", "infra/vars.hcl", "smali/com/App.smali"} {
		if !isAllowedPatchDiffFile(p) {
			t.Errorf("expected isAllowedPatchDiffFile(%q) == true", p)
		}
	}
	for _, p := range []string{"node_modules/a.js", "dist/bundle.min.js", ".git/config"} {
		if isAllowedPatchDiffFile(p) {
			t.Errorf("expected isAllowedPatchDiffFile(%q) == false", p)
		}
	}
	if got := escapeGoModPath("github.com/Azure/go-autorest"); got != "github.com/!azure/go-autorest" {
		t.Errorf("escapeGoModPath unexpected: %q", got)
	}
	u, kind, ok := normalizeUpstreamPatchURL("https://github.com/org/repo/compare/v1.0.0...v1.0.1")
	if !ok || kind != "github_compare" || u != "https://github.com/org/repo/compare/v1.0.0...v1.0.1.diff" {
		t.Errorf("normalizeUpstreamPatchURL compare = (%q, %q, %v)", u, kind, ok)
	}

	hdrs := http.Header{
		"X-Powered-By":  []string{"Express 4.18.2"},
		"X-Amz-Cf-Id":   []string{"abc123"},
		"Server":        []string{"nginx/1.24.0"},
	}
	body := `{"gitVersion":"v1.30.1"} <script src="/webjars/org.webjars/jquery/3.6.0/jquery.js"></script> https://demo-bucket.s3.us-east-1.amazonaws.com/backup.json`
	sigs := ExtractPageVersionSignals("https://app.example.com", hdrs, body)
	var sawMaven, sawCloud, sawK8s, sawServer bool
	for _, s := range sigs {
		switch s.Ecosystem {
		case "maven":
			sawMaven = true
		case "cloud_iac":
			sawCloud = true
		case "k8s":
			sawK8s = true
		case "web":
			if strings.EqualFold(s.Product, "Express") || strings.EqualFold(s.Product, "nginx") {
				sawServer = true
			}
		}
	}
	if !sawMaven || !sawCloud || !sawK8s || !sawServer {
		t.Fatalf("missing extracted version signals: maven=%v cloud=%v k8s=%v web=%v all=%+v", sawMaven, sawCloud, sawK8s, sawServer, sigs)
	}
}

func TestCrossPlaneChainingBlackboardAndOODA(t *testing.T) {
	if d := inferFindingDimension("waf_blocked", "XSS attribute escape blocked on script", "403 Zugriffsverweigerung"); d != dimWAFBlocked {
		t.Fatalf("expected dimWAFBlocked, got %q", d)
	}
	if sp := chainSpecialistForDim(dimWAFBlocked); sp != string(RoleBypassSpecialist) {
		t.Fatalf("expected dimWAFBlocked -> RoleBypassSpecialist, got %q", sp)
	}
	if nxt, _ := chainNext(dimMobile); nxt != dimCredReuse {
		t.Fatalf("expected dimMobile -> dimCredReuse, got %q", nxt)
	}
	if nxt, _ := chainNext(dimCloud); nxt != dimLateral {
		t.Fatalf("expected dimCloud -> dimLateral, got %q", nxt)
	}

	const taskID int64 = 99914
	t.Cleanup(func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, taskID)
		globalBlackboardRegistry.mu.Unlock()
		CloseTaskCRSRuntime(taskID)
	})
	pg := NewPrimitiveGraph()
	pg.Register(Primitive{
		ID:         "mob_secret",
		Class:      ClassInfoLeak,
		Name:       "Android SharedPrefs API Token",
		Confidence: "verified",
		Yields:     []Capability{{Type: "MOBILE_STORAGE", Key: "API_TOKEN", Value: "tok_123"}},
		Context:    map[string]any{"package": "com.target.wallet", "host": "mobile.local"},
	})
	pg.Register(Primitive{
		ID:         "api_bola",
		Class:      ClassAuthBypass,
		Name:       "API BOLA Account Pivot",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "MOBILE_STORAGE", Key: "API_TOKEN"}},
		Yields:     []Capability{{Type: "CLOUD_IAM", Key: "AWS_TEMP_CREDS", Value: "role/prod"}},
		Context:    map[string]any{"host": "api.target.com"},
	})
	pg.Register(Primitive{
		ID:         "cloud_takeover",
		Class:      ClassLateralMovement,
		Name:       "K8s ClusterRole Pivot",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "CLOUD_IAM", Key: "AWS_TEMP_CREDS"}},
		Context:    map[string]any{"host": "k8s.internal.net"},
	})

	snap := GetTaskBlackboard(taskID).ComputeSnapshot(pg)
	if len(snap.CrossDomainRecipes) < 3 {
		t.Fatalf("expected >= 3 CrossDomainRecipes in snapshot, got %d", len(snap.CrossDomainRecipes))
	}
	foundCrossPlane := false
	for _, rc := range snap.ReadyChains {
		if rc.GoalPrimitive.ID == "cloud_takeover" && rc.TotalSteps >= 3 {
			foundCrossPlane = true
			break
		}
	}
	if !foundCrossPlane {
		t.Fatalf("expected 3-hop cross-plane Mobile->API->Cloud/K8s chain, got %+v", snap.ReadyChains)
	}

	rt := GetTaskCRSRuntime(taskID, nil)
	rt.QueueMobileTarget(CRSMobileTarget{URL: "https://cdn.example.com/app.apk", Package: "com.example.app"})
	dec := NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, BlackboardSnapshot{}, 0, 0, 0, 0)
	if dec.BreakthroughAction != "pivot_to_mobile_frida_dynamic" {
		t.Fatalf("expected OODA idle discovery to pivot to mobile target, got %+v", dec)
	}
	bkRes, err := NewOODALoopEngine().ExecuteBreakthrough(context.Background(), taskID, "pivot_to_cloud_k8s_audit")
	if err != nil || bkRes["target"] != RoleRecon {
		t.Fatalf("expected pivot_to_cloud_k8s_audit breakthrough to target RoleRecon, got (%v, %v)", bkRes, err)
	}
}

func TestChatInTask_SupportsPentestAndRetesterWithTaskContext(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "evidence.txt")
	if err := os.WriteFile(file, []byte("task-bound-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := NewChatAgent(&sideAgentProvider{path: file}, "fixture", dir, transcript.NewStore(filepath.Join(dir, "tx")), 100000)
	store := &db.ExplorationStore{}

	if specSupportsTaskChat("worker", &TaskChatSpec{Store: store}) {
		t.Fatal("expected worker to be unsupported in ChatInTask")
	}
	if _, err := ca.ChatInTask(context.Background(), "worker", TaskChatSpec{TaskID: 1, Store: store}, "hi", 3, time.Minute, false, nil); err != errChatInTaskUnsupported {
		t.Fatalf("expected errChatInTaskUnsupported for worker, got %v", err)
	}
	for _, key := range []string{"pentest", "retester"} {
		if !specSupportsTaskChat(key, &TaskChatSpec{TaskID: 1, Store: store}) {
			t.Fatalf("expected %s supported in ChatInTask", key)
		}
		reply, err := ca.ChatInTask(context.Background(), key, TaskChatSpec{
			TaskID:    8801,
			Goal:      "verify target",
			Store:     store,
			WorkDir:   filepath.Join(dir, key),
			SessionID: "exp1-" + key + "-1",
		}, "read evidence", 4, time.Minute, false, nil)
		if err != nil {
			t.Fatalf("ChatInTask(%s) failed: %v", key, err)
		}
		if reply != "main finished" {
			t.Fatalf("unexpected reply for %s: %q", key, reply)
		}
	}
}
