package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestPlan1B_PrimitiveGraphRegister_PreservesDBStateOnConflict(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask(fmt.Sprintf("p1b-prim-%d", time.Now().UnixNano()), "test primitive register conflict", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ps := d.Primitives()
	pg := NewPrimitiveGraph()
	pg.AttachStore(task.ID, ps)

	first := pg.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "Conflict Mitigated Auth Bypass",
		Confidence: "verified",
		Context:    map[string]any{"endpoint": "/api/admin", "preserved_key": "keep_me"},
	})
	if first.ID == "" || first.State != "active" {
		t.Fatalf("expected active inserted primitive, got %+v", first)
	}

	if !pg.UpdateState(first.ID, "mitigated") {
		t.Fatalf("UpdateState(mitigated) failed for %s", first.ID)
	}

	// Simulate fresh PrimitiveGraph re-registering same logical primitive with State="active"
	pgFresh := NewPrimitiveGraph()
	pgFresh.AttachStore(task.ID, ps)
	reReg := pgFresh.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "Conflict Mitigated Auth Bypass",
		Confidence: "observed",
		State:      "active",
		Context:    map[string]any{"new_key": "added"},
	})
	if reReg.ID != first.ID {
		t.Fatalf("expected conflict to reuse %s, got %s", first.ID, reReg.ID)
	}
	if reReg.State != "mitigated" {
		t.Fatalf("expected ON CONFLICT to copy back DB state=mitigated, got %q", reReg.State)
	}
	if reReg.Confidence != "verified" {
		t.Fatalf("expected ON CONFLICT to preserve DB confidence=verified, got %q", reReg.Confidence)
	}
	if reReg.Context["preserved_key"] != "keep_me" || reReg.Context["new_key"] != "added" {
		t.Fatalf("expected merged DB context preserved, got %+v", reReg.Context)
	}

	// Also verify consumed state does not resurrect on conflict or ID re-registration
	second := pg.Register(Primitive{
		Class:      ClassInfoLeak,
		Name:       "Conflict Consumed Leak",
		Confidence: "observed",
	})
	if !pg.UpdateState(second.ID, "consumed") {
		t.Fatalf("UpdateState(consumed) failed")
	}
	pgFresh2 := NewPrimitiveGraph()
	pgFresh2.AttachStore(task.ID, ps)
	reConsumed := pgFresh2.Register(Primitive{
		Class: ClassInfoLeak,
		Name:  "Conflict Consumed Leak",
	})
	if reConsumed.State != "consumed" {
		t.Fatalf("expected consumed state preserved on conflict, got %q", reConsumed.State)
	}
	// Passing existing numeric ID without explicit State must not overwrite DB state to active
	reByID := pgFresh2.Register(Primitive{
		ID:    second.ID,
		Class: ClassInfoLeak,
		Name:  "Conflict Consumed Leak",
	})
	if reByID.State != "consumed" {
		t.Fatalf("expected existing ID Register without explicit State to stay consumed, got %q", reByID.State)
	}
}

func TestPlan1B_OODAExecuteBreakthrough_PassesRealExplorationStore(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask(fmt.Sprintf("p1b-ooda-%d", time.Now().UnixNano()), "test ooda breakthrough store", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		RegisterTaskOODAStores(task.ID, nil, nil, nil)
		CloseTaskCRSRuntime(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	ts := d.Exploration(task.ExplorationID)
	rt := GetTaskCRSRuntime(task.ID, d.Primitives())
	rt.PG.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "Incomplete Admin Action",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "TOKEN", Key: "ADMIN_SESSION"}},
	})

	// Register real ExplorationStore via ToolSet.SetTaskID (simulating active task lifecycle)
	toolSet := NewToolSet(ts, "planner")
	toolSet.SetAssetStore(d.Assets(), d.Companies())
	toolSet.SetTaskID(task.ID)

	res, berr := NewOODALoopEngine().ExecuteBreakthrough(context.Background(), task.ID, "pivot_to_cross_domain_chain")
	if berr != nil {
		t.Fatalf("ExecuteBreakthrough: %v", berr)
	}
	bridged, ok := res["bridged_chains"].(map[string]any)
	if !ok {
		t.Fatalf("expected bridged_chains in ExecuteBreakthrough result, got %+v", res)
	}
	if cnt, _ := bridged["bridged_count"].(int); cnt <= 0 {
		t.Fatalf("expected real ts to dispatch bridging intent (bridged_count > 0), got %+v", bridged)
	}
}

func TestPlan1B_BypassProbeOracle_PreservesMethodAcrossWaves(t *testing.T) {
	var seenAdaptivePut atomic.Int32
	var seenGet atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			seenGet.Add(1)
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		combined := strings.ToLower(r.URL.RawQuery + " " + string(bodyBytes))
		if strings.Contains(combined, "axcanary_") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<div>PUT baseline</div>"))
			return
		}
		// Block initial Wave 0 probes so Wave 1/Wave 2 adaptive waves must execute
		if strings.Contains(combined, "axq_") ||
			strings.Contains(combined, "<b ") ||
			strings.Contains(combined, "%3cb%20") ||
			strings.Contains(combined, "<script") ||
			strings.Contains(combined, "%3cscript") ||
			strings.Contains(combined, "onerror") ||
			strings.Contains(combined, "ontoggle") ||
			strings.Contains(combined, "onfocus") ||
			strings.Contains(combined, "onbegin") ||
			strings.Contains(combined, "onbeforetoggle") ||
			strings.Contains(combined, "%25") ||
			strings.Contains(combined, `\u003c`) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("WAF Blocked"))
			return
		}
		if r.Method == http.MethodPut {
			seenAdaptivePut.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<div>PUT adaptive accepted: " + combined + "</div>"))
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("Method Not Allowed"))
	}))
	defer srv.Close()

	const taskID int64 = 998701
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "bypass-method-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "worker_bypass")
	ts.SetTaskID(taskID)

	in, _ := json.Marshal(map[string]any{
		"url":        srv.URL + "/api/profile",
		"method":     "PUT",
		"param_name": "bio",
		"domain":     "web",
		"vuln_class": "xss",
	})
	res, err := ts.bypassProbeOracle().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("bypass_probe_oracle err: %v", err)
	}
	if seenGet.Load() > 0 {
		t.Fatalf("expected zero GET requests when caller specified method=PUT, got %d GET requests; out=%s", seenGet.Load(), res.Flatten())
	}
	if seenAdaptivePut.Load() == 0 {
		t.Fatalf("expected adaptive waves to execute PUT requests instead of resetting to GET, out=%s", res.Flatten())
	}
	var outMap struct {
		ProbesExecuted int `json:"probes_executed"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &outMap); err != nil || outMap.ProbesExecuted <= 12 {
		t.Fatalf("expected adaptive waves (>12 probes) to execute, got probes_executed=%d err=%v", outMap.ProbesExecuted, err)
	}
}

func TestPlan1B_FuzzParam_NormalizesQueuedSinkClass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "7*7") || strings.Contains(q, "1337*7331") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("rendered=49"))
			return
		}
		if strings.Contains(q, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("You have an error in your SQL syntax near ''"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	const taskID int64 = 998702
	rt := GetTaskCRSRuntime(taskID, nil)
	defer CloseTaskCRSRuntime(taskID)
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "fuzz-norm-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "fuzz-norm-test")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)

	in, _ := json.Marshal(map[string]any{
		"url":        srv.URL + "/search",
		"param_name": "q",
		"base_value": "hello",
		"category":   "ssti_escape",
	})
	if _, err := ts.fuzzParam().Call(context.Background(), in, nil); err != nil {
		t.Fatalf("fuzz_param err: %v", err)
	}

	seeds := rt.DrainHTTPSeeds(32)
	if len(seeds) == 0 {
		t.Fatalf("expected fuzz_param to queue HTTP seeds")
	}
	sawNormalized := false
	for _, s := range seeds {
		if s.SinkClass == "FUZZ_PARAM" {
			t.Fatalf("expected normalized SinkClass instead of literal FUZZ_PARAM: %+v", s)
		}
		if s.SinkClass == "SSTI" || s.SinkClass == "SQLI" {
			sawNormalized = true
		}
	}
	if !sawNormalized {
		t.Fatalf("expected normalized SSTI/SQLI SinkClass in drained seeds, got %+v", seeds)
	}
}

func TestPlan1B_ForgeVerifyChainPoV_RejectsEmptyOracleAndSettlesGoal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	const taskID int64 = 998703
	defer CloseTaskCRSRuntime(taskID)
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "chain-oracle-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "chain-oracle-test")
	ts.SetTaskID(taskID)
	goalPrim := ts.persistPrimitive(0, Primitive{
		Class:      ClassAuthBypass,
		Name:       "Multi-Hop Chain Goal",
		Confidence: "observed",
	}, false)

	tool := ts.forgeVerifyChainPoV()
	ledger := NewToolOutputLedger()
	ctx := WithToolOutputs(context.Background(), ledger, EvidenceVerifyBlock)

	// 1. Empty oracle must fail (no vacuous pass)
	emptyOraclePayload, _ := json.Marshal(map[string]any{
		"title":                   "Vacuous check",
		"chain_goal_primitive_id": goalPrim.ID,
		"steps": []map[string]any{
			{"name": "Ping", "method": "GET", "url": srv.URL + "/ping"},
		},
		"oracle": map[string]any{},
	})
	emptyRes, err := tool.Call(ctx, emptyOraclePayload, nil)
	if err != nil {
		t.Fatalf("empty oracle call err: %v", err)
	}
	if strings.Contains(emptyRes.Flatten(), `"verified":true`) || strings.Contains(emptyRes.Flatten(), "povverify:") {
		t.Fatalf("expected empty oracle to be rejected without povverify marker, got: %s", emptyRes.Flatten())
	}

	// 2. Non-empty passing oracle must mark ChainGoalPrimitiveID consumed and settled
	validPayload, _ := json.Marshal(map[string]any{
		"title":                   "Valid check",
		"chain_goal_primitive_id": goalPrim.ID,
		"steps": []map[string]any{
			{"name": "Ping", "method": "GET", "url": srv.URL + "/ping"},
		},
		"oracle": map[string]any{
			"expect_status": []int{200},
			"json_path":     "ok",
			"json_equals":   "true",
		},
	})
	validRes, err := tool.Call(ctx, validPayload, nil)
	if err != nil {
		t.Fatalf("valid oracle call err: %v", err)
	}
	if !strings.Contains(validRes.Flatten(), `"verified":true`) {
		t.Fatalf("expected verified=true, got: %s", validRes.Flatten())
	}
	gotPrim, ok := ts.PrimitiveGraph().Get(goalPrim.ID)
	if !ok || gotPrim.State != "consumed" || gotPrim.Confidence != "verified" {
		t.Fatalf("expected ChainGoalPrimitiveID consumed+verified, got %+v (ok=%v)", gotPrim, ok)
	}
	if !GetTaskBlackboard(taskID).IsChainSettled(goalPrim.ID) {
		t.Fatalf("expected ChainGoalPrimitiveID %s to be marked settled on TaskBlackboard", goalPrim.ID)
	}
}

func TestPlan1B_PostExploitHandoff_AutoDispatchesDeduplicatedIntent(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask(fmt.Sprintf("p1b-postex-%d", time.Now().UnixNano()), "test postex dispatch", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(task.ID)
		RegisterTaskOODAStores(task.ID, nil, nil, nil)
		CloseTaskCRSRuntime(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	if _, err := SetTaskBountyPolicy(task.ID, guard.BountyScopePolicy{
		ProgramName:     "DefaultProgram",
		InScopeDomains:  []string{"*"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}

	ts := d.Exploration(task.ExplorationID)
	toolSet := NewToolSet(ts, "worker-postex")
	toolSet.SetTaskID(task.ID)
	toolSet.SetAssetStore(d.Assets(), d.Companies())

	marker := MintValidationMarker(task.ID, "validate")
	payload, _ := json.Marshal(map[string]any{
		"domain":          "web",
		"target_url":      "http://127.0.0.1:8080/admin",
		"verified_marker": marker,
		"principal_tier":  "admin",
		"extracted_auth":  map[string]string{"Authorization": "Bearer lab-tok"},
	})
	res1, err := toolSet.postExploitHandoff().Call(context.Background(), payload, nil)
	if err != nil {
		t.Fatalf("post_exploit_handoff 1 err: %v", err)
	}
	var out1 struct {
		Status             string `json:"status"`
		DispatchedIntentID int64  `json:"dispatched_intent_id"`
		IntentCreated      bool   `json:"intent_created"`
	}
	if err := json.Unmarshal([]byte(res1.Flatten()), &out1); err != nil {
		t.Fatalf("unmarshal 1: %v (%s)", err, res1.Flatten())
	}
	if out1.Status != "completed_full_authorized_postex" || out1.DispatchedIntentID <= 0 || !out1.IntentCreated {
		t.Fatalf("expected active next-hop intent dispatch on first call, got %+v", out1)
	}

	// Second call must deduplicate onto the active intent
	res2, err := toolSet.postExploitHandoff().Call(context.Background(), payload, nil)
	if err != nil {
		t.Fatalf("post_exploit_handoff 2 err: %v", err)
	}
	var out2 struct {
		DispatchedIntentID int64 `json:"dispatched_intent_id"`
		IntentCreated      bool  `json:"intent_created"`
	}
	if err := json.Unmarshal([]byte(res2.Flatten()), &out2); err != nil {
		t.Fatalf("unmarshal 2: %v (%s)", err, res2.Flatten())
	}
	if out2.DispatchedIntentID != out1.DispatchedIntentID || out2.IntentCreated {
		t.Fatalf("expected deduplicated intent #%d with intent_created=false, got %+v", out1.DispatchedIntentID, out2)
	}
}

func TestPlan1B_FuzzMgrResolutionAndPlanReviewSearchExperience(t *testing.T) {
	const taskID int64 = 998704
	rt := GetTaskCRSRuntime(taskID, nil)
	defer CloseTaskCRSRuntime(taskID)

	ts := NewToolSet(nil, "fuzzmgr-test")
	ts.SetTaskID(taskID)
	if got := ts.FuzzMgr(); got != rt.FuzzMgr {
		t.Fatalf("expected ToolSet.FuzzMgr() to resolve CRSRuntime.FuzzMgr (%p), got %p", rt.FuzzMgr, got)
	}

	foundSearchExp := false
	for _, tl := range ts.PlanReviewTools() {
		if tl.Name() == "search_experience" {
			foundSearchExp = true
			break
		}
	}
	if !foundSearchExp {
		t.Fatalf("expected search_experience exposed in PlanReviewTools")
	}
}

func TestPlan1B_ClassifyBurpIssueRequiresAndBlackboardSort(t *testing.T) {
	_, _, csrfReqs := classifyBurpIssueForGraph("Cross-Site Request Forgery (CSRF)", "https://example.com/profile")
	if len(csrfReqs) == 0 || csrfReqs[0].Type != "AUTH_ACCESS" {
		t.Fatalf("expected CSRF to carry canonical AUTH_ACCESS requirement, got %+v", csrfReqs)
	}
	_, _, cacheReqs := classifyBurpIssueForGraph("Web Cache Poisoning", "https://example.com/")
	if len(cacheReqs) == 0 || cacheReqs[0].Type != "CLIENT_EXECUTION" {
		t.Fatalf("expected Cache Poisoning to carry canonical CLIENT_EXECUTION requirement, got %+v", cacheReqs)
	}
	_, _, jwtReqs := classifyBurpIssueForGraph("JWT Signature Forgery", "https://example.com/api")
	if len(jwtReqs) == 0 || jwtReqs[0].Type != "SECRET" {
		t.Fatalf("expected JWT forgery to carry canonical SECRET requirement, got %+v", jwtReqs)
	}

	// Verify ComputeSnapshot ranks unpromoted ReadyChains ahead of already-promoted single-step chains
	const taskID int64 = 998705
	defer CloseTaskCRSRuntime(taskID)
	tb := GetTaskBlackboard(taskID)
	pg := NewPrimitiveGraph()
	pPromoted := pg.Register(Primitive{
		ID:         "prim_promoted_1",
		Class:      ClassAuthBypass,
		Name:       "Already Promoted 1-Step",
		Confidence: "verified",
	})
	pFresh := pg.Register(Primitive{
		ID:         "prim_fresh_2",
		Class:      ClassAuthBypass,
		Name:       "Unpromoted 1-Step",
		Confidence: "observed",
	})
	tb.MarkChainPromoted(pPromoted.ID, 42)
	snap := tb.ComputeSnapshot(pg)
	if len(snap.ReadyChains) != 2 {
		t.Fatalf("expected 2 ReadyChains, got %d", len(snap.ReadyChains))
	}
	if snap.ReadyChains[0].GoalPrimitive.ID != pFresh.ID {
		t.Fatalf("expected unpromoted chain %s ranked first ahead of promoted %s, got %s", pFresh.ID, pPromoted.ID, snap.ReadyChains[0].GoalPrimitive.ID)
	}
}

func TestPlan1B_SingleStepChainDedup_WithDB(t *testing.T) {
	// Verify single-step Requires==0 primitive dispatched by chain.go does not double-dispatch in PromoteTaskExploitChain
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask(fmt.Sprintf("p1b-chain-dedup-%d", time.Now().UnixNano()), "test chain dedup", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		CloseTaskCRSRuntime(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	exp := d.Exploration(task.ExplorationID)
	toolSet := NewToolSet(exp, "worker-chain")
	toolSet.SetTaskID(task.ID)
	rt := GetTaskCRSRuntime(task.ID, d.Primitives())
	toolSet.AttachCRSRuntime(rt)

	prim := toolSet.persistPrimitive(0, Primitive{
		Class:      ClassAuthBypass,
		Name:       "Direct BOLA Endpoint",
		Confidence: "verified",
	}, true)

	iid1, note1 := toolSet.dispatchChainIntentForPrimitive("auth_bypass", "Direct BOLA Endpoint", "BOLA on /api/users/2", "high", nil, 0, 0, nil, prim.ID)
	if iid1 <= 0 {
		t.Fatalf("expected initial chain intent dispatch, got iid=%d note=%s", iid1, note1)
	}

	// Second call via chain.go must reuse active intent
	iid2, _ := toolSet.dispatchChainIntentForPrimitive("auth_bypass", "Direct BOLA Endpoint", "BOLA on /api/users/2", "high", nil, 0, 0, nil, prim.ID)
	if iid2 != iid1 {
		t.Fatalf("expected chain.go to deduplicate to intent #%d, got #%d", iid1, iid2)
	}

	// PromoteTaskExploitChain for the same primitive must NOT create a second intent
	prom, perr := PromoteTaskExploitChain(context.Background(), rt.PG, exp, d.Assets(), task.ID, prim.ID, nil)
	if perr != nil {
		t.Fatalf("PromoteTaskExploitChain: %v", perr)
	}
	if created, _ := prom["intent_created"].(bool); created {
		t.Fatalf("expected PromoteTaskExploitChain not to create a duplicate intent when chain.go already dispatched #%d: %+v", iid1, prom)
	}
	if gotID, _ := prom["dispatched_intent_id"].(int64); gotID != iid1 {
		t.Fatalf("expected PromoteTaskExploitChain to attach to active intent #%d, got %+v", iid1, prom)
	}
}

func TestPlan1B_GraphOverviewData_LargeGraphEdgesTouching(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask(fmt.Sprintf("p1b-largegraph-%d", time.Now().UnixNano()), "test large graph edges", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		RegisterTaskOODAStores(task.ID, nil, nil, nil)
		_ = d.DeleteTask(task.ID)
	})

	exp := d.Exploration(task.ExplorationID)
	// Insert > 5050 historical nodes & edges in bulk SQL so Edges(5000) would truncate before reaching the newest nodes
	var firstDummyID, lastDummyID int64
	if err := d.QueryRow(`
WITH ins AS (
  INSERT INTO exploration_nodes (exploration_id, kind, state, payload, priority)
  SELECT $1, 'fact', 'confirmed', '{"summary":"bulk"}'::jsonb, 0
  FROM generate_series(1, 5050)
  RETURNING id
)
SELECT MIN(id), MAX(id) FROM ins`, task.ExplorationID).Scan(&firstDummyID, &lastDummyID); err != nil {
		t.Fatalf("bulk insert nodes: %v", err)
	}
	if _, err := d.Exec(`
INSERT INTO exploration_edges (exploration_id, src_id, rel, dst_id)
SELECT $1, id, 'derived_from', $2
FROM exploration_nodes
WHERE exploration_id = $1 AND id > $2 AND id <= $3`, task.ExplorationID, firstDummyID, lastDummyID); err != nil {
		t.Fatalf("bulk insert edges: %v", err)
	}

	// Create a newest intent -> yields -> fact pair AFTER the 5050 earlier edges
	newestIntentID, err := exp.AddIntent(map[string]any{"summary": "newest active intent"}, 10, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}
	newestFactID, err := exp.AddNode(db.KindFact, map[string]any{"summary": "newest fact", "confidence": "observed"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("AddNode fact: %v", err)
	}
	if err := exp.Link(newestIntentID, db.RelYields, newestFactID); err != nil {
		t.Fatalf("Link yields: %v", err)
	}

	toolSet := NewToolSet(exp, "planner")
	toolSet.SetTaskID(task.ID)
	ov := toolSet.graphOverviewData()

	recentFacts, ok := ov["recent_facts"].([]map[string]any)
	if !ok {
		t.Fatalf("expected recent_facts slice, got %T", ov["recent_facts"])
	}
	foundNewestFact := false
	for _, rf := range recentFacts {
		if id, _ := rf["id"].(int64); id == newestFactID {
			foundNewestFact = true
			if from, _ := rf["from_intent"].(int64); from != newestIntentID {
				t.Fatalf("expected newest fact %d to resolve from_intent=%d via EdgesTouching despite >5000 edges, got %+v", newestFactID, newestIntentID, rf)
			}
			break
		}
	}
	if !foundNewestFact {
		t.Fatalf("newest fact %d missing from recent_facts", newestFactID)
	}
}

func TestPlan1B_CollectMissing_SelfProvidedRequirementNotDropped(t *testing.T) {
	const taskID int64 = 998706
	defer CloseTaskCRSRuntime(taskID)

	pg := NewPrimitiveGraph()
	p := pg.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "Self-Yielding Auth Bypass",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "TOKEN", Key: "ADMIN_SESSION"}},
	})
	snap := GetTaskBlackboard(taskID).ComputeSnapshot(pg)
	if len(snap.ReadyChains) != 0 {
		t.Fatalf("expected self-provided requirement not to satisfy ReadyChains, got %+v", snap.ReadyChains)
	}
	if len(snap.IncompleteChains) != 1 || snap.IncompleteChains[0].GoalPrimitive.ID != p.ID {
		t.Fatalf("expected primitive %s in IncompleteChains, got %+v", p.ID, snap.IncompleteChains)
	}
	if len(snap.MissingRequirements) != 1 || snap.MissingRequirements[0] != "TOKEN:ADMIN_SESSION" {
		t.Fatalf("expected MissingRequirements=[TOKEN:ADMIN_SESSION], got %+v", snap.MissingRequirements)
	}
}

func TestPlan1B_BuildPrimitiveFromFinding_ConditionalRequiresSafety(t *testing.T) {
	const taskID int64 = 998707
	defer CloseTaskCRSRuntime(taskID)

	ts := NewToolSet(nil, "req-test")
	ts.SetTaskID(taskID)

	obsAuth := ts.buildPrimitiveFromFinding(
		"auth_bypass",
		"Post-auth admin only settings leak",
		"Requires authenticated admin session",
		"HTTP/1.1 200 OK",
		"medium",
		10, 1, 2, nil,
	)
	if len(obsAuth.Requires) != 1 || obsAuth.Requires[0].Type != "TOKEN" || obsAuth.Requires[0].Key != "ADMIN_SESSION" {
		t.Fatalf("expected observed post-auth finding to require TOKEN:ADMIN_SESSION, got %+v", obsAuth.Requires)
	}

	obsInternal := ts.buildPrimitiveFromFinding(
		"ssrf",
		"Internal VPC metadata SSRF",
		"Reachable via internal pivot",
		"http://169.254.169.254/",
		"high",
		10, 3, 4, nil,
	)
	if len(obsInternal.Requires) != 1 || obsInternal.Requires[0].Type != "INTERNAL_ACCESS" || obsInternal.Requires[0].Key != "INTERNAL_NETWORK" {
		t.Fatalf("expected observed internal finding to require INTERNAL_ACCESS:INTERNAL_NETWORK, got %+v", obsInternal.Requires)
	}

	obsCache := ts.buildPrimitiveFromFinding(
		"cache_poisoning",
		"Web cache poisoning via host header",
		"Caches response",
		"X-Cache: hit",
		"medium",
		10, 5, 6, nil,
	)
	if len(obsCache.Requires) != 1 || obsCache.Requires[0].Type != "CLIENT_EXECUTION" || obsCache.Requires[0].Key != "DOM_SCRIPT_EXECUTION" {
		t.Fatalf("expected observed cache poisoning finding to require CLIENT_EXECUTION:DOM_SCRIPT_EXECUTION, got %+v", obsCache.Requires)
	}

	marker := MintValidationMarker(taskID, "validate")
	ledger := NewToolOutputLedger()
	ledger.Add(marker)
	verifiedPrim := ts.buildPrimitiveFromFinding(
		"auth_bypass",
		"Post-auth admin only settings leak",
		"Requires authenticated admin session",
		"proof "+marker,
		"high",
		10, 7, 8, ledger,
	)
	if verifiedPrim.Confidence != "verified" {
		t.Fatalf("expected valid marker to yield verified confidence, got %q", verifiedPrim.Confidence)
	}
	if len(verifiedPrim.Requires) != 0 {
		t.Fatalf("expected verified finding not to receive inferred conditional Requires, got %+v", verifiedPrim.Requires)
	}
}

func TestPlan1B_ForgeVerifyChainPoV_VariantFanoutOnPass(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	task, err := d.CreateTask(fmt.Sprintf("p1b-pov-variant-%d", time.Now().UnixNano()), "test chain pov variant fanout", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(task.ID)
		RegisterTaskOODAStores(task.ID, nil, nil, nil)
		CloseTaskCRSRuntime(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	if _, err := SetTaskBountyPolicy(task.ID, guard.BountyScopePolicy{
		ProgramName:     "DefaultProgram",
		InScopeDomains:  []string{"127.0.0.1", "localhost", "variant-chain.invalid"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}

	as := d.Assets()
	srcAssetID, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    "https://variant-chain.invalid/api/v1/item/1",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint src: %v", err)
	}
	simAssetID, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    "https://variant-chain.invalid/api/v1/item/2",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint sim: %v", err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{srcAssetID, simAssetID}) })

	prevVarFn := VariantIntentsEnabledFn
	prevInfoFn := FindingAssetInfoFn
	prevSimFn := SimilarEndpointsFn
	prevTechFn := SimilarTechEndpointsFn
	prevRootFn := TaskRootAndTechsFn
	t.Cleanup(func() {
		VariantIntentsEnabledFn = prevVarFn
		FindingAssetInfoFn = prevInfoFn
		SimilarEndpointsFn = prevSimFn
		SimilarTechEndpointsFn = prevTechFn
		TaskRootAndTechsFn = prevRootFn
	})

	VariantIntentsEnabledFn = func() bool { return true }
	FindingAssetInfoFn = func(int64) (string, int64, []string, string, int64, bool) {
		return "", 0, nil, "", 0, false
	}
	var gotSimhash int64
	var gotRootDomain string
	SimilarEndpointsFn = func(tid int64, rd string, sh int64, ex int64, lim int) ([]db.Asset, error) {
		gotSimhash = sh
		gotRootDomain = rd
		return []db.Asset{{ID: simAssetID, URL: "https://variant-chain.invalid/api/v1/item/2"}}, nil
	}
	SimilarTechEndpointsFn = func(int64, []string, int64, int) ([]db.Asset, error) {
		return nil, nil
	}
	TaskRootAndTechsFn = func(int64) (string, []string) {
		return "variant-chain.invalid", []string{"gin"}
	}

	exp := d.Exploration(task.ExplorationID)
	ts := NewToolSet(exp, "chain-variant-test")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())

	stepPrim := ts.persistPrimitive(srcAssetID, Primitive{
		Class:      ClassInfoLeak,
		Name:       "Token Leak",
		Confidence: "observed",
		AssetID:    srcAssetID,
	}, false)
	goalPrim := ts.persistPrimitive(srcAssetID, Primitive{
		Class:      ClassAuthBypass,
		Name:       "Admin Bypass",
		Confidence: "observed",
		AssetID:    srcAssetID,
	}, false)

	tool := ts.forgeVerifyChainPoV()
	ledger := NewToolOutputLedger()
	ctx := WithToolOutputs(context.Background(), ledger, EvidenceVerifyBlock)

	payload, _ := json.Marshal(map[string]any{
		"title":                   "Variant Chain Check",
		"chain_goal_primitive_id": goalPrim.ID,
		"steps": []map[string]any{
			{"name": "Ping", "method": "GET", "url": srv.URL + "/ping", "primitive_id": stepPrim.ID},
		},
		"oracle": map[string]any{
			"expect_status": []int{200},
			"json_path":     "ok",
			"json_equals":   "true",
		},
	})
	res, err := tool.Call(ctx, payload, nil)
	if err != nil {
		t.Fatalf("forge_verify_chain_pov call err: %v", err)
	}
	var out struct {
		Verified                 bool   `json:"verified"`
		VariantIntentsDispatched int    `json:"variant_intents_dispatched"`
		VariantNote              string `json:"variant_note"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal response: %v (%s)", err, res.Flatten())
	}
	if !out.Verified {
		t.Fatalf("expected verified=true, got %s", res.Flatten())
	}
	if gotSimhash == 0 || gotRootDomain != "variant-chain.invalid" {
		t.Fatalf("expected non-zero simhash and rootDomain=variant-chain.invalid from AssetStore fallback, got simhash=%d rd=%q", gotSimhash, gotRootDomain)
	}
	if out.VariantIntentsDispatched <= 0 || out.VariantNote == "" {
		t.Fatalf("expected variant_intents_dispatched > 0 and variant_note set, got %+v", out)
	}
}

func TestPlan1B_ResolveVariantAssetContext_ZeroFindingIDFallsBackToTaskRootAndTechs(t *testing.T) {
	prevInfoFn := FindingAssetInfoFn
	prevSimFn := SimilarEndpointsFn
	prevTechFn := SimilarTechEndpointsFn
	prevRootFn := TaskRootAndTechsFn
	t.Cleanup(func() {
		FindingAssetInfoFn = prevInfoFn
		SimilarEndpointsFn = prevSimFn
		SimilarTechEndpointsFn = prevTechFn
		TaskRootAndTechsFn = prevRootFn
	})

	FindingAssetInfoFn = func(int64) (string, int64, []string, string, int64, bool) {
		return "", 0, nil, "", 0, false
	}
	TaskRootAndTechsFn = func(int64) (string, []string) {
		return "variant-chain.invalid", []string{"gin"}
	}
	SimilarEndpointsFn = func(int64, string, int64, int64, int) ([]db.Asset, error) {
		return nil, nil
	}
	SimilarTechEndpointsFn = func(_ int64, techs []string, ex int64, lim int) ([]db.Asset, error) {
		if len(techs) == 0 || techs[0] != "gin" || ex != 42 || lim <= 0 {
			return nil, fmt.Errorf("unexpected args techs=%v ex=%d lim=%d", techs, ex, lim)
		}
		return []db.Asset{{ID: 99, URL: "https://variant-chain.invalid/api/v1/item/2"}}, nil
	}

	ts := NewToolSet(nil, "variant-unit-test")
	ts.SetTaskID(7711)
	rd, sh, techs, srcID, ok := resolveVariantAssetContext(ts, 0, []int64{42})
	if !ok || rd != "variant-chain.invalid" || sh != 0 || srcID != 42 || len(techs) != 1 || techs[0] != "gin" {
		t.Fatalf("unexpected context: ok=%v rd=%q sh=%d srcID=%d techs=%v", ok, rd, sh, srcID, techs)
	}
	cands := variantCandidates(ts.taskID, rd, sh, techs, srcID)
	if len(cands) != 1 || cands[0].asset.ID != 99 || cands[0].kind != "tech_stack" {
		t.Fatalf("expected tech_stack candidate #99, got %+v", cands)
	}
}
