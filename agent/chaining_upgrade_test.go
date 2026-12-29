package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestC1C2_FindingPrimitivePersistenceAndCrossSubdomainChaining(t *testing.T) {
	ts := NewToolSet(nil, "c1c2-test")
	ts.SetTaskID(88101)
	defer func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, 88101)
		globalBlackboardRegistry.mu.Unlock()
	}()

	// Step 1: P4/low information leak on auth.example.com (yields SECRET / TOKEN)
	p1 := ts.buildPrimitiveFromFinding(
		"Information Disclosure",
		"Leaked internal session token on auth.example.com",
		"https://auth.example.com/debug exposes user token",
		"HTTP/1.1 200 OK token=tok_123",
		db.SeverityLow,
		0, 101, 201, nil,
	)
	reg1 := ts.persistPrimitive(0, p1, false)
	if reg1.ID == "" {
		t.Fatal("expected persistPrimitive to register finding primitive 1")
	}

	// Step 2: Auth bypass / IDOR on sibling subdomain api.example.com (AssetID > 0 still carries url host)
	p2 := ts.buildPrimitiveFromFinding(
		"IDOR",
		"Horizontal account takeover on api.example.com",
		"https://api.example.com/v1/account/profile accepts leaked token",
		"HTTP/1.1 200 OK profile=admin",
		db.SeverityHigh,
		555, 102, 202, nil,
	)
	reg2 := ts.persistPrimitive(555, p2, true)
	if reg2.ID == "" {
		t.Fatal("expected persistPrimitive to register finding primitive 2")
	}

	tb := GetTaskBlackboard(88101)
	snap := tb.ComputeSnapshot(ts.PrimitiveGraph())
	if len(snap.ReadyChains) == 0 {
		t.Fatalf("expected cross-subdomain composition across auth.example.com -> api.example.com, got 0 ready chains (primitives=%d)", snap.TotalPrimitives)
	}
	composed := false
	for _, ch := range snap.ReadyChains {
		if ch.TotalSteps >= 2 {
			composed = true
			break
		}
	}
	if !composed {
		t.Fatalf("expected >= 2-step chain across sibling subdomains, got: %+v", snap.ReadyChains)
	}

	// Step 3: Unrelated domain (other.net) must NOT cross-bridge with InfoLeak on example.com
	tsIso := NewToolSet(nil, "c2-iso-test")
	tsIso.SetTaskID(88102)
	defer func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, 88102)
		globalBlackboardRegistry.mu.Unlock()
	}()
	iso1 := tsIso.buildPrimitiveFromFinding("Information Disclosure", "Leak on a", "https://sub.example.com/info", "ok", db.SeverityLow, 0, 1, 1, nil)
	iso2 := tsIso.buildPrimitiveFromFinding("Auth Bypass", "Bypass on b", "https://app.other-domain.net/admin", "ok", db.SeverityHigh, 0, 2, 2, nil)
	tsIso.persistPrimitive(0, iso1, false)
	tsIso.persistPrimitive(0, iso2, false)
	isoSnap := GetTaskBlackboard(88102).ComputeSnapshot(tsIso.PrimitiveGraph())
	for _, ch := range isoSnap.ReadyChains {
		if ch.TotalSteps >= 2 {
			t.Fatalf("expected unrelated domains example.com and other-domain.net NOT to compose InfoLeak->AuthBypass, got: %+v", ch)
		}
	}
}

func TestC2_InferDefaultPrimitiveYields_ExtendedClasses(t *testing.T) {
	classes := []PrimitiveClass{
		ClassRaceCondition,
		ClassBusinessLogic,
		ClassSmugglingDesync,
		ClassCachePoisoning,
		ClassCryptoWeakness,
		ClassAIInjection,
		ClassWeb3DeFi,
	}
	for _, cls := range classes {
		p := Primitive{Class: cls, Name: "test-" + string(cls)}
		inferDefaultPrimitiveYields(&p)
		if len(p.Yields) == 0 {
			t.Errorf("expected inferDefaultPrimitiveYields to populate yields for %s", cls)
		}
	}
}

func TestC3_OODABinaryQueueVisibilityAndWorkerStrip(t *testing.T) {
	taskID := int64(88103)
	rt := GetTaskCRSRuntime(taskID, nil)
	defer CloseTaskCRSRuntime(taskID)
	rt.QueueBinaryTarget(CRSBinaryTarget{
		Path:   "/tmp/libnative.so",
		Source: "mobile_apk_audit",
	})

	dec := NewOODALoopEngine().EvaluateForTask(taskID, BlackboardSnapshot{
		TotalPrimitives: 1,
	}, 0, 0)
	if dec.CurrentState != StateAttackSurfaceDiscovery || dec.TargetSpecialist != RoleDebuggerTriage {
		t.Fatalf("expected queued binary target to prevent idle ExploitVerified and route to DebuggerTriage, got state=%s role=%s", dec.CurrentState, dec.TargetSpecialist)
	}

	overview := map[string]any{
		"coverage":             map[string]any{"ok": true},
		"coverage_matrix_gaps": map[string]any{"untested_assets": 4},
		"blackboard":           map[string]any{"total_primitives": 1},
	}
	rendered := renderWorkerGraphOverview(overview)
	if strings.Contains(rendered, "coverage_matrix_gaps") {
		t.Fatalf("expected renderWorkerGraphOverview to strip coverage_matrix_gaps, got: %s", rendered)
	}
}

func TestC4_ForgeVerifyChainPoV_HTTPChainAndDryRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/step1/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"token":"chain_tok_987"}}`))
		case "/step2/verify":
			if r.Header.Get("Authorization") != "Bearer chain_tok_987" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"role":"elevated_readonly","verified":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "c4-test")
	ts.SetTaskID(88104)
	if gov := getOrInitTaskBountyGovernor(88104); gov != nil {
		_ = gov.SetPolicy(guard.BountyScopePolicy{
			ProgramName:        "TestLab",
			InScopeDomains:     []string{"*"},
			DisallowPrivateIPs: false,
			AllowPrivateLab:    true,
		})
	}
	goalPrim := ts.persistPrimitive(0, Primitive{
		Class:      ClassAuthBypass,
		Name:       "Multi-step token reuse escalation",
		Confidence: "observed",
	}, false)

	tool := ts.forgeVerifyChainPoV()
	ledger := NewToolOutputLedger()
	ctx := WithToolOutputs(context.Background(), ledger, EvidenceVerifyBlock)

	payload, _ := json.Marshal(map[string]any{
		"title":                   "Token leak to elevated read",
		"chain_goal_primitive_id": goalPrim.ID,
		"steps": []map[string]any{
			{
				"name":          "Fetch leaked session token",
				"method":        "GET",
				"url":           srv.URL + "/step1/token",
				"expect_status": []int{200},
				"extract": map[string]string{
					"tok": "json:data.token",
				},
			},
			{
				"name":   "Replay token against protected endpoint",
				"method": "GET",
				"url":    srv.URL + "/step2/verify",
				"headers": map[string]string{
					"Authorization": "Bearer {{step1.tok}}",
				},
				"expect_status": []int{200},
			},
		},
		"oracle": map[string]any{
			"expect_status": []int{200},
			"body_contains": "elevated_readonly",
		},
	})

	res, err := tool.Call(ctx, payload, nil)
	if err != nil {
		t.Fatalf("forge_verify_chain_pov failed: %v", err)
	}
	var out struct {
		Verified    bool   `json:"verified"`
		ProofMarker string `json:"proof_marker"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("invalid json response %q: %v", res.Flatten(), err)
	}
	if !out.Verified {
		t.Fatalf("expected verified=true, got %s", res.Flatten())
	}
	if ValidateVerifiedMarker(88104, out.ProofMarker, ledger) == "" {
		t.Fatalf("expected cryptographic povverify marker to pass ValidateVerifiedMarker, got %q", out.ProofMarker)
	}

	// Verify DryRun blocks state-changing HTTP methods inside the chain runner.
	ts.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	mutPayload, _ := json.Marshal(map[string]any{
		"steps": []map[string]any{
			{"name": "Mutate step", "method": "POST", "url": srv.URL + "/step2/verify"},
		},
	})
	mutRes, _ := tool.Call(ctx, mutPayload, nil)
	if !strings.Contains(mutRes.Flatten(), "dry-run") {
		t.Fatalf("expected DryRun to block POST step in forge_verify_chain_pov, got: %s", mutRes.Flatten())
	}
}

func TestC5C6_PatchDiffNextActionsAndToolRegistrations(t *testing.T) {
	ts := NewToolSet(nil, "c5c6-test")

	// Verify patch_diff emits next_actions alongside inverted_preconditions.
	diffRes, err := ts.patchDiff().Call(context.Background(), json.RawMessage(`{
		"diff_text": "@@ -10,4 +10,7 @@ func HandleProfileAdmin(req Request) {\n+ if !req.IsAdmin {\n+   return Forbidden()\n+ }\n  execQuery(req.Query)\n}",
		"target_routes": ["/api/profile/admin"]
	}`), nil)
	if err != nil {
		t.Fatalf("patch_diff failed: %v", err)
	}
	var diffOut map[string]any
	if err := json.Unmarshal([]byte(diffRes.Flatten()), &diffOut); err != nil {
		t.Fatalf("invalid patch_diff json: %v", err)
	}
	if _, ok := diffOut["next_actions"]; !ok {
		t.Fatalf("expected patch_diff to include next_actions key, got keys: %v", diffOut)
	}

	// Verify forge_verify_chain_pov is wired across all target tool sets and seed catalog.
	checkHas := func(label string, tools []string) {
		t.Helper()
		for _, n := range tools {
			if n == "forge_verify_chain_pov" {
				return
			}
		}
		t.Fatalf("%s missing forge_verify_chain_pov", label)
	}

	var wNames, pNames, rNames, eNames, dNames []string
	for _, tl := range ts.WorkerTools() {
		wNames = append(wNames, tl.Name())
	}
	for _, tl := range ts.PentestTools() {
		pNames = append(pNames, tl.Name())
	}
	for _, tl := range ts.RetesterTools() {
		rNames = append(rNames, tl.Name())
	}
	for _, tl := range ts.SpecialistTools(RoleExploitArchitect) {
		eNames = append(eNames, tl.Name())
	}
	for _, tl := range ts.SpecialistTools(RoleDebuggerTriage) {
		dNames = append(dNames, tl.Name())
	}
	checkHas("WorkerTools", wNames)
	checkHas("PentestTools", pNames)
	checkHas("RetesterTools", rNames)
	checkHas("SpecialistTools(RoleExploitArchitect)", eNames)
	checkHas("SpecialistTools(RoleDebuggerTriage)", dNames)

	foundSeed := false
	for _, sd := range BuiltinToolSeeds() {
		if sd.Key == "forge_verify_chain_pov" {
			foundSeed = true
			break
		}
	}
	if !foundSeed {
		t.Fatal("BuiltinToolSeeds missing forge_verify_chain_pov")
	}
}

func TestChainCookieExtractionAndPromoteBypassPropagation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/leak":
			http.SetCookie(w, &http.Cookie{Name: "artex_sid", Value: "tok+abc/123=", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"issued"}`))
		case "/admin/check":
			if r.URL.Query().Get("s") != "tok+abc/123=" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"admin_panel":"unlocked"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	const taskID int64 = 88109
	defer func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, taskID)
		globalBlackboardRegistry.mu.Unlock()
	}()
	if gov := getOrInitTaskBountyGovernor(taskID); gov != nil {
		_ = gov.SetPolicy(guard.BountyScopePolicy{
			ProgramName:        "ChainLab",
			InScopeDomains:     []string{"*"},
			DisallowPrivateIPs: false,
			AllowPrivateLab:    true,
		})
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "chain-cookie-test")
	ts.SetTaskID(taskID)
	ledger := NewToolOutputLedger()
	ctx := WithToolOutputs(context.Background(), ledger, EvidenceVerifyBlock)

	payload, _ := json.Marshal(map[string]any{
		"title": "Cookie extract + urlencode propagation chain",
		"steps": []map[string]any{
			{
				"name":   "Capture leaked cookie",
				"method": "GET",
				"url":    srv.URL + "/login/leak",
				"extract": map[string]string{
					"sid": "cookie:artex_sid",
				},
				"expect_status": []int{200},
			},
			{
				"name":          "Replay URL-encoded cookie token into admin check",
				"method":        "GET",
				"url":           srv.URL + "/admin/check?s={{urlencode:step1.sid}}",
				"expect_status": []int{200},
			},
		},
		"oracle": map[string]any{
			"expect_status": []int{200},
			"body_contains": "admin_panel",
		},
	})
	res, err := ts.forgeVerifyChainPoV().Call(ctx, payload, nil)
	if err != nil {
		t.Fatalf("forge_verify_chain_pov err: %v", err)
	}
	if !strings.Contains(res.Flatten(), `"verified":true`) {
		t.Fatalf("expected verified=true for cookie:+urlencode chain, got:\n%s", res.Flatten())
	}

	// Verify Promoted chain carries context + host WinningBypass
	tb := GetTaskBlackboard(taskID)
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            "portal.chain.local",
		WAFVendor:       "cloudflare",
		EndpointPattern: "/api/v1",
		ToolName:        "bypass_probe_oracle",
		Class:           FailWAFBlock,
		Success:         true,
		Technique:       "encoding:json_unicode",
		Encoding:        "json_unicode",
	})
	pg := NewPrimitiveGraph()
	pLeak := pg.Register(Primitive{
		ID:     "prim_c1",
		Class:  ClassInfoLeak,
		Name:   "CORS Token Leak",
		Yields: []Capability{{Type: "TOKEN", Key: "SESSION_HIJACK"}},
		Context: map[string]any{
			"host":   "portal.chain.local",
			"url":    "https://portal.chain.local/oauth/token",
			"method": "GET",
		},
	})
	pAdmin := pg.Register(Primitive{
		ID:       "prim_c2",
		Class:    ClassAuthBypass,
		Name:     "Admin API Escalation",
		Requires: []Requirement{{Type: "TOKEN", Key: "SESSION_HIJACK"}},
		Context: map[string]any{
			"host":   "portal.chain.local",
			"url":    "https://portal.chain.local/api/admin",
			"param":  "role",
			"method": "POST",
		},
	})
	_ = pLeak
	promRes, perr := PromoteTaskExploitChain(context.Background(), pg, nil, nil, taskID, pAdmin.ID, nil)
	if perr != nil || promRes["status"] != "promoted" {
		t.Fatalf("PromoteTaskExploitChain err=%v res=%+v", perr, promRes)
	}
	rawProm, _ := json.Marshal(promRes)
	if !strings.Contains(string(rawProm), `"param":"role"`) || !strings.Contains(string(rawProm), `"encoding":"json_unicode"`) {
		t.Fatalf("expected promoted chain steps + inherited winning_bypasses, got %s", string(rawProm))
	}
}

func TestCoreToolsHardeningHelpers(t *testing.T) {
	if got := inferPrimitiveSeverity("info", "medium"); got != db.SeverityInfo {
		t.Fatalf("inferPrimitiveSeverity(info) = %q, want info", got)
	}
	if got := inferPrimitiveSeverity("cors", "low"); got != db.SeverityLow {
		t.Fatalf("inferPrimitiveSeverity(cors) = %q, want low", got)
	}
	if got := httpMethodForSinkClass("PROTOTYPE_POLLUTION"); got != http.MethodPost {
		t.Fatalf("httpMethodForSinkClass(PROTOTYPE_POLLUTION) = %q, want POST", got)
	}
	if got := httpMethodForSinkClass("DESER"); got != http.MethodPost {
		t.Fatalf("httpMethodForSinkClass(DESER) = %q, want POST", got)
	}
	if got := normalizeSeverityText("p4"); got != db.SeverityLow {
		t.Fatalf("normalizeSeverityText(p4) = %q, want low", got)
	}
	if got := normalizeSeverityText("p5"); got != db.SeverityInfo {
		t.Fatalf("normalizeSeverityText(p5) = %q, want info", got)
	}
	if !isHighImpactChainClass(ClassCodeExecution) || !isHighImpactChainClass(ClassAuthBypass) {
		t.Fatal("expected code_execution and auth_bypass to be recognized as high-impact chain classes")
	}
}
