package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCRSRuntime_SharedAcrossWorkerAndPlannerToolSets(t *testing.T) {
	const taskID int64 = 99001
	CloseTaskCRSRuntime(taskID)
	t.Cleanup(func() { CloseTaskCRSRuntime(taskID) })

	// Simulate Worker #1 registering a leak primitive and Worker #2 registering a dependent RCE primitive.
	rt1 := GetTaskCRSRuntime(taskID, nil)
	worker1 := NewToolSet(nil, "work#1")
	worker1.SetTaskID(taskID)
	worker1.AttachCRSRuntime(rt1)

	prim1Res, err := worker1.recordPrimitive().Call(context.Background(), json.RawMessage(`{
		"class": "INFO_LEAK",
		"name": "Stack Pointer Leak",
		"confidence": "verified",
		"yields": [{"type": "ADDRESS", "key": "STACK_CANARY", "value": "0xdeadbeefcafebabe"}]
	}`), nil)
	if err != nil {
		t.Fatalf("worker1 record_primitive failed: %v", err)
	}
	var p1Out map[string]any
	if err := json.Unmarshal([]byte(prim1Res.Flatten()), &p1Out); err != nil {
		t.Fatalf("unmarshal worker1 output: %v", err)
	}

	// Simulate Worker #2 on a separate ToolSet picking up the exact same shared CRSRuntime.
	rt2 := GetTaskCRSRuntime(taskID, nil)
	if rt1 != rt2 {
		t.Fatalf("expected identical CRSRuntime pointer for same taskID")
	}
	worker2 := NewToolSet(nil, "work#2")
	worker2.SetTaskID(taskID)
	worker2.AttachCRSRuntime(rt2)

	if worker2.FuzzMgr() != worker1.FuzzMgr() {
		t.Errorf("expected shared FuzzManager across task workers")
	}
	if worker2.SandboxMgr() != worker1.SandboxMgr() {
		t.Errorf("expected shared SandboxManager across task workers")
	}
	if worker2.RemediationEng() != worker1.RemediationEng() {
		t.Errorf("expected shared RemediationEngine across task workers")
	}

	_, err = worker2.recordPrimitive().Call(context.Background(), json.RawMessage(`{
		"class": "CODE_EXECUTION",
		"name": "ROP Control Flow Hijack",
		"confidence": "observed",
		"requires": [{"type": "ADDRESS", "key": "STACK_CANARY"}]
	}`), nil)
	if err != nil {
		t.Fatalf("worker2 record_primitive failed: %v", err)
	}

	// Simulate Planner round constructing a fresh ToolSet attached to the same task runtime.
	plannerTS := NewToolSet(nil, "planner")
	plannerTS.SetTaskID(taskID)
	plannerTS.AttachCRSRuntime(GetTaskCRSRuntime(taskID, nil))

	bbRes, err := plannerTS.blackboardGetState().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("planner blackboard_get_state failed: %v", err)
	}
	var snap BlackboardSnapshot
	if err := json.Unmarshal([]byte(bbRes.Flatten()), &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	if len(snap.ReadyChains) != 1 {
		t.Fatalf("expected planner to see 1 ready multi-stage chain across workers, got %d", len(snap.ReadyChains))
	}
	if snap.ReadyChains[0].GoalPrimitive.Name != "ROP Control Flow Hijack" {
		t.Errorf("unexpected goal primitive: %+v", snap.ReadyChains[0].GoalPrimitive)
	}

	ooda := NewOODALoopEngine().Evaluate(snap, 0, 0)
	if ooda.CurrentState != StateWeaponizationReady {
		t.Errorf("expected OODA state StateWeaponizationReady, got %s", ooda.CurrentState)
	}
	if ooda.TargetSpecialist != RoleExploitArchitect {
		t.Errorf("expected RoleExploitArchitect, got %s", ooda.TargetSpecialist)
	}
}

func TestOODABreakthroughReturnsCanonicalSpecialistRole(t *testing.T) {
	eng := NewOODALoopEngine()
	cases := []struct {
		strategy string
		wantRole SpecialistRole
	}{
		{"pivot_to_static_cpg", RoleStaticResearch},
		{"pivot_to_concolic_angr", RoleDebuggerTriage},
		{"pivot_to_grammar_fuzzing", RoleFuzzer},
		{"pivot_to_auth_matrix_concurrency", RoleExploitArchitect},
		{"unknown", RoleGeneral},
	}

	for _, tc := range cases {
		res, err := eng.ExecuteBreakthrough(context.Background(), 99002, tc.strategy)
		if err != nil {
			t.Fatalf("strategy %s error: %v", tc.strategy, err)
		}
		got, _ := res["target"].(SpecialistRole)
		if got != tc.wantRole {
			t.Errorf("strategy %s: expected target %q, got %v", tc.strategy, tc.wantRole, res["target"])
		}
	}
}

func TestPrimitiveGraph_InMemoryRemediatedAndVerifiedLifecycle(t *testing.T) {
	pg := NewPrimitiveGraph()
	p := pg.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "Heap Overflow",
		Confidence: "observed",
	})

	if !pg.UpdateConfidence(p.ID, "verified") {
		t.Fatal("UpdateConfidence verified failed")
	}
	got, ok := pg.Get(p.ID)
	if !ok || got.Confidence != "verified" {
		t.Fatalf("expected confidence=verified, got %+v (ok=%v)", got, ok)
	}

	if !pg.UpdateConfidence(p.ID, "remediated") {
		t.Fatal("UpdateConfidence remediated failed")
	}
	got, _ = pg.Get(p.ID)
	if got.Confidence != "remediated" || got.State != "mitigated" {
		t.Fatalf("expected confidence=remediated and state=mitigated, got %+v", got)
	}

	// Mitigated primitives should be excluded from active chain evaluation list.
	if active := pg.List(); len(active) != 0 {
		t.Fatalf("expected 0 active primitives after mitigation, got %d", len(active))
	}

	// Ensure normalization helpers match SQL CHECK enum values.
	if c := db.NormalizePrimitiveConfidence("VERIFIED"); c != "verified" {
		t.Errorf("unexpected normalized confidence: %s", c)
	}
	if s := db.NormalizePrimitiveState("remediated"); s != "mitigated" {
		t.Errorf("unexpected normalized state: %s", s)
	}
}

func TestPhase1_CRSRuntimeQueueBinaryTargetAndToolBlackboardSync(t *testing.T) {
	const taskID int64 = 99003
	CloseTaskCRSRuntime(taskID)
	t.Cleanup(func() { CloseTaskCRSRuntime(taskID) })

	rt := GetTaskCRSRuntime(taskID, nil)
	rt.QueueBinaryTarget(CRSBinaryTarget{
		Path:   t.TempDir() + "/libnative.so",
		Kind:   "jni_so",
		Source: "apk_attack_pipeline",
	})
	sum := rt.ReconQueuesSummary()
	if got := sum["pending_binary_targets"]; got != 1 {
		t.Fatalf("expected pending_binary_targets=1, got %v", sum)
	}
	if !rt.HasPendingWork() {
		t.Fatal("expected HasPendingWork()=true when binary target queued")
	}
	drained := rt.DrainBinaryTargets(10)
	if len(drained) != 1 || drained[0].Kind != "jni_so" {
		t.Fatalf("unexpected drained binary targets: %+v", drained)
	}
	if rt.HasPendingWork() {
		t.Fatal("expected HasPendingWork()=false after draining all targets")
	}

	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(taskID)
	ts.AttachCRSRuntime(rt)
	if _, err := ts.recordPrimitive().Call(context.Background(), json.RawMessage(`{
		"class": "XSS",
		"name": "Reflected XSS",
		"confidence": "verified"
	}`), nil); err != nil {
		t.Fatalf("record_primitive XSS failed: %v", err)
	}
	res, err := ts.resolveChains().Call(context.Background(), json.RawMessage(`{"target_class":"XSS"}`), nil)
	if err != nil {
		t.Fatalf("resolve_exploit_chains XSS failed: %v", err)
	}
	var chainOut map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &chainOut); err != nil {
		t.Fatalf("unmarshal resolve_exploit_chains output: %v", err)
	}
	if tc, _ := chainOut["total_chains"].(float64); tc < 1 {
		t.Fatalf("expected >=1 XSS chain, got %v", chainOut)
	}
}

func TestPhase3_DimXSSAndCrossDomainChainBridge(t *testing.T) {
	if nxt, _ := chainNext(dimXSS); nxt != dimAuthz {
		t.Fatalf("expected dimXSS chainNext=dimAuthz, got %q", nxt)
	}
	if role := chainSpecialistForDim(dimXSS); role != string(RoleChaining) {
		t.Fatalf("expected dimXSS role=RoleChaining, got %q", role)
	}
	if role := chainSpecialistForDim(dimMemory); role != string(RoleExploitArchitect) {
		t.Fatalf("expected dimMemory role=RoleExploitArchitect, got %q", role)
	}
	cases := []struct {
		reqType  string
		reqKey   string
		wantRole SpecialistRole
		wantSub  string
	}{
		{"CLOUD_IAM", "ROLE_ESCALATION", RoleRecon, "cloud_audit_surface"},
		{"K8S_CONTROL", "CONTAINER_ESCAPE", RoleRecon, "k8s_surface_audit"},
		{"MOBILE_JNI", "NATIVE_SO_TARGET", RoleDebuggerTriage, "mobile_apk_audit"},
	}
	for _, tc := range cases {
		role, _, act := selectChainBridgePlan(IncompleteExploitChain{
			UnsatisfiedRequirements: []Requirement{{Type: tc.reqType, Key: tc.reqKey}},
		})
		if role != tc.wantRole || !strings.Contains(act, tc.wantSub) {
			t.Fatalf("bridge(%s:%s) = (%s, %q), want (%s, contains %q)", tc.reqType, tc.reqKey, role, act, tc.wantRole, tc.wantSub)
		}
	}
}

func TestCRSRuntimeCloseHooksAndPausedCrashFallback(t *testing.T) {
	const taskID int64 = 99015
	var hookCalledWith int64
	RegisterCRSCloseHook(func(id int64) {
		if id == taskID {
			hookCalledWith = id
		}
	})

	// CloseTaskCRSRuntime must invoke close hooks even if no CRSRuntime was created.
	CloseTaskCRSRuntime(taskID)
	if hookCalledWith != taskID {
		t.Fatalf("expected close hook invoked with %d, got %d", taskID, hookCalledWith)
	}

	// Paused runtime must skip ingestCrashAsync before RegisterCrash; unpaused fallback registers in CrashBucketRegistry.
	rt := GetTaskCRSRuntime(taskID, nil)
	t.Cleanup(func() { CloseTaskCRSRuntime(taskID) })
	TaskCrashRegistry(taskID).Reset()

	rt.paused.Store(true)
	rt.ingestCrashAsync("s1", FuzzCrash{CrashType: "heap-buffer-overflow", FaultAddress: "0xdeadbeef"})
	if len(TaskCrashRegistry(taskID).GetClusters()) != 0 {
		t.Fatalf("paused runtime must not register crash clusters")
	}

	rt.paused.Store(false)
	rt.ensureCrashWorkers()
	rt.crashQueue <- fuzzCrashJob{sessionID: "s1", crash: FuzzCrash{CrashType: "heap-use-after-free", FaultAddress: "0xbadc0de"}}
	rt.Close()

	// Also verify direct fallback registration populates CrashBucketRegistry when RegisterCrash cannot run.
	reg := TaskCrashRegistry(taskID)
	reg.Reset()
	cl, isNew := registerFallbackCrashCluster(reg, FuzzCrash{CrashType: "stack-overflow", FaultAddress: "0x1234", CrashInputPath: ""})
	if !isNew || cl == nil || len(reg.GetClusters()) != 1 {
		t.Fatalf("expected fallback crash cluster registered in CrashBucketRegistry, isNew=%v cl=%+v", isNew, cl)
	}
}
