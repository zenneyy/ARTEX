package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestWorkerTools_IncludesBlackboard(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expected := map[string]bool{
		"blackboard_get_state":     false,
		"blackboard_break_plateau":  false,
		"blackboard_promote_chain":  false,
	}

	for _, tool := range tools {
		if _, ok := expected[tool.Name()]; ok {
			expected[tool.Name()] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestPlannerTools_IncludesBlackboard(t *testing.T) {
	ts := NewToolSet(nil, "planner-test")
	tools := ts.PlannerTools()

	expected := map[string]bool{
		"blackboard_get_state":     false,
		"blackboard_break_plateau":  false,
		"blackboard_promote_chain":  false,
	}

	for _, tool := range tools {
		if _, ok := expected[tool.Name()]; ok {
			expected[tool.Name()] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("PlannerTools() missing expected tool: %s", name)
		}
	}
}

func TestSpecialistTools_BlackboardBinding(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")

	// 1. RoleExploitArchitect must include promote_chain, get_state, break_plateau
	archTools := ts.SpecialistTools(RoleExploitArchitect)
	archNames := make(map[string]bool)
	for _, tool := range archTools {
		archNames[tool.Name()] = true
	}

	for _, name := range []string{"blackboard_promote_chain", "blackboard_get_state", "blackboard_break_plateau"} {
		if !archNames[name] {
			t.Errorf("RoleExploitArchitect missing expected tool: %s", name)
		}
	}

	// 2. RoleRecon must include get_state, break_plateau
	reconTools := ts.SpecialistTools(RoleRecon)
	reconNames := make(map[string]bool)
	for _, tool := range reconTools {
		reconNames[tool.Name()] = true
	}

	for _, name := range []string{"blackboard_get_state", "blackboard_break_plateau"} {
		if !reconNames[name] {
			t.Errorf("RoleRecon missing expected tool: %s", name)
		}
	}
}

func TestBlackboard_SnapshotAndChainResolution(t *testing.T) {
	pg := NewPrimitiveGraph()

	// 1. Info leak yields KASLR slide
	primLeak := pg.Register(Primitive{
		ID:    "prim_leak",
		Class: ClassInfoLeak,
		Name:  "Format String Memory Leak",
		Yields: []Capability{
			{Type: "BASE_ADDRESS", Key: "KASLR_SLIDE", Value: "0x555555554000"},
		},
	})

	// 2. Buffer overflow requires KASLR slide, yields saved RIP control
	primOverflow := pg.Register(Primitive{
		ID:    "prim_overflow",
		Class: ClassMemoryCorruption,
		Name:  "Stack Buffer Overflow",
		Requires: []Requirement{
			{Type: "BASE_ADDRESS", Key: "KASLR_SLIDE"},
		},
		Yields: []Capability{
			{Type: "ARBITRARY_WRITE", Key: "SAVED_RIP", Value: "0x401234"},
		},
	})

	// 3. Goal: Code Execution requires saved RIP control
	primRCE := pg.Register(Primitive{
		ID:    "prim_rce",
		Class: ClassCodeExecution,
		Name:  "ROP Shellcode Exec",
		Requires: []Requirement{
			{Type: "ARBITRARY_WRITE", Key: "SAVED_RIP"},
		},
	})

	tb := NewTaskBlackboard(1001)
	snap := tb.ComputeSnapshot(pg)

	if snap.TotalPrimitives != 3 {
		t.Fatalf("expected 3 total primitives, got %d", snap.TotalPrimitives)
	}

	if len(snap.ReadyChains) != 1 {
		t.Fatalf("expected 1 ready exploit chain, got %d", len(snap.ReadyChains))
	}

	ready := snap.ReadyChains[0]
	if ready.GoalPrimitive.ID != primRCE.ID {
		t.Errorf("expected goal primitive %s, got %s", primRCE.ID, ready.GoalPrimitive.ID)
	}

	// Verify OODA Loop Engine evaluation
	ooda := NewOODALoopEngine()
	decision := ooda.Evaluate(snap, 0, 0)

	if decision.CurrentState != StateWeaponizationReady {
		t.Errorf("expected state StateWeaponizationReady, got %s", decision.CurrentState)
	}
	if decision.TargetSpecialist != RoleExploitArchitect {
		t.Errorf("expected specialist RoleExploitArchitect, got %s", decision.TargetSpecialist)
	}

	// Test blackboard_promote_chain tool
	ts := NewToolSet(nil, "promote-test")
	ts.SetTaskID(1001)
	ts.SetPrimitiveGraph(pg)
	GetTaskBlackboard(1001) // ensure registry has it

	promoteTool := ts.blackboardPromoteChain()
	res, err := promoteTool.Call(context.Background(), json.RawMessage(`{"goal_id": "prim_rce"}`), nil)
	if err != nil {
		t.Fatalf("blackboard_promote_chain failed: %v", err)
	}

	flattened := res.Flatten()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(flattened), &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}

	if parsed["status"] != "promoted" {
		t.Errorf("expected status 'promoted', got %v", parsed["status"])
	}
	_ = primLeak
	_ = primOverflow
}

func TestBlackboard_IncompleteChainAndPlateauBreaking(t *testing.T) {
	pg := NewPrimitiveGraph()

	// Goal primitive missing prerequisite capability
	pg.Register(Primitive{
		ID:    "prim_rce_missing",
		Class: ClassCodeExecution,
		Name:  "Blind RCE",
		Requires: []Requirement{
			{Type: "TOKEN", Key: "ADMIN_JWT"},
		},
	})

	tb := GetTaskBlackboard(2002)
	tb.ResetStagnation()
	// Initial round with 1 primitive
	tb.RecordRound(1, 0)

	// Simulate 3 consecutive stagnant rounds without new findings
	tb.RecordRound(1, 0)
	tb.RecordRound(1, 0)
	tb.RecordRound(1, 0)

	snap := tb.ComputeSnapshot(pg)

	if len(snap.IncompleteChains) != 1 {
		t.Fatalf("expected 1 incomplete chain, got %d", len(snap.IncompleteChains))
	}

	if len(snap.MissingRequirements) != 1 || snap.MissingRequirements[0] != "TOKEN:ADMIN_JWT" {
		t.Errorf("expected missing requirement TOKEN:ADMIN_JWT, got %v", snap.MissingRequirements)
	}

	if !snap.Stagnation.IsPlateaued {
		t.Errorf("expected IsPlateaued true after 3 stagnant rounds")
	}

	// Test OODA engine decision when stagnant
	ooda := NewOODALoopEngine()
	decision := ooda.Evaluate(snap, 0, 0)

	if decision.CurrentState != StatePlateauBreaking {
		t.Errorf("expected StatePlateauBreaking, got %s", decision.CurrentState)
	}

	// Test blackboard_break_plateau tool
	ts := NewToolSet(nil, "break-test")
	ts.SetTaskID(2002)
	ts.SetPrimitiveGraph(pg)
	GetTaskBlackboard(2002)

	breakTool := ts.blackboardBreakPlateau()
	res, err := breakTool.Call(context.Background(), json.RawMessage(`{"strategy": "pivot_to_concolic_angr"}`), nil)
	if err != nil {
		t.Fatalf("blackboard_break_plateau failed: %v", err)
	}

	flattened := res.Flatten()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(flattened), &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}

	if parsed["status"] != "breakthrough_initiated" {
		t.Errorf("expected status 'breakthrough_initiated', got %v", parsed["status"])
	}

	// Verify stagnation was reset
	snapAfter := tb.ComputeSnapshot(pg)
	if snapAfter.Stagnation.IsPlateaued {
		t.Errorf("expected IsPlateaued to be false after breakthrough")
	}
}
