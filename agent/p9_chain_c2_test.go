package agent

import (
	"context"
	"testing"
)

func TestP9_ApprovedC2SessionPrimitiveAndCompositionalChain(t *testing.T) {
	rt := NewCRSRuntime(99001, nil)
	defer rt.Close()

	p1 := rt.RecordApprovedC2Session(42, "sess-uuid-42", "web-01.internal", "svc-app", "linux")
	if p1.ID == "" {
		t.Fatalf("expected non-empty primitive ID for approved C2 session")
	}
	if p1.Class != ClassCodeExecution {
		t.Fatalf("expected ClassCodeExecution, got %s", p1.Class)
	}
	if p1.Confidence != "verified" {
		t.Fatalf("expected verified confidence, got %s", p1.Confidence)
	}

	// Idempotent repeat call for same session DB ID must return the existing primitive ID
	p2 := rt.RecordApprovedC2Session(42, "sess-uuid-42", "web-01.internal", "svc-app", "linux")
	if p2.ID != p1.ID {
		t.Fatalf("expected idempotent primitive ID %s, got %s", p1.ID, p2.ID)
	}

	// Register downstream lateral movement primitive requiring HOST_PIVOT
	lat := rt.PG.Register(Primitive{
		Class:      ClassLateralMovement,
		Name:       "Internal Vault / DB Pivot from web-01",
		Confidence: "observed",
		Requires: []Requirement{
			{Type: "INTERNAL_ACCESS", Key: "HOST_PIVOT"},
		},
	})
	if lat.ID == "" {
		t.Fatalf("expected lateral movement primitive ID")
	}

	chains := rt.PG.FindChains(ClassLateralMovement)
	if len(chains) == 0 {
		t.Fatalf("expected approved C2 session to satisfy ClassLateralMovement chain")
	}
	if chains[0].TotalSteps != 2 {
		t.Fatalf("expected 2-step chain (C2 -> LateralMovement), got %d", chains[0].TotalSteps)
	}
}

func TestP9_BridgeIncompleteChainsAndCrossPlaneSnapshot(t *testing.T) {
	pg := NewPrimitiveGraph()
	goal := pg.Register(Primitive{
		ID:         "prim_goal_mem",
		Class:      ClassMemoryCorruption,
		Name:       "Heap Overflow in Parser",
		Confidence: "observed",
		Requires: []Requirement{
			{Type: "BASE_ADDRESS", Key: "KASLR_SLIDE"},
		},
	})

	tb := GetTaskBlackboard(99002)
	snap := tb.ComputeSnapshot(pg)
	if len(snap.IncompleteChains) == 0 {
		t.Fatalf("expected at least 1 incomplete chain in snapshot")
	}

	res, err := BridgeIncompleteChains(context.Background(), pg, nil, nil, 99002, 0, goal.ID, nil)
	if err != nil {
		t.Fatalf("BridgeIncompleteChains failed: %v", err)
	}
	chains, ok := res["chains"].([]map[string]any)
	if !ok || len(chains) != 1 {
		t.Fatalf("expected 1 planned chain bridge, got %#v", res["chains"])
	}
	if chains[0]["target_specialist"] != RoleDebuggerTriage {
		t.Fatalf("expected RoleDebuggerTriage for BASE_ADDRESS gap, got %v", chains[0]["target_specialist"])
	}
}
