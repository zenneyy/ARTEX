package db

import (
	"strings"
	"testing"
)

func TestCapturePlaybook_ExtractsFactLineage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("playbook lineage test", "verify intent and fact extraction", nil, 60, 10)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	var pbID int64
	t.Cleanup(func() {
		if pbID > 0 {
			_, _ = d.Exec(`DELETE FROM playbooks WHERE id = $1`, pbID)
		}
		_, _ = d.DeleteTaskCascade(task.ID, false, true, false)
	})

	var intentID, findingNodeID, factYieldsID, factDerivedID int64
	intentPayload := `{"summary":"Probe GraphQL batch endpoint for IDOR","hypothesis":"Missing object ownership check","success_criteria":"Cross-tenant record leaked"}`
	if err := d.QueryRow(
		`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1,'intent',$2::jsonb,8,'done','planner') RETURNING id`,
		task.ExplorationID, intentPayload,
	).Scan(&intentID); err != nil {
		t.Fatalf("insert intent node: %v", err)
	}
	if err := d.QueryRow(
		`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1,'finding','{"summary":"GraphQL IDOR verified"}'::jsonb,9,'confirmed','worker') RETURNING id`,
		task.ExplorationID,
	).Scan(&findingNodeID); err != nil {
		t.Fatalf("insert finding node: %v", err)
	}
	if err := d.QueryRow(
		`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1,'fact','{"summary":"User A token can read User B order #42"}'::jsonb,7,'confirmed','worker') RETURNING id`,
		task.ExplorationID,
	).Scan(&factYieldsID); err != nil {
		t.Fatalf("insert yields fact node: %v", err)
	}
	if err := d.QueryRow(
		`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1,'fact','{"summary":"No tenant_id predicate in resolver"}'::jsonb,7,'confirmed','worker') RETURNING id`,
		task.ExplorationID,
	).Scan(&factDerivedID); err != nil {
		t.Fatalf("insert derived_from fact node: %v", err)
	}

	edges := []struct {
		src int64
		rel string
		dst int64
	}{
		{intentID, "yields", findingNodeID},
		{intentID, "yields", factYieldsID},
		{factDerivedID, "derived_from", findingNodeID},
	}
	for _, e := range edges {
		if _, err := d.Exec(
			`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)`,
			task.ExplorationID, e.src, e.rel, e.dst,
		); err != nil {
			t.Fatalf("insert edge %+v: %v", e, err)
		}
	}

	findingID, err := d.AddFinding(task.ID, findingNodeID, "IDOR", "GraphQL IDOR", "high", "Cross-tenant read", "GET /graphql returned order 42", "worker", nil)
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	pbID, err = d.CapturePlaybook(task.ID, findingID, "validate:pb-lineage:pass")
	if err != nil {
		t.Fatalf("CapturePlaybook: %v", err)
	}
	if pbID <= 0 {
		t.Fatalf("expected positive playbook id, got %d", pbID)
	}

	matched := d.MatchPlaybooks(task.ID, "IDOR", nil, "", 5)
	if len(matched) == 0 || len(matched[0].Steps) == 0 {
		t.Fatalf("expected captured playbook with steps, got %+v", matched)
	}
	step := matched[0].Steps[0]
	if !strings.Contains(step.Intent, "GraphQL batch") {
		t.Fatalf("expected captured intent summary, got %q", step.Intent)
	}
	if step.Hypothesis != "Missing object ownership check" || step.SuccessCriteria != "Cross-tenant record leaked" {
		t.Fatalf("expected hypothesis & success_criteria, got %+v", step)
	}
	joinedFacts := strings.Join(step.Facts, " | ")
	if !strings.Contains(joinedFacts, "User A token") || !strings.Contains(joinedFacts, "No tenant_id predicate") {
		t.Fatalf("expected both yields and derived_from facts extracted, got %v", step.Facts)
	}
}
