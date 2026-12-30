package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestPlan1B_FindingAssetInfoFn_AggregatesAllAssetIDsAndParentTechs(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	prevInfoFn := agent.FindingAssetInfoFn
	wireTools(pg, nil)
	t.Cleanup(func() {
		agent.FindingAssetInfoFn = prevInfoFn
	})

	suffix := time.Now().UnixNano()
	host := fmt.Sprintf("p1b-agg-%d.invalid", suffix)
	task, err := pg.CreateTask(fmt.Sprintf("p1b-assembly-%d", suffix), "test FindingAssetInfoFn", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	as := pg.Assets()
	svcID, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          "https://" + host,
		Technologies: []string{"Nginx", "ParentSpring"},
		TaskID:       task.ID,
	})
	if err != nil {
		t.Fatalf("UpsertHTTPService: %v", err)
	}
	ep1ID, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    "https://" + host + "/api/v1/login",
		Method: "POST",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint 1: %v", err)
	}
	ep2ID, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    "https://" + host + "/api/v1/admin",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint 2: %v", err)
	}
	if _, err := pg.Exec(`UPDATE assets SET technologies = ARRAY['ExtraKeycloak']::text[] WHERE id = $1`, ep2ID); err != nil {
		t.Fatalf("set technologies on ep2: %v", err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{svcID, ep1ID, ep2ID}) })

	store := pg.Exploration(task.ExplorationID)
	rec, err := store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     "auth_bypass",
		Name:          "Multi-Asset Auth Finding",
		Severity:      db.SeverityHigh,
		Summary:       "Finding attached to endpoint without direct tech + secondary endpoint",
		Evidence:      "verified",
		AssetIDs:      []int64{ep1ID, ep2ID},
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	rootDomain, _, techs, primaryURL, primaryID, ok := agent.FindingAssetInfoFn(rec.FindingID)
	if !ok {
		t.Fatalf("expected FindingAssetInfoFn to succeed for finding %d", rec.FindingID)
	}
	if primaryID != ep1ID || primaryURL == "" || rootDomain == "" {
		t.Fatalf("unexpected primary asset info: id=%d url=%q root=%q", primaryID, primaryURL, rootDomain)
	}
	techSet := make(map[string]bool, len(techs))
	for _, tech := range techs {
		techSet[tech] = true
	}
	for _, want := range []string{"Nginx", "ParentSpring", "ExtraKeycloak"} {
		if !techSet[want] {
			t.Fatalf("expected aggregated technologies to include %q, got %+v", want, techs)
		}
	}
}
