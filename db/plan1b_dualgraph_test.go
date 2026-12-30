package db

import (
	"fmt"
	"testing"
	"time"
)

func TestPlan1B_MergeIntentAndUpdateGoalBumpContentVersion(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	expID, err := d.CreateExploration("p1b-cver", "content version bump test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)

	goalID, err := store.AddGoal(map[string]any{"text": "initial goal", "vulnclass": "sqli"}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddIntent(map[string]any{"summary": "initial intent"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	var goalV0, intentV0 int
	if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, goalID).Scan(&goalV0); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, intentID).Scan(&intentV0); err != nil {
		t.Fatal(err)
	}

	if err := store.UpdateGoalPayload(goalID, "updated goal", "rce"); err != nil {
		t.Fatal(err)
	}
	if err := store.MergeIntentPayload(intentID, map[string]any{"note": "updated"}); err != nil {
		t.Fatal(err)
	}

	var goalV1, intentV1 int
	if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, goalID).Scan(&goalV1); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, intentID).Scan(&intentV1); err != nil {
		t.Fatal(err)
	}

	if goalV1 != goalV0+1 {
		t.Fatalf("UpdateGoalPayload did not bump content_version: before=%d after=%d", goalV0, goalV1)
	}
	if intentV1 != intentV0+1 {
		t.Fatalf("MergeIntentPayload did not bump content_version: before=%d after=%d", intentV0, intentV1)
	}
}

func TestPlan1B_SimilarEndpointsIncludeDirectSourceTasks(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	suffix := time.Now().UnixNano()
	rootDomain := fmt.Sprintf("simhash-src-%d.invalid", suffix)
	srcTask, err := d.CreateTask(fmt.Sprintf("simhash-source-%d", suffix), "source task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	curTask, err := d.CreateTaskWithOptions(fmt.Sprintf("simhash-current-%d", suffix), "current task", TaskCreateOptions{
		SourceTaskIDs: []int64{srcTask.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(curTask.ID)
		_ = d.DeleteTask(srcTask.ID)
	})

	as := d.Assets()
	ep1, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    fmt.Sprintf("https://%s/api/v1/users/101/profile?tab=info", rootDomain),
		Method: "GET",
		TaskID: srcTask.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	ep2, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    fmt.Sprintf("https://%s/api/v1/users/202/profile?tab=info", rootDomain),
		Method: "GET",
		TaskID: curTask.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc1, err := as.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          fmt.Sprintf("https://%s", rootDomain),
		Technologies: []string{"SpringBoot-P1B"},
		TaskID:       srcTask.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{ep1, ep2, svc1}) })

	simhash := URLStructureSimhash(fmt.Sprintf("https://%s/api/v1/users/202/profile?tab=info", rootDomain), "", 0)
	simMatches, err := d.SimilarHTTPEndpoints(curTask.ID, rootDomain, simhash, ep2, 5)
	if err != nil {
		t.Fatalf("SimilarHTTPEndpoints: %v", err)
	}
	foundSim := false
	for _, a := range simMatches {
		if a.ID == ep1 {
			foundSim = true
			break
		}
	}
	if !foundSim {
		t.Fatalf("expected SimilarHTTPEndpoints on curTask to include inherited source endpoint %d, got %+v", ep1, simMatches)
	}

	techMatches, err := d.SimilarTechEndpoints(curTask.ID, []string{"SpringBoot-P1B"}, ep2, 5)
	if err != nil {
		t.Fatalf("SimilarTechEndpoints: %v", err)
	}
	foundTech := false
	for _, a := range techMatches {
		if a.ID == svc1 {
			foundTech = true
			break
		}
	}
	if !foundTech {
		t.Fatalf("expected SimilarTechEndpoints on curTask to include inherited source service %d, got %+v", svc1, techMatches)
	}
}
