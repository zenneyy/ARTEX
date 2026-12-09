package server

import "testing"

func TestN10_RequiresIntentsEnforcesDAGOrderOnClaimNext(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("n10 requires_intents dag", "verify claimNext waits for prerequisites", nil, 120, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	prereqID, err := task.Store.AddIntent(map[string]any{"summary": "prerequisite recon"}, 1, nil, "planner")
	if err != nil {
		t.Fatalf("add prereq intent: %v", err)
	}
	depID, err := task.Store.AddIntent(map[string]any{
		"summary":          "dependent exploit",
		"requires_intents": []int64{prereqID},
	}, 99, nil, "planner")
	if err != nil {
		t.Fatalf("add dependent intent: %v", err)
	}

	eng := &Engine{}
	// Priority 99 dependent intent must NOT jump ahead of open prerequisite prereqID.
	firstClaimed := eng.claimNext(task, "w1")
	if firstClaimed == nil || firstClaimed.ID != prereqID {
		t.Fatalf("expected claimNext to pick prerequisite #%d, got %+v", prereqID, firstClaimed)
	}
	// While prereqID is 'running', dependent depID must still be withheld.
	secondClaimed := eng.claimNext(task, "w2")
	if secondClaimed != nil {
		t.Fatalf("expected depID #%d withheld while prereq #%d is running, got %+v", depID, prereqID, secondClaimed)
	}
	// Once prereqID settles ('done'), dependent depID becomes claimable.
	if err := task.Store.SetIntentState(prereqID, "done"); err != nil {
		t.Fatalf("set prereq done: %v", err)
	}
	thirdClaimed := eng.claimNext(task, "w2")
	if thirdClaimed == nil || thirdClaimed.ID != depID {
		t.Fatalf("expected claimNext to claim depID #%d after prereq done, got %+v", depID, thirdClaimed)
	}
}
