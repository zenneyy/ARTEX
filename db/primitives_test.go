package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func testDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestPrimitiveStore_CRUDAndDAG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ctx := context.Background()
	task, err := d.CreateTask(fmt.Sprintf("primitive-task-%d", time.Now().UnixNano()), "test persistent exploit primitives", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ps := d.Primitives()

	// 1. Insert an upstream primitive (e.g. Memory Leak)
	p1, err := ps.Insert(ctx, InsertPrimitiveReq{
		TaskID:     task.ID,
		Class:      "INFO_LEAK",
		Name:       "Libc Base Address Leak",
		Confidence: "verified",
		Yields: []CapabilityItem{
			{Type: "ADDRESS", Key: "LIBC_BASE", Value: "0x7ffff7dc0000"},
		},
		Context: map[string]any{
			"offset": "0x1e3000",
		},
	})
	if err != nil {
		t.Fatalf("Insert p1: %v", err)
	}
	if p1.ID <= 0 || p1.Class != "INFO_LEAK" {
		t.Fatalf("Invalid inserted p1: %+v", p1)
	}

	// 2. Insert downstream primitive (e.g. ROP Execve) requiring LIBC_BASE
	p2, err := ps.Insert(ctx, InsertPrimitiveReq{
		TaskID:     task.ID,
		Class:      "CODE_EXECUTION",
		Name:       "Ret2Libc System Shell",
		Confidence: "verified",
		Requires: []CapabilityItem{
			{Type: "ADDRESS", Key: "LIBC_BASE"},
		},
		Yields: []CapabilityItem{
			{Type: "SHELL", Key: "ROOT_ACCESS", Value: "/bin/sh"},
		},
	})
	if err != nil {
		t.Fatalf("Insert p2: %v", err)
	}

	// 3. Link them in the DAG table
	err = ps.LinkDAG(ctx, task.ID, p1.ID, p2.ID, "ADDRESS", "LIBC_BASE")
	if err != nil {
		t.Fatalf("LinkDAG: %v", err)
	}

	// 4. Query by task
	list, err := ps.ListByTask(ctx, task.ID, "")
	if err != nil {
		t.Fatalf("ListByTask: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("Expected 2 primitives for task, got %d", len(list))
	}

	// 5. Query by class filter
	leaks, err := ps.ListByTask(ctx, task.ID, "INFO_LEAK")
	if err != nil {
		t.Fatalf("ListByTask with filter: %v", err)
	}
	if len(leaks) != 1 || leaks[0].ID != p1.ID {
		t.Fatalf("Expected exactly 1 INFO_LEAK primitive, got %+v", leaks)
	}

	// 6. Update state (lifecycle: active -> consumed)
	err = ps.UpdateState(ctx, p1.ID, "consumed")
	if err != nil {
		t.Fatalf("UpdateState: %v", err)
	}
	p1Updated, err := ps.GetByID(ctx, p1.ID)
	if err != nil || p1Updated.State != "consumed" {
		t.Fatalf("Expected state=consumed, got %+v (err=%v)", p1Updated, err)
	}
}
