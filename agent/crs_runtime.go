package agent

import (
	"context"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/sandbox"
)

// CRSRuntime holds all long-lived Cyber Reasoning System (CRS) coordinators
// shared across every Planner round, Worker execution, and MainAgent turn of a single task.
type CRSRuntime struct {
	TaskID     int64
	PG         *PrimitiveGraph
	PS         *db.PrimitiveStore
	FuzzMgr    *FuzzManager
	SandboxMgr *sandbox.SandboxManager
	RemEng     *remediation.RemediationEngine

	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	hydrated bool
}

// NewCRSRuntime constructs a standalone per-task CRSRuntime container.
func NewCRSRuntime(taskID int64, ps *db.PrimitiveStore) *CRSRuntime {
	pg := NewPrimitiveGraph()
	if ps != nil && taskID > 0 {
		pg.AttachStore(taskID, ps)
	}
	sm := sandbox.NewSandboxManager()
	ctx, cancel := context.WithCancel(context.Background())
	return &CRSRuntime{
		TaskID:     taskID,
		PG:         pg,
		PS:         ps,
		FuzzMgr:    NewFuzzManager(),
		SandboxMgr: sm,
		RemEng:     remediation.NewRemediationEngine(sm),
		ctx:        ctx,
		cancel:     cancel,
	}
}

// Context returns the task-lifetime context for background CRS daemons.
func (r *CRSRuntime) Context() context.Context {
	if r == nil || r.ctx == nil {
		return context.Background()
	}
	return r.ctx
}

// AttachPrimitiveStore binds PostgreSQL persistence if it was not yet set.
func (r *CRSRuntime) AttachPrimitiveStore(ps *db.PrimitiveStore) {
	if r == nil || ps == nil {
		return
	}
	r.mu.Lock()
	if r.PS == nil {
		r.PS = ps
		if r.TaskID > 0 {
			r.PG.AttachStore(r.TaskID, ps)
		}
	}
	r.mu.Unlock()
}

// Hydrate loads persisted primitives from PostgreSQL once into the shared graph.
func (r *CRSRuntime) Hydrate(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.hydrated || r.PS == nil || r.TaskID <= 0 {
		r.mu.Unlock()
		return nil
	}
	r.hydrated = true
	r.mu.Unlock()

	if err := r.PG.HydrateFromStore(ctx); err != nil {
		r.mu.Lock()
		r.hydrated = false
		r.mu.Unlock()
		return err
	}
	return nil
}

// Close tears down live child processes (fuzzing daemons, background jobs),
// task-scoped session jars / bounty RoE governors, and ephemeral sandboxes
// while leaving PostgreSQL task_primitives intact.
func (r *CRSRuntime) Close() {
	if r == nil {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	if r.FuzzMgr != nil {
		r.FuzzMgr.StopAll()
	}
	if r.SandboxMgr != nil {
		r.SandboxMgr.CleanupAll()
	}
	StopTaskBackgroundJobs(r.TaskID)
	CleanupTaskSessions(r.TaskID)
	CleanupTaskBountyGovernor(r.TaskID)
}

var (
	globalCRSMu       sync.RWMutex
	globalCRSRuntimes = map[int64]*CRSRuntime{}
)

// GetTaskCRSRuntime returns the shared CRSRuntime for taskID, creating and
// hydrating it when needed. Returns nil for non-positive task IDs.
func GetTaskCRSRuntime(taskID int64, ps *db.PrimitiveStore) *CRSRuntime {
	if taskID <= 0 {
		return nil
	}
	globalCRSMu.Lock()
	rt, ok := globalCRSRuntimes[taskID]
	if !ok {
		rt = NewCRSRuntime(taskID, ps)
		globalCRSRuntimes[taskID] = rt
	}
	globalCRSMu.Unlock()

	rt.AttachPrimitiveStore(ps)
	_ = rt.Hydrate(context.Background())
	return rt
}

// PeekTaskCRSRuntime returns an already-registered CRSRuntime without creating one.
func PeekTaskCRSRuntime(taskID int64) *CRSRuntime {
	if taskID <= 0 {
		return nil
	}
	globalCRSMu.RLock()
	rt := globalCRSRuntimes[taskID]
	globalCRSMu.RUnlock()
	return rt
}

// CloseTaskCRSRuntime stops all active fuzzing daemons and ephemeral sandboxes
// for taskID and removes its in-memory runtime from the registry.
func CloseTaskCRSRuntime(taskID int64) {
	if taskID <= 0 {
		return
	}
	globalCRSMu.Lock()
	rt, ok := globalCRSRuntimes[taskID]
	if ok {
		delete(globalCRSRuntimes, taskID)
	}
	globalCRSMu.Unlock()

	if ok && rt != nil {
		rt.Close()
	}
}

// CloseAllCRSRuntimes shuts down all live CRS runtimes on server exit.
func CloseAllCRSRuntimes() {
	globalCRSMu.Lock()
	all := make([]*CRSRuntime, 0, len(globalCRSRuntimes))
	for id, rt := range globalCRSRuntimes {
		all = append(all, rt)
		delete(globalCRSRuntimes, id)
	}
	globalCRSMu.Unlock()

	for _, rt := range all {
		if rt != nil {
			rt.Close()
		}
	}
}
