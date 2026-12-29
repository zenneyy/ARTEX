package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestRunPlannerFnWithTimeout_CancelsAndEscapesHungGoroutine(t *testing.T) {
	eng := NewEngine(nil)
	eng.plannerRoundTimeout = 50 * time.Millisecond
	eng.plannerEscapeGrace = 40 * time.Millisecond

	tk := &Task{ID: "42"}

	// Case 1: cooperative planner returns promptly on roundCtx cancellation
	unblockCoop := make(chan struct{})
	met, _, err := eng.runPlannerFnWithTimeout(context.Background(), tk, func(rctx context.Context) (bool, string, error) {
		<-rctx.Done()
		close(unblockCoop)
		return false, "", context.Cause(rctx)
	})
	<-unblockCoop
	if met || !errors.Is(err, agent.AbortPlannerRoundTimeout) {
		t.Fatalf("expected AbortPlannerRoundTimeout on cooperative round cancel, got met=%v err=%v", met, err)
	}
	if got := eng.ActiveLLMCalls(tk.ID); got != 0 {
		t.Fatalf("expected ActiveLLMCalls=0 after round exit, got %d", got)
	}

	// Case 2: hung planner ignores ctx.Done() -> escape fires after grace and frees Engine
	stuckRelease := make(chan struct{})
	defer close(stuckRelease)
	start := time.Now()
	_, _, escErr := eng.runPlannerFnWithTimeout(context.Background(), tk, func(context.Context) (bool, string, error) {
		<-stuckRelease
		return false, "", nil
	})
	elapsed := time.Since(start)
	if !errors.Is(escErr, agent.AbortPlannerRoundTimeout) {
		t.Fatalf("expected AbortPlannerRoundTimeout on escaped hung round, got %v", escErr)
	}
	if elapsed > time.Second {
		t.Fatalf("escape took too long: %v", elapsed)
	}
	if got := eng.ActiveLLMCalls(tk.ID); got != 0 {
		t.Fatalf("expected ActiveLLMCalls=0 after stuck-goroutine escape, got %d", got)
	}
}

func TestEffectivePlannerRoundTimeoutScalesWithPlannerRunSeconds(t *testing.T) {
	eng := NewEngine(nil)
	eng.SetPlannerRunSeconds(func() int { return 3600 })
	if got := eng.effectivePlannerRoundTimeout(); got != 65*time.Minute {
		t.Fatalf("3600s planner run_seconds -> %v, want 65m", got)
	}
	eng.SetPlannerRunSeconds(func() int { return 7200 })
	if got := eng.effectivePlannerRoundTimeout(); got != 125*time.Minute {
		t.Fatalf("7200s planner run_seconds -> %v, want 125m", got)
	}
	eng.SetPlannerRunSeconds(func() int { return 0 })
	if got := eng.effectivePlannerRoundTimeout(); got != 2*time.Hour {
		t.Fatalf("0 (unlimited) planner run_seconds -> %v, want 2h", got)
	}
	eng.SetUnlimitedPlannerBackstop(0)
	if got := eng.effectivePlannerRoundTimeout(); got != 0 {
		t.Fatalf("unlimited backstop=0 -> %v, want 0 (no 2h wall)", got)
	}
	eng.SetUnlimitedPlannerBackstop(4 * time.Hour)
	if got := eng.effectivePlannerRoundTimeout(); got != 4*time.Hour {
		t.Fatalf("unlimited backstop=4h -> %v, want 4h", got)
	}
	eng.SetPlannerRunSeconds(func() int { return 600 })
	if got := eng.effectivePlannerRoundTimeout(); got != 30*time.Minute {
		t.Fatalf("600s planner run_seconds -> %v, want 30m floor", got)
	}
}

func TestPlanHeartbeatIntervalZeroAnd60sFloor(t *testing.T) {
	if got := plannerHeartbeatInterval(&Task{PlanHeartbeatSeconds: 0}); got != 0 {
		t.Fatalf("PlanHeartbeatSeconds=0 must stay 0 (disabled), got %v", got)
	}
	if got := plannerHeartbeatInterval(&Task{PlanHeartbeatSeconds: 30}); got != 60*time.Second {
		t.Fatalf("PlanHeartbeatSeconds=30 must clamp to 60s, got %v", got)
	}
	if got := plannerHeartbeatInterval(&Task{PlanHeartbeatSeconds: 600}); got != 600*time.Second {
		t.Fatalf("PlanHeartbeatSeconds=600 -> %v, want 600s", got)
	}
	if got := effectivePlannerWakeInterval(&Task{PlanHeartbeatSeconds: 0}, 0); got != 0 {
		t.Fatalf("idle zero-heartbeat task must return 0, got %v", got)
	}
	if got := effectivePlannerWakeInterval(&Task{PlanHeartbeatSeconds: 0}, 1); got != 15*time.Second {
		t.Fatalf("deadlock streak 1 on zero-heartbeat task must return 15s, got %v", got)
	}
}

func TestRunPlannerFnWithTimeout_ZeroBackstopNoWall(t *testing.T) {
	eng := NewEngine(nil)
	eng.SetPlannerRunSeconds(func() int { return 0 })
	eng.SetUnlimitedPlannerBackstop(0)
	tk := &Task{ID: "99"}
	met, reason, err := eng.runPlannerFnWithTimeout(context.Background(), tk, func(rctx context.Context) (bool, string, error) {
		if _, hasDeadline := rctx.Deadline(); hasDeadline {
			t.Fatal("expected no deadline when unlimitedPlannerBackstop=0")
		}
		return true, "ok", nil
	})
	if err != nil || !met || reason != "ok" {
		t.Fatalf("unexpected result: met=%v reason=%q err=%v", met, reason, err)
	}
}
