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
