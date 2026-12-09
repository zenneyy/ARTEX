package llmpool

import (
	"context"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestCompleteNonFailover400DoesNotResetCounters(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.Trip(1, "429", false)
	reg.Trip(1, "429", false)
	a := failProv("a", 400)
	p := New([]*Member{member(1, "a", 10, a)}, reg)

	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil {
		t.Fatal("expected 400 error to surface")
	}
	if got := reg.Get(1).Fails; got != 2 {
		t.Fatalf("400 error cleared prior transient fails: got %d, want 2", got)
	}
}

func TestAllOpenHeadProbeDoesNotEscalateTrips(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.Trip(1, "429", true)
	reg.Trip(2, "429", true)
	beforeTrips := reg.Get(1).Trips

	a := failProv("a", 429)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, failProv("b", 429))}, reg)
	_, _, _, _ = p.Complete(context.Background(), llm.CompletionRequest{})

	afterTrips := reg.Get(1).Trips
	if afterTrips != beforeTrips {
		t.Fatalf("last-resort open probe escalated Trips from %d to %d", beforeTrips, afterTrips)
	}
	if a.calls != 1 {
		t.Fatalf("expected 1 head probe call, got %d (fmt=%T)", a.calls, fmt.Sprintf)
	}
}
