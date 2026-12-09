package server

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmquota"
	"github.com/Autumn-27/norma/llm"
)

func TestRepeatTrackerCall5ForcesRotate(t *testing.T) {
	rt := newRepeatTracker()
	in := []byte(`{"url":"https://target.example.com/a"}`)

	for call := 1; call <= 4; call++ {
		streak, block, escalate := rt.observeWithEscalation("http_probe", in)
		if streak != call {
			t.Fatalf("call %d streak=%d", call, streak)
		}
		if call <= 2 && (block || escalate) {
			t.Fatalf("call %d should pass cleanly, got block=%v escalate=%v", call, block, escalate)
		}
		if call >= 3 && (!block || escalate) {
			t.Fatalf("call %d want block=true escalate=false, got block=%v escalate=%v", call, block, escalate)
		}
	}
	streak5, block5, escalate5 := rt.observeWithEscalation("http_probe", in)
	if streak5 != 5 || block5 || !escalate5 {
		t.Fatalf("call 5 want streak=5 block=false escalate=true, got streak=%d block=%v escalate=%v", streak5, block5, escalate5)
	}
}

func TestSteerHooksStopDrainsQueuedSteerOnEmptyTurn(t *testing.T) {
	empty := []llm.Message{{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockThinking, Thinking: "thinking only"}},
	}}
	h := steerHooks{
		nudges: &atomic.Int64{},
		limit:  defaultEmptyTurnNudges,
		label:  "worker-1 · #9",
		drain:  func() (string, bool) { return "switch to POST form payload", true },
	}
	prevent, blocking, _ := h.Stop(context.Background(), empty)
	if prevent {
		t.Fatal("expected recoverable nudge, not hard stop")
	}
	if len(blocking) != 1 || blocking[0] == "" {
		t.Fatalf("expected 1 blocking nudge, got %v", blocking)
	}
	if len(blocking[0]) <= len(emptyTurnNudge) {
		t.Fatalf("expected queued steer prepended to emptyTurnNudge, got %q", blocking[0])
	}
}

func TestLLMQuotaCredentialAndNegativeBalanceFixes(t *testing.T) {
	// 1. Validate UsesProfileAPIKey parity (missing APIKey fails only when UsesProfileAPIKey==true)
	if msg := validateQuotaCredentials(&llmquota.Template{Meta: llmquota.Meta{UsesProfileAPIKey: false, NeedsCredential: true}}, llmquota.Credentials{Token: "tok"}); msg != "" {
		t.Fatalf("UsesProfileAPIKey=false with Token should pass, got %q", msg)
	}
	if msg := validateQuotaCredentials(&llmquota.Template{Meta: llmquota.Meta{UsesProfileAPIKey: true, NeedsCredential: false}}, llmquota.Credentials{}); msg == "" {
		t.Fatal("UsesProfileAPIKey=true without APIKey should fail")
	}

	// 2. Validate negative balance trips llmpool breaker proactively
	reg := llmpool.NewRegistry(nil, nil)
	s := &Server{llmHealth: reg}
	prof := &db.LLMProfile{ID: 77, Name: "neg-bal"}
	negRem := json.RawMessage(`{"balance":{"remaining":-0.25,"total":10.0,"used":10.25,"unit":"USD"}}`)
	s.checkProactiveQuotaLow(prof, negRem)
	if !reg.IsOpen(77) {
		t.Fatal("expected negative remaining balance to immediately trip llmpool breaker")
	}
}
