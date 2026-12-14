package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	llm "github.com/Autumn-27/norma/llm"
)

func TestCL_SteerHooksToolUsedOnlySetInPostToolUse(t *testing.T) {
	toolUsed := &atomic.Bool{}
	h := steerHooks{
		nudges:                &atomic.Int64{},
		limit:                 4,
		repeats:               newRepeatTracker(),
		drain:                 func() (string, bool) { return "re-align", true },
		toolUsed:              toolUsed,
		requireToolBeforeStop: true,
	}
	// Blocked PreToolUse (planner steer) must NOT mark toolUsed
	blocked, _, _ := h.PreToolUse(context.Background(), "http_request", []byte(`{"url":"https://example.com"}`))
	if !blocked {
		t.Fatal("expected queued steer to block PreToolUse")
	}
	if toolUsed.Load() {
		t.Fatal("blocked PreToolUse must NOT set toolUsed=true")
	}
	// Trigger one Stop nudge (norma stopHookActive simulation)
	prevent, msgs, _ := h.Stop(context.Background(), []llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("no tool output")}}})
	if prevent || len(msgs) == 0 || h.nudges.Load() != 1 {
		t.Fatalf("expected Stop nudge on 0-tool exit, got prevent=%v msgs=%v nudges=%d", prevent, msgs, h.nudges.Load())
	}
	// Once tool actually runs (PostToolUse), toolUsed becomes true
	h.PostToolUse(context.Background(), "http_request", []byte(`{}`), []byte(`{"status":200}`), false)
	if !toolUsed.Load() {
		t.Fatal("expected PostToolUse to mark toolUsed=true")
	}
}

func TestCL_HasActiveOrSettledChainIntentHandlesExhaustedAndStopped(t *testing.T) {
	tb := agent.NewTaskBlackboard(991100)
	intents := []*db.Node{
		{
			ID:      1,
			State:   "exhausted",
			Payload: json.RawMessage(`{"summary":"利用链武器化 [CODE_EXECUTION: test]","goal_primitive_id":"g_exh"}`),
		},
		{
			ID:      2,
			State:   "stopped",
			Payload: json.RawMessage(`{"summary":"利用链武器化 [CODE_EXECUTION: test2]","goal_primitive_id":"g_stop"}`),
		},
		{
			ID:      3,
			State:   "done",
			Payload: json.RawMessage(`{"summary":"利用链武器化 [CODE_EXECUTION: test3]","goal_primitive_id":"g_done"}`),
		},
	}
	// With ChainBridgeAttempts > 1, a single exhausted/stopped attempt must NOT settle prematurely,
	// nor falsely mark unrelated primitives settled; done always settles immediately.
	if hasActiveOrSettledChainIntent(intents, tb, "g_exh", "利用链武器化", "test", 3) {
		t.Fatal("single exhausted attempt must not settle when ChainBridgeAttempts=3")
	}
	if tb.IsChainSettled("g_exh") || tb.IsChainSettled("g_stop") {
		t.Fatal("must not mark g_exh/g_stop settled before reaching ChainBridgeAttempts")
	}
	if !hasActiveOrSettledChainIntent(intents, tb, "g_done", "利用链武器化", "test3", 3) || !tb.IsChainSettled("g_done") {
		t.Fatal("done intent must settle immediately")
	}
	// Once >= maxAttempts terminal failures accumulate, the chain settles cleanly.
	intents = append(intents,
		&db.Node{ID: 4, State: "failed", Payload: json.RawMessage(`{"goal_primitive_id":"g_exh"}`)},
		&db.Node{ID: 5, State: "stopped", Payload: json.RawMessage(`{"goal_primitive_id":"g_exh"}`)},
	)
	if !hasActiveOrSettledChainIntent(intents, tb, "g_exh", "利用链武器化", "test", 3) || !tb.IsChainSettled("g_exh") {
		t.Fatal("expected g_exh to settle once terminal attempts reached ChainBridgeAttempts=3")
	}
	if tb.IsChainSettled("g_stop") {
		t.Fatal("g_stop with only 1 attempt must remain unsettled")
	}
}

func TestCL_SettingsAndTaskCapabilityStealthAPI(t *testing.T) {
	if db.ResolvePGDSN() == "" {
		t.Skip("ARTEX_PG_DSN unset")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := newTestServer(t, context.Background(), m, td, td, td)
	defer s.Shutdown()

	// Invalid global capability_level rejected with 400
	wBad := httptest.NewRecorder()
	rBad := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"capability_level":25}`))
	s.putSettings(wBad, rBad)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for capability_level=25, got %d (%s)", wBad.Code, wBad.Body.String())
	}

	// Invalid stealth_mode rejected with 400
	wBad2 := httptest.NewRecorder()
	rBad2 := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"stealth_mode":"ninja"}`))
	s.putSettings(wBad2, rBad2)
	if wBad2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid stealth_mode, got %d (%s)", wBad2.Code, wBad2.Body.String())
	}

	// Update global capability=18 & stealth=balanced and restore cleanly
	wOK := httptest.NewRecorder()
	rOK := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"capability_level":18,"stealth_mode":"balanced"}`))
	s.putSettings(wOK, rOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/settings, got %d (%s)", wOK.Code, wOK.Body.String())
	}
	defer func() {
		wReset := httptest.NewRecorder()
		s.putSettings(wReset, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"capability_level":20,"stealth_mode":"off"}`)))
	}()

	var got map[string]any
	if err := json.Unmarshal(wOK.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if int(got["capability_level"].(float64)) != 18 || got["stealth_mode"] != "balanced" {
		t.Fatalf("unexpected settings payload: %+v", got)
	}

	// Create task overriding capability=12 & stealth=strict
	wTask := httptest.NewRecorder()
	s.createTask(wTask, httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"description":"cap.example.com","goal":"test cap","capability_level":12,"stealth_mode":"strict"}`)))
	if wTask.Code != http.StatusCreated {
		t.Fatalf("expected 201 on createTask, got %d (%s)", wTask.Code, wTask.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(wTask.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if tid, perr := strconv.ParseInt(dto.ID, 10, 64); perr == nil && tid > 0 {
			_ = m.pg.DeleteTask(tid)
		}
	}()
	if dto.EffectiveCapabilityLevel != 12 || dto.EffectiveStealthMode != "strict" || dto.CapabilityTier != "balanced" {
		t.Fatalf("expected task override 12/strict, got %+v", dto)
	}
}
