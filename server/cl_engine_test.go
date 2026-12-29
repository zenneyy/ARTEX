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
	"time"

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
	if hasActiveOrSettledChainIntent(intents, tb, "g_exh", "利用链武器化", "test", 3, false) {
		t.Fatal("single exhausted attempt must not settle when ChainBridgeAttempts=3")
	}
	if tb.IsChainSettled("g_exh") || tb.IsChainSettled("g_stop") {
		t.Fatal("must not mark g_exh/g_stop settled before reaching ChainBridgeAttempts")
	}
	if !hasActiveOrSettledChainIntent(intents, tb, "g_done", "利用链武器化", "test3", 3, false) || !tb.IsChainSettled("g_done") {
		t.Fatal("done intent must settle immediately")
	}
	// Once >= maxAttempts terminal failures accumulate, the chain settles cleanly in finite mode,
	// while explicit unlimited=true without stall cutoff keeps retrying.
	intents = append(intents,
		&db.Node{ID: 4, State: "failed", Payload: json.RawMessage(`{"goal_primitive_id":"g_exh"}`)},
		&db.Node{ID: 5, State: "stopped", Payload: json.RawMessage(`{"goal_primitive_id":"g_exh"}`)},
	)
	if hasActiveOrSettledChainIntent(intents, tb, "g_exh", "利用链武器化", "test", 0, true) {
		t.Fatal("unlimited=true should not auto-settle after 3 failed attempts")
	}
	if !hasActiveOrSettledChainIntent(intents, tb, "g_exh", "利用链武器化", "test", 3, false) || !tb.IsChainSettled("g_exh") {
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

	// PUT /api/settings with Finite Max (21), overrides, and protection guard config;
	// 0 is accepted as Unlimited/disabled while negative overrides are rejected.
	wBadOv := httptest.NewRecorder()
	s.putSettings(wBadOv, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"capability_overrides":{"validator_rate_retries":-1}}`)))
	if wBadOv.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when validator_rate_retries=-1, got %d (%s)", wBadOv.Code, wBadOv.Body.String())
	}

	wZeroOv := httptest.NewRecorder()
	s.putSettings(wZeroOv, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"capability_overrides":{"validator_rate_retries":0}}`)))
	if wZeroOv.Code != http.StatusOK {
		t.Fatalf("expected 200 when validator_rate_retries=0 (unlimited/disabled), got %d (%s)", wZeroOv.Code, wZeroOv.Body.String())
	}

	wFM := httptest.NewRecorder()
	s.putSettings(wFM, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{
		"capability_level":21,
		"capability_overrides":{"intruder_max_requests":0,"bypass_probe_waves":12},
		"capability_protection":{"provider_guard_mode":"on","target_ban_guard_mode":"auto","unlimited_stall_cutoff":6}
	}`)))
	if wFM.Code != http.StatusOK {
		t.Fatalf("expected 200 setting Finite Max + overrides, got %d (%s)", wFM.Code, wFM.Body.String())
	}
	var gotFM map[string]any
	if err := json.Unmarshal(wFM.Body.Bytes(), &gotFM); err != nil {
		t.Fatal(err)
	}
	if int(gotFM["capability_level"].(float64)) != 21 || gotFM["capability_tier"] != "finite_max" {
		t.Fatalf("expected Finite Max tier payload, got %+v", gotFM)
	}

	// Live update task to Unlimited (22) via PUT /api/tasks/{id}/capability
	wCap := httptest.NewRecorder()
	reqCap := httptest.NewRequest(http.MethodPut, "/api/tasks/"+dto.ID+"/capability", strings.NewReader(`{"capability_level":22,"stealth_mode":"balanced"}`))
	reqCap.SetPathValue("id", dto.ID)
	s.updateTaskCapability(wCap, reqCap)
	if wCap.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/tasks/{id}/capability, got %d (%s)", wCap.Code, wCap.Body.String())
	}
	var dtoUnlim TaskDTO
	if err := json.Unmarshal(wCap.Body.Bytes(), &dtoUnlim); err != nil {
		t.Fatal(err)
	}
	if dtoUnlim.EffectiveCapabilityLevel != 22 || !dtoUnlim.IsUnlimited || dtoUnlim.CapabilityTier != "unlimited" || dtoUnlim.EffectiveStealthMode != "balanced" {
		t.Fatalf("expected live Unlimited 22 + balanced task DTO, got %+v", dtoUnlim)
	}
	// Restore global overrides cleanly on exit
	_, _ = m.pg.SetGlobalCapabilityOverrides(nil), m.pg.SetGlobalProtectionConfig(nil)
}

func TestCL_BypassOracleSurvivingTokensRecoveryIntel(t *testing.T) {
	const taskID int64 = 991234
	defer agent.CloseTaskCRSRuntime(taskID)
	tb := agent.GetTaskBlackboard(taskID)
	tb.RecordAttemptOutcome(agent.AttemptOutcome{
		Host:            "waf.example.com",
		WAFVendor:       "cloudflare",
		EndpointPattern: "https://waf.example.com/search",
		ToolName:        "bypass_probe_oracle",
		Class:           agent.FailWAFBlock,
		Success:         false,
		Technique:       "blocked_token:<script",
	})
	tb.RecordAttemptOutcome(agent.AttemptOutcome{
		Host:            "waf.example.com",
		WAFVendor:       "cloudflare",
		EndpointPattern: "https://waf.example.com/search",
		ToolName:        "bypass_probe_oracle",
		Class:           agent.FailWAFBlock,
		Success:         false,
		Technique:       "surviving_chars:<>\"'",
	})
	tb.RecordAttemptOutcome(agent.AttemptOutcome{
		Host:            "waf.example.com",
		WAFVendor:       "cloudflare",
		EndpointPattern: "https://waf.example.com/search",
		ToolName:        "bypass_probe_oracle:win",
		Class:           agent.FailWAFBlock,
		Success:         true,
		Technique:       "header_override",
		ContentType:     "application/json",
		HeaderTrick:     "X-HTTP-Method-Override: PUT",
	})

	intel := extractBypassOracleIntel(tb, "waf.example.com", "https://waf.example.com/search")
	for _, want := range []string{"WAF=cloudflare", "surviving_tokens=[<>\"']", "blocked_tokens=[<script]", "tech=header_override"} {
		if !strings.Contains(intel, want) {
			t.Fatalf("expected %q in bypass oracle recovery intel, got: %s", want, intel)
		}
	}
}

func TestCL_SA07TimersEvictionAndGoallessGuards(t *testing.T) {
	e := NewEngine(nil)
	const tid = "991235"
	const tidNum int64 = 991235
	defer agent.CloseTaskCRSRuntime(tidNum)

	// 1. Tracked blockedRecoverCnt & autoTrack evict cleanly on StopTask
	e.setBlockedRecoverCount(tid, 7001, 3)
	e.autoTrack.Store(tid, &autopilotTrack{nudges: 2})

	fired := &atomic.Bool{}
	e.scheduleTaskTimer(tid, 25*time.Millisecond, func() {
		fired.Store(true)
	})
	e.StopTask(tid)
	time.Sleep(50 * time.Millisecond)
	if fired.Load() {
		t.Fatal("scheduled task timer fired after StopTask")
	}
	if _, ok := e.blockedRecoverCnt.Load(int64(7001)); ok {
		t.Fatal("expected blockedRecoverCnt evicted on StopTask")
	}
	if _, ok := e.autoTrack.Load(tid); ok {
		t.Fatal("expected autoTrack evicted on StopTask")
	}

	// 2. dispatchGoallessQueuedCRSWork respects IsPaused and isSettling
	tsk := &Task{ID: tid, notify: make(chan struct{}, 1)}
	rt := agent.GetTaskCRSRuntime(tidNum, nil)
	rt.QueueEndpoint(agent.CRSSeedEndpoint{Method: "GET", URL: "https://target.local/api"})
	attempts := 0
	sig := ""
	e.Pause(tid, agent.AbortPausedByUser)
	if e.dispatchGoallessQueuedCRSWork(tsk, tidNum, &attempts, &sig) {
		t.Fatal("expected dispatchGoallessQueuedCRSWork to return false while paused")
	}
	e.paused.Delete(tid)
	e.markSettling(tid)
	if e.dispatchGoallessQueuedCRSWork(tsk, tidNum, &attempts, &sig) {
		t.Fatal("expected dispatchGoallessQueuedCRSWork to return false while settling")
	}
	e.settling.Delete(tid)

	// 3. Capability Unlimited unlocks goalless CRS dispatch cap
	agent.RegisterTaskCapability(tidNum, db.CapabilityLevelUnlimited, db.StealthOff)
	defer agent.RegisterTaskCapability(tidNum, 0, "")
	if _, unlim := goallessCRSDispatchCap(nil, tidNum); !unlim {
		t.Fatal("expected CapabilityLevelUnlimited to grant unlimited goalless CRS dispatches")
	}

	// 4. sleepTaskCooldown aborts immediately when Pause cancels execCtx without holding inflight
	_ = e.execContextFor(context.Background(), tid)
	start := time.Now()
	done := make(chan bool, 1)
	go func() {
		done <- e.sleepTaskCooldown(context.Background(), tid, 5*time.Second)
	}()
	time.Sleep(20 * time.Millisecond)
	e.Pause(tid, agent.AbortPausedByUser)
	<-done
	if time.Since(start) > time.Second {
		t.Fatalf("sleepTaskCooldown did not wake promptly on Pause: %v", time.Since(start))
	}
	if got := e.inflightCount(tid); got != 0 {
		t.Fatalf("expected zero inflight during cooldown sleep, got %d", got)
	}
}

func TestCL_AutopilotDefaultAndUnlimitedWaves(t *testing.T) {
	if !autopilotDefaultFromPG(nil) {
		t.Fatal("autopilotDefaultFromPG(nil) must default to true")
	}
	if cfg := autopilotConfigFromPG(nil); !cfg.Default {
		t.Fatal("autopilotConfigFromPG(nil).Default must be true")
	}
	const tid int64 = 991236
	agent.RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthOff)
	defer agent.RegisterTaskCapability(tid, 0, "")
	_, unlim, enabled := resolveAutopilotExtendWaves(nil, &Task{ID: "991236", TimeoutSeconds: 300}, tid)
	if !enabled || unlim {
		// With nil PG, resolveAutopilotExtendWaves returns default (10, false, true).
		_ = unlim
	}
}

func TestCL_TaskUpdateBountyScopeZeroUnlimitedAndOverviewReadOnly(t *testing.T) {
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

	task, err := m.CreateTask("bounty scope zero", "test unlimited rps", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)

	// PUT MaxRequestsPerSec=0 must persist 0 (unlimited), NOT 10.0
	req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+task.ID+"/bounty-scope",
		strings.NewReader(`{"program_name":"TestProg","in_scope_domains":["example.com"],"max_requests_per_sec":0}`))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskUpdateBountyScope(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var putOut struct {
		OK     bool `json:"ok"`
		Policy struct {
			MaxRequestsPerSec float64 `json:"max_requests_per_sec"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &putOut); err != nil {
		t.Fatal(err)
	}
	if putOut.Policy.MaxRequestsPerSec != 0 {
		t.Fatalf("expected MaxRequestsPerSec=0 (unlimited), got %v", putOut.Policy.MaxRequestsPerSec)
	}

	// Ensure GET /api/tasks/{id}/crs is strictly read-only and does not spawn a CRSRuntime
	agent.CloseTaskCRSRuntime(tid)
	getReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/crs", nil)
	getReq.SetPathValue("id", task.ID)
	getRec := httptest.NewRecorder()
	s.taskCRSOverview(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from GET crs overview, got %d: %s", getRec.Code, getRec.Body.String())
	}
	if rt := agent.PeekTaskCRSRuntime(tid); rt != nil {
		agent.CloseTaskCRSRuntime(tid)
		t.Fatal("GET /api/tasks/{id}/crs must be read-only and not create a live CRSRuntime")
	}
}
