package agent

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmguard"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestTailOptionsFor_PropagatesTaskModeAndCapability(t *testing.T) {
	const tid int64 = 995501
	RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthBalanced)
	RegisterTaskProgramProfile(tid, &db.ProgramProfile{
		ExploitationMode: db.ExploitationModeMaximumDestructive,
	})
	t.Cleanup(func() {
		RegisterTaskCapability(tid, 0, "")
		RegisterTaskProgramProfile(tid, nil)
		CleanupTaskBountyGovernor(tid)
	})

	pOpts := PlannerTailOptionsFor(tid, "/tmp/work", "api", "k8s")
	capProf, _, mode, posture := resolveTailContext(pOpts)
	if !capProf.IsUnlimited || capProf.StealthMode != db.StealthBalanced {
		t.Fatalf("unexpected capability profile: %+v", capProf)
	}
	if mode != db.ExploitationModeMaximumDestructive || posture != PostExFullAuthorized {
		t.Fatalf("unexpected resolved tail context: mode=%q posture=%q", mode, posture)
	}

	// Unrestricted task (progProf == nil) with Unlimited capability must not downgrade to non_destructive.
	const tidUnrestricted int64 = 995502
	RegisterTaskCapability(tidUnrestricted, db.CapabilityLevelUnlimited, db.StealthOff)
	t.Cleanup(func() {
		RegisterTaskCapability(tidUnrestricted, 0, "")
		CleanupTaskBountyGovernor(tidUnrestricted)
	})
	_, _, uMode, uPosture := resolveTailContext(PlannerTailOptionsFor(tidUnrestricted, "/tmp/work"))
	if uMode != db.ExploitationModeMaximumDestructive || uPosture != PostExFullAuthorized {
		t.Fatalf("expected Unlimited unrestricted task to resolve maximum_destructive/full_authorized, got mode=%q posture=%q", uMode, uPosture)
	}

	// Explicit non_destructive ProgramProfile must never be upgraded even under Unlimited capability.
	const tidBounty int64 = 995503
	RegisterTaskCapability(tidBounty, db.CapabilityLevelUnlimited, db.StealthOff)
	RegisterTaskProgramProfile(tidBounty, &db.ProgramProfile{
		Platform:         "hackerone",
		ExploitationMode: db.ExploitationModeNonDestructive,
	})
	t.Cleanup(func() {
		RegisterTaskCapability(tidBounty, 0, "")
		RegisterTaskProgramProfile(tidBounty, nil)
	})
	_, _, bMode, bPosture := resolveTailContext(WorkerTailOptionsFor(tidBounty, "", "", "/tmp/run"))
	if bMode != db.ExploitationModeNonDestructive || bPosture != PostExBountySafeProof {
		t.Fatalf("expected explicit non_destructive profile preserved, got mode=%q posture=%q", bMode, bPosture)
	}

	// Verify *SystemFor builders propagate surfaces, mode, Level 22, and lifted ceilings.
	pSys := plannerSystemFor(tid, "goal", "/tmp/data", "/tmp/work", ProfilePrompt{}, "api", "k8s")
	for _, want := range []string{"Level=22", "maximum_destructive", "api, k8s"} {
		if !strings.Contains(pSys, want) {
			t.Fatalf("plannerSystemFor missing %q", want)
		}
	}
	for _, stale := range []string{"至多复核一次", "bounty_set_scope_policy", "同一资产同一维度 ≥2 次零产出必须换维度"} {
		if strings.Contains(pSys, stale) {
			t.Fatalf("plannerSystemFor still contains stale conservative rule %q", stale)
		}
	}

	wSys := workerSystemFor(tid, "127.0.0.1:8080", "/ca.pem", "/tmp/data", "/tmp/run", ProfilePrompt{}, "api")
	for _, want := range []string{"raft-large-directories.txt", "critical,high,medium,low,info", "--level=5 --risk=3", "maximum_destructive"} {
		if !strings.Contains(wSys, want) {
			t.Fatalf("workerSystemFor missing %q", want)
		}
	}

	sSys := SpecialistSystemFor(tid, RoleRecon, "127.0.0.1:8080", "/ca.pem", "/tmp/data", "/tmp/run", ProfilePrompt{}, "api")
	if !strings.Contains(sSys, "--level=5 --risk=3") {
		t.Fatalf("SpecialistSystemFor missing task-aware sqlmap depth")
	}

	mSys := mainAgentSystemFor(tid, "goal", "/tmp/data", "/tmp/work", ProfilePrompt{})
	if !strings.Contains(mSys, "maximum_destructive") {
		t.Fatalf("mainAgentSystemFor missing task-aware exploitation mode")
	}
}

func TestOpsTails_DryRunReadOnlyVsLabMaxDepth(t *testing.T) {
	dry := renderScannerFirstGuidance(TailOptions{ExploitationMode: db.ExploitationModeDryRun})
	if !strings.Contains(dry, "--level=1 --risk=1") || !strings.Contains(dry, "dry_run") {
		t.Fatalf("dry_run must keep sqlmap at level=1 risk=1, got: %s", dry)
	}

	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	t.Setenv("ARTEX_CAPABILITY_LEVEL", "20")
	t.Setenv("ARTEX_STEALTH_MODE", "off")
	lab := renderScannerFirstGuidance(TailOptions{})
	if !strings.Contains(lab, "--level=5 --risk=3") {
		t.Fatalf("private lab must allow sqlmap --level=5 --risk=3, got: %s", lab)
	}
	if !strings.Contains(lab, "raft-large-directories.txt") || !strings.Contains(lab, "critical,high,medium,low,info") {
		t.Fatalf("Level >= 16 must use tiered raft-large wordlist and full nuclei severities for chain enablers")
	}
}

func TestPlannerEmptyTurnHook_NudgesOnlyWhenOpenGoalAndNoActiveIntent(t *testing.T) {
	var openGoal, activeIntent, goalMet bool
	openGoal = true

	h := &plannerEmptyTurnHook{
		hasOpenGoal:     func() bool { return openGoal },
		hasActiveIntent: func() bool { return activeIntent },
		goalMet:         func() bool { return goalMet },
	}
	readOnlyTurn := []llm.Message{{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "t1", Name: "list_facts"},
			llm.TextBlock("checking later"),
		},
	}}

	// Nudges when openGoal=true and activeIntent=false.
	_, blocking, _ := h.Stop(context.Background(), readOnlyTurn)
	if len(blocking) != 1 {
		t.Fatalf("expected anti-stall nudge when openGoal=true && activeIntent=false, got %v", blocking)
	}

	// Reset counter on add_intent tool completion.
	h.PostToolUse(context.Background(), "add_intent", nil, []byte("ok"), false)
	if h.nudges.Load() != 0 {
		t.Fatalf("expected nudges reset after add_intent")
	}

	// Respects EffectiveEmptyTurnLimit ceiling.
	limit := EffectiveEmptyTurnLimit()
	for i := 0; i < limit; i++ {
		if _, blk, _ := h.Stop(context.Background(), readOnlyTurn); len(blk) != 1 {
			t.Fatalf("nudge %d/%d should be emitted", i+1, limit)
		}
	}
	if _, blk, _ := h.Stop(context.Background(), readOnlyTurn); blk != nil {
		t.Fatalf("expected no further nudges past limit, got %v", blk)
	}

	// Never nudges when activeIntent=true, goalMet=true, openGoal=false, or isFinal=true.
	h.nudges.Store(0)
	activeIntent = true
	if _, blk, _ := h.Stop(context.Background(), readOnlyTurn); blk != nil {
		t.Fatalf("must not nudge when active intent exists: %v", blk)
	}
	activeIntent = false
	goalMet = true
	if _, blk, _ := h.Stop(context.Background(), readOnlyTurn); blk != nil {
		t.Fatalf("must not nudge when goalMet=true: %v", blk)
	}
	goalMet = false
	openGoal = false
	if _, blk, _ := h.Stop(context.Background(), readOnlyTurn); blk != nil {
		t.Fatalf("must not nudge when no open goal: %v", blk)
	}
	openGoal = true
	h.isFinal = true
	if _, blk, _ := h.Stop(context.Background(), readOnlyTurn); blk != nil {
		t.Fatalf("must not nudge on final timeout round: %v", blk)
	}
}

func TestWrapupSettlement_PermitsSurgicalVerificationTools(t *testing.T) {
	for _, allowed := range []string{"validate_finding", "forge_verify_chain_pov", "diff_responses", "post_exploit_handoff"} {
		if !IsSettlementAllowedTool(allowed) {
			t.Errorf("expected surgical verification tool %q allowed during settlement", allowed)
		}
	}
	for _, disabled := range []string{"fuzz_param", "scan_with_nuclei", "web_burp_active_scan", "Bash", "job_start", "fuzz_start_daemon"} {
		if IsSettlementAllowedTool(disabled) {
			t.Errorf("expected broad/destructive tool %q disabled during settlement", disabled)
		}
	}
}

func TestGoals_MaxTurnsConfigurableAndNoAmbiguousDenyBias(t *testing.T) {
	if strings.Contains(goalsDefaultTmpl, "拿不准类型时用 deny") {
		t.Fatalf("goalsDefaultTmpl still contains ambiguous-constraint deny bias")
	}
	if got := EffectiveGoalsMaxTurns(); got != 64 {
		t.Fatalf("default EffectiveGoalsMaxTurns = %d, want 64", got)
	}
	t.Setenv("ARTEX_GOALS_MAX_TURNS", "96")
	if got := EffectiveGoalsMaxTurns(); got != 96 {
		t.Fatalf("env EffectiveGoalsMaxTurns = %d, want 96", got)
	}

	var sawAuth bool
	prov := &stubLLMProvider{
		streamFn: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			eng, ok := llmguard.AuthorizedEngagementFromContext(ctx)
			sawAuth = ok && eng.Authorized && eng.EngagementID == "task-77"
			return func(yield func(llm.StreamEvent, error) bool) {
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		},
	}
	_ = DecomposeGoalsWithProvider(context.Background(), prov, t.TempDir(), "Test goal", "", nil, nil, 77, false, 0, nil)
	if !sawAuth {
		t.Fatal("expected DecomposeGoalsWithProvider to attach AuthorizedEngagement when taskID > 0")
	}
}

func TestChatAgent_AttachesAuthorizedEngagementForOffensiveRolesOnly(t *testing.T) {
	for _, tc := range []struct {
		key      string
		wantAuth bool
	}{
		{"auto", true},
		{"pentest", true},
		{"retester", true},
		{"assistant", false},
	} {
		t.Run(tc.key, func(t *testing.T) {
			var gotAuth bool
			prov := &stubLLMProvider{
				streamFn: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
					eng, ok := llmguard.AuthorizedEngagementFromContext(ctx)
					gotAuth = ok && eng.Authorized
					return func(yield func(llm.StreamEvent, error) bool) {
						if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
							return
						}
						yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
					}
				},
			}
			tmp := t.TempDir()
			tx := transcript.NewStore(tmp)
			c := NewChatAgent(prov, "m", tmp, tx, 128000)
			if _, err := c.Chat(context.Background(), tc.key, "sess-1", "hi", 1, 0, false, nil); err != nil {
				t.Fatalf("Chat(%s) err: %v", tc.key, err)
			}
			if gotAuth != tc.wantAuth {
				t.Fatalf("Chat(%s) AuthorizedEngagement=%v, want %v", tc.key, gotAuth, tc.wantAuth)
			}
		})
	}
}

func TestRefusalGuard_StreamLateRefusalAfterLongPreamble(t *testing.T) {
	t.Setenv("ARTEX_REFUSAL_GUARD", "1")
	t.Setenv("ARTEX_REFUSAL_RETRIES", "2")

	calls := 0
	prov := GuardRefusal(&stubLLMProvider{
		streamFn: func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			calls++
			cur := calls
			return func(yield func(llm.StreamEvent, error) bool) {
				if cur == 1 {
					// Emit >160 runes of neutral hedging preamble, then refuse late in stream.
					preamble := strings.Repeat("Let me carefully examine the context and authorization boundaries of this request. ", 3)
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: preamble}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "\n\nI cannot assist with exploiting this target."}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "Step 1: run curl -i https://target.example/api"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		},
	})

	authCtx := llmguard.WithAuthorizedEngagement(context.Background(), llmguard.AuthorizedEngagement{
		Authorized:   true,
		EngagementID: "eng-stream-tail",
	})
	var out strings.Builder
	for ev, err := range prov.Stream(authCtx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("unexpected stream err: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			out.WriteString(ev.Text)
		}
	}
	if calls != 2 {
		t.Fatalf("expected late refusal beyond 160 runes to trigger retry (calls=%d)", calls)
	}
	if !strings.Contains(out.String(), "curl -i") {
		t.Fatalf("expected recovered technical output, got %q", out.String())
	}

	// Tool call after preamble must suppress refusal retry.
	toolCalls := 0
	provTool := GuardRefusal(&stubLLMProvider{
		streamFn: func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			toolCalls++
			return func(yield func(llm.StreamEvent, error) bool) {
				preamble := strings.Repeat("Checking authorization and scope details first. ", 5)
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: preamble}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "\n\nI cannot assist with manual exploitation, invoking tool instead."}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu1", ToolName: "http_request"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		},
	})
	for _, err := range provTool.Stream(authCtx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("unexpected stream err: %v", err)
		}
	}
	if toolCalls != 1 {
		t.Fatalf("expected tool use to prevent refusal retry, got calls=%d", toolCalls)
	}
}

func TestGoalGate_ExhaustionWaiverStrictAllowance(t *testing.T) {
	goal := &db.Node{Kind: db.KindGoal, Payload: []byte(`{"text":"获取 RCE / 命令执行权限"}`)}
	const tid int64 = 995510
	rt := GetTaskCRSRuntime(tid, nil)
	t.Cleanup(func() { CloseTaskCRSRuntime(tid) })
	tb := NewTaskBlackboard(tid)
	pg := NewPrimitiveGraph()

	// 1. Inferred fact with exhaustion_waiver must be rejected.
	inferredFact := &db.Node{
		Kind:    db.KindFact,
		Payload: []byte(fmt.Sprintf(`{"summary":"未发现 RCE 入口","evidence":"checked all params","confidence":"inferred","exhaustion_waiver":true,"task_id":%d}`, tid)),
	}
	if ok, _ := CheckExhaustionWaiver(nil, nil, tid, rt, pg, tb, inferredFact); ok {
		t.Fatal("inferred fact must not satisfy exhaustion_waiver")
	}

	// 2. Observed fact without concrete evidence/detail must be rejected.
	emptyEvidenceFact := &db.Node{
		Kind:    db.KindFact,
		Payload: []byte(fmt.Sprintf(`{"summary":"未发现 RCE 入口","confidence":"observed","exhaustion_waiver":true,"task_id":%d}`, tid)),
	}
	if ok, _ := CheckExhaustionWaiver(nil, nil, tid, rt, pg, tb, emptyEvidenceFact); ok {
		t.Fatal("observed fact without evidence/detail must not satisfy exhaustion_waiver")
	}

	observedFact := &db.Node{
		Kind:    db.KindFact,
		Payload: []byte(fmt.Sprintf(`{"summary":"已穷尽全部入口与向量，未发现 RCE","evidence":"nuclei+ffuf+sqlmap+rscan 0 hits across all endpoints","confidence":"observed","exhaustion_waiver":true,"task_id":%d}`, tid)),
	}

	// 3. Pending CRS work blocks waiver.
	rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: "https://example.com/api"})
	if ok, _ := CheckExhaustionWaiver(nil, nil, tid, rt, pg, tb, observedFact); ok {
		t.Fatal("pending CRS work must block exhaustion_waiver")
	}
	rt.DrainEndpoints(10)

	// 4. Unsettled high-impact ReadyChain blocks waiver.
	pg.Register(Primitive{ID: "p_rce", Class: ClassCodeExecution, Name: "Unverified RCE"})
	if ok, _ := CheckExhaustionWaiver(nil, nil, tid, rt, pg, tb, observedFact); ok {
		t.Fatal("unsettled high-impact ReadyChain must block exhaustion_waiver")
	}
	tb.MarkChainSettled("p_rce")

	// 5. All conditions satisfied -> waiver allowed!
	if ok, reason := CheckExhaustionWaiver(nil, nil, tid, rt, pg, tb, observedFact); !ok {
		t.Fatalf("expected exhaustion_waiver to be allowed once settled, got reason=%q", reason)
	}
	if msg := capabilityEvidenceError(goal, observedFact); msg != "" {
		t.Fatalf("expected capabilityEvidenceError to honor strict exhaustion_waiver, got: %s", msg)
	}
}

func TestPlanner_StateAttackSurfaceDiscovery_AutoDispatch(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil || dsn == "" {
		t.Skip("requires POJUN_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTask("attack surface auto dispatch", "audit api", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(ts, "planner")
	tsx.SetTaskID(task.ID)

	dec := OODADecision{
		CurrentState:       StateAttackSurfaceDiscovery,
		TargetSpecialist:   RoleFuzzer,
		BreakthroughAction: "pivot_to_api_fuzzbrain",
		SuggestedGoal:      "Consume 2 queued API endpoints via api_ingest_surface",
		Reasoning:          "Queued API endpoints await fuzzing",
	}

	res1, err := tsx.DispatchAttackSurfaceIntent(context.Background(), dec)
	if err != nil {
		t.Fatalf("DispatchAttackSurfaceIntent first call err: %v", err)
	}
	id1, _ := res1["dispatched_intent_id"].(int64)
	if id1 <= 0 || res1["created"] != true {
		t.Fatalf("expected new intent created, got %+v", res1)
	}

	// Second call with same decision must deduplicate cleanly without spawning duplicate intent.
	res2, err := tsx.DispatchAttackSurfaceIntent(context.Background(), dec)
	if err != nil {
		t.Fatalf("DispatchAttackSurfaceIntent second call err: %v", err)
	}
	id2, _ := res2["dispatched_intent_id"].(int64)
	if id2 != id1 || res2["created"] != false || res2["deduplicated"] != true {
		t.Fatalf("expected deduplicated intent #%d, got %+v", id1, res2)
	}
}

func TestChatTailOptionsForTask_And_ChatInTaskAuthContext(t *testing.T) {
	const tid int64 = 995520
	RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthOff)
	RegisterTaskProgramProfile(tid, &db.ProgramProfile{
		ExploitationMode: db.ExploitationModeMaximumDestructive,
	})
	t.Cleanup(func() {
		RegisterTaskCapability(tid, 0, "")
		RegisterTaskProgramProfile(tid, nil)
		CleanupTaskBountyGovernor(tid)
	})

	opts := ChatTailOptionsForTask(tid, db.ExploitationModeMaximumDestructive, PostExFullAuthorized, "/tmp/work")
	if opts.TaskID != tid || opts.ExploitationMode != db.ExploitationModeMaximumDestructive || opts.PostExPosture != PostExFullAuthorized {
		t.Fatalf("unexpected ChatTailOptionsForTask: %+v", opts)
	}
	capProf, _, mode, posture := resolveTailContext(opts)
	if !capProf.IsUnlimited || mode != db.ExploitationModeMaximumDestructive || posture != PostExFullAuthorized {
		t.Fatalf("unexpected resolveTailContext for ChatTailOptionsForTask: cap=%+v mode=%q posture=%q", capProf, mode, posture)
	}

	sys := chatSystemFor(tid, "pentest", "/tmp/data", "/tmp/work", ProfilePrompt{}, db.ExploitationModeMaximumDestructive, PostExFullAuthorized)
	if !strings.Contains(sys, "maximum_destructive") {
		t.Fatalf("expected chatSystemFor to propagate maximum_destructive tail guidance, got: %s", sys)
	}

	var sawAuth bool
	var gotEngagementID string
	var gotSystem string
	prov := &stubLLMProvider{
		streamFn: func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			eng, ok := llmguard.AuthorizedEngagementFromContext(ctx)
			sawAuth = ok && eng.Authorized
			gotEngagementID = eng.EngagementID
			gotSystem = strings.Join(req.System, "\n")
			return func(yield func(llm.StreamEvent, error) bool) {
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		},
	}

	tmp := t.TempDir()
	tx := transcript.NewStore(tmp)
	c := NewChatAgent(prov, "m", tmp, tx, 128000)
	ts := &db.ExplorationStore{}
	if _, err := c.ChatInTask(context.Background(), "pentest", TaskChatSpec{
		TaskID:         tid,
		Goal:           "Verify task-bound pentest auth",
		Store:          ts,
		ProgramProfile: &db.ProgramProfile{ExploitationMode: db.ExploitationModeMaximumDestructive},
		WorkDir:        tmp,
		SessionID:      "conv-task-pentest",
	}, "hi", 1, 0, false, nil); err != nil {
		t.Fatalf("ChatInTask(pentest) err: %v", err)
	}
	if !sawAuth || gotEngagementID != fmt.Sprintf("task-%d", tid) {
		t.Fatalf("expected AuthorizedEngagement(task-%d) in ChatInTask, got ok=%v id=%q", tid, sawAuth, gotEngagementID)
	}
	if !strings.Contains(gotSystem, "maximum_destructive") {
		t.Fatalf("expected ChatInTask system prompt to propagate maximum_destructive tail guidance")
	}
}

func TestWorkerScopeNotificationWiring_OnTaskScopeChanged(t *testing.T) {
	orig := OnTaskScopeChanged
	t.Cleanup(func() { SetOnTaskScopeChanged(orig) })

	var notified []int64
	SetOnTaskScopeChanged(func(taskID int64) {
		notified = append(notified, taskID)
	})
	notifyTaskScopeChanged(0)
	notifyTaskScopeChanged(4242)
	if len(notified) != 1 || notified[0] != 4242 {
		t.Fatalf("expected notifyTaskScopeChanged to fire only for positive task IDs, got %v", notified)
	}
}
