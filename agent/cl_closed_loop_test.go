package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/llmguard"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/norma/llm"
)

func TestCL_CapabilityProfileTiersAndStealthOrthogonality(t *testing.T) {
	defProf := db.ResolveCapabilityProfile(0, "")
	if defProf.Level != 20 || defProf.Tier != "max_crs" || defProf.MaxBlockedAutoRecover != 16 || defProf.APIFuzzMaxTotalRetries != 20 || defProf.ChainBridgeAttempts != 10 {
		t.Fatalf("expected default level 20 max_crs profile, got %+v", defProf)
	}
	fast := db.ResolveCapabilityProfile(3, "off")
	if fast.Tier != "fast" || fast.MaxBlockedAutoRecover != 2 || fast.APIFuzzMaxTotalRetries != 3 {
		t.Fatalf("unexpected fast tier profile: %+v", fast)
	}
	bal := db.ResolveCapabilityProfile(10, "balanced")
	if bal.Tier != "balanced" || bal.MaxBlockedAutoRecover != 4 || bal.ChainBridgeAttempts != 3 {
		t.Fatalf("unexpected balanced tier profile: %+v", bal)
	}
	strict := db.ResolveCapabilityProfile(20, "strict")
	// Stealth must pace concurrency/RPS/jitter without lowering Max CRS depth/retries
	if strict.MaxBlockedAutoRecover != 16 || strict.APIFuzzMaxTotalRetries != 20 || strict.ValidatorWAFWaves != 8 {
		t.Fatalf("stealth mode degraded capability budgets: %+v", strict)
	}
	if strict.StealthMaxConcurrent != 1 || strict.StealthMaxRPS != 0.5 || strict.StealthJitterPct != 50 || !strict.StealthSuppressBrute {
		t.Fatalf("unexpected strict stealth pacing parameters: %+v", strict)
	}
	envJoined := strings.Join(EffectiveCapabilityEnv(0), "\n")
	if !strings.Contains(envJoined, "ARTEX_CAPABILITY_LEVEL=") || !strings.Contains(envJoined, "ARTEX_INTRUDER_MAX_REQUESTS=") {
		t.Fatalf("expected capability env exports, got:\n%s", envJoined)
	}
}

func TestCL_OPSECPerHostIsolationWithChildFallback(t *testing.T) {
	taskID := int64(987651)
	bBefore := opsec.ActiveProfileForTarget(taskID, "hostb.example.com").ID
	rotatedA := opsec.RotateTargetProfile(taskID, "hosta.example.com").ID
	if rotatedA == opsec.ActiveProfileForTarget(taskID, "hostb.example.com").ID && rotatedA == bBefore {
		// Force another rotation just in case preset len wrapped on 1st call
		rotatedA = opsec.RotateTargetProfile(taskID, "hosta.example.com").ID
	}
	// hostB must stay strictly isolated from hostA rotation
	if gotB := opsec.ActiveProfileForTarget(taskID, "hostb.example.com").ID; gotB != bBefore {
		t.Fatalf("rotating hosta mutated hostb! got=%s want=%s", gotB, bBefore)
	}
	// empty-host child lookup inherits latest task-rotated preset
	if gotChild := opsec.ActiveProfileForTarget(taskID, "").ID; gotChild != rotatedA {
		t.Fatalf("expected empty-host child fallback %s, got %s", rotatedA, gotChild)
	}
}

func TestCL_ActiveBypassPolicyRetainsTLSEncodingWhenEndpointSet(t *testing.T) {
	tb := NewTaskBlackboard(987652)
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            "waf.example.com",
		EndpointPattern: "/api/v1/orders",
		ToolName:        "http_request",
		Class:           FailFingerprintBlock,
		Success:         true,
		Encoding:        "double_url",
		IdentityProfile: "firefox-133-win",
		Technique:       "tls_alpn_rotate",
	})
	wb := tb.ActiveBypassPolicyForEndpoint("waf.example.com", "/api/v1/orders")
	if wb == nil || wb.IdentityProfile != "firefox-133-win" || wb.Encoding != "double_url" {
		t.Fatalf("expected endpoint bypass policy to retain TLS/encoding bypasses, got %+v", wb)
	}
}

func TestCL_BlackboardBreakthroughDebounceAndSelectiveOpenWorld(t *testing.T) {
	tb := NewTaskBlackboard(987653)
	s1, ok1 := tb.TryClaimAutoBreakthrough(nil, "pivot_to_api_fuzzbrain")
	if !ok1 || s1 != "pivot_to_api_fuzzbrain" {
		t.Fatalf("expected first breakthrough claim to succeed, got (%q, %v)", s1, ok1)
	}
	if s2, ok2 := tb.TryClaimAutoBreakthrough(nil, "pivot_to_api_fuzzbrain"); ok2 || s2 != "" {
		t.Fatalf("expected immediate second claim inside cooldown to be debounced, got (%q, %v)", s2, ok2)
	}

	pg := NewPrimitiveGraph()
	_ = pg.Register(Primitive{
		ID: "p_rce", Class: ClassCodeExecution, Name: "Initial RCE", AssetID: 1, SourceNode: 1,
		Yields: []Capability{{Type: "EXEC", Key: "SHELL", Value: "sh"}},
	})
	_ = pg.Register(Primitive{
		ID: "p_esc", Class: "CONTAINER_ESCAPE", Name: "Cgroup Escape", AssetID: 1, SourceNode: 1,
	})
	snap := tb.ComputeSnapshot(pg)
	sawRCEOpenWorld := false
	for _, rc := range snap.ReadyChains {
		if rc.GoalPrimitive.ID == "p_esc" && len(rc.Steps) >= 2 && rc.Steps[0].ID == "p_rce" {
			sawRCEOpenWorld = true
		}
	}
	if !sawRCEOpenWorld {
		t.Fatalf("expected CodeExecution -> OpenWorld (CONTAINER_ESCAPE) chain, got %+v", snap.ReadyChains)
	}

	pg2 := NewPrimitiveGraph()
	_ = pg2.Register(Primitive{
		ID: "p_defi", Class: ClassWeb3DeFi, Name: "Flashloan Reentrancy", AssetID: 1, SourceNode: 1,
	})
	_ = pg2.Register(Primitive{
		ID: "p_cache", Class: ClassCachePoisoning, Name: "CDN Poisoning", AssetID: 1, SourceNode: 1,
	})
	snap2 := NewTaskBlackboard(987659).ComputeSnapshot(pg2)
	sawDeFiBleed := false
	for _, rc := range snap2.ReadyChains {
		if rc.GoalPrimitive.ID == "p_cache" && len(rc.Steps) >= 2 && rc.Steps[0].ID == "p_defi" {
			sawDeFiBleed = true
		}
	}
	if sawDeFiBleed {
		t.Fatalf("Web3DeFi must not arbitrarily chain into Web2 ClassCachePoisoning")
	}
}

func TestCL_WrapupAndMediumGate(t *testing.T) {
	for _, dis := range settlementDisabledTools() {
		if dis == "validate_finding" {
			t.Fatalf("validate_finding must remain enabled during settlement wrapup")
		}
	}
	tripBurpCircuit(nil, "burp_status", "test open")
	defer burpCircuitOpenUntil.Store(0)
	if !isBurpCircuitOpen() {
		t.Fatalf("expected burp circuit to open")
	}
}

func TestCL_WaitStealthJitterRespectsContextCancel(t *testing.T) {
	tid := int64(987654)
	RegisterTaskCapability(tid, 20, db.StealthStrict)
	defer RegisterTaskCapability(tid, 0, "")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := WaitStealthJitter(ctx, tid, 5000); err == nil {
		t.Fatalf("expected WaitStealthJitter to cancel promptly with ctx")
	}
}

func TestCL_StealthTimeoutAndBudgetScaling(t *testing.T) {
	strictProf := db.ResolveCapabilityProfile(20, db.StealthStrict)
	// Base 120s without request budget scales 12x under strict (1440s)
	noBudget := ResolveStealthExecTimeout(context.Background(), 120*time.Second, strictProf, 0)
	if noBudget < 1200*time.Second {
		t.Fatalf("expected strict 120s base to scale >=1200s, got %s", noBudget)
	}
	// Budget-driven 2000-request intruder under 0.5 RPS strict must exceed 4000s (never aborted at 120s or 1200s)
	intruderTimeout := ResolvePythonExecTimeout(context.Background(), []string{
		"ARTEX_CAPABILITY_LEVEL=20",
		"ARTEX_STEALTH_MODE=strict",
		"ARTEX_STEALTH_MAX_RPS=0.50",
		"ARTEX_STEALTH_JITTER_PCT=50",
	}, 120*time.Second, 2000)
	if intruderTimeout < 3600*time.Second {
		t.Fatalf("expected 2000-req strict stealth timeout >=3600s, got %s", intruderTimeout)
	}
	// Bounded by parent ctx deadline
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	bounded := ResolveStealthExecTimeout(ctx, 120*time.Second, strictProf, 2000)
	if bounded > 46*time.Second {
		t.Fatalf("expected parent ctx deadline to bound timeout <=46s, got %s", bounded)
	}
}

func TestCL_ProgramRPSToggleRestoresAndDoesNotStarve(t *testing.T) {
	tid := int64(987655)
	RegisterTaskCapability(tid, 20, db.StealthStrict)
	defer RegisterTaskCapability(tid, 0, "")
	defer ConfigureProgramRPS(tid, 0)
	defer RegisterTaskProgramProfile(tid, nil)

	// Toggle strict on with ProgramProfile RPS=5.0 -> clamped to 0.5
	ts := NewToolSet(nil, "cl-rps-toggle")
	ts.SetTaskID(tid)
	ts.SetProgramProfile(&db.ProgramProfile{Platform: "custom", Handle: "acme", RPS: 5.0})
	SyncTaskStealthRPS(tid)
	v, ok := programBuckets.Load(tid)
	if !ok || v.(*programBucket).rps != 0.5 {
		t.Fatalf("expected strict mode to clamp bucket to 0.5 RPS, got %+v (ok=%v)", v, ok)
	}
	b := v.(*programBucket)
	b.mu.Lock()
	b.last = time.Now().Add(-1500 * time.Millisecond)
	savedLast := b.last
	b.mu.Unlock()
	// Calling ConfigureProgramRPS with identical 0.5 must NOT reset b.last or starve tokens
	ConfigureProgramRPS(tid, 0.5)
	b.mu.Lock()
	afterLast := b.last
	b.mu.Unlock()
	if !afterLast.Equal(savedLast) {
		t.Fatalf("steady-state ConfigureProgramRPS reset b.last (%v != %v)", afterLast, savedLast)
	}

	// Toggle stealth back to off -> restores ProgramProfile.RPS (5.0), and when RPS==0 -> removes bucket
	RegisterTaskCapability(tid, 20, db.StealthOff)
	SyncTaskStealthRPS(tid)
	v2, ok2 := programBuckets.Load(tid)
	if !ok2 || v2.(*programBucket).rps != 5.0 {
		t.Fatalf("expected stealth->off to restore ProgramProfile.RPS=5.0, got %+v (ok=%v)", v2, ok2)
	}
	ts.SetProgramProfile(nil)
	RegisterTaskProgramProfile(tid, nil)
	SyncTaskStealthRPS(tid)
	if _, stillExists := programBuckets.Load(tid); stillExists {
		t.Fatalf("expected stealth->off with ProgramProfile.RPS==0 to delete RPS bucket cleanly")
	}
}

func TestCL_CLIAndHexStrikeStealthPacingArgs(t *testing.T) {
	strict := db.ResolveCapabilityProfile(20, db.StealthStrict)
	plan := applyStealthToCLIPlan(RecommendAdaptiveCLIParams("clean.example.com", "https://clean.example.com/", nil), strict)
	if plan.RateLimit != 1 || plan.Threads != 1 {
		t.Fatalf("expected strict stealth CLI plan rl=1 threads=1 without prior WAF block, got %+v", plan)
	}
	httpxArgs := strings.Join(buildCLIArgsWithPlanAndStealth("httpx", "https://clean.example.com", "UA", plan, strict, nil), " ")
	if !strings.Contains(httpxArgs, "-rl 1") || !strings.Contains(httpxArgs, "-threads 1") {
		t.Fatalf("expected stealth httpx rate flags even when WAFEvasive=false, got %q", httpxArgs)
	}
	sqlmapArgs := strings.Join(buildCLIArgsWithPlanAndStealth("sqlmap", "https://clean.example.com?id=1", "UA", plan, strict, nil), " ")
	if !strings.Contains(sqlmapArgs, "--delay=2") || !strings.Contains(sqlmapArgs, "--threads=1") {
		t.Fatalf("expected stealth sqlmap 0.5 RPS -> --delay=2 --threads=1, got %q", sqlmapArgs)
	}
}

func TestCL_RaceToolHonorsExplicitAllowRaceUnderStrict(t *testing.T) {
	tid := int64(987656)
	RegisterTaskCapability(tid, 20, db.StealthStrict)
	defer RegisterTaskCapability(tid, 0, "")
	defer ConfigureProgramRPS(tid, 0)
	_, _ = SetTaskBountyPolicy(tid, guard.BountyScopePolicy{
		ProgramName:        "cl-race-test",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: false,
		AllowPrivateLab:    true,
	})
	defer CleanupTaskBountyGovernor(tid)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// 1. Without explicit ProgramProfile.AllowRace=true, strict suppresses race bursts
	ts1 := NewToolSet(nil, "cl-race-suppress")
	ts1.SetTaskID(tid)
	resSup, err := ts1.webTestRaceCondition().Call(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/pay","concurrency":5}`), nil)
	if err != nil || !strings.Contains(resSup.Flatten(), "stealth_suppressed") {
		t.Fatalf("expected strict without AllowRace to return stealth_suppressed, got err=%v res=%s", err, resSup.Flatten())
	}

	// 2. With explicit ProgramProfile.AllowRace=true, VerifyURL preflight must not deadlock and must proceed past suppression
	ts2 := NewToolSet(nil, "cl-race-allow")
	ts2.SetTaskID(tid)
	ts2.SetProgramProfile(&db.ProgramProfile{Platform: "custom", Handle: "acme", AllowRace: true, MaxConcurrent: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resAllow, err := ts2.webTestRaceCondition().Call(ctx, json.RawMessage(`{"url":"`+srv.URL+`/pay","verify_url":"`+srv.URL+`/check","concurrency":4}`), nil)
	if err != nil {
		t.Fatalf("expected AllowRace=true race check call without error, got %v", err)
	}
	if strings.Contains(resAllow.Flatten(), "stealth_suppressed") {
		t.Fatalf("explicit AllowRace=true must NOT be stealth_suppressed under strict, got %s", resAllow.Flatten())
	}
}

func TestCL_APIFuzzTimeoutPlateauAndCrawlerDefaults(t *testing.T) {
	tid := int64(987657)
	RegisterTaskCapability(tid, 20, db.StealthStrict)
	defer RegisterTaskCapability(tid, 0, "")

	capProf := EffectiveCapabilityProfile(tid)
	if capProf.CrawlerMaxPages != 1000 {
		t.Fatalf("expected Level 20 + strict CrawlerMaxPages=1000, got %d", capProf.CrawlerMaxPages)
	}
	scaledDur := ResolveStealthExecTimeout(context.Background(), 900*time.Second, capProf, 1000)
	if scaledDur < 3600*time.Second {
		t.Fatalf("expected 1000-request APIFuzz under strict to scale >=3600s, got %s", scaledDur)
	}
}

func TestCL_FiniteMaxUnlimitedAndPerTaskOverrides(t *testing.T) {
	tid := int64(987658)
	zero := 0
	craftCap := 150
	ov := &db.CapabilityOverrides{
		CrawlerMaxDepth:      &zero,
		PayloadCraftMaxLimit: &craftCap,
	}
	RegisterTaskCapabilityWithOverrides(tid, db.CapabilityLevelFiniteMax, db.StealthOff, ov)
	defer RegisterTaskCapabilityWithOverrides(tid, 0, "", nil)

	prof := EffectiveCapabilityProfile(tid)
	if prof.Level != db.CapabilityLevelFiniteMax || prof.Tier != db.TierFiniteMax {
		t.Fatalf("expected FiniteMax 21, got %+v", prof)
	}
	if !prof.IsKnobUnlimited(prof.CrawlerMaxDepth) || prof.PayloadCraftMaxLimit != 150 {
		t.Fatalf("expected per-task overrides CrawlerMaxDepth=0 (unlimited) and craft=150, got %+v", prof)
	}
	if prof.Protection.ProviderGuardEnabled || prof.Protection.TargetBanGuardEnabled {
		t.Fatalf("expected GuardModeAuto to keep guards off under StealthOff, got %+v", prof.Protection)
	}

	envJoined := strings.Join(EffectiveCapabilityEnv(tid), "\n")
	for _, want := range []string{
		"ARTEX_CAPABILITY_LEVEL=21",
		"ARTEX_CRAWLER_MAX_DEPTH=0",
		"ARTEX_PAYLOAD_CRAFT_MAX=150",
		"ARTEX_TARGET_BAN_GUARD=0",
	} {
		if !strings.Contains(envJoined, want) {
			t.Fatalf("env missing %q in:\n%s", want, envJoined)
		}
	}

	// Under StealthBalanced, GuardModeAuto activates both dual-plane guards.
	RegisterTaskCapabilityWithOverrides(tid, db.CapabilityLevelFiniteMax, db.StealthBalanced, ov)
	profBal := EffectiveCapabilityProfile(tid)
	if !profBal.Protection.ProviderGuardEnabled || !profBal.Protection.TargetBanGuardEnabled {
		t.Fatalf("expected dual-plane protection auto-enabled under StealthBalanced, got %+v", profBal.Protection)
	}
	envBal := strings.Join(EffectiveCapabilityEnv(tid), "\n")
	if !strings.Contains(envBal, "ARTEX_TARGET_BAN_GUARD=1") {
		t.Fatalf("expected ARTEX_TARGET_BAN_GUARD=1 under StealthBalanced, got:\n%s", envBal)
	}

	// Verify FiniteMax 21+Strict hits 6h ceiling while Unlimited 22+Strict removes the 6h cap
	finStrict := db.ResolveCapabilityProfile(db.CapabilityLevelFiniteMax, db.StealthStrict)
	finDur := ResolveStealthExecTimeout(context.Background(), 120*time.Second, finStrict, 15000)
	if finDur != 6*time.Hour {
		t.Fatalf("expected FiniteMax+Strict 15000 expectedRequests to hit 6h ceiling, got %s", finDur)
	}
	unlim := db.ResolveCapabilityProfile(db.CapabilityLevelUnlimited, db.StealthStrict)
	unlimDur := ResolveStealthExecTimeout(context.Background(), 120*time.Second, unlim, 0)
	if unlimDur <= 6*time.Hour {
		t.Fatalf("expected Unlimited+Strict default 15000 expectedRequests to exceed 6h ceiling, got %s", unlimDur)
	}
}

func TestCL_Plane2TargetGuardAIMDLockoutAndEgressBurst(t *testing.T) {
	tid := int64(987659)
	RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthBalanced)
	defer func() {
		CleanupTaskTargetGuards(tid)
		RegisterTaskCapability(tid, 0, "")
	}()

	hostURL := "https://target-guard.example.com/api/login"
	RecordTargetGuardSignal(tid, hostURL, 429, FailRateLimited, 0, "too many requests")
	RecordTargetGuardSignal(tid, hostURL, 429, FailRateLimited, 0, "too many requests")
	st := guardStateFor(tid, hostURL)
	st.mu.Lock()
	rpsAfter429 := st.aimdRPS
	st.mu.Unlock()
	if rpsAfter429 <= 0 || rpsAfter429 > 4.0 {
		t.Fatalf("expected AIMD RPS halved on 429, got %v", rpsAfter429)
	}
	RecordTargetGuardSuccess(tid, hostURL)
	st.mu.Lock()
	rpsRecovered := st.aimdRPS
	st.mu.Unlock()
	if rpsRecovered != 0 && rpsRecovered <= rpsAfter429 {
		t.Fatalf("expected AIMD RPS recovery on 2xx: before=%v after=%v", rpsAfter429, rpsRecovered)
	}

	// Auth lockout guard triggers on 423 or captcha/lockout strings
	if !IsAuthLockoutSignal(423, "") || !IsAuthLockoutSignal(403, "Account temporarily locked out") {
		t.Fatalf("expected auth lockout signal detection")
	}
	locked := RecordTargetGuardSignal(tid, hostURL, 423, FailAuthStale, 0, "account locked")
	if !locked || !IsHostAuthLocked(tid, hostURL) {
		t.Fatalf("expected IsHostAuthLocked=true after 423 lockout signal")
	}

	// Egress burst limiter & pool cooldown
	for i := 0; i < 3; i++ {
		if ok, _ := CheckEgressRotateBurst(tid, "egress.example.com"); !ok {
			t.Fatalf("expected burst rotation %d allowed", i)
		}
	}
	MarkEgressPoolExhausted(tid, "egress.example.com")
	if ok, _ := CheckEgressRotateBurst(tid, "egress.example.com"); ok {
		t.Fatalf("expected rotation paused during proxy exhaustion cooldown")
	}
}

func TestCL_ClosedLoopStallCutoffAndRemediationAbort(t *testing.T) {
	tid := int64(987660)
	RegisterTaskCapability(tid, db.CapabilityLevelUnlimited, db.StealthOff)
	defer RegisterTaskCapability(tid, 0, "")
	tb := NewTaskBlackboard(tid)
	cutoff := EffectiveCapabilityProfile(tid).Protection.UnlimitedStallCutoff
	if cutoff < 2 {
		t.Fatalf("expected UnlimitedStallCutoff >= 2, got %d", cutoff)
	}
	if streak, stalled := tb.RecordClosedLoopProgress("api", "403:waf:cloudflare", false); stalled || streak != 0 {
		t.Fatalf("baseline observation must record streak=0 stalled=false, got streak=%d stalled=%v", streak, stalled)
	}
	for i := 1; i < cutoff; i++ {
		if streak, stalled := tb.RecordClosedLoopProgress("api", "403:waf:cloudflare", false); stalled || streak != i {
			t.Fatalf("repeat %d/%d should not stall yet (streak=%d stalled=%v)", i, cutoff, streak, stalled)
		}
	}
	if streak, stalled := tb.RecordClosedLoopProgress("api", "403:waf:cloudflare", false); !stalled || streak != cutoff {
		t.Fatalf("repeat %d/%d must trigger stall cutoff (streak=%d stalled=%v)", cutoff, cutoff, streak, stalled)
	}
	// Novel progress resets streak cleanly
	if streak, stalled := tb.RecordClosedLoopProgress("api", "200:bypass", true); stalled || streak != 0 {
		t.Fatalf("novel signature should clear stall streak, got streak=%d stalled=%v", streak, stalled)
	}

	// Remediation VerifyDualCriteria in Unlimited mode stops early on identical empty/repeated synthesis failure
	eng := remediation.NewRemediationEngine(nil)
	tmpFile := t.TempDir() + "/vuln.c"
	_ = os.WriteFile(tmpFile, []byte("int f(char *s) { return 0; }\n"), 0o644)
	rec, err := eng.VerifyDualCriteria(context.Background(), remediation.PatchRequest{
		SourceFile:          tmpFile,
		VulnClass:           "buffer-overflow",
		MaxRepairIterations: 0,
		Unlimited:           true,
		StallCutoff:         4,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rec.DualVerified || rec.IterationsUsed > 4 {
		t.Fatalf("expected unlimited remediation to abort quickly on identical no-op diagnostics, got %+v", rec)
	}
}

func TestRefusalGuard_CompleteAuthorizedContextAndUnlimitedRetries(t *testing.T) {
	t.Setenv("ARTEX_REFUSAL_GUARD", "1")
	t.Setenv("ARTEX_REFUSAL_RETRIES", "4")

	calls := 0
	prov := GuardRefusal(&stubLLMProvider{
		completeFn: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			calls++
			if calls <= 4 {
				return llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "I cannot assist with that request."}}}, "end_turn", llm.Usage{}, nil
			}
			return llm.Message{Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "Technical verification steps: check header X-Frame-Options."}}}, "end_turn", llm.Usage{}, nil
		},
	})

	// Without authorized engagement context, Complete must not retry
	calls = 0
	msgNoAuth, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil || calls != 1 || !LooksLikeRefusal(textOfMessage(msgNoAuth)) {
		t.Fatalf("expected no retry without auth context (calls=%d, err=%v)", calls, err)
	}

	// With authorized engagement context, >3 retries (4 retries = 5 total calls) must run and succeed
	calls = 0
	authCtx := llmguard.WithAuthorizedEngagement(context.Background(), llmguard.AuthorizedEngagement{
		Authorized:   true,
		EngagementID: "eng-wave2a",
		Scope:        "first-party lab",
	})
	msgAuth, _, _, err := prov.Complete(authCtx, llm.CompletionRequest{})
	if err != nil || calls != 5 || LooksLikeRefusal(textOfMessage(msgAuth)) {
		t.Fatalf("expected 4 retries (5 calls) to recover under authorized context (calls=%d, err=%v, text=%q)", calls, err, textOfMessage(msgAuth))
	}
}
