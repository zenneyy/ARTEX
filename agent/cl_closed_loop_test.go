package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/opsec"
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
