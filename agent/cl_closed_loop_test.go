package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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
