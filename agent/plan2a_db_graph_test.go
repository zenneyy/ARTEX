package agent

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestPlan2A_PrimitivePrincipalTierAndInheritedImmutability(t *testing.T) {
	pg := NewPrimitiveGraph()

	// Explicit PrincipalTier preserved and synced to Context
	pExplicit := pg.Register(Primitive{
		ID:            "prim_explicit_admin",
		Class:         ClassAuthBypass,
		Name:          "JWT Kid Forgery",
		PrincipalTier: "admin",
	})
	if pExplicit.PrincipalTier != "admin" {
		t.Fatalf("expected PrincipalTier=admin, got %q", pExplicit.PrincipalTier)
	}
	if pExplicit.Context["principal_tier"] != "admin" {
		t.Fatalf("expected Context[principal_tier]=admin, got %+v", pExplicit.Context)
	}

	// Derived PrincipalTier from Context/Yields/Class when unset
	pDerivedYield := pg.Register(Primitive{
		ID:    "prim_derived_iam",
		Class: ClassSSRFPivot,
		Name:  "IMDSv2 SSRF",
		Yields: []Capability{
			{Type: "SECRET", Key: "CLOUD_IAM_CREDENTIALS", Value: "AKIA..."},
		},
	})
	if pDerivedYield.PrincipalTier != "cloud_iam" {
		t.Fatalf("expected derived PrincipalTier=cloud_iam, got %q", pDerivedYield.PrincipalTier)
	}

	pDerivedRoot := pg.Register(Primitive{
		ID:    "prim_derived_root",
		Class: ClassPrivEsc,
		Name:  "DirtyPipe Local Root Privilege Escalation",
	})
	if pDerivedRoot.PrincipalTier != "local_root" {
		t.Fatalf("expected derived PrincipalTier=local_root, got %q", pDerivedRoot.PrincipalTier)
	}

	// Inherited primitive must keep Inherited=true across updates
	pInh := pg.Register(Primitive{
		ID:            "prim_inh_1",
		Class:         ClassInfoLeak,
		Name:          "Inherited Source Leak",
		Inherited:     true,
		PrincipalTier: "anon",
		Yields:        []Capability{{Type: "SECRET", Key: "API_SECRET", Value: "s"}},
	})
	if !pInh.Inherited {
		t.Fatal("expected Inherited=true")
	}
	if !pg.UpdateState("prim_inh_1", "consumed") {
		t.Fatal("expected UpdateState to update in-memory state")
	}
	gotInh, ok := pg.Get("prim_inh_1")
	if !ok || !gotInh.Inherited || gotInh.State != "consumed" {
		t.Fatalf("unexpected inherited state after UpdateState: %+v ok=%v", gotInh, ok)
	}
}

func TestPlan2A_PrincipalTierAndTrustBoundaryBFS(t *testing.T) {
	t.Run("monotonic upward chain succeeds", func(t *testing.T) {
		pg := NewPrimitiveGraph()
		pg.Register(Primitive{
			ID:            "step1_leak",
			Class:         ClassInfoLeak,
			Name:          "Unauthenticated Debug Leak",
			PrincipalTier: "anon",
			Context:       map[string]any{"url": "https://app.example.com/debug"},
		})
		pg.Register(Primitive{
			ID:            "step2_auth",
			Class:         ClassAuthBypass,
			Name:          "User Session Hijack",
			PrincipalTier: "user_a",
			Context:       map[string]any{"url": "https://app.example.com/login"},
		})
		pg.Register(Primitive{
			ID:            "step3_priv",
			Class:         ClassPrivEsc,
			Name:          "Admin Role Escalation",
			PrincipalTier: "admin",
			Context:       map[string]any{"url": "https://app.example.com/admin"},
		})
		pg.Register(Primitive{
			ID:            "step4_rce",
			Class:         ClassCodeExecution,
			Name:          "Admin Plugin RCE to Root",
			PrincipalTier: "local_root",
			Context:       map[string]any{"url": "https://app.example.com/admin/plugin"},
		})

		snap := NewTaskBlackboard(92001).ComputeSnapshot(pg)
		found4Hop := false
		for _, ch := range snap.ReadyChains {
			if ch.GoalPrimitive.ID == "step4_rce" && ch.TotalSteps == 4 {
				found4Hop = true
				if ch.Steps[0].ID != "step1_leak" || ch.Steps[1].ID != "step2_auth" ||
					ch.Steps[2].ID != "step3_priv" || ch.Steps[3].ID != "step4_rce" {
					t.Fatalf("unexpected step order: %+v", ch.Steps)
				}
			}
		}
		if !found4Hop {
			t.Fatalf("expected 4-hop monotonic chain, got ReadyChains=%+v", snap.ReadyChains)
		}
	})

	t.Run("privilege downgrade on same host is rejected", func(t *testing.T) {
		pg := NewPrimitiveGraph()
		// Admin AuthBypass -> Anon InfoLeak/XSS would be a privilege downgrade on same host
		pg.Register(Primitive{
			ID:            "high_admin_auth",
			Class:         ClassAuthBypass,
			Name:          "Admin Panel Auth Bypass",
			PrincipalTier: "admin",
			Context:       map[string]any{"url": "https://same.example.com/admin"},
		})
		pg.Register(Primitive{
			ID:            "low_anon_xss",
			Class:         ClassXSS,
			Name:          "Unauthenticated Reflected XSS",
			PrincipalTier: "anon",
			Context:       map[string]any{"url": "https://same.example.com/search"},
		})

		snap := NewTaskBlackboard(92002).ComputeSnapshot(pg)
		for _, ch := range snap.ReadyChains {
			if ch.GoalPrimitive.ID == "low_anon_xss" && ch.TotalSteps >= 2 {
				t.Fatalf("expected admin->anon downgrade chain to be rejected, got %+v", ch)
			}
		}
	})

	t.Run("xss cannot jump directly to local_root", func(t *testing.T) {
		pg := NewPrimitiveGraph()
		pg.Register(Primitive{
			ID:            "xss_1",
			Class:         ClassXSS,
			Name:          "Stored XSS",
			PrincipalTier: "anon",
			Context:       map[string]any{"url": "https://web.example.com/comments"},
		})
		pg.Register(Primitive{
			ID:            "root_1",
			Class:         ClassPrivEsc,
			Name:          "Kernel Local Root",
			PrincipalTier: "local_root",
			Context:       map[string]any{"url": "https://web.example.com/comments"},
		})
		snap := NewTaskBlackboard(92003).ComputeSnapshot(pg)
		for _, ch := range snap.ReadyChains {
			if ch.GoalPrimitive.ID == "root_1" && ch.TotalSteps >= 2 {
				t.Fatalf("expected direct XSS->local_root jump to be rejected, got %+v", ch)
			}
		}
	})

	t.Run("cross-host lateral pivot allowed even to lower initial tier on target host", func(t *testing.T) {
		pg := NewPrimitiveGraph()
		pg.Register(Primitive{
			ID:            "host_a_root",
			Class:         ClassCodeExecution,
			Name:          "Bastion Root RCE",
			PrincipalTier: "local_root",
			Context:       map[string]any{"url": "https://bastion.corp.local/"},
			Yields:        []Capability{{Type: "INTERNAL_ACCESS", Key: "BASTION_PIVOT", Value: "user_a@db.internal"}},
		})
		pg.Register(Primitive{
			ID:            "host_b_user",
			Class:         ClassLateralMovement,
			Name:          "DB Host Lateral SSH Login",
			PrincipalTier: "user_a",
			Context:       map[string]any{"url": "https://db.internal/"},
		})
		snap := NewTaskBlackboard(92004).ComputeSnapshot(pg)
		found := false
		for _, ch := range snap.ReadyChains {
			if ch.GoalPrimitive.ID == "host_b_user" && ch.TotalSteps == 2 {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected cross-host lateral pivot to succeed, got %+v", snap.ReadyChains)
		}
	})

	t.Run("capability-flow incompatible browser yield cannot feed KASLR memory requirement", func(t *testing.T) {
		pg := NewPrimitiveGraph()
		pg.Register(Primitive{
			ID:            "cache_web_only",
			Class:         ClassCachePoisoning,
			Name:          "Cache Poisoning JS",
			PrincipalTier: "anon",
			Yields:        []Capability{{Type: "CLIENT_EXECUTION", Key: "CACHED_SCRIPT"}},
		})
		pg.Register(Primitive{
			ID:            "mem_needs_kaslr",
			Class:         ClassCodeExecution,
			Name:          "Native Heap Overflow",
			PrincipalTier: "local_root",
			Requires:      []Requirement{{Type: "BASE_ADDRESS", Key: "KASLR_SLIDE"}},
		})
		snap := NewTaskBlackboard(92005).ComputeSnapshot(pg)
		for _, ch := range snap.ReadyChains {
			if ch.GoalPrimitive.ID == "mem_needs_kaslr" && ch.TotalSteps >= 2 {
				t.Fatalf("expected incompatible browser->KASLR chain to be rejected, got %+v", ch)
			}
		}
	})
}

func TestPlan2A_CompactorConfigurableThresholds(t *testing.T) {
	def := DefaultCompactorConfig()
	if def.R != 6 || def.K != 2 || def.N != 20 || def.M != 8 {
		t.Fatalf("unexpected default CompactorConfig: %+v", def)
	}

	// Unconfigured profile preserves defaults
	unconf := CompactorConfigForCapability(db.CapabilityProfile{})
	if unconf != def {
		t.Fatalf("expected unconfigured profile to match defaults, got %+v", unconf)
	}

	// Level < 16 preserves defaults
	bal := CompactorConfigForCapability(db.ResolveCapabilityProfile(10, db.StealthOff))
	if bal != def {
		t.Fatalf("expected Level 10 profile to preserve defaults, got %+v", bal)
	}

	// Level >= 16 and Unlimited scale up cleanly
	deep := CompactorConfigForCapability(db.ResolveCapabilityProfile(16, db.StealthOff))
	maxCRS := CompactorConfigForCapability(db.ResolveCapabilityProfile(20, db.StealthOff))
	finMax := CompactorConfigForCapability(db.ResolveCapabilityProfile(db.CapabilityLevelFiniteMax, db.StealthOff))
	unlim := CompactorConfigForCapability(db.ResolveCapabilityProfile(db.CapabilityLevelUnlimited, db.StealthOff))
	if !(deep.R > def.R && maxCRS.R >= deep.R && finMax.R >= maxCRS.R && unlim.R >= finMax.R) {
		t.Fatalf("expected monotonic R scaling: def=%d deep=%d max=%d fin=%d unlim=%d",
			def.R, deep.R, maxCRS.R, finMax.R, unlim.R)
	}
	if !(deep.N > def.N && unlim.N >= finMax.N && unlim.M >= finMax.M) {
		t.Fatalf("expected monotonic N/M scaling: def=%+v deep=%+v unlim=%+v", def, deep, unlim)
	}

	// Compactor explicit config and dynamic resolver
	c := NewCompactor(nil, "test")
	if got := c.EffectiveConfig(nil); got != def {
		t.Fatalf("new compactor EffectiveConfig = %+v, want %+v", got, def)
	}
	c.SetCapabilityResolver(func(int64) db.CapabilityProfile {
		return db.ResolveCapabilityProfile(db.CapabilityLevelUnlimited, db.StealthOff)
	})
	if got := c.EffectiveConfig(nil); got != unlim {
		t.Fatalf("resolver EffectiveConfig = %+v, want %+v", got, unlim)
	}
	c.SetConfig(CompactorConfig{R: 11, K: 3, N: 42, M: 15})
	if got := c.EffectiveConfig(nil); got.R != 11 || got.K != 3 || got.N != 42 || got.M != 15 {
		t.Fatalf("explicit SetConfig = %+v", got)
	}

	// Verify coldGraph honors custom R and K
	nodes := []cgNode{intent(1, "done"), fact(2), fact(3)}
	edges := []cgEdge{yields(1, 2), yields(1, 3)}
	g := newColdGraph(nodes, edges)
	stamps := map[int64]*int64{1: ptr(10), 2: ptr(10), 3: ptr(10)}
	structCold := g.structuralCold(g.hotSet())
	if elig := g.eligibleCold(structCold, stamps, 16, coldParams{R: 10, K: 2}); len(elig) != 0 {
		t.Fatalf("expected 0 eligible nodes at round 16 when R=10, got %v", elig)
	}
	elig := g.eligibleCold(structCold, stamps, 20, coldParams{R: 10, K: 2})
	if len(elig) != 3 {
		t.Fatalf("expected 3 eligible nodes at round 20 when R=10, got %v", elig)
	}
	if blocks := g.group(elig, coldParams{R: 10, K: 4}); len(blocks) != 0 {
		t.Fatalf("expected 0 blocks when K=4 on 3-node component, got %+v", blocks)
	}
}

func TestPlan2A_CrossTaskHydrateAndBlackboardPersistPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ctx := context.Background()
	srcTask, err := d.CreateTask(fmt.Sprintf("p2a-agent-src-%d", time.Now().UnixNano()), "source task", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask src: %v", err)
	}
	childTask, err := d.CreateTaskWithOptions(fmt.Sprintf("p2a-agent-child-%d", time.Now().UnixNano()), "child task", db.TaskCreateOptions{
		SourceTaskIDs: []int64{srcTask.ID},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions child: %v", err)
	}
	t.Cleanup(func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, childTask.ID)
		delete(globalBlackboardRegistry.tasks, srcTask.ID)
		globalBlackboardRegistry.mu.Unlock()
		_ = d.DeleteTask(childTask.ID)
		_ = d.DeleteTask(srcTask.ID)
	})

	ps := d.Primitives()
	srcRow, err := ps.Insert(ctx, db.InsertPrimitiveReq{
		TaskID:     srcTask.ID,
		Class:      "INFO_LEAK",
		Name:       "Source JWT Secret Leak",
		Confidence: "verified",
		Yields:     []CapabilityItemAlias{{Type: "TOKEN", Key: "ADMIN_SESSION", Value: "hdr"}},
		Context:    map[string]any{"url": "https://api.example.com/debug", "principal_tier": "anon"},
	})
	if err != nil {
		t.Fatalf("Insert srcRow: %v", err)
	}
	childRow, err := ps.Insert(ctx, db.InsertPrimitiveReq{
		TaskID:     childTask.ID,
		Class:      "CODE_EXECUTION",
		Name:       "Child Admin Upload RCE",
		Confidence: "observed",
		Requires:   []CapabilityItemAlias{{Type: "TOKEN", Key: "ADMIN_SESSION"}},
		Context:    map[string]any{"url": "https://api.example.com/admin/upload", "principal_tier": "admin"},
	})
	if err != nil {
		t.Fatalf("Insert childRow: %v", err)
	}
	if err := ps.LinkDAG(ctx, childTask.ID, srcRow.ID, childRow.ID, "TOKEN", "ADMIN_SESSION"); err != nil {
		t.Fatalf("LinkDAG: %v", err)
	}

	pg := NewPrimitiveGraph()
	pg.AttachStore(childTask.ID, ps)
	if err := pg.HydrateFromStore(ctx); err != nil {
		t.Fatalf("HydrateFromStore: %v", err)
	}

	srcID := fmt.Sprintf("prim_%d", srcRow.ID)
	childID := fmt.Sprintf("prim_%d", childRow.ID)
	gotSrc, ok := pg.Get(srcID)
	if !ok || !gotSrc.Inherited || gotSrc.PrincipalTier != "anon" {
		t.Fatalf("expected inherited source primitive with tier=anon, got %+v ok=%v", gotSrc, ok)
	}
	gotChild, ok := pg.Get(childID)
	if !ok || gotChild.Inherited || gotChild.PrincipalTier != "admin" {
		t.Fatalf("expected local child primitive with tier=admin, got %+v ok=%v", gotChild, ok)
	}
	if edges := pg.PersistedEdges(); len(edges) != 1 || edges[0].SourceID != srcID || edges[0].TargetID != childID {
		t.Fatalf("expected hydrated persisted edge %s->%s, got %+v", srcID, childID, edges)
	}

	// Kill-chain reasoning uses inherited primitive
	chains := pg.FindChains(ClassCodeExecution)
	if len(chains) != 1 || chains[0].TotalSteps != 2 || chains[0].Steps[0].ID != srcID {
		t.Fatalf("expected 2-step chain using inherited primitive, got %+v", chains)
	}

	// Mutating inherited primitive state on child must NOT overwrite source task DB state
	if !pg.UpdateState(srcID, "consumed") {
		t.Fatal("UpdateState on inherited prim failed")
	}
	srcDBAfter, err := ps.GetByID(ctx, srcRow.ID)
	if err != nil || srcDBAfter == nil || srcDBAfter.State != "active" {
		t.Fatalf("source task DB row must remain active, got %+v (err=%v)", srcDBAfter, err)
	}

	// TaskBlackboard persistence & hydration roundtrip
	tb := GetTaskBlackboard(childTask.ID)
	tb.RecordRound(2, 0)
	tb.RecordRound(2, 0)
	tb.MarkChainSettled(childID)
	tb.RecordInnerExhaustion("api.example.com", "waf_block")
	tb.SetCodeOrBinarySurface(true)
	tb.RecordClosedLoopProgress("intent:1", "sigA", false) // initializes sigA (streak=0)
	tb.RecordClosedLoopProgress("intent:1", "sigA", false) // streak=1
	tb.RecordClosedLoopProgress("intent:1", "sigA", false) // streak=2
	if err := tb.FlushState(ctx); err != nil {
		t.Fatalf("FlushState: %v", err)
	}

	freshTB := NewTaskBlackboard(childTask.ID)
	freshTB.AttachPrimitiveStore(ps)
	if err := freshTB.HydrateState(ctx); err != nil {
		t.Fatalf("HydrateState: %v", err)
	}
	if !freshTB.IsChainSettled(childID) || !freshTB.IsInnerWaveExhausted("api.example.com", "waf_block") {
		t.Fatalf("expected settled chain & exhausted axis hydrated")
	}
	if freshTB.StagnationInfo().ConsecutiveStagnantRounds != 1 {
		t.Fatalf("expected stagnant rounds=1, got %d", freshTB.StagnationInfo().ConsecutiveStagnantRounds)
	}
	if freshTB.ClosedLoopZeroNovelStreak() != 2 {
		t.Fatalf("expected ClosedLoopZeroNovelStreak=2, got %d", freshTB.ClosedLoopZeroNovelStreak())
	}
	freshTB.mu.RLock()
	hasCode := freshTB.hasCodeOrBinarySurface
	freshTB.mu.RUnlock()
	if !hasCode {
		t.Fatal("expected hasCodeOrBinarySurface=true after HydrateState")
	}
}

type CapabilityItemAlias = db.CapabilityItem
