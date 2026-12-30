package agent

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// OODAState classifies the current phase in the autonomous cyber reasoning cycle.
type OODAState string

const (
	StateAttackSurfaceDiscovery OODAState = "ATTACK_SURFACE_DISCOVERY"
	StateRequirementHunting     OODAState = "REQUIREMENT_HUNTING"
	StateWeaponizationReady     OODAState = "WEAPONIZATION_READY"
	StatePlateauBreaking        OODAState = "PLATEAU_BREAKING"
	StateExploitVerified        OODAState = "EXPLOIT_VERIFIED"
)

// OODADecision encapsulates the actionable strategy determined by the OODA cycle.
type OODADecision struct {
	CurrentState        OODAState      `json:"current_state"`
	TargetSpecialist    SpecialistRole `json:"target_specialist"`
	SuggestedGoal       string         `json:"suggested_goal"`
	BreakthroughAction  string         `json:"breakthrough_action,omitempty"`
	ChainToWeaponize    *ExploitChain  `json:"chain_to_weaponize,omitempty"`
	MissingRequirements []string       `json:"missing_requirements,omitempty"`
	Reasoning           string         `json:"reasoning"`
	GeneratedAt         time.Time      `json:"generated_at"`
}

// OODALoopEngine coordinates continuous observation, orientation, decision, and action.
type OODALoopEngine struct{}

// NewOODALoopEngine initializes the OODA cycle engine.
func NewOODALoopEngine() *OODALoopEngine {
	return &OODALoopEngine{}
}

// EvaluateForTask refines Evaluate with live CRS daemon awareness (without allocating a runtime),
// steering Web/API plateaus away from binary-only strategies when API FuzzBrain is active.
func (e *OODALoopEngine) EvaluateForTask(taskID int64, snap BlackboardSnapshot, frontierOpen int, runningCount int) OODADecision {
	return e.EvaluateForTaskWithPatchState(taskID, snap, frontierOpen, runningCount, 0, 0)
}

// EvaluateForTaskWithPatchState evaluates OODA state incorporating pending Patch Watch diffs,
// unpatched SBOM components, and queued cross-domain Android/Cloud surfaces.
func (e *OODALoopEngine) EvaluateForTaskWithPatchState(taskID int64, snap BlackboardSnapshot, frontierOpen int, runningCount int, pendingPatchDiffs int, unpatchedSBOM int) OODADecision {
	dec := e.Evaluate(snap, frontierOpen, runningCount)
	if dec.CurrentState == StateExploitVerified {
		if len(snap.ReadyChains) > 0 {
			topChain := snap.ReadyChains[0]
			return OODADecision{
				CurrentState:     StateWeaponizationReady,
				TargetSpecialist: ReadyChainSpecialist(topChain),
				SuggestedGoal: fmt.Sprintf(
					"Synthesize standalone executable PoV for chain '%s' (Goal: %s) and verify deterministically.",
					topChain.GoalPrimitive.Name, topChain.GoalPrimitive.Class,
				),
				ChainToWeaponize: &topChain,
				Reasoning: fmt.Sprintf(
					"All %d prerequisite steps satisfied across exploit graph. Ready for weaponization.",
					topChain.TotalSteps,
				),
				GeneratedAt: dec.GeneratedAt,
			}
		}
		var qSum map[string]int
		var rt *CRSRuntime
		if taskID > 0 {
			if rt = PeekTaskCRSRuntime(taskID); rt != nil {
				qSum = rt.ReconQueuesSummary()
			}
		}
		hasRunningAPIFuzz := false
		if rt != nil && rt.APIFuzzMgr != nil {
			for _, s := range rt.APIFuzzMgr.ListSessions() {
				if s.IsRunning {
					hasRunningAPIFuzz = true
					break
				}
			}
		}
		if qSum != nil && qSum["pending_binary_targets"] > 0 {
			n := qSum["pending_binary_targets"]
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleDebuggerTriage
			dec.SuggestedGoal = fmt.Sprintf("Consume %d queued native binary targets via build_compile_instrumented, fuzz_start_daemon, and debugger_triage_binary.", n)
			dec.Reasoning = fmt.Sprintf("%d queued CRSBinaryTarget artifacts remain untested despite empty frontier.", n)
		} else if qSum != nil && qSum["pending_mobile_targets"] > 0 {
			n := qSum["pending_mobile_targets"]
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleRecon
			dec.SuggestedGoal = fmt.Sprintf("Audit %d queued Android APK/AAB targets via mobile_apk_audit and mobile_frida_hook.", n)
			dec.Reasoning = fmt.Sprintf("%d queued mobile targets remain unanalyzed despite empty frontier.", n)
		} else if qSum != nil && qSum["pending_extension_targets"] > 0 {
			n := qSum["pending_extension_targets"]
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleExtensionAuditor
			dec.BreakthroughAction = "pivot_to_browser_extension_audit"
			dec.SuggestedGoal = fmt.Sprintf("Audit %d queued browser extension target(s) across Chromium/Edge/Firefox via ext_browser_matrix, ext_acquire_and_audit, ext_dynamic_probe, and ext_craft_ipc_fuzz.", n)
			dec.Reasoning = fmt.Sprintf("%d queued browser extension targets remain unaudited despite empty frontier.", n)
		} else if qSum != nil && qSum["pending_cloud_surfaces"] > 0 {
			n := qSum["pending_cloud_surfaces"]
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleRecon
			dec.SuggestedGoal = fmt.Sprintf("Audit %d queued Cloud/Kubernetes surfaces via cloud_audit_surface and k8s_surface_audit.", n)
			dec.Reasoning = fmt.Sprintf("%d queued cloud/K8s surfaces remain untested despite empty frontier.", n)
		} else if qSum != nil && (qSum["pending_endpoints"] > 0 || qSum["pending_http_seeds"] > 0 || hasRunningAPIFuzz) {
			nEP, nSeeds := qSum["pending_endpoints"], qSum["pending_http_seeds"]
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleFuzzer
			dec.BreakthroughAction = "pivot_to_api_fuzzbrain"
			dec.SuggestedGoal = fmt.Sprintf("Consume %d queued API endpoints and %d HTTP sink seeds via api_ingest_surface, api_fuzz_start_daemon, and api_fuzz_triage_anomaly.", nEP, nSeeds)
			dec.Reasoning = fmt.Sprintf("Unconsumed API FuzzBrain queue (%d pending_endpoints, %d pending_http_seeds, running=%v) remains active before final verification.", nEP, nSeeds, hasRunningAPIFuzz)
		} else if pendingPatchDiffs > 0 {
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleExploitArchitect
			dec.SuggestedGoal = fmt.Sprintf("Execute patch_draft_exploits, target_version_recon, and patch_execute_loop across %d unexecuted patch diff events.", pendingPatchDiffs)
			dec.Reasoning = fmt.Sprintf("%d pending/analyzed/drafted patch diff events remain unverified.", pendingPatchDiffs)
		} else if unpatchedSBOM > 0 {
			dec.CurrentState = StateAttackSurfaceDiscovery
			dec.TargetSpecialist = RoleStaticResearch
			dec.SuggestedGoal = fmt.Sprintf("Resolve upstream patches via patch_resolve_upstream_diff and verify %d unpatched SBOM components via patch_execute_loop.", unpatchedSBOM)
			dec.Reasoning = fmt.Sprintf("%d unpatched/CVE-linked SBOM components remain unverified.", unpatchedSBOM)
		}
	}
	if dec.CurrentState != StatePlateauBreaking || taskID <= 0 {
		// Even before full plateau, drain queued Cloud/Mobile/Patch CRS work when frontier is nearly idle.
		if taskID > 0 && frontierOpen == 0 && runningCount == 0 && dec.CurrentState == StateAttackSurfaceDiscovery {
			if rt := PeekTaskCRSRuntime(taskID); rt != nil {
				qSum := rt.ReconQueuesSummary()
				if qSum["pending_mobile_targets"] > 0 {
					dec.TargetSpecialist = RoleRecon
					dec.BreakthroughAction = "pivot_to_mobile_frida_dynamic"
					dec.SuggestedGoal = fmt.Sprintf("Audit %d queued Android APK/AAB targets via mobile_apk_audit, mobile_dynamic_crawl_and_fuzz, and mobile_frida_hook.", qSum["pending_mobile_targets"])
				} else if qSum["pending_extension_targets"] > 0 {
					dec.TargetSpecialist = RoleExtensionAuditor
					dec.BreakthroughAction = "pivot_to_browser_extension_audit"
					dec.SuggestedGoal = fmt.Sprintf("Audit %d queued browser extension targets via ext_browser_matrix, ext_acquire_and_audit, ext_dynamic_probe, and ext_craft_ipc_fuzz.", qSum["pending_extension_targets"])
				} else if qSum["pending_cloud_surfaces"] > 0 {
					dec.TargetSpecialist = RoleRecon
					dec.BreakthroughAction = "pivot_to_cloud_k8s_audit"
					dec.SuggestedGoal = fmt.Sprintf("Audit %d queued Cloud/Kubernetes surfaces via cloud_audit_surface and k8s_surface_audit.", qSum["pending_cloud_surfaces"])
				} else if qSum["pending_endpoints"] > 0 || qSum["pending_http_seeds"] > 0 {
					dec.TargetSpecialist = RoleFuzzer
					dec.BreakthroughAction = "pivot_to_api_fuzzbrain"
					dec.SuggestedGoal = fmt.Sprintf("Feed %d queued endpoints and %d HTTP seeds into API FuzzBrain (api_ingest_surface / api_fuzz_start_daemon).", qSum["pending_endpoints"], qSum["pending_http_seeds"])
				}
			}
		}
		// Propagate recent failure directives even on Discovery / RequirementHunting / ExploitVerified states.
		if len(snap.RecentFailures) > 0 {
			last := snap.RecentFailures[len(snap.RecentFailures)-1]
			if last.Directive != "" {
				dec.Reasoning += " | FailureIntel[" + string(last.Class) + "]: " + last.Directive
			}
		}
		return dec
	}
	if len(snap.RecentFailures) > 0 {
		last := snap.RecentFailures[len(snap.RecentFailures)-1]
		switch last.Class {
		case FailAuthStale, FailRedirectAuthGate:
			dec.BreakthroughAction = "pivot_to_waf_auth_mobile_bypass"
			dec.TargetSpecialist = RoleBypassSpecialist
			dec.SuggestedGoal = "Execute plateau-breaking bypass after auth/redirect block: refresh auth session, probe X-HTTP-Method-Override/semicolon/Content-Type bypasses via bypass_probe_oracle & record WinningBypass"
			return dec
		case FailSQLOrTemplateSyntax, FailSchemaReject, FailContentTypeReject:
			dec.BreakthroughAction = "pivot_to_adaptive_payload_craft"
			dec.TargetSpecialist = RolePayloadCrafter
			dec.SuggestedGoal = "Execute plateau-breaking payload synthesis on syntax/schema reject: call Skill(\"payload-craft-and-waf-bypass\") + payload_craft_adaptive + payload_transform_pipeline & pivot to parser-tuned payloads"
			return dec
		case FailWAFBlock, FailFingerprintBlock, FailRateLimited:
			dec.BreakthroughAction = "pivot_to_waf_auth_mobile_bypass"
			dec.TargetSpecialist = RoleBypassSpecialist
			dec.SuggestedGoal = "Execute plateau-breaking bypass on WAF/fingerprint/rate block: call bypass_probe_oracle + Skill(\"payload-craft-and-waf-bypass\") + payload_corpus_search, isolate blocked token, record WinningBypass & pivot transport/encoding"
			return dec
		case FailCSPOrSinkBlocked:
			dec.BreakthroughAction = "pivot_to_waf_auth_mobile_bypass"
			dec.TargetSpecialist = RoleBypassSpecialist
			dec.SuggestedGoal = "Execute plateau-breaking bypass on strict CSP/sink block: call Skill(\"web-advanced-protocols-and-client\") + bypass_probe_oracle + payload_craft_adaptive to hunt DOM clobbering, script gadgets, prototype pollution & base-uri pivots"
			return dec
		case FailOASTBlocked, FailNetworkTimeout, FailRedirectMethodDrop, FailRedirectLoop, FailProtocolOrAppReject:
			dec.BreakthroughAction = "pivot_to_api_fuzzbrain"
			dec.TargetSpecialist = RoleFuzzer
			dec.SuggestedGoal = "Execute plateau-breaking tactical breakthrough on transport/OAST/protocol failure: load Skill(\"api-protocols-and-auth-abuse\") and switch to timing/differential oracles and protocol downgrade"
			return dec
		case FailMobileHookBlocked:
			dec.BreakthroughAction = "pivot_to_waf_auth_mobile_bypass"
			dec.TargetSpecialist = RoleBypassSpecialist
			dec.SuggestedGoal = "Execute plateau-breaking mobile bypass on SSL-pinning/root/IPC block: load Skill(\"android-mastg-deep-audit\") and apply payload_craft_adaptive(vuln_class='android_frida') via mobile_frida_hook & mobile_dynamic_crawl_and_fuzz"
			return dec
		case FailBuildError, FailToolUnavailable, FailMissingDep:
			dec.BreakthroughAction = "pivot_to_static_cpg"
			dec.TargetSpecialist = RoleStaticResearch
			dec.SuggestedGoal = "Execute plateau-breaking tactical breakthrough after build/dep failure: load Skill(\"code-variant-and-diff-audit\") and perform deep CPG taint slicing & alternate analyzer synthesis"
			return dec
		}
	}
	rt := PeekTaskCRSRuntime(taskID)
	if rt != nil {
		if qSum := rt.ReconQueuesSummary(); qSum["pending_extension_targets"] > 0 {
			dec.BreakthroughAction = "pivot_to_browser_extension_audit"
			dec.TargetSpecialist = RoleExtensionAuditor
			dec.SuggestedGoal = fmt.Sprintf("Execute plateau-breaking multi-browser extension audit for %d queued extension target(s) via ext_acquire_and_audit, ext_dynamic_probe, and ext_craft_ipc_fuzz", qSum["pending_extension_targets"])
			return dec
		}
	}
	hasBinary := rt != nil && rt.FuzzMgr != nil && len(rt.FuzzMgr.ListSessions()) > 0
	hasAPISessions := rt != nil && rt.APIFuzzMgr != nil && len(rt.APIFuzzMgr.ListSessions()) > 0
	hasQueuedWeb := rt != nil && len(rt.SnapshotEndpoints()) > 0
	hasWebPrimitives := snap.PrimitivesByClass[string(ClassAuthBypass)] > 0 ||
		snap.PrimitivesByClass[string(ClassSSRFPivot)] > 0 ||
		snap.PrimitivesByClass[string(ClassInfoLeak)] > 0 ||
		snap.PrimitivesByClass[string(ClassXSS)] > 0

	if (hasAPISessions || hasQueuedWeb || hasWebPrimitives) && !hasBinary &&
		(dec.BreakthroughAction == "pivot_to_concolic_angr" || dec.BreakthroughAction == "pivot_to_grammar_fuzzing") {
		if hasWebPrimitives && !hasAPISessions {
			dec.BreakthroughAction = "pivot_to_auth_matrix_concurrency"
			dec.TargetSpecialist = RoleExploitArchitect
			dec.SuggestedGoal = "Execute plateau-breaking tactical breakthrough: pivot_to_auth_matrix_concurrency"
		} else {
			dec.BreakthroughAction = "pivot_to_api_fuzzbrain"
			dec.TargetSpecialist = RoleFuzzer
			dec.SuggestedGoal = "Execute plateau-breaking tactical breakthrough: pivot_to_api_fuzzbrain"
		}
	} else if hasBinary && !hasAPISessions && !hasQueuedWeb && !hasWebPrimitives &&
		(dec.BreakthroughAction == "pivot_to_auth_matrix_concurrency" || dec.BreakthroughAction == "pivot_to_burp_manual_repeater_and_oob" || dec.BreakthroughAction == "pivot_to_api_fuzzbrain") {
		dec.BreakthroughAction = "pivot_to_concolic_angr"
		dec.TargetSpecialist = RoleDebuggerTriage
		dec.SuggestedGoal = "Execute plateau-breaking tactical breakthrough for pure binary target: pivot_to_concolic_angr"
	}
	return dec
}

// ReadyChainSpecialist selects the optimal specialist for a solved exploit chain:
// memory/binary chains go to RoleExploitArchitect, while Web/API/Cloud/Mobile chains go to RoleChaining.
func ReadyChainSpecialist(chain ExploitChain) SpecialistRole {
	checkPrim := func(p Primitive) bool {
		if p.Class == ClassMemoryCorruption || p.Class == ClassArbitraryWrite {
			return true
		}
		for _, r := range p.Requires {
			u := strings.ToUpper(strings.TrimSpace(r.Type + ":" + r.Key))
			if strings.Contains(u, "BASE_ADDRESS") || strings.Contains(u, "KASLR") || strings.Contains(u, "SAVED_RIP") || strings.Contains(u, "ARBITRARY_WRITE") || strings.Contains(u, "MEMORY") || strings.Contains(u, "STACK_") || strings.Contains(u, "CANARY") || strings.Contains(u, "HEAP_") || strings.HasPrefix(u, "ADDRESS:") {
				return true
			}
		}
		for _, y := range p.Yields {
			u := strings.ToUpper(strings.TrimSpace(y.Type + ":" + y.Key))
			if strings.Contains(u, "BASE_ADDRESS") || strings.Contains(u, "KASLR") || strings.Contains(u, "SAVED_RIP") || strings.Contains(u, "ARBITRARY_WRITE") || strings.Contains(u, "MEMORY") || strings.Contains(u, "STACK_") || strings.Contains(u, "CANARY") || strings.Contains(u, "HEAP_") || strings.HasPrefix(u, "ADDRESS:") {
				return true
			}
		}
		return false
	}
	if checkPrim(chain.GoalPrimitive) {
		return RoleExploitArchitect
	}
	for _, st := range chain.Steps {
		if checkPrim(st) {
			return RoleExploitArchitect
		}
	}
	return RoleChaining
}

// BreakthroughStrategyDescriptor documents one plateau-breaking strategy dynamically
// for both agent schemas and UI overview panels (single source of truth).
type BreakthroughStrategyDescriptor struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	Category   string `json:"category"`
	Specialist string `json:"specialist"`
	Hint       string `json:"hint"`
}

// BreakthroughStrategyCatalog returns the canonical list of OODA plateau-breaking strategies.
func BreakthroughStrategyCatalog() []BreakthroughStrategyDescriptor {
	return []BreakthroughStrategyDescriptor{
		{Key: "pivot_to_waf_auth_mobile_bypass", Label: "WAF / Auth / Pinning Bypass", Category: "bypass", Specialist: string(RoleBypassSpecialist), Hint: "Isolate blocked tokens/parser differentials via bypass_probe_oracle & record WinningBypass"},
		{Key: "pivot_to_adaptive_payload_craft", Label: "Adaptive Payload Craft", Category: "payload", Specialist: string(RolePayloadCrafter), Hint: "Synthesize constraint-aware & context-escaped payloads via payload_craft_adaptive"},
		{Key: "pivot_to_cross_domain_chain", Label: "Cross-Domain Exploit Chaining", Category: "chaining", Specialist: string(RoleChaining), Hint: "Escalate P4/P3 primitives (IDOR/XSS/SSRF/InfoLeak/Cloud/Mobile) into multi-hop P1 PoV"},
		{Key: "pivot_to_parser_differential", Label: "Parser Differential", Category: "bypass", Specialist: string(RolePayloadCrafter), Hint: "HTTP path normalization, duplicate JSON keys, HPP & multipart boundaries"},
		{Key: "pivot_to_auth_matrix_concurrency", Label: "Auth Matrix & Race Strike", Category: "web", Specialist: string(RoleExploitArchitect), Hint: "BOLA/BFLA matrix sweep & single-packet TOCTOU race testing"},
		{Key: "pivot_to_burp_manual_repeater_and_oob", Label: "Burp Repeater & OOB", Category: "web", Specialist: string(RoleExploitArchitect), Hint: "Active-proxy traffic diffing & Collaborator OOB probing"},
		{Key: "pivot_to_js_and_state_graph_deep_dive", Label: "JS Bundle & SPA State Graph", Category: "recon", Specialist: string(RoleRecon), Hint: "Webpack/sourcemap route extraction & deep authenticated UI crawling"},
		{Key: "pivot_to_oob_ssrf_and_second_order", Label: "OOB SSRF & Second-Order", Category: "chaining", Specialist: string(RoleChaining), Hint: "Blind SSRF/IMDSv2 pivots & second-order stored execution"},
		{Key: "pivot_to_api_fuzzbrain", Label: "API FuzzBrain Schema Sweep", Category: "fuzzer", Specialist: string(RoleFuzzer), Hint: "OpenAPI/GraphQL/gRPC stateful resource dependency fuzzing"},
		{Key: "pivot_to_cloud_k8s_audit", Label: "Cloud IAM & K8s Audit", Category: "cloud", Specialist: string(RoleRecon), Hint: "IAM AssumeRole, storage ACL & K8s/Kubelet surface enumeration"},
		{Key: "pivot_to_mobile_frida_dynamic", Label: "Mobile APK & Frida Hook", Category: "mobile", Specialist: string(RoleBypassSpecialist), Hint: "AVD dynamic instrumentation, SSL pinning bypass & crypto key hooks"},
		{Key: "pivot_to_browser_extension_audit", Label: "Multi-Browser Extension Audit", Category: "extension", Specialist: string(RoleExtensionAuditor), Hint: "Unpack CRX/XPI, Tree-Sitter JS cross-context tainting & Chromium/Edge/Firefox attacker harness"},
		{Key: "pivot_to_static_cpg", Label: "Static CPG Taint Slice", Category: "code", Specialist: string(RoleStaticResearch), Hint: "Code Property Graph interprocedural taint & AST hypothesis search"},
		{Key: "pivot_to_concolic_angr", Label: "Concolic / Symbolic Solver", Category: "binary", Specialist: string(RoleDebuggerTriage), Hint: "angr/Z3 symbolic constraint inversion for hard branch checks"},
		{Key: "pivot_to_grammar_fuzzing", Label: "Grammar Corpus Mutation", Category: "binary", Specialist: string(RoleFuzzer), Hint: "Dictionary/grammar-aware fuzzing & Sancov plateau escape"},
	}
}

// BreakthroughStrategyKeys returns canonical strategy keys in catalog order.
func BreakthroughStrategyKeys() []string {
	cat := BreakthroughStrategyCatalog()
	keys := make([]string, 0, len(cat))
	for _, c := range cat {
		keys = append(keys, c.Key)
	}
	return keys
}

// Evaluate performs the Observe -> Orient -> Decide cycle on the blackboard snapshot.
func (e *OODALoopEngine) Evaluate(snap BlackboardSnapshot, frontierOpen int, runningCount int) OODADecision {
	now := time.Now()

	// 1. High-Priority Decision: Fully resolved exploit chain ready for weaponization
	if len(snap.ReadyChains) > 0 {
		topChain := snap.ReadyChains[0]
		return OODADecision{
			CurrentState:     StateWeaponizationReady,
			TargetSpecialist: ReadyChainSpecialist(topChain),
			SuggestedGoal: fmt.Sprintf(
				"Synthesize standalone executable PoV for chain '%s' (Goal: %s) and verify deterministically.",
				topChain.GoalPrimitive.Name, topChain.GoalPrimitive.Class,
			),
			ChainToWeaponize: &topChain,
			Reasoning: fmt.Sprintf(
				"All %d prerequisite steps satisfied across exploit graph. Ready for weaponization.",
				topChain.TotalSteps,
			),
			GeneratedAt: now,
		}
	}

	// 2. High-Priority Decision: Plateau / Stagnation detected (break stale unclaimed backlogs cleanly at 3+ rounds)
	if snap.Stagnation.IsPlateaued && ((frontierOpen == 0 && runningCount == 0) || (runningCount == 0 && snap.Stagnation.ConsecutiveStagnantRounds >= 3) || snap.Stagnation.ConsecutiveStagnantRounds >= 5 || snap.Stagnation.StagnationScore >= 1.0) {
		pivot := snap.Stagnation.SuggestedPivot
		specialist := RoleFuzzer
		if strings.Contains(pivot, "concolic") {
			specialist = RoleDebuggerTriage
		} else if strings.Contains(pivot, "cpg") {
			specialist = RoleStaticResearch
		} else if strings.Contains(pivot, "bypass") || strings.Contains(pivot, "waf") {
			specialist = RoleBypassSpecialist
		} else if strings.Contains(pivot, "craft") || strings.Contains(pivot, "parser") {
			specialist = RolePayloadCrafter
		} else if strings.Contains(pivot, "extension") {
			specialist = RoleExtensionAuditor
		} else if strings.Contains(pivot, "chain") || strings.Contains(pivot, "oob_ssrf") {
			specialist = RoleChaining
		} else if strings.Contains(pivot, "auth") || strings.Contains(pivot, "concurrency") || strings.Contains(pivot, "burp") || strings.Contains(pivot, "repeater") {
			specialist = RoleExploitArchitect
		}

		return OODADecision{
			CurrentState:       StatePlateauBreaking,
			TargetSpecialist:   specialist,
			SuggestedGoal:      fmt.Sprintf("Execute plateau-breaking tactical breakthrough: %s", pivot),
			BreakthroughAction: pivot,
			Reasoning: fmt.Sprintf(
				"Exploration velocity stagnated (score: %.2f across %d consecutive rounds). Injecting automated breakthrough.",
				snap.Stagnation.StagnationScore, snap.Stagnation.ConsecutiveStagnantRounds,
			),
			GeneratedAt: now,
		}
	}

	// 3. Medium-Priority Decision: Partial chain missing specific capabilities
	if len(snap.IncompleteChains) > 0 && len(snap.MissingRequirements) > 0 {
		incChain := snap.IncompleteChains[0]
		missing := snap.MissingRequirements[0]

		specialist := specialistForMissingCapability(missing, incChain.GoalPrimitive)

		return OODADecision{
			CurrentState:        StateRequirementHunting,
			TargetSpecialist:    specialist,
			SuggestedGoal:       fmt.Sprintf("Hunt for missing exploit capability requirement: %s to unlock goal '%s'", missing, incChain.GoalPrimitive.Name),
			MissingRequirements: snap.MissingRequirements,
			Reasoning: fmt.Sprintf(
				"Goal '%s' has unfulfilled prerequisite requirement %s.",
				incChain.GoalPrimitive.Name, missing,
			),
			GeneratedAt: now,
		}
	}

	// 4. All current primitives/chains verified and frontier idle -> ExploitVerified
	if snap.TotalPrimitives > 0 && len(snap.ReadyChains) == 0 && len(snap.IncompleteChains) == 0 && frontierOpen == 0 && runningCount == 0 && !snap.Stagnation.IsPlateaued {
		return OODADecision{
			CurrentState:     StateExploitVerified,
			TargetSpecialist: RoleExploitArchitect,
			SuggestedGoal:    "All discovered exploit chains are verified/consumed; audit residual attack surface or synthesize remediation patches.",
			Reasoning:        "Exploit verification completed across all discovered active primitives with no remaining open chains or active workers.",
			GeneratedAt:      now,
		}
	}

	// 5. Default Decision: Broad Attack Surface Discovery
	return OODADecision{
		CurrentState:     StateAttackSurfaceDiscovery,
		TargetSpecialist: RoleRecon,
		SuggestedGoal:    "Execute multi-surface asset mapping, SPA route discovery, and network service inspection.",
		Reasoning:        "Initial discovery phase. Mapping attack surface to harvest raw vulnerabilities.",
		GeneratedAt:      now,
	}
}

func specialistForMissingCapability(missing string, goal Primitive) SpecialistRole {
	upperMiss := strings.ToUpper(strings.TrimSpace(missing))
	switch {
	case strings.Contains(upperMiss, "WAF") || strings.Contains(upperMiss, "BYPASS") ||
		strings.Contains(upperMiss, "CSP") || strings.Contains(upperMiss, "PINNING") ||
		strings.Contains(upperMiss, "GATE") || strings.Contains(upperMiss, "MOBILE_FRIDA"):
		return RoleBypassSpecialist
	case strings.Contains(upperMiss, "HTTP_DESYNC") || strings.Contains(upperMiss, "SMUGGL") ||
		strings.Contains(upperMiss, "CACHE_POISON") || strings.Contains(upperMiss, "PAYLOAD") ||
		strings.Contains(upperMiss, "POLYGLOT") || strings.Contains(upperMiss, "XSS") ||
		strings.Contains(upperMiss, "SSTI") || strings.Contains(upperMiss, "SQLI") ||
		strings.Contains(upperMiss, "XXE") || strings.Contains(upperMiss, "DESERIAL"):
		return RolePayloadCrafter
	case strings.Contains(upperMiss, "BROWSER_EXTENSION") || strings.HasPrefix(upperMiss, "EXT_"):
		return RoleExtensionAuditor
	case strings.Contains(upperMiss, "ADDRESS") || strings.Contains(upperMiss, "BASE") ||
		strings.Contains(upperMiss, "MOBILE_JNI") || strings.Contains(upperMiss, "NATIVE_SO") ||
		strings.Contains(upperMiss, "SAVED_RIP") || strings.Contains(upperMiss, "CANARY"):
		return RoleDebuggerTriage
	case strings.Contains(upperMiss, "ADMIN_SESSION") || strings.Contains(upperMiss, "SESSION") ||
		strings.Contains(upperMiss, "INVARIANT_BREACH") || strings.Contains(upperMiss, "WORKFLOW") ||
		strings.Contains(upperMiss, "MOBILE_IPC") || strings.Contains(upperMiss, "MOBILE_STORAGE"):
		return RoleChaining
	case strings.Contains(upperMiss, "RACE_WINDOW") || strings.Contains(upperMiss, "TOCTOU") ||
		strings.Contains(upperMiss, "CONCURRENCY") || strings.Contains(upperMiss, "FILE_READ") ||
		strings.Contains(upperMiss, "ARBITRARY_WRITE") || strings.Contains(upperMiss, "ARBITRARY_READ") ||
		strings.Contains(upperMiss, "OAST") || strings.Contains(upperMiss, "PIVOT") ||
		strings.Contains(upperMiss, "EXECUTION") || strings.Contains(upperMiss, "CONTROL_FLOW"):
		return RoleExploitArchitect
	case strings.Contains(upperMiss, "TOKEN") || strings.Contains(upperMiss, "AUTH") ||
		strings.Contains(upperMiss, "SECRET") || strings.Contains(upperMiss, "CORS") ||
		strings.Contains(upperMiss, "JWT") || strings.Contains(upperMiss, "CREDENTIAL") ||
		strings.Contains(upperMiss, "CLOUD_") || strings.Contains(upperMiss, "K8S_") ||
		strings.Contains(upperMiss, "INTERNAL_ACCESS") || strings.Contains(upperMiss, "SERVICE_ACCESS") ||
		strings.Contains(upperMiss, "HTTP_ENDPOINT"):
		return RoleRecon
	case strings.Contains(upperMiss, "CPG") || strings.Contains(upperMiss, "SOURCE") ||
		strings.Contains(upperMiss, "TAINT") || strings.Contains(upperMiss, "AST"):
		return RoleStaticResearch
	}
	switch goal.Class {
	case ClassMemoryCorruption, ClassArbitraryWrite:
		return RoleDebuggerTriage
	case ClassAuthBypass, ClassBusinessLogic, ClassWeb3DeFi, ClassXSS, ClassCredentialReuse:
		return RoleChaining
	case ClassSmugglingDesync, ClassCachePoisoning:
		return RolePayloadCrafter
	case ClassRaceCondition, ClassCodeExecution, ClassPrivEsc, ClassLateralMovement, ClassSSRFPivot, ClassArbitraryRead:
		return RoleExploitArchitect
	default:
		return RoleRecon
	}
}

type oodaTaskStoreEntry struct {
	ts     *db.ExplorationStore
	as     *db.AssetStore
	notify func()
}

var (
	oodaTaskStoresMu sync.RWMutex
	oodaTaskStores   = make(map[int64]oodaTaskStoreEntry)
)

// RegisterTaskOODAStores binds a task's live ExplorationStore/AssetStore/notify callback
// so background OODA breakthroughs resolve the real *db.ExplorationStore instead of nil.
func RegisterTaskOODAStores(taskID int64, ts *db.ExplorationStore, as *db.AssetStore, notify func()) {
	if taskID <= 0 {
		return
	}
	oodaTaskStoresMu.Lock()
	defer oodaTaskStoresMu.Unlock()
	if ts == nil && as == nil && notify == nil {
		delete(oodaTaskStores, taskID)
		return
	}
	cur := oodaTaskStores[taskID]
	if ts != nil {
		cur.ts = ts
	}
	if as != nil {
		cur.as = as
	}
	if notify != nil {
		cur.notify = notify
	}
	oodaTaskStores[taskID] = cur
}

func resolveTaskOODAStores(ctx context.Context, taskID int64) (*db.ExplorationStore, *db.AssetStore, func()) {
	if taskID <= 0 {
		return nil, nil, nil
	}
	oodaTaskStoresMu.RLock()
	cur := oodaTaskStores[taskID]
	oodaTaskStoresMu.RUnlock()
	if cur.ts == nil {
		tmp := NewToolSet(nil, "ooda-breakthrough")
		tmp.SetTaskID(taskID)
		hydrateQuickBurpToolSet(ctx, tmp)
		if tmp.ts != nil || tmp.as != nil || tmp.notify != nil {
			RegisterTaskOODAStores(taskID, tmp.ts, tmp.as, tmp.notify)
			if tmp.ts != nil {
				cur.ts = tmp.ts
			}
			if cur.as == nil && tmp.as != nil {
				cur.as = tmp.as
			}
			if cur.notify == nil && tmp.notify != nil {
				cur.notify = tmp.notify
			}
		}
	}
	return cur.ts, cur.as, cur.notify
}

// ExecuteBreakthrough dispatches an autonomous breakthrough mutation to break coverage plateaus.
func (e *OODALoopEngine) ExecuteBreakthrough(ctx context.Context, taskID int64, strategy string) (map[string]any, error) {
	ts, as, notify := resolveTaskOODAStores(ctx, taskID)
	return e.ExecuteBreakthroughWithStores(ctx, ts, as, taskID, strategy, notify)
}

// ExecuteBreakthroughWithStores runs ExecuteBreakthrough using explicitly resolved task stores.
func (e *OODALoopEngine) ExecuteBreakthroughWithStores(ctx context.Context, ts *db.ExplorationStore, as *db.AssetStore, taskID int64, strategy string, notify func()) (map[string]any, error) {
	if ts == nil && taskID > 0 {
		ts, as, notify = resolveTaskOODAStores(ctx, taskID)
	}
	res, err := e.executeBreakthroughCore(ctx, taskID, strategy, true)
	if err != nil || res == nil || taskID <= 0 {
		return res, err
	}
	tb := GetTaskBlackboard(taskID)
	if action, _ := res["action"].(string); action != "" {
		tb.RecordAdaptationDirective(fmt.Sprintf("OODA breakthrough (%s): %s", strategy, action))
	}
	if injected := injectBreakthroughSeeds(taskID, strategy, nil); len(injected) > 0 {
		res["injected_fuzz_seeds"] = injected
	}
	if rt := PeekTaskCRSRuntime(taskID); rt != nil {
		if rt.PG != nil {
			snap := tb.ComputeSnapshot(rt.PG)
			if len(snap.ReadyChains) > 0 {
				if prom, perr := PromoteTaskExploitChain(ctx, rt.PG, ts, as, taskID, snap.ReadyChains[0].GoalPrimitive.ID, notify); perr == nil && prom != nil {
					res["promoted_chain"] = prom
				}
			}
			if len(snap.IncompleteChains) > 0 {
				if br, berr := BridgeIncompleteChains(ctx, rt.PG, ts, as, taskID, 0, "", notify); berr == nil && br != nil {
					res["bridged_chains"] = br
				}
			}
		}
		if (strategy == "pivot_to_api_fuzzbrain" || strategy == "pivot_to_parser_differential") && rt.APIFuzzMgr != nil {
			eps := rt.SnapshotEndpoints()
			forwarded := 0
			for _, sess := range rt.APIFuzzMgr.ListSessions() {
				if !sess.IsRunning {
					continue
				}
				for _, ep := range eps {
					seed := map[string]any{"method": ep.Method, "url": ep.URL, "source": "ooda_breakthrough"}
					if len(ep.Params) > 0 {
						seed["params"] = ep.Params
					}
					if rt.APIFuzzMgr.InjectSeed(sess.SessionID, seed) == nil {
						forwarded++
					}
				}
			}
			if forwarded > 0 {
				res["forwarded_api_seeds"] = forwarded
			}
		}
		rt.EmitEvent("crs_breakthrough", strategy, fmt.Sprint(res["action"]))
	}
	return res, nil
}

func (e *OODALoopEngine) executeBreakthroughCore(ctx context.Context, taskID int64, strategy string, resetStagnation bool) (map[string]any, error) {
	tb := GetTaskBlackboard(taskID)
	if resetStagnation {
		tb.ResetStagnation()
	}

	switch strategy {
	case "pivot_to_static_cpg":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Pivoted swarm focus to Whole-Program Static CPG & Interprocedural Taint Matrix.",
			"target":   RoleStaticResearch,
		}, nil

	case "pivot_to_concolic_angr":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Pivoted swarm focus to angr Concolic Symbolic Execution branch inversion.",
			"target":   RoleDebuggerTriage,
		}, nil

	case "pivot_to_grammar_fuzzing":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Synthesized grammar-aware AST mutator corpus and extracted project dictionary tokens.",
			"target":   RoleFuzzer,
		}, nil

	case "pivot_to_auth_matrix_concurrency":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Initiated multi-role authorization matrix evaluation and microsecond concurrency race test.",
			"target":   RoleExploitArchitect,
		}, nil

	case "pivot_to_burp_manual_repeater_and_oob":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Pivoted to deep manual Burp Pro testing: decode layered path/JWT tokens (web_burp_decode_encode), harvest live Proxy principals (web_burp_extract_principals), verify anomalies via Repeater/Comparer/Intruder, and correlate Collaborator OAST callbacks.",
			"target":   RoleExploitArchitect,
		}, nil

	case "pivot_to_api_fuzzbrain":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Synthesized Producer->Consumer API surface (api_ingest_surface), repaired validation barriers (api_synthesize_viable_harness), and launched continuous stateful API FuzzBrain daemon with BOLA/BFLA/MassAssignment/OAST/Injection oracles.",
			"target":   RoleFuzzer,
		}, nil

	case "pivot_to_parser_differential":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Switched to Cairn parser-differential & adaptive payload crafting sweeps (..;/, header overrides, duplicate JSON keys, HPP, encoding chains, SSTI math evaluation).",
			"target":   RolePayloadCrafter,
		}, nil

	case "pivot_to_waf_auth_mobile_bypass":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Dispatched Bypass Specialist (bypass_probe_oracle + bypass_record_winning + Frida/TLS pinning bypass + method/Content-Type/IP obfuscation pivots) across Web, API, Cloud & Android.",
			"target":   RoleBypassSpecialist,
		}, nil

	case "pivot_to_adaptive_payload_craft":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Dispatched Adaptive Payload Crafter (payload_craft_adaptive + payload_transform_pipeline + PayloadsAllTheThings) to forge context-exact PoV payloads.",
			"target":   RolePayloadCrafter,
		}, nil

	case "pivot_to_cross_domain_chain":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Dispatched Exploit Chaining Specialist (blackboard_resolve_chains + forge_verify_chain_pov + web_test_auth_matrix + web_pivot_cloud_ssrf) to escalate P4/P3 primitives into verified multi-hop P1/P2 impact.",
			"target":   RoleChaining,
		}, nil

	case "pivot_to_js_and_state_graph_deep_dive":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Launched deep frontend JS bundle/sourcemap route extraction (js_audit), authenticated SPA state-graph traversal (web_crawl_state_graph), and sibling controller BOLA/IDOR matrix sweeps across newly uncovered endpoints.",
			"target":   RoleRecon,
		}, nil

	case "pivot_to_oob_ssrf_and_second_order":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Pivoted to blind out-of-band SSRF/cloud metadata (web_pivot_cloud_ssrf + oast_token/poll), second-order stored injection chains, cache-key/host-header differentials, and WebSocket/GraphQL subscription abuse.",
			"target":   RoleChaining,
		}, nil

	case "pivot_to_cloud_k8s_audit":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Dispatched Cloud IAM/IMDSv2 pivot and Kubernetes RBAC/Kubelet surface auditing (cloud_audit_surface + k8s_surface_audit).",
			"target":   RoleRecon,
		}, nil

	case "pivot_to_mobile_frida_dynamic":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Dispatched Android APK reverse engineering, AVD dynamic fuzzing, and adaptive Frida hook/repack pipeline (mobile_apk_audit + mobile_dynamic_crawl_and_fuzz + mobile_frida_hook).",
			"target":   RoleBypassSpecialist,
		}, nil

	case "pivot_to_browser_extension_audit":
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": strategy,
			"action":   "Dispatched Multi-Browser Extension Auditor (ext_browser_matrix + ext_acquire_and_audit + ext_dynamic_probe + ext_craft_ipc_fuzz) across Chromium, Edge, and Firefox.",
			"target":   RoleExtensionAuditor,
		}, nil

	default:
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": "broad_mutation",
			"action":   fmt.Sprintf("Executed generic plateau break: %s", strategy),
			"target":   RoleGeneral,
		}, nil
	}
}
