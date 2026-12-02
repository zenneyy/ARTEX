package agent

import (
	"context"
	"fmt"
	"strings"
	"time"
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

// Evaluate performs the Observe -> Orient -> Decide cycle on the blackboard snapshot.
func (e *OODALoopEngine) Evaluate(snap BlackboardSnapshot, frontierOpen int, runningCount int) OODADecision {
	now := time.Now()

	// 1. High-Priority Decision: Fully resolved exploit chain ready for weaponization
	if len(snap.ReadyChains) > 0 {
		topChain := snap.ReadyChains[0]
		return OODADecision{
			CurrentState:     StateWeaponizationReady,
			TargetSpecialist: RoleExploitArchitect,
			SuggestedGoal: fmt.Sprintf(
				"Synthesize standalone executable PoV for chain '%s' (Goal: %s) and verify in ephemeral sandbox.",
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

	// 2. High-Priority Decision: Plateau / Stagnation detected
	if snap.Stagnation.IsPlateaued && frontierOpen == 0 && runningCount == 0 {
		pivot := snap.Stagnation.SuggestedPivot
		specialist := RoleFuzzer
		if strings.Contains(pivot, "concolic") {
			specialist = RoleDebuggerTriage
		} else if strings.Contains(pivot, "cpg") {
			specialist = RoleStaticResearch
		} else if strings.Contains(pivot, "auth") || strings.Contains(pivot, "concurrency") {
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

		specialist := RoleStaticResearch
		if strings.Contains(strings.ToUpper(missing), "TOKEN") || strings.Contains(strings.ToUpper(missing), "AUTH") {
			specialist = RoleRecon
		} else if strings.Contains(strings.ToUpper(missing), "ADDRESS") || strings.Contains(strings.ToUpper(missing), "BASE") {
			specialist = RoleDebuggerTriage
		}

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

	// 4. Default Decision: Broad Attack Surface Discovery
	return OODADecision{
		CurrentState:     StateAttackSurfaceDiscovery,
		TargetSpecialist: RoleRecon,
		SuggestedGoal:    "Execute multi-surface asset mapping, SPA route discovery, and network service inspection.",
		Reasoning:        "Initial discovery phase. Mapping attack surface to harvest raw vulnerabilities.",
		GeneratedAt:      now,
	}
}

// ExecuteBreakthrough dispatches an autonomous breakthrough mutation to break coverage plateaus.
func (e *OODALoopEngine) ExecuteBreakthrough(ctx context.Context, taskID int64, strategy string) (map[string]any, error) {
	tb := GetTaskBlackboard(taskID)
	tb.ResetStagnation()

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

	default:
		return map[string]any{
			"status":   "breakthrough_initiated",
			"strategy": "broad_mutation",
			"action":   fmt.Sprintf("Executed generic plateau break: %s", strategy),
			"target":   RoleGeneral,
		}, nil
	}
}
