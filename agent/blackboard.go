package agent

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// IncompleteExploitChain represents a partial chain that is blocked waiting for prerequisites.
type IncompleteExploitChain struct {
	GoalPrimitive           Primitive     `json:"goal_primitive"`
	SatisfiedSteps          []Primitive   `json:"satisfied_steps"`
	UnsatisfiedRequirements []Requirement `json:"unsatisfied_requirements"`
}

// StagnationTelemetry tracks exploration momentum and flags plateau events.
type StagnationTelemetry struct {
	ConsecutiveStagnantRounds int       `json:"consecutive_stagnant_rounds"`
	StagnationScore           float64   `json:"stagnation_score"` // 0.0 (active progress) to 1.0 (deadlocked)
	IsPlateaued               bool      `json:"is_plateaued"`
	LastProgressAt            time.Time `json:"last_progress_at"`
	SuggestedPivot            string    `json:"suggested_pivot"`
}

// SpecialistRecommendation suggests which specialist persona should be tasked next.
type SpecialistRecommendation struct {
	Role         SpecialistRole `json:"role"`
	Priority     int            `json:"priority"` // Higher is more urgent (1-10)
	TargetVector string         `json:"target_vector"`
	Reason       string         `json:"reason"`
}

// BlackboardSnapshot is the full situational intelligence block rendered for the planner.
type BlackboardSnapshot struct {
	TaskID                 int64                      `json:"task_id"`
	TotalPrimitives        int                        `json:"total_primitives"`
	PrimitivesByClass      map[string]int             `json:"primitives_by_class"`
	ReadyChains            []ExploitChain             `json:"ready_chains"`
	IncompleteChains       []IncompleteExploitChain   `json:"incomplete_chains"`
	MissingRequirements    []string                   `json:"missing_requirements"`
	Stagnation             StagnationTelemetry        `json:"stagnation"`
	RecommendedSpecialists []SpecialistRecommendation `json:"recommended_specialists"`
}

// TaskBlackboard manages real-time blackboard state for an individual active task.
type TaskBlackboard struct {
	mu                        sync.RWMutex
	taskID                    int64
	consecutiveStagnantRounds int
	lastProgressAt            time.Time
	lastPrimitiveCount        int
	lastFindingCount          int
}

// NewTaskBlackboard initializes an empty TaskBlackboard.
func NewTaskBlackboard(taskID int64) *TaskBlackboard {
	return &TaskBlackboard{
		taskID:         taskID,
		lastProgressAt: time.Now(),
	}
}

// BlackboardRegistry manages active TaskBlackboards across all concurrent tasks.
type BlackboardRegistry struct {
	mu    sync.RWMutex
	tasks map[int64]*TaskBlackboard
}

var globalBlackboardRegistry = &BlackboardRegistry{
	tasks: make(map[int64]*TaskBlackboard),
}

// GetTaskBlackboard retrieves or lazily creates a TaskBlackboard for the given taskID.
func GetTaskBlackboard(taskID int64) *TaskBlackboard {
	globalBlackboardRegistry.mu.Lock()
	defer globalBlackboardRegistry.mu.Unlock()

	tb, ok := globalBlackboardRegistry.tasks[taskID]
	if !ok {
		tb = NewTaskBlackboard(taskID)
		globalBlackboardRegistry.tasks[taskID] = tb
	}
	return tb
}

// RecordRound updates progress metrics to accurately compute velocity and stagnation.
func (tb *TaskBlackboard) RecordRound(newPrimitiveCount, newFindingCount int) {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	hasProgress := (newPrimitiveCount > tb.lastPrimitiveCount) || (newFindingCount > tb.lastFindingCount)
	tb.lastPrimitiveCount = newPrimitiveCount
	tb.lastFindingCount = newFindingCount

	if hasProgress {
		tb.consecutiveStagnantRounds = 0
		tb.lastProgressAt = time.Now()
	} else {
		tb.consecutiveStagnantRounds++
	}
}

// ResetStagnation resets the stagnant rounds counter upon a successful breakthrough action.
func (tb *TaskBlackboard) ResetStagnation() {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.consecutiveStagnantRounds = 0
	tb.lastProgressAt = time.Now()
}

// StagnationInfo computes current stagnation metrics.
func (tb *TaskBlackboard) StagnationInfo() StagnationTelemetry {
	tb.mu.RLock()
	defer tb.mu.RUnlock()

	score := float64(tb.consecutiveStagnantRounds) * 0.2
	if score > 1.0 {
		score = 1.0
	}
	isPlateaued := (tb.consecutiveStagnantRounds >= 3) || (score >= 0.6)

	pivot := "maintain_vector"
	if isPlateaued {
		// Cycle breakthrough strategies based on stagnation depth
		switch tb.consecutiveStagnantRounds % 4 {
		case 0:
			pivot = "pivot_to_static_cpg"
		case 1:
			pivot = "pivot_to_concolic_angr"
		case 2:
			pivot = "pivot_to_grammar_fuzzing"
		case 3:
			pivot = "pivot_to_auth_matrix_concurrency"
		}
	}

	return StagnationTelemetry{
		ConsecutiveStagnantRounds: tb.consecutiveStagnantRounds,
		StagnationScore:           score,
		IsPlateaued:               isPlateaued,
		LastProgressAt:            tb.lastProgressAt,
		SuggestedPivot:            pivot,
	}
}

// ComputeSnapshot compiles a comprehensive blackboard intelligence snapshot.
func (tb *TaskBlackboard) ComputeSnapshot(pg *PrimitiveGraph) BlackboardSnapshot {
	tb.mu.RLock()
	defer tb.mu.RUnlock()

	summary := make(map[string]int)
	var allPrimitives []Primitive
	if pg != nil {
		allPrimitives = pg.List()
	}

	for _, p := range allPrimitives {
		summary[string(p.Class)]++
	}

	availableCaps := make(map[string]Capability)
	if pg != nil {
		availableCaps = pg.AvailableCapabilities()
	}

	var readyChains []ExploitChain
	var incompleteChains []IncompleteExploitChain
	missingSet := make(map[string]bool)

	// Evaluate chains toward high-impact goals (Code Execution, Auth Bypass, Arbitrary Write)
	goalClasses := []PrimitiveClass{ClassCodeExecution, ClassAuthBypass, ClassArbitraryWrite}
	for _, goal := range allPrimitives {
		isGoal := false
		for _, gc := range goalClasses {
			if goal.Class == gc {
				isGoal = true
				break
			}
		}
		if !isGoal {
			continue
		}

		// Check requirements
		var unsatisfied []Requirement
		var satisfiedSteps []Primitive

		for _, req := range goal.Requires {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(req.Type), strings.ToUpper(req.Key))
			if cap, ok := availableCaps[key]; ok {
				// Find primitive that yields this cap
				for _, cand := range allPrimitives {
					for _, y := range cand.Yields {
						if strings.EqualFold(y.Type, cap.Type) && strings.EqualFold(y.Key, cap.Key) {
							satisfiedSteps = append(satisfiedSteps, cand)
							break
						}
					}
				}
			} else {
				unsatisfied = append(unsatisfied, req)
				missingSet[key] = true
			}
		}

		if len(unsatisfied) == 0 {
			readyChains = append(readyChains, ExploitChain{
				GoalPrimitive: goal,
				Steps:         satisfiedSteps,
				TotalSteps:    len(satisfiedSteps) + 1,
				Ready:         true,
			})
		} else {
			incompleteChains = append(incompleteChains, IncompleteExploitChain{
				GoalPrimitive:           goal,
				SatisfiedSteps:          satisfiedSteps,
				UnsatisfiedRequirements: unsatisfied,
			})
		}
	}

	var missingList []string
	for m := range missingSet {
		missingList = append(missingList, m)
	}

	stagnation := tb.StagnationInfo()

	// Prioritize specialist recommendations
	var recs []SpecialistRecommendation
	if len(readyChains) > 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleExploitArchitect,
			Priority:     10,
			TargetVector: "exploit_chain_weaponization",
			Reason:       fmt.Sprintf("%d exploit chain(s) fully satisfied and ready for PoV synthesis.", len(readyChains)),
		})
	}
	if summary[string(ClassMemoryCorruption)] > 0 && len(missingList) > 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleDebuggerTriage,
			Priority:     8,
			TargetVector: "aslr_leak_resolution",
			Reason:       "Memory corruption present; hunt for info leak or resolve ASLR slide in headless debugger.",
		})
	}
	if summary[string(ClassAuthBypass)] > 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleExploitArchitect,
			Priority:     8,
			TargetVector: "auth_matrix_concurrency_escalation",
			Reason:       "Authorization bypass identified; chain into privilege escalation or race condition strike.",
		})
	}
	if stagnation.IsPlateaued {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleFuzzer,
			Priority:     9,
			TargetVector: "fuzzer_plateau_break",
			Reason:       fmt.Sprintf("Plateau detected (score: %.2f); trigger concolic symbolic execution or structured mutator.", stagnation.StagnationScore),
		})
	}
	if len(recs) == 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleRecon,
			Priority:     5,
			TargetVector: "broad_surface_recon",
			Reason:       "Initial attack surface discovery and SPA endpoint mapping.",
		})
	}

	return BlackboardSnapshot{
		TaskID:                 tb.taskID,
		TotalPrimitives:        len(allPrimitives),
		PrimitivesByClass:      summary,
		ReadyChains:            readyChains,
		IncompleteChains:       incompleteChains,
		MissingRequirements:    missingList,
		Stagnation:             stagnation,
		RecommendedSpecialists: recs,
	}
}
