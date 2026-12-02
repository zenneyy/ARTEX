package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// TriggerTaskBreakthrough executes an OODA plateau-breaking pivot for taskID
// and dispatches an open specialist intent into ts when provided.
func TriggerTaskBreakthrough(ctx context.Context, ts *db.ExplorationStore, as *db.AssetStore, taskID int64, ownerNode int64, strategy, reason string, notify func()) (map[string]any, error) {
	tb := GetTaskBlackboard(taskID)
	if strategy == "" {
		strategy = tb.StagnationInfo().SuggestedPivot
	}

	res, err := NewOODALoopEngine().ExecuteBreakthrough(ctx, taskID, strategy)
	if err != nil {
		return nil, err
	}

	if ts != nil {
		tmp := NewToolSet(ts, "ooda-breakthrough")
		tmp.SetTaskID(taskID)
		if as != nil {
			tmp.SetAssetStore(as, as.Companies())
		}
		tmp.SetNotify(notify)

		specialist := SpecialistRole(fmt.Sprint(res["target"]))
		actionDesc := fmt.Sprint(res["action"])
		summary := fmt.Sprintf("[OODA Plateau Breakthrough: %s] %s", strategy, actionDesc)
		if reason != "" {
			summary += " Reason: " + reason
		}
		if intentID, created, derr := tmp.dispatchBlackboardIntent(summary, specialist, 0, ownerNode, 9); derr == nil && intentID > 0 {
			res["dispatched_intent_id"] = intentID
			res["intent_created"] = created
		}
	}

	res["task_id"] = taskID
	res["operator_reason"] = reason
	return res, nil
}

// PromoteTaskExploitChain promotes a satisfied chain (by goal primitive ID)
// and enqueues a RoleExploitArchitect weaponization intent into ts when attached.
func PromoteTaskExploitChain(ctx context.Context, pg *PrimitiveGraph, ts *db.ExplorationStore, as *db.AssetStore, taskID int64, goalID string, notify func()) (map[string]any, error) {
	if pg == nil {
		return nil, fmt.Errorf("primitive graph not initialized")
	}

	tb := GetTaskBlackboard(taskID)
	snap := tb.ComputeSnapshot(pg)

	var matchedChain *ExploitChain
	for _, c := range snap.ReadyChains {
		if c.GoalPrimitive.ID == goalID {
			matchedChain = &c
			break
		}
	}

	if matchedChain == nil {
		for _, inc := range snap.IncompleteChains {
			if inc.GoalPrimitive.ID == goalID {
				return map[string]any{
					"status":               "chain_incomplete",
					"goal":                 inc.GoalPrimitive,
					"satisfied_steps":      inc.SatisfiedSteps,
					"missing_requirements": inc.UnsatisfiedRequirements,
					"recommendation":       "Hunt missing capabilities before weaponization.",
				}, nil
			}
		}
		return nil, fmt.Errorf("no chain found for goal primitive '%s'", goalID)
	}

	out := map[string]any{
		"status":              "promoted",
		"target_specialist":   RoleExploitArchitect,
		"goal_primitive":      matchedChain.GoalPrimitive,
		"steps_count":         matchedChain.TotalSteps,
		"chain_steps":         matchedChain.Steps,
		"suggested_toolchain": []string{"forge_synthesize_pov", "sandbox_verify_pov", "remediation_synthesize_patch"},
		"directive": fmt.Sprintf(
			"Synthesize weaponized PoV for %s against %s. Pass through sandbox verification.",
			matchedChain.GoalPrimitive.Class, matchedChain.GoalPrimitive.Name,
		),
	}

	if ts != nil {
		tmp := NewToolSet(ts, "ooda-promote")
		tmp.SetTaskID(taskID)
		if as != nil {
			tmp.SetAssetStore(as, as.Companies())
		}
		tmp.SetNotify(notify)
		summary := fmt.Sprintf(
			"Weaponize satisfied %d-step exploit chain toward [%s] %s (primitive %s) via PoV synthesis and sandbox verification",
			matchedChain.TotalSteps, matchedChain.GoalPrimitive.Class, matchedChain.GoalPrimitive.Name, matchedChain.GoalPrimitive.ID,
		)
		if intentID, created, derr := tmp.dispatchBlackboardIntent(summary, RoleExploitArchitect, matchedChain.GoalPrimitive.AssetID, matchedChain.GoalPrimitive.SourceNode, 10); derr == nil && intentID > 0 {
			out["dispatched_intent_id"] = intentID
			out["intent_created"] = created
		}
	}
	return out, nil
}

// blackboardGetState returns the unified autonomous blackboard intelligence block.
func (t *ToolSet) blackboardGetState() actool.CoreTool {
	return readTool(
		"blackboard_get_state",
		"Retrieve the central cyber reasoning blackboard state for the active task. Inspects active exploit primitives, ready multi-stage exploit chains, unsatisfied capability requirements, exploration velocity, stagnation scores, and prioritized specialist recommendations.",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			tb := GetTaskBlackboard(t.taskID)
			pg := t.PrimitiveGraph()
			snap := tb.ComputeSnapshot(pg)
			return jsonResult(snap)
		},
	)
}

// blackboardBreakPlateau triggers an autonomous tactical pivot to break coverage stagnation.
func (t *ToolSet) blackboardBreakPlateau() actool.CoreTool {
	return writeTool(
		"blackboard_break_plateau",
		"Execute an autonomous plateau-breaking tactical mutation when exploration velocity stagnates. Dynamically rotates attack vectors across the kill chain: pivoting to static CPG taint matrices, angr concolic symbolic execution, grammar corpus mutation, or single-packet concurrency strikes.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"strategy": map[string]any{
					"type": "string",
					"enum": []string{
						"pivot_to_static_cpg",
						"pivot_to_concolic_angr",
						"pivot_to_grammar_fuzzing",
						"pivot_to_auth_matrix_concurrency",
					},
					"description": "Specific breakthrough strategy to execute (leave empty to use blackboard's auto-recommended pivot).",
				},
				"reason": map[string]any{
					"type":        "string",
					"description": "Optional tactical rationale for the breakthrough pivot.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Strategy string `json:"strategy"`
				Reason   string `json:"reason"`
			}
			_ = json.Unmarshal(input, &in)

			res, err := TriggerTaskBreakthrough(ctx, t.ts, t.as, t.taskID, t.ownerNode, in.Strategy, in.Reason, t.notify)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("breakthrough failed: %v", err)})
			}
			return jsonResult(res)
		},
	)
}

// blackboardPromoteChain promotes a satisfied exploit chain to an active weaponization directive.
func (t *ToolSet) blackboardPromoteChain() actool.CoreTool {
	return writeTool(
		"blackboard_promote_chain",
		"Promote a solved multi-stage exploit chain from the blackboard into an active weaponization task. Formulates complete step-by-step PoV synthesis instructions, binds input capabilities, and routes execution to RoleExploitArchitect.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"goal_id": map[string]any{
					"type":        "string",
					"description": "Primitive ID of the target goal to weaponize (e.g. Code Execution, Auth Bypass, Arbitrary Write).",
				},
			},
			"required": []any{"goal_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				GoalID string `json:"goal_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			pg := t.PrimitiveGraph()
			out, err := PromoteTaskExploitChain(ctx, pg, t.ts, t.as, t.taskID, in.GoalID, t.notify)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(out)
		},
	)
}
