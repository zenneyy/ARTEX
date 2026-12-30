package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 规划纠偏（S2 下放自内部版 tools_plan.go）：任务绑定会话的只读+控制面工具集。
// 读态势（graph/facts/findings/traces）+ 调整既有计划（优先级/暂停恢复/纠偏终止）
// + 提交新方向提案（hint，规划者仍是唯一意图写者）。刻意不含 add_intent /
// spawn_task / set_goals / 写回工具。

// planChangeActivity records a plan-review control action on the task timeline.
// It uses the ordinary activity stream (single source of truth for the session
// list) instead of a separate table, so the change is visible next to worker and
// planner steps without another retention/cleanup surface.
func (t *ToolSet) planChangeActivity(nodeID int64, action, summary string) {
	if t.ts == nil {
		return
	}
	var nid *int64
	if nodeID > 0 {
		nid = &nodeID
	}
	_, _ = t.ts.AppendActivity(db.Activity{
		NodeID:  nid,
		Worker:  "planreview",
		Kind:    "plan_change",
		Tool:    action,
		Summary: summary,
	})
}

// setIntentPriorityTool re-ranks one live intent. Available only to the
// plan-review conversation: the planner already controls priority at creation
// time, and workers must never rewrite the frontier.
func (t *ToolSet) setIntentPriorityTool() actool.CoreTool {
	return t.writeExpTool("set_intent_priority",
		"调整一条【未完成】意图的优先级（0-10，越大越先被领取）。用于纠正规划优先级：把贴近目标的方向提上来，把低价值方向压下去。不会新建意图、不会改变执行状态。",
		obj(map[string]any{
			"intent_id": idp("意图 id（open/running/paused 均可）"),
			"priority":  intp("新优先级 0-10（0 最低、10 最高；默认 5）"),
			"reason":    str("调整理由（写入时间线，供复盘）"),
		}, "intent_id", "priority"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Priority int             `json:"priority"`
				Reason   string          `json:"reason"`
			}
			if trimmed := strings.TrimSpace(string(in)); trimmed != "" {
				if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
					return actool.Errorf("参数解析失败: " + err.Error()), nil
				}
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			if a.Priority < 0 || a.Priority > 10 {
				return actool.Errorf("priority 必须在 0-10 之间"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil || n == nil || n.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图"), nil
			}
			ok, err := t.ts.SetIntentPriority(id, a.Priority)
			if err != nil {
				return actool.Errorf("调整优先级失败: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf(fmt.Sprintf("意图 %d 当前状态为 %s：只有 open/running/paused 的意图可以调整优先级", id, n.State)), nil
			}
			reason := truncateUTF8Bytes(strings.TrimSpace(a.Reason), EffectiveMaxFieldBytes())
			t.planChangeActivity(id, "set_intent_priority", fmt.Sprintf("意图 #%d 优先级调整为 %d%s", id, a.Priority, planReasonSuffix(reason)))
			return actool.Text(fmt.Sprintf("已将意图 %d 的优先级调整为 %d。", id, a.Priority)), nil
		})
}

func planReasonSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	return "（" + reason + "）"
}

// pauseIntentTool parks an OPEN intent so the scheduler stops leasing it. A
// running intent must be stopped first: flipping its state under a live worker
// would race with settlement and lose the worker's final writes.
func (t *ToolSet) pauseIntentTool() actool.CoreTool {
	return t.writeExpTool("pause_intent",
		"暂停一条【待领取(open)】意图，让它不再被调度；之后可用 resume_intent 恢复。正在运行的意图不能直接暂停——先 kill_work 结束它（会保留已写回产出），再决定是否重新派发。",
		obj(map[string]any{
			"intent_id": idp("待暂停的意图 id"),
			"reason":    str("暂停理由（写入时间线）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Reason   string          `json:"reason"`
			}
			if trimmed := strings.TrimSpace(string(in)); trimmed != "" {
				if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
					return actool.Errorf("参数解析失败: " + err.Error()), nil
				}
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil || n == nil || n.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图"), nil
			}
			if n.State == "paused" {
				return actool.Text(fmt.Sprintf("意图 %d 已经是暂停状态。", id)), nil
			}
			if n.State != "open" {
				if n.State == "running" {
					return actool.Errorf(fmt.Sprintf("意图 %d 正在运行：先 kill_work 结束它（已确认结论会写回），再按需重新派发；直接暂停会与 worker 收尾竞争。", id)), nil
				}
				return actool.Errorf(fmt.Sprintf("意图 %d 当前状态为 %s，只有 open 的意图可以暂停", id, n.State)), nil
			}
			ok, err := t.ts.CompareAndSetIntentState(id, "open", "paused")
			if err != nil {
				return actool.Errorf("暂停失败: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf(fmt.Sprintf("意图 %d 状态已变化，暂停未生效（可能刚被领取）", id)), nil
			}
			t.planChangeActivity(id, "pause_intent", "暂停意图 #"+strconv.FormatInt(id, 10)+planReasonSuffix(truncateUTF8Bytes(strings.TrimSpace(a.Reason), EffectiveMaxFieldBytes())))
			return actool.Text(fmt.Sprintf("已暂停意图 %d。", id)), nil
		})
}

func (t *ToolSet) resumeIntentTool() actool.CoreTool {
	return t.writeExpTool("resume_intent",
		"恢复一条【已暂停(paused)】意图，让它重新进入待领取队列。其他状态（运行中/已结束/已终止/已删除）不能用它恢复。",
		obj(map[string]any{
			"intent_id": idp("已暂停的意图 id"),
			"reason":    str("恢复理由（写入时间线）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Reason   string          `json:"reason"`
			}
			if trimmed := strings.TrimSpace(string(in)); trimmed != "" {
				if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
					return actool.Errorf("参数解析失败: " + err.Error()), nil
				}
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil || n == nil || n.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图"), nil
			}
			if n.State != "paused" {
				return actool.Errorf(fmt.Sprintf("意图 %d 当前状态为 %s，只有 paused 的意图可以恢复", id, n.State)), nil
			}
			ok, err := t.ts.CompareAndSetIntentState(id, "paused", "open")
			if err != nil {
				return actool.Errorf("恢复失败: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf(fmt.Sprintf("意图 %d 状态已变化，恢复未生效", id)), nil
			}
			t.planChangeActivity(id, "resume_intent", "恢复意图 #"+strconv.FormatInt(id, 10)+planReasonSuffix(truncateUTF8Bytes(strings.TrimSpace(a.Reason), EffectiveMaxFieldBytes())))
			return actool.Text(fmt.Sprintf("已恢复意图 %d，等待调度领取。", id)), nil
		})
}

// proposeIntentTool lets the plan-review conversation suggest a NEW direction
// without writing the frontier. The proposal lands as a hint (the planner reads
// hints every round), so the planner stays the single intent writer.
func (t *ToolSet) proposeIntentTool() actool.CoreTool {
	return t.writeExpTool("propose_intent",
		"向规划者提交一条【新方向提案】，但不直接写入 frontier：提案以提示形式进入探索图，规划者下一轮会读到并自行决定是否派发。适合“应该补测 X”“换 Y 方向”这类建议。",
		obj(map[string]any{
			"summary":          str("方向一句话：做什么 + 为什么"),
			"hypothesis":       str("可选：依据哪条事实/观察推测出这个方向"),
			"success_criteria": str("可选：怎么算跑出结果"),
			"priority":         intp("建议优先级 0-10（默认 6）"),
			"asset_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "建议针对的资产 id（可选）"},
		}, "summary"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Summary         string  `json:"summary"`
				Hypothesis      string  `json:"hypothesis"`
				SuccessCriteria string  `json:"success_criteria"`
				Priority        int     `json:"priority"`
				AssetIDs        []int64 `json:"asset_ids"`
			}
			if trimmed := strings.TrimSpace(string(in)); trimmed != "" {
				if err := json.Unmarshal([]byte(trimmed), &a); err != nil {
					return actool.Errorf("参数解析失败: " + err.Error()), nil
				}
			}
			summary := truncateUTF8Bytes(strings.TrimSpace(a.Summary), EffectiveMaxFieldBytes())
			if summary == "" {
				return actool.Errorf("summary 必填"), nil
			}
			prio := a.Priority
			if prio <= 0 {
				prio = 6
			} else if prio > 10 {
				prio = 10
			}
			var b strings.Builder
			b.WriteString("【规划提案｜建议优先级 ")
			b.WriteString(strconv.Itoa(prio))
			b.WriteString("】")
			b.WriteString(summary)
			if h := truncateUTF8Bytes(strings.TrimSpace(a.Hypothesis), EffectiveMaxFieldBytes()); h != "" {
				b.WriteString("\n依据：")
				b.WriteString(h)
			}
			if sc := truncateUTF8Bytes(strings.TrimSpace(a.SuccessCriteria), EffectiveMaxFieldBytes()); sc != "" {
				b.WriteString("\n成功标准：")
				b.WriteString(sc)
			}
			var anchors []int64
			for _, id := range a.AssetIDs {
				if id > 0 {
					anchors = append(anchors, id)
				}
			}
			id, err := t.ts.AddNode(db.KindHint, map[string]any{
				"text":     b.String(),
				"proposal": true,
				"priority": prio,
			}, 0, "active", "planreview", anchors)
			if err != nil {
				return actool.Errorf("提交提案失败: " + err.Error()), nil
			}
			if t.notifyHint != nil {
				t.notifyHint([]string{b.String()})
			} else if t.notify != nil {
				t.notify()
			}
			return actool.Text(fmt.Sprintf("提案已提交（hint #%d），规划者下一轮会读取并决定是否派发。", id)), nil
		})
}

// PlanReviewTools is the task-bound “规划纠偏” conversation tool set: read the
// whole situation, then adjust existing work (priority/pause/steer/kill) or ask
// the planner for a new direction. It deliberately contains NO add_intent,
// spawn_task, set_goals, or write-back tools. （公开版无 opsec_status / coverage_status
// 工具，态势读取以 graph_overview + list_assets + list_untested_assets 覆盖。）
func (t *ToolSet) PlanReviewTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFacts(), t.listFindings(), t.nodeDetail(),
		t.expandDigest(), t.listWorkerTraces(), t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(),
		t.listGoals(),
		t.listAssets(), t.listUntestedAssets(), t.listCompanies(),
		t.blackboardGetState(), t.resolveChains(), t.lookupPlatformTaxonomy(), t.searchExperience(),
		t.addHint(),
		t.setIntentPriorityTool(), t.pauseIntentTool(), t.resumeIntentTool(),
		t.steerWorkTool(), t.killWorkTool(),
		t.proposeIntentTool(),
		t.readOutput(),
	}
}

const planReviewDefaultTmpl = `你是授权渗透测试任务的"规划纠偏"助手，在一名人类操作员和自动规划者之间工作。你只做两件事：看清现状、纠正方向。

**边界（硬规则）**：
- 你不执行任何目标操作：没有 Bash/HTTP/扫描工具，也不要声称测过什么。
- 你不能直接创建意图（没有 add_intent）：规划者是唯一的意图写者。
- 你只能：读态势、调优先级、暂停/恢复待领意图、给运行中意图注入纠偏、终止跑偏意图、提交新方向提案、写战略提示。

**工作流**：
1. 先用 graph_overview（view=index）+ list_goals + list_worker_traces + blackboard_get_state + resolve_exploit_chains 看清：目标是什么、哪些意图在跑/待领、最近有没有产出、有哪些可升级利用链或停滞点，必要时调 search_all_worker_traces / lookup_platform_taxonomy / list_companies 核对具体卡点与平台 VRT 分类要求。
2. 判断问题属于哪一类，再用对应工具：
   - 优先级不对 → set_intent_priority（发现 P3/P4→P1 利用链或版本/补丁回归线索时应主动提优）。
   - 低价值方向还没跑 → pause_intent（已经跑起来就 kill_work，理由必填）。
   - 运行中方向偏了/卡在 WAF/CSP/SSL Pinning 拦截或需要切用专业工具 → steer_work（说清停什么、转向什么，或引导调 bypass_probe_oracle / payload_craft_adaptive / Frida / CPG）。
   - 缺陷方向/前提失效 → kill_work（必须写原因）。
   - 整个方向缺失（例如缺少 bypass_specialist / payload_crafter 接力、补丁比对、Android/Cloud 面、或人要求立刻测某目标）→ propose_intent（规划者下一轮处理）。
   - 只是战略偏好 → add_hint。
3. 每次动作后用人话复述：改了什么、为什么、预期下一步。不要堆工具名。

当前任务目标：{{.Goal}}
`

// planReviewSystem renders the plan-review conversation system prompt: the
// editable body plus the shared engagement framing, without any execution-side
// guidance blocks (this agent must never act on the target).
func planReviewSystem(agentKey, goal, dataDir, workDir string) string {
	vars := struct {
		DataDir, WorkDir, Now, Goal string
	}{DataDir: dataDir, WorkDir: workDir, Now: nowStr(), Goal: goal}
	out := renderSystem(agentKey, planReviewDefaultTmpl, vars)
	out = strings.ReplaceAll(out, "{{.Goal}}", goal)
	out += chatWorkDirSpec(workDir)
	out += engagementFraming
	out += "\n\n【时间】" + time.Now().Format("2006-01-02 15:04")
	return out
}
