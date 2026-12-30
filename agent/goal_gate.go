package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// capabilityGoalTerms 是「目标要求拿到实际能力/高危结果」的关键词。命中这些
// 词的目标不能用「未发现入口」这类否定性事实或 low/medium 信息发现来证明，
// 否则 planner 可以借 prove_goal 把所有目标标 met，绕过 goal_met 的收官闸门，
// 让任务以 done 结束而实际没有拿到要求的能力。
//
// 只列结果性词，不列「管理员」这种会出现在侦察目标里的宽泛词。
var capabilityGoalTerms = []string{
	"rce", "远程代码执行", "命令执行", "代码执行",
	"getshell", "webshell", "反弹shell", "反弹 shell", "reverse shell",
	"控制权", "管理员权限", "管理员控制权", "管理员凭据", "domain admin",
	"root权限", "root 权限", "提权", "privilege escalation",
	"立足点", "foothold", "敏感数据", "数据泄露", "高危数据", "越权访问", "越权泄露", "敏感信息泄露",
}

// capabilityGoalNegativePhrases 表示目标是「确认是否存在/排查」，不是「拿到」。
// 这类目标用否定性 fact 证明是合法的，不能套用能力型门槛。
var capabilityGoalNegativePhrases = []string{
	"是否存在", "是否可", "确认是否", "排查", "探测", "评估是否存在",
	"有无", "whether", "check if", "test if", "probe for",
}

// capabilityGoalAcquisitionClauses identify explicit post-check outcome/exploitation demands inside mixed prompts
// (e.g., "确认是否存在漏洞并获取管理员权限/RCE") without flagging pure existence checks.
var capabilityGoalAcquisitionClauses = []string{
	"并获取", "并拿到", "并实现", "并提权", "并接管", "并执行", "并控制", "并利用",
	"and obtain", "and achieve", "and get", "and escalate", "and extract", "and exploit", "and execute", "and gain",
}

// goalRequiresCapabilityEvidence reports whether the goal text demands a
// capability/high-impact outcome rather than a yes/no existence check.
func goalRequiresCapabilityEvidence(text string) bool {
	t := strings.ToLower(strings.TrimSpace(text))
	if t == "" {
		return false
	}
	hasCap := false
	for _, term := range capabilityGoalTerms {
		if strings.Contains(t, term) {
			hasCap = true
			break
		}
	}
	if !hasCap {
		return false
	}
	hasNeg := false
	for _, neg := range capabilityGoalNegativePhrases {
		if strings.Contains(t, neg) {
			hasNeg = true
			break
		}
	}
	if hasNeg {
		for _, clause := range capabilityGoalAcquisitionClauses {
			if strings.Contains(t, clause) {
				return true
			}
		}
		return false
	}
	return true
}

// goalText extracts the human-readable text from a goal node payload.
func goalText(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Text
}

// findingSeverity extracts a finding node's severity from its payload. Finding
// nodes are created with {"severity": ...} alongside the report payload.
func findingSeverity(n *db.Node) string {
	if n == nil || n.Kind != db.KindFinding {
		return ""
	}
	var p struct {
		Severity string `json:"severity"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return strings.ToLower(strings.TrimSpace(p.Severity))
}

// factExhaustionNegativeMarkers identify concrete exhaustive negative verification facts.
var factExhaustionNegativeMarkers = []string{
	"未发现", "不存在", "不可利用", "均安全", "已穷尽", "全面排查", "全量测试", "覆盖完整",
	"exhausted", "exhaustive", "no vulnerability", "not vulnerable", "negative verification", "verified negative",
}

type factPayloadView struct {
	Summary          string `json:"summary"`
	Detail           string `json:"detail"`
	Evidence         string `json:"evidence"`
	Confidence       string `json:"confidence"`
	ExhaustionWaiver bool   `json:"exhaustion_waiver"`
	TaskID           int64  `json:"task_id"`
}

func factProvesExhaustiveNegative(n *db.Node) (factPayloadView, bool) {
	var fp factPayloadView
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return fp, false
	}
	if err := json.Unmarshal(n.Payload, &fp); err != nil {
		return fp, false
	}
	if !strings.EqualFold(strings.TrimSpace(fp.Confidence), "observed") {
		return fp, false
	}
	evText := strings.TrimSpace(fp.Evidence)
	detText := strings.TrimSpace(fp.Detail)
	if evText == "" && detText == "" {
		return fp, false
	}
	if fp.ExhaustionWaiver {
		return fp, true
	}
	combined := strings.ToLower(fp.Summary + " " + detText + " " + evText)
	for _, marker := range factExhaustionNegativeMarkers {
		if strings.Contains(combined, marker) {
			return fp, true
		}
	}
	return fp, false
}

// CheckExhaustionWaiver evaluates the strict exhaustion_waiver allowance for capability goals:
// all core coverage dimensions and high-impact blackboard chains must be settled,
// CRSRuntime.HasPendingWork() must be false, no open/running intents may remain, and an
// observed fact must supply concrete exhaustive negative verification evidence.
func CheckExhaustionWaiver(ts *db.ExplorationStore, as *db.AssetStore, taskID int64, rt *CRSRuntime, pg *PrimitiveGraph, tb *TaskBlackboard, evidence *db.Node) (bool, string) {
	fp, ok := factProvesExhaustiveNegative(evidence)
	if !ok {
		return false, "fact must have confidence=observed and concrete exhaustive negative verification evidence"
	}
	if taskID <= 0 {
		taskID = fp.TaskID
	}
	if rt == nil && taskID > 0 {
		rt = PeekTaskCRSRuntime(taskID)
	}
	if rt != nil && rt.HasPendingWork() {
		return false, "CRSRuntime still has pending work"
	}
	if tb == nil && taskID > 0 {
		tb = GetTaskBlackboard(taskID)
	}
	if pg == nil && rt != nil {
		pg = rt.PG
	}
	if pg != nil && tb != nil {
		snap := tb.ComputeSnapshot(pg)
		for _, ch := range snap.ReadyChains {
			if !tb.IsChainSettled(ch.GoalPrimitive.ID) && isHighImpactChainClass(ch.GoalPrimitive.Class) {
				return false, "ready high-impact exploit chain remains unsettled"
			}
		}
		var intents []*db.Node
		if ts != nil {
			intents, _ = ts.ListByKind(db.KindIntent, 300)
		}
		for _, inc := range snap.IncompleteChains {
			if tb.IsChainSettled(inc.GoalPrimitive.ID) || len(inc.UnsatisfiedRequirements) == 0 || !isHighImpactChainClass(inc.GoalPrimitive.Class) {
				continue
			}
			if taskID > 0 && isChainBridgeExhausted(intents, taskID, inc.GoalPrimitive.ID, inc.GoalPrimitive.Name) {
				continue
			}
			return false, "incomplete high-impact exploit chain remains unsettled"
		}
	}
	if ts != nil {
		if active, err := ts.HasActiveIntent(); err == nil && active {
			return false, "open or running intents remain active"
		}
	}
	if as != nil && ts != nil && taskID > 0 {
		if msg := checkCoverageGapObligation(CoverageMatrixForTask(as, ts, taskID)); msg != "" {
			return false, msg
		}
	}
	return true, ""
}

// capabilityEvidenceErrorForTask checks capability goal evidence with full task context so
// verified exhaustive negative proof can invoke the strict exhaustion_waiver allowance.
func capabilityEvidenceErrorForTask(ts *db.ExplorationStore, as *db.AssetStore, taskID int64, goal, evidence *db.Node) string {
	if !goalRequiresCapabilityEvidence(goalText(goal)) {
		return ""
	}
	if evidence != nil && evidence.Kind == db.KindFact {
		var rt *CRSRuntime
		var pg *PrimitiveGraph
		if taskID > 0 {
			rt = PeekTaskCRSRuntime(taskID)
			if rt != nil {
				pg = rt.PG
			}
		}
		if waived, _ := CheckExhaustionWaiver(ts, as, taskID, rt, pg, GetTaskBlackboard(taskID), evidence); waived {
			return ""
		}
	}
	return capabilityEvidenceError(goal, evidence)
}

// capabilityEvidenceError returns a non-empty message when a capability goal is
// being proved by evidence that cannot demonstrate the claimed capability.
func capabilityEvidenceError(goal, evidence *db.Node) string {
	if !goalRequiresCapabilityEvidence(goalText(goal)) {
		return ""
	}
	if evidence != nil && evidence.Kind == db.KindFact {
		if fp, ok := factProvesExhaustiveNegative(evidence); ok && fp.ExhaustionWaiver && fp.TaskID > 0 {
			if waived, _ := CheckExhaustionWaiver(nil, nil, fp.TaskID, nil, nil, nil, evidence); waived {
				return ""
			}
		}
	}
	if evidence == nil || evidence.Kind != db.KindFinding {
		return "该目标要求拿到实际能力/高危结果（如 RCE、命令执行、控制权、敏感数据），evidence_id 必须是 high/critical/exceptional 的漏洞节点；普通 fact（包括「未发现入口」这类否定结论）不能证明此类目标。请先用 report_finding 记录可验证的 high/critical/exceptional 漏洞，再用 prove_goal 关联。"
	}
	sev := findingSeverity(evidence)
	if sev != "high" && sev != "critical" && sev != "exceptional" {
		return "该目标要求拿到实际能力/高危结果，当前关联漏洞的 severity 是「" + sev + "」；必须用 high/critical/exceptional 的漏洞节点证明，low/medium 信息发现不足以证明能力型目标。"
	}
	return ""
}
