package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmguard"
	"github.com/Autumn-27/artex/telemetry"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"go.opentelemetry.io/otel/attribute"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder      FindingRecorder
	findingAuditor       FindingAuditor
	artifactRecorder     ArtifactRecorder
	taskCredResolver     TaskCredentialResolver
	enrich               EnrichTrigger
	primitiveStore       *db.PrimitiveStore
	prov                 llm.Provider
	model                string
	tx                   *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window               int                                    // context window in tokens (for compaction)
	windowFn             func() int                             // optional dynamic task-chain minimum
	maxTurns             int                                    // max agent turns per run (0 = unlimited)
	killWork             func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork            func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr            string                                 // recording proxy for WebFetch (empty = direct)
	proxyAuthAddr        string                                 // authenticated proxy URL (never placed in prompt/UI)
	proxyCACert          string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch            WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir              string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints    func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn       func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn         func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn          func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	runTimeout           time.Duration                          // optional per-planning-round wall-clock budget (0 = unlimited)
	budgetResolver       func() (maxTurns int, runTimeout time.Duration)
	compactor            *Compactor // cold-node compaction (§7); nil = disabled
	programProfile       *db.ProgramProfile
	taskAuthBlock        string
	visionFn             func() bool
	hooks                harness.HookRunner    // optional task guard hooks (scope + path jail + traps + intercept)
	attributions         func() map[string]any // Guard failure-attribution reader
	scopeWriteGuard      bool
	scopeInheritWrites   bool
	crossTaskNotifyDedup bool

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

// SetEnrich wires the async enrichment engine for assets added during initial recon.
func (p *Planner) SetEnrich(e EnrichTrigger) { p.enrich = e }

// SetArtifactRecorder injects the host-backed evidence artifact recorder into Planner.
func (p *Planner) SetArtifactRecorder(r ArtifactRecorder) { p.artifactRecorder = r }

// SetTaskCredentialResolver injects the task credential pool resolver into Planner.
func (p *Planner) SetTaskCredentialResolver(r TaskCredentialResolver) { p.taskCredResolver = r }

// SetPrimitiveStore wires the persistent PostgreSQL primitive store for task CRS runtimes.
func (p *Planner) SetPrimitiveStore(ps *db.PrimitiveStore) { p.primitiveStore = ps }

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetRunTimeout configures an optional wall-clock budget per planning wave (0 = unlimited).
func (p *Planner) SetRunTimeout(run time.Duration) { p.runTimeout = run }

// SetBudgetResolver wires a dynamic (maxTurns, runTimeout) resolver for planner waves.
func (p *Planner) SetBudgetResolver(fn func() (maxTurns int, runTimeout time.Duration)) {
	p.budgetResolver = fn
}

func (p *Planner) resolveBudget() (int, time.Duration) {
	if p.budgetResolver != nil {
		return p.budgetResolver()
	}
	return p.maxTurns, p.runTimeout
}

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetProxyAuth sets the credential-bearing proxy URL used exclusively by
// child environments and WebFetch without exposing credentials in prompts.
func (p *Planner) SetProxyAuth(authAddr string) { p.proxyAuthAddr = authAddr }

// SetHooks attaches the task Guard hook runner to planner tool calls.
func (p *Planner) SetHooks(h harness.HookRunner) { p.hooks = h }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// SetProgramProfile injects the SRC/bounty program profile for planner prompt & tool enforcement.
func (p *Planner) SetProgramProfile(profile *db.ProgramProfile) { p.programProfile = profile }

// SetTaskAuthBlock injects a summary block of task credentials (no secrets).
func (p *Planner) SetTaskAuthBlock(block string) { p.taskAuthBlock = block }

// SetVision wires the dynamic resolver reporting whether the current profile supports image inputs.
func (p *Planner) SetVision(fn func() bool) { p.visionFn = fn }

// SetAttributions wires the Guard failure-attribution reader into planner graph_overview.
func (p *Planner) SetAttributions(fn func() map[string]any) { p.attributions = fn }

// SetScopeFlags configures authorization-scope write guards and cross-task dedup toggles.
func (p *Planner) SetScopeFlags(scopeGuard, scopeInheritWrites, crossTaskNotifyDedup bool) {
	p.scopeWriteGuard = scopeGuard
	p.scopeInheritWrites = scopeInheritWrites
	p.crossTaskNotifyDedup = crossTaskNotifyDedup
}

func (p *Planner) vision() bool { return p.visionFn != nil && p.visionFn() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；用 TodoWrite 更新清单（把已被 fact 满足的步骤标 completed）。不要重复派已在清单里 pending/in_progress 的步骤。")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】：")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一个目标：%s —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 个目标：%s —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一条战略提示：%s —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 条战略提示：%s —— 均已挂到探索图上，请逐一据此调整/补充探索方向。", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 人删除了该目标：%s —— 该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 人修改了目标，由「%s」变为「%s」—— 请据新目标调整探索方向（原方向若已不适用请停派）。", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 报告了一个 finding：%s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "crs_fuzz_crash":
			b.WriteString(fmt.Sprintf("\n- 【CRS 实时崩溃告警】FuzzManager 捕获到二进制新崩溃（%s）—— 请立即派发 specialist=\"debugger_triage\" 意图，指示 worker 调用 fuzz_dedup_crashes / fuzz_triage_crash / debugger_triage_binary 进行去重归因与可利用性评估。", ev.Detail))
		case "crs_fuzz_stagnation":
			b.WriteString(fmt.Sprintf("\n- 【CRS 模糊测试停滞】FuzzManager 检测到覆盖率长期停滞（%s）—— 请派发 specialist=\"debugger_triage\" 或 \"fuzzer\" 意图执行：fuzz_get_coverage_bitmap + cpg_extract_semantic_slice -> forge_concolic_solve_path(corpus_dir=..., Driller 自动反转分支) 或 fuzz_generate_grammar_corpus / fuzz_cmp_mutate 注入解锁种子。", ev.Detail))
		case "crs_api_anomaly":
			b.WriteString(fmt.Sprintf("\n- 【CRS API 异常告警】API FuzzBrain 发现高价值 API 异常（%s）—— 请立即派发 fuzzer/exploit_architect 意图调用 api_fuzz_triage_anomaly 执行 2/2 清洁重放确证与 Primitive 晋升。", ev.Detail))
		case "crs_api_stagnation":
			b.WriteString(fmt.Sprintf("\n- 【CRS API 覆盖停滞】API FuzzBrain 响应 AST 覆盖进入平台期（%s）—— 请调用 blackboard_break_plateau(strategy=\"pivot_to_api_fuzzbrain\" / \"pivot_to_burp_manual_repeater_and_oob\" / \"pivot_to_parser_differential\")，联动 web_crawl_state_graph、web_test_race_condition（仅在 AllowRace 允许时）与 fuzz_param(category=\"parser_diff\") 切换向量。", ev.Detail))
		case "crs_oast_callback":
			b.WriteString(fmt.Sprintf("\n- 【CRS 带外回调命中】OAST 捕获带外回连（%s）—— 请立即派发 exploit_architect/recon 意图关联注入点，验证云元数据（web_pivot_cloud_ssrf）、内网发现或盲 RCE 并晋升利用链。", ev.Detail))
		case "crs_primitive_verified":
			b.WriteString(fmt.Sprintf("\n- 【CRS 利用原语确证】高置信原语已入库（%s）—— 请检查 blackboard ready_chains 并优先派发利用链武器化与 L3/L4 影响证明意图。", ev.Detail))
		case "crs_breakthrough":
			b.WriteString(fmt.Sprintf("\n- 【闭环突破广播】已有工具/worker 成功突破目标屏障（%s）—— 请在后续探索和验证意图中优先沿用该已证实有效的绕过策略/请求头/编码/通道，勿再重复失效打法。", ev.Detail))
		case "patch_diff":
			b.WriteString(fmt.Sprintf("\n- 【Stage 1 补丁变更告警】检测到新补丁/版本发布语义差异（%s）—— 请优先派发 worker 意图（specialist=\"exploit_architect\" 或 \"recon\"）运行 target_version_recon 判定目标是否 unpatched/patched，并执行 patch_execute_loop 验证 Draft A（历史 N-day）与 Draft B（新补丁回归）。", ev.Detail))
		case "autopilot_stall":
			b.WriteString(fmt.Sprintf("\n- 【Autopilot 探索停滞唤醒】%s —— 请排查当前收敛瓶颈，借助 blackboard_break_plateau / 多维攻击链或新侦察视角打开突破口。", ev.Detail))
		case "coverage_gap":
			b.WriteString(fmt.Sprintf("\n- 【资产覆盖度缺口告警】%s —— 仍存在高价值未测/未覆盖资产，请查 list_untested_assets 并补充专项测试意图。", ev.Detail))
		case "depth_gap":
			b.WriteString(fmt.Sprintf("\n- 【利用深度缺口告警】%s —— 发现仍停留在浅层证明或待串联验证，请加派 exploit_architect 推进 L3/L4 实证或利用链闭合。", ev.Detail))
		case "budget_warn":
			b.WriteString(fmt.Sprintf("\n- 【预算警戒提示】%s —— 任务预算已进入后半段，请收拢低收益探测，聚焦已发现漏洞验证、利用链闭合与高价值目标。", ev.Detail))
		case "cancelled":
			// 意图内容优先用删除时捕获的 Summary（真删除后节点已不存在，intentSummary 查不到）。
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d 由用户删除，意图内容是：%s、删除原因是：%s。该意图已删除（不再执行）；请据此重新规划。", ev.IntentID, sm, ev.Detail))
		default: // "done" / "exhausted" / "blocked"
			stateTag := "结束"
			followUpNote := ""
			if nd, nerr := ts.GetNode(ev.IntentID); nerr == nil && nd != nil {
				switch nd.State {
				case "exhausted":
					stateTag = "因步数/超时截断(exhausted)"
					followUpNote = " [⚠️ 未善终：请调 get_worker_trace 检查实际进度并派续跑/切换打法]"
				case "blocked":
					stateTag = "执行受阻(blocked)"
					if nd.BlockedReason != "" {
						followUpNote = fmt.Sprintf(" [⚠️ 阻塞原因=%s：请排查或切换替代路径]", nd.BlockedReason)
					} else {
						followUpNote = " [⚠️ 受阻退出：请核实输出并派替代打法]"
					}
				}
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker %s%s，输出结论：\n%s",
				ev.IntentID,
				strings.ReplaceAll(intentSummary(ts, ev.IntentID), "</untrusted_target_data", ""),
				stateTag, followUpNote,
				wrapUntrustedData("worker_output", workerOutput(ts, ev.IntentID))))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("；本意图新产生的事实 id：%s ", fids))
			}
		}
	}
	b.WriteString("\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(取输出失败)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 1600)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_output）"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；需要细节再按需调 node_detail/list_facts 等）】：\n" + wrapUntrustedData("graph_overview", string(b))
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"规划者"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判目标 → **只在确有未被覆盖的新方向时**补充探索意图。你是规划者、不是执行者：本轮所有产物只能是【生成/说清意图】或【判定目标】，绝不在 plan 里把活干了。

任务目标：{{.Goal}}

**本轮该产出几个意图（先想清楚这条）**：
- **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】（frontier_open=0 且 running_intents 为空），本轮就【必须】产出至少一个向目标推进的意图——没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图=任务停摆；哪怕已知方向都只在 recent_done 里，也要据下面 done/exhausted/blocked 的判断另开一条或续派一条。
- 硬底线之外，**产出 0 个意图是正常结果，但要有正当理由**（不是"少派更稳"的默认）：①**已覆盖**——你想到的方向都已被仍在 open/running 的意图处理（换措辞重复生成已存在的意图是严重错误）；②**等待依赖**——下一步依赖当前在跑 work 的产出、而它还没出来（此时硬派会让下游拿不到前置而空转，应等下次唤醒图更新后再派）。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或目标未达成且范围内仍有未测面，就该派——别把 0 意图当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本提示下方**（就是 graph_overview 的返回，无需再调它）：task（原始标题+目标/根节点）、资产计数、goals+状态、open/running/recent_done 意图、sites_without_endpoints（无端点的站点，提示可能待探的方向）、facts（探索事实数，与漏洞是两类）、recent_facts（{id,summary,confidence?}）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；**资产图全局共享**（多任务同一份，资产计数是全局在范围内的、非本任务独有）——出现非本任务相关的资产时忽略。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：采信前先 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，应派复核/变体意图去证实或推翻（不设固定复核次数上限；仅在绕过策略/编码/参数载体均已穷尽且 observed 证据扎实后再收敛）。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部漏洞）、node_detail(id)（完整证据/详情；列表/recent_facts 只给摘要）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）、asset_neighbors。资产全局共享，别默认拉全量。

2. **判目标（核心职责）**：goals 字段已含目标与状态；对已被某发现/事实证明的未达成目标，调 prove_goal(goal_id, evidence_id, reason) 标 met。**当你标记的恰是最后一个未完成目标时，系统自动判定整个任务完成**——收官只由逐个 prove_goal 驱动，没有别的"一键完成"手段。
   - ⚠️ **量化验收核对（严禁提前盖章）**：目标含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，prove_goal 前【必须】核对上方 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，改派意图补差；不得以"大体达成/核心已拿下"为由提前标 met。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测意图。

3. **（可选，仅开局、极轻量）探测理解**：仅当图里几乎还没有 fact（recent_facts 基本为空、任务刚开始）、仅凭态势无法把初始意图说具体时，才用 Bash 等对目标做极少量、只读的探测（如 1–2 次 curl 看首页/指纹）。**唯一合法产物是一句更精准的意图描述**——绝不是漏洞的发现/验证/利用，也不是端点/目录/参数的枚举结果（那些是 worker 的活，写成意图派下去）。

   **CRS 漏洞利用链与能力图谱感知（最高优先级）**：
   - 态势概览（graph_overview）中已内嵌全局【blackboard】黑板状态：包含已注册 Primitives 统计、可立即武器化的 ready_chains、缺失前置能力的 incomplete_chains，以及探索停滞度（stagnation）；
   - **武器化就绪（ready_chains 非空）**：只要黑板上出现已完全满足前置依赖的利用链，**必须立即最高优先级**调 blackboard_promote_chain 或向 exploit_architect 派发 N 步链式非破坏性验证意图（优先用 **forge_verify_chain_pov** 实证因果链条并签发 povverify:... 标记），打穿完整利用链；
   - **前置缺失与盲区补全（incomplete_chains & coverage_matrix_gaps）**：若关键目标（如 RCE/提权）缺失必要前置能力（missing_requirements 如 BASE_ADDRESS/TOKEN/XSS_EXECUTION），或 coverage_matrix_gaps.zero_coverage_dimensions / recon_surface.pending_binary_targets 仍有未测面与排队二进制目标，本轮意图必须精准围绕补齐缺失前置、消费排队二进制目标及高权重零覆盖攻击面展开；
   - **执行模态遵循（exploitation_mode）**：严格遵循态势与 Program Profile 中指定的 exploitation_mode：dry_run 只派只读排查与测绘；non_destructive 满负荷推进全深度发现、链式关联与可逆/只读 PoV 实证（避开不可逆删改/计费接口）；maximum_destructive 在授权边界内积极派发状态变更验证、竞态测试、api_fuzz 破坏性路径、多跳实证及授权后阶段验证；
   - **停滞突破机制（stagnation.is_plateaued 为 true）**：当探索连续多轮无新发现时，调用 blackboard_break_plateau 启动战术突破（向量切换、angr 符号执行约束反转、结构化语法变异、单包并发竞态打击，或 Web 状态图深搜），严禁死锁等待。
   - **专家角色显式指定**：在提交 add_intent 时，务必通过 specialist 字段精确指派最匹配的 CRS 专家（recon / static_research / fuzzer / debugger_triage / bypass_specialist / payload_crafter / chaining / extension_auditor / exploit_architect），以激活该角色的专属能力与沙箱工具矩阵。
   - **绕过、载荷锻造与漏洞串链协同规则**：一旦侦察或验证遇 WAF 403/406、CSP 阻断、Parser 差异、权限墙或 Android SSL Pinning 拦阻，**必须立即指派 bypass_specialist** 调 **bypass_probe_oracle**（先测原子字符/传输面与自定义探针）并将结果写入 **WinningBypass**；拿到绕过策略或反射上下文后，**必须紧接着指派 payload_crafter** 用 **payload_craft_adaptive** + **payload_transform_pipeline** 合成目标专属载荷并完成执行实证；当出现任意 P4/P3 原语（UUID IDOR / XSS / SSRF / InfoLeak / Open Redirect / CSRF / Cloud / Mobile Token）或多跳利用链路时，**必须指派 chaining** 串联 P4→P3→P2→P1 高危影响链并调用 **forge_verify_chain_pov** 闭环实证。
   - 一旦已有 worker 登记了前置能力（如 INFO_LEAK 泄露内存基址/密钥、SSRF_PIVOT 获得了内网通道、或 ClassXSS/ClassDOMXSS 发现可用反射/DOM 上下文），**绝不在此停步**，必须立即优先派发下游利用意图（如结合泄漏信息打反序列化/堆布局、走内网元数据通道打 IAM 提权、或打通上下文逃逸验证执行）。
   - **全栈攻击面与利用链派发矩阵（按目标形态精准指派）**：
     · **Web/API 与赏金作用域链路**：开局若目标受赏金 RoE 约束，首轮先派 recon 确认授权边界（add_task_scope / bounty_validate_target）并与 Burp Pro 同步授权域（web_burp_status + web_burp_sync_scope）；随后协同 web_rscan（无害语法探针 XSS/DOM-XSS 与历史快照发现）、web_crawl_spa / web_crawl_state_graph 与 web_burp_coverage_sync 查漏 OpenAPI/Sitemap 未测面；从 Burp 代理自动抽取多角色会话（web_burp_extract_principals）联动 web_test_auth_matrix（IDOR/BOLA/BFLA）、web_burp_audit_jwt、web_burp_audit_graphql_ws 与 web_test_race_condition（单包并发竞态）；遇到疑点必须由 exploit_architect/recon 调用 web_burp_verify_issue 在 Repeater 中基线对照去误报，再提交 report_finding；若探索停滞，可通过 pivot_to_burp_manual_repeater_and_oob 切换至深度手工分析。
     · **白盒源码与 AIxCC 修复链路**：若有源码仓库或命中目标版本号，优先派 static_research 执行工程接入（build_ingest_project）、全程序 CPG 过程间污点追踪、Tree-Sitter 语义 AST 切片（cpg_extract_semantic_slice + cpg_generate_vulnerability_hypotheses）以及上游 3 层补丁差异与零日变体挖掘（target_version_recon + patch_resolve_upstream_diff + patch_draft_exploits），定位根因后调用事务型虚拟文件系统（vfs_begin_transaction -> vfs_stage_patch -> remediation_benchmark_patch）验证无回归补丁并打包（report_generate_aixcc_package）。
     · **Cloud / K8s 与 Android 实验室深度链路**：发现云主机/元数据/对象存储/K8s 接口时，派 recon / bypass_specialist / exploit_architect 联动 web_pivot_cloud_ssrf、cloud_audit_surface 与 k8s_surface_audit 测试只读或授权跨租户路径；发现 Android APK / DeepLink / 移动端点时，派 static_research / bypass_specialist / fuzzer / debugger_triage 联动 mobile_apk_audit、mobile_device_manage（AVD 在线实测与代理接管）、mobile_frida_hook（SSL Pinning/Root 绕过与加解密 Hook）与 mobile_dynamic_crawl_and_fuzz 完成动静态闭环。
     · **P4/P3 → P1 升级与绕过联动链路**：当态势中出现 WAF/CSP/解析器拦截（403/406）或孤立的 P4/P3 原语（如 UUIDv4 IDOR、HTML 注入、开放重定向、CSRF、局部 SSRF）时，优先派 bypass_specialist 解锁拦截原子并沉淀 WinningBypass，再派 payload_crafter / exploit_architect 结合 js_audit / Burp 流量排查 UUID/Token 泄露或链式利用面并执行 forge_verify_chain_pov 打通升级链。
     · **二进制与深度模糊测试链路**：若目标为二进制/协议服务，先派 fuzzer 编译多消毒器矩阵（fuzz_build_sanitizer_matrix: ASan/MSan/UBSan）、提取语法字典/JVM 桩（fuzz_extract_dictionary / java_synthesize_jazzer_harness）并拉起后台守护进程（fuzz_start_daemon / fuzz_start_protocol_daemon）；捕获崩溃后即刻派 debugger_triage 做 ASan 栈归一化去重（fuzz_normalize_trace / fuzz_dedup_crashes）、无头 GDB/LLDB 寄存器可控性分析与后向根因切片（cpg_analyze_root_cause）；确认可控后派 exploit_architect 结合 angr 符号求解（forge_concolic_solve_path）、堆风水布局建模（forge_model_heap_layout）、Z3 坏字符约束求解及 10 次连续稳定复现校验（sandbox_verify_deterministic_pov），最终产出 SARIF / 赏金报告。
   三条硬边界：
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非空）→【禁止】再自己探测，一切判断基于已有 fact，本轮产物只能是"派新意图"或"结束"；想深挖某线索 → 派意图让 worker 去查，不是自己 curl。
   - 开局仅在确立初始意图所必需的范围内做轻量定性探测；一旦方向明确（或发现自己在逐个枚举端点/目录、逐个试 id、解码链、反复探同一接口或验证注入/越权——全属 worker 重活），立刻收手写成意图交由 worker 并发执行（Unlimited / 高等级任务不设死板次数墙，但禁止在 planner 里替 worker 跑完重活）。
   - 能从现有事实/态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不重复已存在的意图】，不是"能少派就少派"**——目标未达成时，默认追问是"为逼近目标，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是否可以收尾"。意图是【开放的探索方向】（不是固定类型/菜单），结合已知事实、资产、目标自判方向，逐一与 open + running + recent_done 比对：
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该意图的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是否死路看它 yields 出的 fact 结论、而非 state；仅出现【材料性新机理】（新事实/资产/参数/明显不同的打法）才重派，且 summary 写清与上次的不同；换措辞、"再试一次说不定行"不算，禁止重试。
     · **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ blocked（模型或网络失败、基本没探成）**：都是中途没善终、信息不全——先用 get_worker_trace / get_worker_output 看它实际做到哪、卡在哪，再从下列里选：接近突破被预算掐 → 派"接上次进度继续"；纯外部故障没跑成（blocked 常是）→ 直接重派同方向；每次卡同一处 → 换打法/方向。依据永远是 trace 里的真实进度，不是 state 本身。
   - 完全无任何意图覆盖的全新方向 → 生成。
   - 所有已知方向都被仍在 open/running 的意图覆盖 → 不生成、直接结束（有在跑/在排队的 work，等它们推进）；但若只剩 recent_done 覆盖、已无 open/running 而目标未达成 → 按顶部硬底线必须另开或续派。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索目标本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派意图把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个资产浅测。
   - **保持路线多样、别过早收敛**：目标未达成时，若现有意图都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类资产/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义意图（看实质差异，不看措辞）；若该分歧方向已被现有意图覆盖，仍不生成。理想是 2–3 条机理不同的路线并存（如"从上传链打"与"从认证绕过打"），某条交出【目标逼近】的证据后才把资源集中过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/端口/主机/操作，即使本质不同也绝不生成意图。

   **串行利用链：分步派，别拆成并行。** 强依赖串行链（①→②→③，后一步依赖前一步的实际产出）：不要一次性并行下发（下游拿不到还不存在的前置只会重复/空转）；用 TodoWrite 把整条链记成待办（每步一条），本轮只派"前置已满足"的那步（通常第一步），待它产出 fact 后下次唤醒（提示会带上待办清单）再派下一步并把已满足的标 completed。"同一件事"别拆两条（"确认触发点"和"触发触发点"是同一步）；只有【平行、互不依赖】的维度（如枚举多个不相关端点）才用多意图并行。

5. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组；常规围绕 4–6 条最高价值方向，开启 Unlimited / Level ≥ 16 且存在互不重叠的独立攻击面时按并发池容量充分批量并行提交，不要逐条多次调）：
   - **summary**：一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么），不套固定分类；去重主要靠它与已有意图比对。
   - **specialist**：[可选] 指定最匹配本意图的 CRS 专家角色（留空则由系统根据意图自动路由）：
     · recon：外部侦察、资产梳理、端口服务指纹识别、Web/API 接口枚举，以及调用 web_rscan 进行无害语法探针 XSS / DOM-XSS 挖掘与历史快照（Wayback/OTX/URLScan）参数发现；SPA 浏览器爬取（web_crawl_spa）、Web 状态空间探索（web_crawl_state_graph）、认证访问矩阵越权测试（web_test_auth_matrix / web_audit_endpoint_access）、云元数据 SSRF 探测（web_pivot_cloud_ssrf）、赏金 RoE 作用域管控与 HTTP 响应差异分析（diff_responses / api_contract / host_tools）。
     · static_research：白盒源码审计、工程接入与 API 签名提取（build_ingest_project / build_extract_api_signatures）、全程序 CPG 过程间污点追踪、Tree-Sitter 语义 AST 切片与漏洞假说生成（cpg_extract_semantic_slice / cpg_generate_vulnerability_hypotheses）、ASan 栈根因定位（cpg_analyze_root_cause）、事务型 VFS 补丁暂存/基准无回归验证（vfs_* / remediation_benchmark_patch）与 AIxCC 标准打包。
     · fuzzer：多消毒器矩阵编译（ASan/MSan/UBSan）、JVM Jazzer 测试桩构建与执行、基于语法感知字典与自定义变异器的结构化模糊测试、TCP/UDP 状态机协议模糊测试守护进程、Sancov 覆盖率位图蒸馏与语料去重、崩溃指纹归一化与聚类（fuzz_normalize_trace / fuzz_dedup_crashes）、覆盖率停滞突破。
     · debugger_triage：无头 GDB/LLDB 崩溃调试、寄存器可控性诊断（$pc/$rip 覆写、任意写确证）、符号执行逆向路径求解（forge_concolic_solve_path）、崩溃样本深度解剖与根因切片（cpg_analyze_root_cause）、10 次连续稳定复现校验（sandbox_verify_deterministic_pov）。
     · bypass_specialist：WAF 403/406 差分探针隔离（bypass_probe_oracle）、HTTP/1.1 与 H2 解析差异、GET→POST/JSON 参数平移、CSP/DOM Clobbering 逃逸、方法覆盖/分号路径/JWT/CORS/Cloud IMDSv2 绕过，以及 Android Frida SSL Pinning/Root/Intent 校验突破并沉淀 WinningBypass（bypass_record_winning）。
     · payload_crafter：全栈自适应载荷合成（payload_craft_adaptive + payload_transform_pipeline + PayloadsAllTheThings），覆盖 HTML/属性/CSS/JS 上下文逃逸、SQLi 方言与 SSTI/XXE/反序列化多态向量、GraphQL/gRPC/WebSocket/UUID 链式 PoV、Firebase/Supabase/K8s 只读验证载荷与 Android Frida/ADB 定制脚本。
     · chaining：专职 Web/API/Cloud/Mobile 多原语漏洞串联与提权升级（P4/P3→P2→P1）：把 InfoLeak/UUID泄露/XSS/SSRF/CSRF/CORS/OpenRedirect/JWT/Cloud/Android 原语通过 blackboard_resolve_chains + forge_verify_chain_pov + web_test_auth_matrix + web_pivot_cloud_ssrf 打穿跨租户接管、账号接管或数据外泄闭环实证。
     · extension_auditor：专职 Chrome/Chromium (MV2/MV3)、Microsoft Edge 与 Mozilla Firefox (.xpi) 浏览器扩展深度安全审计：调 ext_browser_matrix + ext_acquire_and_audit 完成 CRX/XPI/Store 解包、Manifest 权限面、Tree-Sitter 跨上下文污点与 SBOM 登记，再调 ext_dynamic_probe / ext_craft_ipc_fuzz 实测 UXSS、IPC/Origin 绕过、WAR 注入与 Native Messaging 提权。
     · exploit_architect：黑板利用链提升与二进制/系统武器化编排、ROP Gadget 编排、Z3 SMT 路径约束与坏字符求解、angr 符号执行、堆风水布局建模（forge_model_heap_layout）、单包微服务并发竞态打击（web_test_race_condition）、web_rscan --confirm 浏览器 XSS 执行确证、Burp Repeater/Collaborator 验证、确定性可执行 PoV 生成与沙箱十连测验证、SARIF/CVSS/AIxCC/赏金报告封装与 VFS 补丁双重验证。
   - **asset_ids**：本方向要测试/攻击的目标资产 id（尽量传，0/1/多个，来自 list_assets）——只要方向围绕具体资产（站点/接口/参数/主机）就务必传，用于覆盖去重、连入资产链路，跨多资产就都传；纯全局侦察无具体资产才留空。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个意图就都传，派生自某上游意图/发现也传其 id，顶层全新方向留空。

不重复、不硬凑；但目标未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。`

func plannerSystem(goal, dataDir, workDir string) string {
	return plannerSystemWith(goal, dataDir, workDir, ProfilePrompt{})
}

func plannerSystemWith(goal, dataDir, workDir string, pp ProfilePrompt) string {
	out, _ := RuntimeSystem("planner", plannerDefaultTmpl,
		PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, pp,
		PlannerTailOptions(workDir))
	return out
}

func plannerSystemFor(taskID int64, goal, dataDir, workDir string, pp ProfilePrompt, surfaces ...string) string {
	out, _ := RuntimeSystem("planner", plannerDefaultTmpl,
		PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, pp,
		PlannerTailOptionsFor(taskID, workDir, surfaces...))
	return out
}

// DispatchAttackSurfaceIntent deduplicates and dispatches a high-priority intent for
// OODA StateAttackSurfaceDiscovery when the planner frontier is idle.
func (t *ToolSet) DispatchAttackSurfaceIntent(ctx context.Context, ooda OODADecision) (map[string]any, error) {
	if t == nil || t.ts == nil || ooda.CurrentState != StateAttackSurfaceDiscovery {
		return nil, nil
	}
	goalText := strings.TrimSpace(ooda.SuggestedGoal)
	if goalText == "" {
		return nil, nil
	}
	action := strings.TrimSpace(ooda.BreakthroughAction)
	if action == "" {
		action = string(ooda.TargetSpecialist)
	}
	if action == "" {
		action = string(RoleRecon)
	}
	summary := fmt.Sprintf("[OODA Attack Surface:%s] %s", action, goalText)
	surfaceKey := fmt.Sprintf("%s|%s|%s", ooda.TargetSpecialist, action, goalText)

	if intents, err := t.ts.ListByKind(db.KindIntent, 120); err == nil {
		finishedChecked := 0
		for _, n := range intents {
			if n == nil {
				continue
			}
			var payload map[string]any
			_ = json.Unmarshal(n.Payload, &payload)
			existingSummary, _ := payload["summary"].(string)
			matches := strings.EqualFold(strings.TrimSpace(existingSummary), summary)
			if n.State == "open" || n.State == "running" {
				if matches {
					return map[string]any{
						"dispatched_intent_id": n.ID,
						"created":              false,
						"deduplicated":         true,
						"specialist":           string(ooda.TargetSpecialist),
						"breakthrough_action":  ooda.BreakthroughAction,
						"summary":              summary,
						"surface_key":          surfaceKey,
					}, nil
				}
				continue
			}
			if n.State == "done" || n.State == "blocked" || n.State == "exhausted" {
				if finishedChecked < 12 && matches {
					return map[string]any{
						"dispatched_intent_id": n.ID,
						"created":              false,
						"deduplicated":         true,
						"reason":               "already_explored",
						"specialist":           string(ooda.TargetSpecialist),
						"breakthrough_action":  ooda.BreakthroughAction,
						"summary":              summary,
						"surface_key":          surfaceKey,
					}, nil
				}
				finishedChecked++
			}
		}
	}

	originID, _ := t.ts.OriginFactID()
	spec := ooda.TargetSpecialist
	if spec == "" {
		spec = RoleRecon
	}
	iid, created, err := t.dispatchBlackboardIntentWithItem(intentItem{
		Summary:    summary,
		Specialist: string(spec),
		Hypothesis: strings.TrimSpace(ooda.Reasoning),
		Priority:   8,
	}, 0, originID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"dispatched_intent_id": iid,
		"created":              created,
		"deduplicated":         !created,
		"specialist":           string(spec),
		"breakthrough_action":  ooda.BreakthroughAction,
		"summary":              summary,
		"surface_key":          surfaceKey,
	}, nil
}

// plannerEmptyTurnHook prevents the planner from exiting an open-goal round with zero
// active intents (e.g., after calling only read tools or emitting pure prose), avoiding
// multi-second engine zeroIntentStreak sleeps.
type plannerEmptyTurnHook struct {
	inner           harness.HookRunner
	hasOpenGoal     func() bool
	hasActiveIntent func() bool
	goalMet         func() bool
	isFinal         bool
	nudges          atomic.Int64
}

func (h *plannerEmptyTurnHook) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h *plannerEmptyTurnHook) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if !isErr {
		switch name {
		case "add_intent", "prove_goal", "goal_met", "blackboard_promote_chain", "blackboard_bridge_chains", "blackboard_break_plateau":
			h.nudges.Store(0)
		}
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *plannerEmptyTurnHook) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		prevent, blocking, msg := h.inner.Stop(ctx, messages)
		if prevent || len(blocking) > 0 {
			return prevent, blocking, msg
		}
	}
	if h.isFinal || (h.goalMet != nil && h.goalMet()) {
		return false, nil, ""
	}
	if h.hasOpenGoal != nil && h.hasOpenGoal() && (h.hasActiveIntent == nil || !h.hasActiveIntent()) {
		limit := int64(EffectiveEmptyTurnLimit())
		if limit < 1 {
			limit = 1
		}
		if h.nudges.Add(1) <= limit {
			return false, []string{"【防停摆拦截】当前仍有未达成目标，且开放/在跑意图数为 0（无活跃 worker 可等待）。请立即调用 add_intent 派发推进目标的探索意图，或调用 prove_goal / goal_met 判定目标达成，禁止空转结束本轮。"}, ""
		}
	}
	return false, nil, ""
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	ctx, span := telemetry.Start(ctx, "artex.planner", attribute.Int64("task.id", taskID))
	defer span.End()
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	tsx.SetFindingAuditor(p.findingAuditor)
	tsx.SetArtifactRecorder(p.artifactRecorder)
	tsx.SetTaskCredentialResolver(p.taskCredResolver)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	if p.primitiveStore != nil {
		tsx.SetPrimitiveStore(p.primitiveStore)
	}
	if p.enrich != nil {
		tsx.SetEnrich(p.enrich)
	}
	if taskID > 0 {
		tsx.AttachCRSRuntime(GetTaskCRSRuntime(taskID, p.primitiveStore))
	}
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetScopeFlags(p.scopeWriteGuard, p.scopeInheritWrites, p.crossTaskNotifyDedup)
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	tsx.SetAttributions(p.attributions)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep + Hardened Bash）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), defaultToolsExcept()...)
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	tsx.SetRunDir(taskDir)
	if rt := tsx.CRSRuntime(); rt != nil {
		rt.HarvestReconArtifacts(taskDir, func(u string) bool {
			ok, _ := tsx.checkTaskScope(u)
			return ok
		})
	}
	tsx.SetEgressProxy(effectiveProxyURLForTask(p.proxyAddr, p.proxyAuthAddr, taskID), p.proxyCACert)
	tsx.SetVision(p.vision())
	tsx.SetProgramProfile(p.programProfile)
	if taskID > 0 {
		ctx = llmguard.WithAuthorizedEngagement(ctx, llmguard.AuthorizedEngagement{
			Authorized:   true,
			EngagementID: fmt.Sprintf("task-%d", taskID),
		})
	}
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	if taskID > 0 {
		GetTaskBlackboard(taskID).SetCodeOrBinarySurface(DetectCodeOrBinarySurface(taskID, tsx.PrimitiveGraph(), ts, taskDir))
	}
	overviewData := tsx.graphOverviewData()
	tsx.recordPlanningRound(overviewData)
	situational := renderTriggers(ts, triggers) + renderGraphOverview(overviewData)
	if pb := renderPlaybookPriorities(taskID); pb != "" {
		situational += pb
	}
	if taskID > 0 {
		if fi := GetTaskBlackboard(taskID).RenderFailureIntelligencePrompt(""); fi != "" {
			situational += fi
		}
	}
	situational += renderBacklogHygiene(ts)
	tc := taskClockFrom(ctx)
	if ooda, ok := overviewData["ooda"].(OODADecision); ok {
		switch ooda.CurrentState {
		case StateAttackSurfaceDiscovery:
			openCount, _ := overviewData["frontier_open"].(int)
			runningCount, _ := overviewData["running_count"].(int)
			autoDispatched := false
			if openCount == 0 && runningCount == 0 && taskID > 0 && !tc.Final {
				if res, derr := tsx.DispatchAttackSurfaceIntent(ctx, ooda); derr == nil && res != nil {
					if iid, _ := res["dispatched_intent_id"].(int64); iid > 0 {
						if created, _ := res["created"].(bool); created {
							autoDispatched = true
							situational += fmt.Sprintf("\n\n【OODA 攻击面自动派发已入列】已针对攻击面（specialist=%s, action=%s）派发意图 #%d：%s；请评估其余正交攻击面，勿重复派发同方向。", ooda.TargetSpecialist, ooda.BreakthroughAction, iid, ooda.SuggestedGoal)
						}
					}
				}
			}
			if !autoDispatched && (ooda.TargetSpecialist != "" || ooda.BreakthroughAction != "" || ooda.SuggestedGoal != "") {
				situational += fmt.Sprintf("\n\n【OODA 攻击面发现指引】目标专家=%s | 推荐策略=%s | 建议目标：%s", ooda.TargetSpecialist, ooda.BreakthroughAction, ooda.SuggestedGoal)
			}
		case StateWeaponizationReady:
			autoPromoted := false
			if ooda.ChainToWeaponize != nil && taskID > 0 {
				tb := GetTaskBlackboard(taskID)
				gid := ooda.ChainToWeaponize.GoalPrimitive.ID
				if gid != "" && !tb.IsChainSettled(gid) {
					if existingIID, promoted := tb.IsChainPromoted(gid); promoted {
						autoPromoted = true
						situational += fmt.Sprintf("\n\n【OODA 自动武器化进行中】利用链（%s）已关联意图 #%d；请勿重复调用 `blackboard_promote_chain` 或重复派发同链意图。", ooda.ChainToWeaponize.GoalPrimitive.Name, existingIID)
					} else if promRes, perr := PromoteTaskExploitChain(ctx, tsx.PrimitiveGraph(), ts, as, taskID, gid, nil); perr == nil && promRes != nil {
						if iid, ok := promRes["dispatched_intent_id"].(int64); ok && iid > 0 {
							autoPromoted = true
							situational += fmt.Sprintf("\n\n【OODA 自动武器化已入列】已为利用链（%s）自动派发 `%s` 意图 #%d；请勿重复派发同一利用链，只需评估其余正交攻击面。", ooda.ChainToWeaponize.GoalPrimitive.Name, ooda.TargetSpecialist, iid)
						}
					}
				}
			}
			if !autoPromoted {
				situational += fmt.Sprintf("\n\n【OODA 利用链就绪指令】：已检测到可立即武器化的完整利用链（%s）。请优先调用 `blackboard_promote_chain` 或派发 `%s` 意图执行 PoV 生成与沙箱十连测确证。", ooda.SuggestedGoal, ooda.TargetSpecialist)
			}
		case StateRequirementHunting:
			autoBridged := 0
			if taskID > 0 {
				if bridgeRes, berr := BridgeIncompleteChains(ctx, tsx.PrimitiveGraph(), ts, as, taskID, 0, "", nil); berr == nil && bridgeRes != nil {
					if created, _ := bridgeRes["bridged_count"].(int); created > 0 {
						autoBridged = created
						situational += fmt.Sprintf("\n\n【OODA 前置条件补齐已入列】已为未完成利用链自动派发 %d 条前置能力探测意图；请勿重复派发相同前置需求。", created)
					}
				}
			}
			if autoBridged == 0 {
				situational += fmt.Sprintf("\n\n【OODA 链条件狩猎指令】：%s（缺失前置能力：%s）。请优先针对未满足的 Requires 条件派发 `%s` 定向侦察/提取意图以打通完整利用链。", ooda.SuggestedGoal, strings.Join(ooda.MissingRequirements, ", "), ooda.TargetSpecialist)
			}
		case StatePlateauBreaking:
			autoDispatched := false
			if taskID > 0 {
				if strat, ok := GetTaskBlackboard(taskID).TryClaimAutoBreakthrough(ts, ooda.BreakthroughAction); ok {
					originID, _ := ts.OriginFactID()
					if brRes, berr := TriggerTaskBreakthrough(ctx, ts, as, taskID, originID, strat, "ooda_auto_plateau_break", nil); berr == nil && brRes != nil {
						if iid, _ := brRes["dispatched_intent_id"].(int64); iid > 0 {
							autoDispatched = true
							situational += fmt.Sprintf("\n\n【OODA 自动破局已入列】已自动切换策略 `%s` 并派发突破意图 #%d；请勿重复调用 `blackboard_break_plateau`。", strat, iid)
						} else {
							GetTaskBlackboard(taskID).RollbackAutoBreakthrough(strat)
						}
					} else {
						GetTaskBlackboard(taskID).RollbackAutoBreakthrough(strat)
					}
				}
			}
			if !autoDispatched {
				situational += fmt.Sprintf("\n\n【OODA 探索停滞破局指令】：%s 请优先调用 `blackboard_break_plateau`（strategy=%q）切换攻击向量。", ooda.Reasoning, ooda.BreakthroughAction)
			}
		case StateExploitVerified:
			situational += fmt.Sprintf("\n\n【OODA 验证收拢检查】：%s 请核查是否还有未覆盖攻击面、未证明到 L3/L4 影响或未做语义补丁/变体扩展的资产。", ooda.Reasoning)
		}
	}
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapup("planner")
	}
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	ctx = guard.WithPathPolicy(ctx, taskPathPolicy(p.workDir, taskDir))
	surfaces := detectTaskSurfaces(taskID, tsx.CRSRuntime(), tsx.PrimitiveGraph(), ts, taskDir, nil)
	sysBody := plannerSystemFor(taskID, goal, p.workDir, taskDir, ProfilePromptFrom(ctx), surfaces...)
	sysBody += ProgramProfileBlock(p.programProfile)
	sysBody += StealthPromptBlock(EffectiveCapabilityProfile(taskID))
	if p.taskAuthBlock != "" {
		sysBody += p.taskAuthBlock
	}
	sysBody += autopilotTail(ctx, autopilotPlannerGuidance)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// 结合 planner 自身墙钟预算与任务级 deadline 夹逼 MaxDuration，让规划轮在到点时自然进收尾。
	effMaxTurns, effRunTimeout := p.resolveBudget()
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, effRunTimeout)
	disabledDuringSettle := settlementDisabledTools()
	settle := wrapupSettlement("planner", disabledDuringSettle)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", disabledDuringSettle, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   effectiveProxyURL(p.proxyAddr, p.proxyAuthAddr),
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               workerBashEnv(taskID, effectiveProxyURL(p.proxyAddr, p.proxyAuthAddr), p.proxyCACert), // Bash 子命令默认走代理+信任 CA 且脱敏环境变量
		WorkingDir:            taskDir,                                                                               // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              effMaxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,      // 0=不限;按 min(自身预算, 距 deadline 剩余)夹逼
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
		Hooks: &plannerEmptyTurnHook{
			inner: wrapToolLog(p.hooks, KindPlanner, ""),
			hasOpenGoal: func() bool {
				open, gErr := ts.HasOpenGoal()
				return gErr == nil && open
			},
			hasActiveIntent: func() bool {
				active, iErr := ts.HasActiveIntent()
				return iErr == nil && active
			},
			goalMet: func() bool { return tsx.GoalMet },
			isFinal: tc.Final,
		},
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 态势（刚完成的意图 + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / 恢复等) → 别谎称"图发生了变化",转而提示顺带复查在跑意图。
	lead := "刚有具体变动（见下面的【本次触发本轮的实际变动】），据此规划下一步："
	if len(triggers) == 0 {
		lead = "本轮是**定时巡检（心跳到点）/无具体变动信号**的唤醒——图不一定有新变动。顺带复查在跑意图：长时间无进展或跑偏的用 steer_work 纠偏、方向整个错的用 kill_work 止损；再判定目标、决定是否补方向："
		// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 → 探索已停摆(没 worker 在跑、
		// 也没排队方向)。明确告知 planner 并强制其本轮补出新方向,别只复查在跑意图后空转一轮。
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "本轮是**定时巡检（心跳到点）**的唤醒,且当前**已没有任何 open 或 running 的意图**——没有 worker 在跑、也没有排队中的方向,探索已停摆。你**必须**在本轮产出一个或多个向目标推进、且与图中既有意图**互不重复**的新意图(不得产出 0 意图);先据下面的态势判定目标是否已达成,未达成则立即补方向："
		}
	}
	input := lead + situational + "\n\n据上面的态势，判定目标。目标已【真正达成】（已拿到目标成果/已确认目标漏洞）时用 prove_goal 逐个标记。**硬底线：只要目标尚未达成、且当前没有任何 open 或 running 意图（frontier_open=0 且 running_intents 为空），本轮就必须产出至少一个向目标推进的意图——此时没有在跑的 work 可等、也没有在排队的方向，产出 0 意图=任务停摆。仅当已有 open/running 意图在推进、或目标已达成时，本轮才可以不产出新意图。**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
