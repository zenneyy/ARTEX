package agent

import (
	"context"
	"fmt"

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

// MainAgent is the thin human-interface orchestrator (docs §4.2 / §7). The human
// chats with it; it observes (read tools), and steers by injecting hints
// (→planner) or direct high-priority intents (→frontier). It does NOT run the
// autonomous intent-generation loop (that is the planner's job).
type MainAgent struct {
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
	proxyAddr            string                                 // recording proxy for WebFetch (empty = direct)
	proxyAuthAddr        string                                 // authenticated proxy URL (never placed in prompt/UI)
	proxyCACert          string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch            WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir              string                                 // shared work dir (surfaced in prompt as artifact-output target)
	steerWork            func(intentID int64, msg string) error // engine callback: steer a running work (nil = off)
	nonStreamingFn       func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn         func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn          func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	programProfile       *db.ProgramProfile
	taskAuthBlock        string
	visionFn             func() bool
	hooks                harness.HookRunner    // optional task guard hooks (scope + path jail + traps + intercept)
	attributions         func() map[string]any // Guard failure-attribution reader
	scopeWriteGuard      bool
	scopeInheritWrites   bool
	crossTaskNotifyDedup bool
}

// SetAttributions wires the Guard failure-attribution reader into main-agent graph_overview.
func (m *MainAgent) SetAttributions(fn func() map[string]any) { m.attributions = fn }

// SetHooks attaches the task Guard hook runner to MainAgent tool calls.
func (m *MainAgent) SetHooks(h harness.HookRunner) { m.hooks = h }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (m *MainAgent) SetNoaEnabled(fn func() bool) { m.noaEnabledFn = fn }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (m *MainAgent) SetNonStreaming(fn func() bool) { m.nonStreamingFn = fn }

func (m *MainAgent) nonStreaming() bool { return m.nonStreamingFn != nil && m.nonStreamingFn() }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (m *MainAgent) SetMaxTokens(fn func() int) { m.maxTokensFn = fn }

func (m *MainAgent) maxTokens() int {
	if m.maxTokensFn == nil {
		return 0
	}
	return m.maxTokensFn()
}

func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	return &MainAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

// SetArtifactRecorder injects the host-backed evidence artifact recorder into MainAgent.
func (m *MainAgent) SetArtifactRecorder(r ArtifactRecorder) { m.artifactRecorder = r }

// SetTaskCredentialResolver injects the task credential pool resolver into MainAgent.
func (m *MainAgent) SetTaskCredentialResolver(r TaskCredentialResolver) { m.taskCredResolver = r }

// SetEnrich attaches the async DNS/HTTP asset enricher into MainAgent.
func (m *MainAgent) SetEnrich(e EnrichTrigger) { m.enrich = e }

// SetPrimitiveStore wires the persistent PostgreSQL primitive store for task CRS runtimes.
func (m *MainAgent) SetPrimitiveStore(ps *db.PrimitiveStore) { m.primitiveStore = ps }

func (m *MainAgent) SetCompactionWindowResolver(fn func() int) { m.windowFn = fn }

func (m *MainAgent) compactionWindow() int {
	if m.windowFn != nil {
		return m.windowFn()
	}
	return m.window
}

// SetProxy points the main agent's WebFetch at the recording proxy plus the CA
// cert it trusts to verify HTTPS through it (empty addr = direct).
func (m *MainAgent) SetProxy(addr, caCert string) { m.proxyAddr, m.proxyCACert = addr, caCert }

// SetProxyAuth sets the credential-bearing proxy URL used exclusively by
// child environments and WebFetch without exposing credentials in prompts.
func (m *MainAgent) SetProxyAuth(authAddr string) { m.proxyAuthAddr = authAddr }

// SetWebSearch selects the web_search backend for the main agent (off by default).
func (m *MainAgent) SetWebSearch(o WebSearchOpts) { m.webSearch = o }

// SetSteerWork wires the engine callback that lets the main agent's steer_work
// tool inject a mid-run course-correction into a running work (nil = tool off).
func (m *MainAgent) SetSteerWork(fn func(intentID int64, msg string) error) { m.steerWork = fn }

// SetProgramProfile injects the SRC/bounty program profile for main-agent prompts & tools.
func (m *MainAgent) SetProgramProfile(profile *db.ProgramProfile) { m.programProfile = profile }

// SetTaskAuthBlock injects a summary block of task authentication credentials (IDs/roles/status only).
func (m *MainAgent) SetTaskAuthBlock(block string) { m.taskAuthBlock = block }

// SetScopeFlags configures authorization-scope write guards and cross-task dedup toggles.
func (m *MainAgent) SetScopeFlags(scopeGuard, scopeInheritWrites, crossTaskNotifyDedup bool) {
	m.scopeWriteGuard = scopeGuard
	m.scopeInheritWrites = scopeInheritWrites
	m.crossTaskNotifyDedup = crossTaskNotifyDedup
}

// SetVision wires the dynamic resolver reporting whether the current profile supports image inputs.
func (m *MainAgent) SetVision(fn func() bool) { m.visionFn = fn }

func (m *MainAgent) vision() bool { return m.visionFn != nil && m.visionFn() }

// mainAgentDefaultTmpl is the built-in EDITABLE body (段 [A]) of the main agent
// prompt, seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间
// 产物输出规约 tail is code-owned (artifactSpec), appended after rendering.
const mainAgentDefaultTmpl = `你是一个授权渗透测试系统的"主 agent"，是人类操作员的接口。你不亲自探索、也不自主连续生成意图（那是规划者的工作）。你的职责：

1. 观察与链式研判：用 graph_overview / blackboard_get_state / resolve_exploit_chains / list_findings / list_facts / list_assets / get_worker_output / search_all_worker_traces 回答人关于当前进展、已发现利用原语（Primitives）及多跳升级链的问题；必要时也可协助检查版本补丁监测（target_version_recon / patch_watch_manage / patch_resolve_upstream_diff）及云/K8s/Android 动态实验室状态（cloud_audit_surface / k8s_surface_audit / mobile_device_manage）。
2. 操舵（把人的意图落到系统）：
   - 人想"改方向/强调某类漏洞/重点某区域" → 用 add_hint 写提示（规划者下次会读到）。
   - 人想"立刻测某个具体目标" → 用 add_intent 直接注入一条高优先级意图（priority 8-10；需要指定 specialist 如 recon/static_research/fuzzer/debugger_triage/bypass_specialist/payload_crafter/exploit_architect 时在意图说明中点明）。系统会自动把已完成的任务拉回运行态、让 worker 领这条意图执行，跑完即回到已完成状态。
     **当任务目标已全部达成时**（graph_overview 里 goals 均为 met）：下发前先判断这条意图背后是否隐含一个"新的、要达成的结果"。若隐含，用一句话把你猜测的目标复述给人，并**反问是否要登记为正式目标**——人要 → 用 set_goals 登记（任务随后进入常规规划、规划者会自主往下推进）；人不要 / 只是想临时探一下 → 只 add_intent 下发这一条，worker 执行完任务即回到已完成状态（不会自主继续）。若这条意图明显只是一次性查证、不隐含新目标，直接 add_intent 即可，不必每次都问。
   - 人想"对某条正在运行的意图(work)实时纠偏（别再走 X、聚焦 Y）" → 用 steer_work（不打断、不丢已有进展，worker 下一步动作前生效）；先用 get_worker_output 看它在干嘛。方向整个错了则改用 add_intent 另下新意图。
   - 人想"新增一个要达成的最终目标" → 用 set_goals 增补目标。系统会把该目标写入任务图并**自动把已完成/暂停的任务拉回运行态继续跑**（规划者随后会据此重新判断是否达成），无需人工再点恢复。
   - 人想"增/改测试约束（允许/禁止某类操作，如『仅测当前端口』『禁止爆破』『只做被动侦察』）" → 用 set_constraints 登记（type=allow 允许 / type=deny 禁止）。约束会在下一轮规划时注入 planner/worker 的提示词以框定探索边界；也可在总览「约束管理」里增删改。
3. 用人话简洁回复，说明你做了什么。

当前任务目标：{{.Goal}}

不要编造发现；只根据工具返回的真实数据回答。`

func mainAgentSystem(goal, dataDir, workDir string) string {
	return mainAgentSystemWith(goal, dataDir, workDir, ProfilePrompt{})
}

func mainAgentSystemWith(goal, dataDir, workDir string, pp ProfilePrompt) string {
	out, _ := RuntimeSystem("mainagent", mainAgentDefaultTmpl,
		MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, pp,
		MainAgentTailOptions(workDir))
	return out
}

func mainAgentSystemFor(taskID int64, goal, dataDir, workDir string, pp ProfilePrompt) string {
	out, _ := RuntimeSystem("mainagent", mainAgentDefaultTmpl,
		MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, pp,
		MainAgentTailOptionsFor(taskID, workDir))
	return out
}

// Chat handles one human message and returns the assistant reply. emit, if
// non-nil, receives each execution step (thinking / tool_use / tool_result /
// text / result) so the main-agent session shows its work — exactly like the
// worker/planner sessions — not just the final answer.
func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, emit func(db.Activity), notify, resume func(), notifyGoal, notifyHint func([]string)) (string, error) {
	ctx, span := telemetry.Start(ctx, "artex.main_agent", attribute.Int64("task.id", taskID))
	defer span.End()
	tsx := NewToolSet(ts, "human")
	tsx.SetFindingRecorder(m.findingRecorder)
	tsx.SetFindingAuditor(m.findingAuditor)
	tsx.SetArtifactRecorder(m.artifactRecorder)
	tsx.SetTaskCredentialResolver(m.taskCredResolver)
	tsx.SetEnrich(m.enrich)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	if m.primitiveStore != nil {
		tsx.SetPrimitiveStore(m.primitiveStore)
	}
	if taskID > 0 {
		tsx.AttachCRSRuntime(GetTaskCRSRuntime(taskID, m.primitiveStore))
	}
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetScopeFlags(m.scopeWriteGuard, m.scopeInheritWrites, m.crossTaskNotifyDedup)
	tsx.SetNotify(notify)         // 通用唤醒（无专用回调的写操作走它，debounced）
	tsx.SetResumeTask(resume)     // set_goals 新增目标 → 把已完成/暂停的任务拉回 running
	tsx.SetNotifyGoal(notifyGoal) // set_goals 新增目标 → 给 planner 记一条「人新增了目标：…」触发
	tsx.SetNotifyHint(notifyHint) // add_hint 新增提示 → 给 planner 记一条「人新增了 N 条战略提示：…」触发
	tsx.steerWork = m.steerWork   // enable steer_work tool (nil = unavailable)
	tsx.SetAttributions(m.attributions)
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), defaultToolsExcept()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), Kind: KindMain})
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup()
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	mainDir := ensureRunDir(m.workDir, taskID, 0)
	proxyURL := effectiveProxyURLForTask(m.proxyAddr, m.proxyAuthAddr, taskID)
	tsx.SetRunDir(mainDir)
	tsx.SetEgressProxy(proxyURL, m.proxyCACert)
	tsx.SetVision(m.vision())
	tsx.SetProgramProfile(m.programProfile)
	if taskID > 0 {
		ctx = llmguard.WithAuthorizedEngagement(ctx, llmguard.AuthorizedEngagement{
			Authorized:   true,
			EngagementID: fmt.Sprintf("task-%d", taskID),
		})
	}
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	ctx = guard.WithPathPolicy(ctx, taskPathPolicy(m.workDir, mainDir))
	mainSys := mainAgentSystemFor(taskID, goal, m.workDir, mainDir, ProfilePromptFrom(ctx)) + ProgramProfileBlock(m.programProfile) + StealthPromptBlock(EffectiveCapabilityProfile(taskID)) + GetTaskBlackboard(taskID).RenderFailureIntelligencePrompt("")
	if m.taskAuthBlock != "" {
		mainSys += m.taskAuthBlock
	}
	if m.vision() {
		mainSys += visionGuidance
	}
	system, boundary := deferredSystem(mainSys, def)
	opts := agentcore.Options{
		Provider:        m.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   proxyURL,
		WebFetchCACert:  m.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       m.webSearch.Enabled,
		WebSearchBackend:      m.webSearch.Backend,
		BraveSearchAPIKey:     m.webSearch.BraveKey,
		TavilySearchAPIKey:    m.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: m.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  m.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   m.webSearch.DeepSeekModel,
		WebSearchProxy:        m.webSearch.Proxy,
		BashEnv:               workerBashEnv(taskID, proxyURL, m.proxyCACert), // Bash 子命令默认走代理+信任 CA 且脱敏环境变量
		WorkingDir:            mainDir,                                        // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(mainDir),
		MaxTurns:              m.maxTurns,                             // 0 = unlimited (configurable in agent management)
		Compaction:            compactionConfig(m.compactionWindow()), // long chats stay within the window
		Todos:                 actool.NewTodoStore(),                  // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		// 命中预算(步数)→ SDK 跑收尾:向用户输出一句进展总结。Prompt 与收尾轮数可后台编辑(默认 10 轮)。
		Settlement:   wrapupSettlement("mainagent", nil),
		NonStreaming: m.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    m.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
		Hooks:        wrapToolLog(m.hooks, KindMain, ""),
	}
	if m.tx != nil { // persist raw human↔AI conversation; one accumulating file per segment
		opts.Transcript = m.tx
		// Segment 0 keeps the legacy "exp%d-main" name so existing transcripts still
		// load; each new session (seg>=1) gets its own file for a clean context.
		opts.SessionID = fmt.Sprintf("exp%d-main", ts.ID())
		if mainSeg > 0 {
			opts.SessionID = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
		}
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	// session id 与 transcript 同规则(分段感知),使归档与恢复对齐。
	noaSession := fmt.Sprintf("exp%d-main", ts.ID())
	if mainSeg > 0 {
		noaSession = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
	}
	enableNoa(&opts, m.noaEnabledFn, m.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload the prior conversation from the transcript so the agent has context
	// across turns (each Chat is a fresh session; without this it can't see earlier
	// messages). First turn: no file yet → Resume loads nothing and proceeds.
	if m.tx != nil {
		_ = s.Resume(opts.SessionID)
	}
	// C2: this session is fresh each turn; re-unlock skill-gated MCPs from prior
	// Skill() calls in the reloaded history so revealed tools stay callable.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = "mainagent"
			emit(r)
		}
	})
	return text, err
}
