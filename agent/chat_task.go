package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmguard"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// TaskChatSpec describes one task-bound conversation turn（S2 下放自内部版
// chat_task.go，按公开版能力裁剪）。公开版当前只用于「规划纠偏」（PlanReview）：
// 会话是普通对话线程（activities + transcript），但 agent 拿到任务图谱与一组
// 只读+控制面工具；永远拿不到执行类工具、WebFetch 或 SDK 默认工具集。
type TaskChatSpec struct {
	TaskID             int64
	Goal               string
	Store              *db.ExplorationStore
	Assets             *db.AssetStore
	Companies          *db.CompanyStore
	PrimitiveStore     *db.PrimitiveStore
	ProgramProfile     *db.ProgramProfile
	FindingRecorder    FindingRecorder
	FindingAuditor     FindingAuditor
	ArtifactRecorder   ArtifactRecorder
	CredentialResolver TaskCredentialResolver
	// WorkDir 是本会话的工作目录（<data>/sessions/conv-<id>）；与会话页上传目录一致，
	// follow-up 消息里的附件路径才能解析。
	WorkDir   string
	SessionID string // transcript session id ("exp<expID>-planreview-<convID>")

	// PlanReview=true 时使用「规划纠偏」只读+控制工具集。回调由 server 注入，
	// 让 pause/steer/kill 真正送达引擎，hint/提案走任务自身的 planner 唤醒通道。
	KillWork   func(intentID int64) error
	SteerWork  func(intentID int64, msg string) error
	Notify     func()
	NotifyHint func([]string)
}

// ChatInTask runs ONE task-bound conversation turn. It is ChatAgent.Chat plus the
// task tool set and task prompt framing — the same execution core, without the
// coordinator tools or any target-facing tool.（公开版仅实现 PlanReview 通道；
// 专家执行面（ExpertTools）依赖内部版专家包，不在本次下放范围。）
func (c *ChatAgent) ChatInTask(ctx context.Context, agentKey string, spec TaskChatSpec,
	message string, maxTurns int, maxDuration time.Duration, webSearch bool,
	emit func(db.Activity)) (string, error) {
	if !specSupportsTaskChat(agentKey, &spec) {
		return "", errChatInTaskUnsupported
	}
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}
	if spec.WorkDir == "" {
		spec.WorkDir = c.workDir
	}
	_ = os.MkdirAll(spec.WorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, spec.WorkDir)
	ctx = guard.WithPathPolicy(ctx, taskPathPolicy(c.workDir, spec.WorkDir))

	tsx := NewToolSet(spec.Store, agentKey)
	if spec.Assets != nil {
		tsx.SetAssetStore(spec.Assets, spec.Companies)
	}
	if spec.FindingRecorder != nil {
		tsx.SetFindingRecorder(spec.FindingRecorder)
	}
	if spec.FindingAuditor != nil {
		tsx.SetFindingAuditor(spec.FindingAuditor)
	}
	if spec.ArtifactRecorder != nil {
		tsx.SetArtifactRecorder(spec.ArtifactRecorder)
	}
	if spec.CredentialResolver != nil {
		tsx.SetTaskCredentialResolver(spec.CredentialResolver)
	}
	if spec.PrimitiveStore != nil {
		tsx.SetPrimitiveStore(spec.PrimitiveStore)
	}
	if spec.ProgramProfile != nil {
		tsx.SetProgramProfile(spec.ProgramProfile)
	}
	tsx.SetVision(c.vision())
	if spec.KillWork != nil {
		tsx.killWork = spec.KillWork
	}
	if spec.SteerWork != nil {
		tsx.steerWork = spec.SteerWork
	}
	if spec.Notify != nil {
		tsx.SetNotify(spec.Notify)
	}
	if spec.NotifyHint != nil {
		tsx.SetNotifyHint(spec.NotifyHint)
	}
	tsx.SetTaskID(spec.TaskID)
	if spec.TaskID > 0 {
		tsx.AttachCRSRuntime(GetTaskCRSRuntime(spec.TaskID, spec.PrimitiveStore))
	}
	proxyURL := effectiveProxyURLForTask(c.proxyAddr, c.proxyAuthAddr, spec.TaskID)
	tsx.SetEgressProxy(proxyURL, c.proxyCACert)
	tsx.SetRunDir(spec.WorkDir)
	// RunInfo must exist before tool metering so this task-bound turn attributes to the task.
	ctx = WithRunInfo(ctx, RunInfo{TaskID: spec.TaskID, ExplorationID: explorationID(spec.Store), SessionID: spec.SessionID, Kind: KindChat})

	var (
		tools     []actool.CoreTool
		def       DeferredInfo
		cleanup   = func() {}
		sysPrompt string
		hookLabel = KindChat
	)
	if agentKey == "planreview" {
		// 规划纠偏永远是只读+控制面，直接用 PlanReviewTools，不走 AugmentTools。
		tools = tsx.PlanReviewTools()
		sysPrompt = planReviewSystem(agentKey, spec.Goal, c.workDir, spec.WorkDir) + StealthPromptBlock(EffectiveCapabilityProfile(spec.TaskID))
	} else {
		hookLabel = agentKey
		base := defaultToolsExcept()
		switch agentKey {
		case "pentest":
			for _, pt := range tsx.PentestTools() {
				if spec.FindingAuditor == nil && (pt.Name() == "triage_finding" || pt.Name() == "audit_finding") {
					continue
				}
				base = append(base, pt)
			}
		case "retester":
			base = append(base, tsx.RetesterTools()...)
		}
		if c.vision() {
			base = append(base, tsx.viewImage())
		}
		tools, def, cleanup = AugmentTools(ctx, agentKey, base)
		engID := "chat-" + agentKey
		if spec.TaskID > 0 {
			engID = fmt.Sprintf("task-%d", spec.TaskID)
		} else if s := strings.TrimSpace(spec.SessionID); s != "" {
			engID = s
		}
		ctx = llmguard.WithAuthorizedEngagement(ctx, llmguard.AuthorizedEngagement{
			Authorized:   true,
			EngagementID: engID,
		})
		sysPrompt = chatSystemFor(spec.TaskID, agentKey, c.workDir, spec.WorkDir, ProfilePromptFrom(ctx), tsx.EffectiveExploitationMode(), tsx.ResolvePostExPosture()) + StealthPromptBlock(EffectiveCapabilityProfile(spec.TaskID))
		if spec.TaskID > 0 {
			sysPrompt += fmt.Sprintf("\n\n**已关联任务上下文 (#%d)**\n- 任务目标：%s\n- 当前交互会话直接共享该任务的资产库、探索图、ProgramProfile（ExploitationMode=%s）、CRS 运行时与 TaskBlackboard 失败记忆/已验证绕过策略；发现的新漏洞、事实或绕过经验可直接持久化到本任务。",
				spec.TaskID, spec.Goal, tsx.EffectiveExploitationMode())
		}
		if c.vision() {
			sysPrompt += visionGuidance
		}
	}
	defer cleanup()

	if spec.TaskID > 0 {
		if fi := GetTaskBlackboard(spec.TaskID).RenderFailureIntelligencePrompt(""); fi != "" {
			sysPrompt += fi
		}
	}
	system, boundary := deferredSystem(sysPrompt, def)
	enableWebFetch := agentKey != "planreview"
	opts := agentcore.Options{
		Provider:              c.prov,
		SystemPrompt:          system,
		DynamicBoundary:       boundary,
		Tools:                 tools,
		DeferredTools:         def.Deferred,
		UnlockSet:             def.Unlock,
		PermissionMode:        permission.ModeBypass,
		EnableWebFetch:        enableWebFetch,
		WebFetchProxy:         proxyURL,
		WebFetchCACert:        c.proxyCACert,
		EnableWebSearch:       enableWebFetch && ws.Enabled,
		WebSearchBackend:      ws.Backend,
		BraveSearchAPIKey:     ws.BraveKey,
		TavilySearchAPIKey:    ws.TavilyKey,
		DeepSeekSearchBaseURL: ws.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  ws.DeepSeekAPIKey,
		DeepSeekSearchModel:   ws.DeepSeekModel,
		WebSearchProxy:        ws.Proxy,
		BashEnv:               workerBashEnv(spec.TaskID, proxyURL, c.proxyCACert),
		WorkingDir:            spec.WorkDir,
		MaxTurns:              maxTurns,
		MaxDuration:           maxDuration,
		Compaction:            compactionConfig(c.window),
		Todos:                 actool.NewTodoStore(),
		ToolOutputDir:         cmdOutDir(spec.WorkDir),
		Settlement:            wrapupSettlement(agentKey, nil),
		NonStreaming:          c.nonStreaming(),
		MaxTokens:             c.maxTokens(),
	}
	if c.guard != nil {
		opts.Hooks = wrapToolLog(c.guard.Hooks(), hookLabel, "")
	} else {
		opts.Hooks = toolLogSink(hookLabel)
	}
	if c.tx != nil && spec.SessionID != "" {
		opts.Transcript = c.tx
		opts.SessionID = spec.SessionID
	}
	enableNoa(&opts, c.noaEnabledFn, c.workDir, spec.SessionID, noaWarn(spec.SessionID))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	if c.tx != nil && spec.SessionID != "" {
		_ = s.Resume(spec.SessionID)
	}
	if def.UnlockSkill != nil {
		seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	}
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}

// specSupportsTaskChat lists agent keys permitted to run inside a live task context.
// "planreview" stays strictly read-only + control-plane, while "pentest" and "retester"
// inherit full task-bound execution context (assets, blackboard, exploitation_mode, CRS).
func specSupportsTaskChat(agentKey string, spec *TaskChatSpec) bool {
	if spec == nil || spec.Store == nil {
		return false
	}
	return agentKey == "planreview" || agentKey == "pentest" || agentKey == "retester"
}

// errChatInTaskUnsupported marks a task-chat request for an unsupported agent key.
var errChatInTaskUnsupported = errChatUnsupported{}

type errChatUnsupported struct{}

func (errChatUnsupported) Error() string {
	return "任务绑定会话仅支持 planreview、pentest 与 retester"
}
