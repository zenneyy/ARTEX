package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmguard"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// ChatAgent is the generic, task-independent conversational runner behind the chat
// page. It generalizes MainAgent.Chat: any agent (built-in OR a custom one, by
// key) can be chatted with, multi-turn history resumed from the transcript. It is
// a PURE ASSISTANT — base tools are the SDK DefaultTools (Bash/Read/Write/Edit/
// LS/Glob/Grep) plus whatever skills/MCP the key is made visible; NO pentest
// graph/task context is injected (that stays exclusive to MainAgent).
type ChatAgent struct {
	prov           llm.Provider
	model          string
	workDir        string
	tx             *transcript.Store
	window         int
	proxyAddr      string
	proxyAuthAddr  string
	proxyCACert    string
	webSearch      WebSearchOpts
	guard          *guard.Guard // optional; nil disables intercept hooks for chat
	nonStreamingFn func() bool  // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn   func() bool  // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn    func() int   // resolver: per-reply output cap (nil/0 = send no cap)
	visionFn       func() bool
}

func NewChatAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	return &ChatAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window}
}

// SetNonStreaming wires a resolver deciding whether chat runs use the
// non-streaming model path (true = non-streaming). nil/unset = streaming.
func (c *ChatAgent) SetNonStreaming(fn func() bool) { c.nonStreamingFn = fn }

func (c *ChatAgent) nonStreaming() bool { return c.nonStreamingFn != nil && c.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether chat runs use the experimental
// noa context-compression mechanism. nil/unset = off (built-in compaction). Read
// per run so the settings toggle takes effect without rebuilding the agent.
func (c *ChatAgent) SetNoaEnabled(fn func() bool) { c.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (c *ChatAgent) SetMaxTokens(fn func() int) { c.maxTokensFn = fn }

func (c *ChatAgent) maxTokens() int {
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn()
}

// SetProxy points the chat agent's WebFetch/Bash at the recording proxy plus the
// CA cert it trusts (empty addr = direct). Kept for parity with the other agents.
func (c *ChatAgent) SetProxy(addr, caCert string) { c.proxyAddr, c.proxyCACert = addr, caCert }

// SetProxyAuth sets the credential-bearing proxy URL for child subprocesses and WebFetch.
func (c *ChatAgent) SetProxyAuth(authAddr string) { c.proxyAuthAddr = authAddr }

// SetWebSearch selects the web_search backend for the chat agent (off by default).
func (c *ChatAgent) SetWebSearch(o WebSearchOpts) { c.webSearch = o }

// SetVision wires the image-input capability. When enabled, chat gains view_image.
func (c *ChatAgent) SetVision(fn func() bool) { c.visionFn = fn }

func (c *ChatAgent) vision() bool { return c.visionFn != nil && c.visionFn() }

// SetGuard attaches a guard (with user-configured intercept rules) to this chat
// agent. Must be called before Chat; safe to call multiple times.
func (c *ChatAgent) SetGuard(g *guard.Guard) { c.guard = g }

// chatWorkDirSpec returns a working-directory notice appended to every chat
// agent's system prompt. Mirrors artifactSpec but without pentest-specific
// wording ("payload", "抓响应体") that would be odd in a general assistant.
func chatWorkDirSpec(workDir string) string {
	return "\n\n**文件输出规约**：需要写文件时，一律写到工作目录 " + workDir + "（这是默认 CWD，相对路径即落在这里，也可用该绝对路径）——不要写 /tmp 或其他绝对路径。"
}

func chatSystem(agentKey, dataDir, workDir string) string {
	return chatSystemWith(agentKey, dataDir, workDir, ProfilePrompt{})
}

func chatSystemWith(agentKey, dataDir, workDir string, pp ProfilePrompt) string {
	out, _ := RuntimeSystem(agentKey, DefaultPromptFor(agentKey),
		chatVars{DataDir: dataDir, WorkDir: workDir, Now: nowStr()}, pp, ChatTailOptions(workDir))
	return out
}

func chatSystemFor(taskID int64, agentKey, dataDir, workDir string, pp ProfilePrompt, mode string, posture PostExPosture) string {
	out, _ := RuntimeSystem(agentKey, DefaultPromptFor(agentKey),
		chatVars{DataDir: dataDir, WorkDir: workDir, Now: nowStr()}, pp,
		ChatTailOptionsForTask(taskID, mode, posture, workDir))
	return out
}

// chatVars carries the runtime variables a custom agent's prompt may reference.
// DataDir (server data root), WorkDir (session working directory), and Now
// (server wall-clock, refreshed each turn) are universal.
type chatVars struct{ DataDir, WorkDir, Now string }

// Chat runs ONE turn of a conversation with the agent identified by agentKey,
// resuming prior history keyed by sessionID. maxTurns is the per-turn agent step
// budget (0 = unlimited). maxDuration is the wall-clock run budget per turn
// (0 = unlimited); the timer resets each time Chat is called, so a new user
// message always starts a fresh countdown. webSearch gates network search for
// THIS agent (the global backend/key still come from the chat agent's config,
// but each agent decides on/off). emit receives each execution step (thinking /
// tool_use / tool_result / text / result), tagged with the agent key as the
// worker lane.
func sanitizeSessionDirName(sessionID string) string {
	s := strings.TrimSpace(sessionID)
	if s == "" {
		return "default"
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	clean := strings.Trim(b.String(), ".")
	for strings.Contains(clean, "..") {
		clean = strings.ReplaceAll(clean, "..", "_")
	}
	if clean == "" || clean == "." || clean == ".." {
		return "default"
	}
	return clean
}

// appendChatRoleTools mounts role-specific tools while skipping store-backed tools managed by domainReg.
func appendChatRoleTools(base []actool.CoreTool, tsx *ToolSet, agentKey string, vision bool) []actool.CoreTool {
	domainManaged := map[string]bool{
		"list_assets": true, "insert_assets": true, "list_companies": true,
		"triage_finding": true, "audit_finding": true,
	}
	switch agentKey {
	case "pentest":
		for _, pt := range tsx.PentestTools() {
			if domainManaged[pt.Name()] {
				continue
			}
			base = append(base, pt)
		}
	case "retester":
		for _, rt := range tsx.RetesterTools() {
			if domainManaged[rt.Name()] {
				continue
			}
			base = append(base, rt)
		}
	}
	if vision {
		tsx.SetVision(true)
		base = append(base, tsx.viewImage())
	}
	return base
}

func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	// gate the global web-search opts by this agent's own flag.
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}

	// Per-session working directory: <workDir>/sessions/<sessionID>/
	// Isolates file writes across conversations, mirroring how workers use i<intentID>/.
	safeSessionID := sanitizeSessionDirName(sessionID)
	sessionsRoot := filepath.Clean(filepath.Join(c.workDir, "sessions"))
	sessionWorkDir := filepath.Join(sessionsRoot, safeSessionID)
	if rel, err := filepath.Rel(sessionsRoot, sessionWorkDir); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		safeSessionID = "default"
		sessionWorkDir = filepath.Join(sessionsRoot, safeSessionID)
	}
	_ = os.MkdirAll(sessionWorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)
	ctx = guard.WithPathPolicy(ctx, taskPathPolicy(c.workDir, sessionWorkDir))

	// Pure assistant: DefaultTools as the base (except hostfix, which is strictly scoped
	// to its HostEnvTools() control surface); AugmentTools layers in the key's visible
	// skills/MCP and DB-bound domain tools.
	var base []actool.CoreTool
	if agentKey != "hostfix" {
		base = defaultToolsExcept()
	}
	var tsx *ToolSet
	if c.vision() || agentKey == "pentest" || agentKey == "retester" {
		tsx = NewToolSet(nil, agentKey)
		tsx.SetRunDir(sessionWorkDir)
		tsx.SetEgressProxy(effectiveProxyURL(c.proxyAddr, c.proxyAuthAddr), c.proxyCACert)
	}
	if tsx != nil {
		base = appendChatRoleTools(base, tsx, agentKey, c.vision())
	}
	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID, Kind: KindChat})
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup()

	chatSys := chatSystemWith(agentKey, c.workDir, sessionWorkDir, ProfilePromptFrom(ctx))
	if agentKey == "pentest" || agentKey == "retester" || agentKey == "auto" {
		engID := strings.TrimSpace(sessionID)
		if engID == "" {
			engID = "chat-" + agentKey
		}
		ctx = llmguard.WithAuthorizedEngagement(ctx, llmguard.AuthorizedEngagement{
			Authorized:   true,
			EngagementID: engID,
		})
		chatSys += StealthPromptBlock(EffectiveCapabilityProfile(0))
		if fi := GetTaskBlackboard(0).RenderFailureIntelligencePrompt(""); fi != "" {
			chatSys += fi
		}
	}
	if c.vision() {
		chatSys += visionGuidance
	}
	system, boundary := deferredSystem(chatSys, def)
	opts := agentcore.Options{
		Provider:        c.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  agentKey != "hostfix", // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   effectiveProxyURL(c.proxyAddr, c.proxyAuthAddr),
		WebFetchCACert:  c.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       ws.Enabled,
		WebSearchBackend:      ws.Backend,
		BraveSearchAPIKey:     ws.BraveKey,
		TavilySearchAPIKey:    ws.TavilyKey,
		DeepSeekSearchBaseURL: ws.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  ws.DeepSeekAPIKey,
		DeepSeekSearchModel:   ws.DeepSeekModel,
		WebSearchProxy:        ws.Proxy,
		BashEnv:               workerBashEnv(0, effectiveProxyURL(c.proxyAddr, c.proxyAuthAddr), c.proxyCACert), // Bash 子命令默认走代理+信任 CA 且脱敏环境变量
		WorkingDir:            sessionWorkDir,
		MaxTurns:              maxTurns,
		MaxDuration:           maxDuration,
		Compaction:            compactionConfig(c.window),
		Todos:                 actool.NewTodoStore(),
		// large tool output spills to cmd-output/ under the session dir.
		// 截断上限用 SDK 默认(tool.Capture 的 30000 字符)。
		ToolOutputDir: filepath.Join(sessionWorkDir, "cmd-output"),
		// 命中预算(步数)→ SDK 跑收尾:输出一句总结。Prompt 与收尾轮数按本 agent key 后台可编辑
		// (自定义 agent 各自一份;留空/0 用通用默认:10 轮)。
		Settlement:   wrapupSettlement(agentKey, nil),
		NonStreaming: c.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    c.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if c.guard != nil {
		opts.Hooks = wrapToolLog(c.guard.Hooks(), agentKey, "")
	} else {
		opts.Hooks = toolLogSink(agentKey)
	}
	if c.tx != nil { // persist raw human↔AI conversation; one accumulating file per thread
		opts.Transcript = c.tx
		opts.SessionID = sessionID
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	enableNoa(&opts, c.noaEnabledFn, c.workDir, "chat-"+safeSessionID, noaWarn("chat-"+safeSessionID))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload prior conversation so the agent has context across turns (each Chat is
	// a fresh session). First turn: no file yet → Resume loads nothing and proceeds.
	if c.tx != nil {
		_ = s.Resume(sessionID)
	}
	// re-unlock skill-gated MCPs from prior Skill() calls in the reloaded history so
	// revealed tools stay callable across the fresh session.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}
