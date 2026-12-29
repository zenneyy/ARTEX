// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey         taskCtxKey = 1
	taskEmitCtxKey         taskCtxKey = 2
	autopilotCtxKey        taskCtxKey = 3
	interceptProfileCtxKey taskCtxKey = 4
)

// InterceptProfile controls how Ask timeouts behave for non-host-safety probes.
const (
	InterceptProfileInteractive = "interactive"
	InterceptProfileAutonomous  = "autonomous"
	InterceptProfileStrict      = "strict"
)

// WithInterceptProfile attaches an explicit InterceptProfile ("autonomous" | "interactive" | "strict") to ctx.
func WithInterceptProfile(ctx context.Context, profile string) context.Context {
	return context.WithValue(ctx, interceptProfileCtxKey, strings.ToLower(strings.TrimSpace(profile)))
}

// InterceptProfileFromContext returns the profile attached to ctx, or "".
func InterceptProfileFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(interceptProfileCtxKey).(string)
	return v
}

// WithAutopilot injects an autopilot toggle reader into ctx (nil/false = normal task).
func WithAutopilot(ctx context.Context, enabled func() bool) context.Context {
	return context.WithValue(ctx, autopilotCtxKey, enabled)
}

// AutopilotFromContext returns the autopilot toggle reader if present in ctx.
func AutopilotFromContext(ctx context.Context) func() bool {
	f, _ := ctx.Value(autopilotCtxKey).(func() bool)
	return f
}

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	pending      *pendingManager
	reviewer     Reviewer // nil = LLM fallback judge not wired
	judgeCfg     atomic.Pointer[JudgeConfig]
	profile      atomic.Value // string: "", "interactive", "autonomous", "strict"
}

// SetProfile sets the default InterceptProfile on the Interceptor.
func (i *Interceptor) SetProfile(profile string) {
	if i == nil {
		return
	}
	i.profile.Store(strings.ToLower(strings.TrimSpace(profile)))
}

// Profile returns the configured InterceptProfile on the Interceptor, or "".
func (i *Interceptor) Profile() string {
	if i == nil {
		return ""
	}
	v, _ := i.profile.Load().(string)
	return v
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "Read", "WebFetch", "web_search",
	"shell_open", "shell_send", "job_start",
	"listener_start", "listener_stop",
	"goal_met",
	"Write", "Edit", "MultiEdit",
	"poc_scaffold", "build_ingest_project", "build_compile_instrumented",
	"web_rscan", "web_crawl_spa", "custom_*",
	"c2_listener_create", "c2_listener_start", "c2_listener_stop",
	"c2_payload", "c2_session_approve",
	"c2_task", "c2_task_approve", "c2_task_cancel",
	"payload_generate",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

func compileAndSortRules(rules []db.InterceptRule) []compiledRule {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				continue // skip rules with bad regex rather than crashing
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Priority != out[b].Priority {
			return out[a].Priority > out[b].Priority
		}
		return out[a].ID < out[b].ID
	})
	return out
}

// SetRulesInMemory replaces the in-memory rule cache with the given rules.
func (i *Interceptor) SetRulesInMemory(rules []db.InterceptRule) {
	if i == nil {
		return
	}
	out := compileAndSortRules(rules)
	i.mu.Lock()
	i.cached = out
	i.mu.Unlock()
}

// SeedInMemoryForTest populates cached rules and enabled tools directly in memory
// for unit/adversarial tests without requiring a live PostgreSQL connection.
func (i *Interceptor) SeedInMemoryForTest(rules []db.InterceptRule, enabledTools []string) {
	if i == nil {
		return
	}
	out := compileAndSortRules(rules)
	m := make(map[string]bool, len(enabledTools))
	for _, n := range enabledTools {
		m[n] = true
	}
	i.mu.Lock()
	i.cached = out
	i.enabledTools = m
	i.mu.Unlock()
}

// Invalidate clears the in-memory rule cache, enabled-tools cache, and cached judge config.
// The next call to Match, IsToolEnabled, or judgeConfig will reload from the database.
// Call this after any CRUD operation on rules, tool config, or judge settings.
func (i *Interceptor) Invalidate() {
	if i == nil {
		return
	}
	i.judgeCfg.Store(nil)
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	if i == nil {
		return nil
	}
	if i.db == nil {
		if i.cached == nil {
			i.cached = []compiledRule{}
		}
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
		return nil
	}
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	i.cached = compileAndSortRules(rules)

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if json.Unmarshal([]byte(val), &names) != nil {
			i.enabledTools = map[string]bool{}
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

var mutatingToolExact = map[string]bool{
	"Bash": true, "Write": true, "Edit": true, "MultiEdit": true,
	"job_start": true, "shell_open": true, "shell_send": true,
	"poc_scaffold": true, "http_request": true, "session_request": true,
	"auth_request": true, "session_login": true, "validate_finding": true,
	"WebFetch": true, "web_rscan": true, "web_crawl_spa": true, "web_crawl_state_graph": true,
	"payload_generate": true, "goal_met": true,
}

var mutatingToolPrefixes = []string{
	"custom_", "mcp__", "listener_", "c2_", "payload_", "remediation_",
	"vfs_", "patch_", "build_", "fuzz_", "forge_", "api_fuzz", "hexstrike_",
}

func isMutatingTool(name string) bool {
	if mutatingToolExact[name] {
		return true
	}
	for _, pfx := range mutatingToolPrefixes {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Supports "*", "mcp__*",
// "all_mutating", and arbitrary "<prefix>*" patterns.
func (i *Interceptor) IsToolEnabled(name string) bool {
	if i == nil || strings.TrimSpace(name) == "" {
		return false
	}
	match := func(m map[string]bool) bool {
		if m["*"] || m[name] {
			return true
		}
		if m["all_mutating"] && isMutatingTool(name) {
			return true
		}
		if strings.HasPrefix(name, "mcp__") && m["mcp__*"] {
			return true
		}
		if strings.HasPrefix(name, "custom_") && m["custom_*"] {
			return true
		}
		for pat, on := range m {
			if !on || len(pat) < 2 || !strings.HasSuffix(pat, "*") {
				continue
			}
			if strings.HasPrefix(name, pat[:len(pat)-1]) {
				return true
			}
		}
		return false
	}

	i.mu.RLock()
	if i.enabledTools != nil {
		v := match(i.enabledTools)
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		_ = i.loadLocked()
	}
	return match(i.enabledTools)
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return []string{}, nil
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"

	settingAskDefaultTimeoutSecs = "intercept_ask_default_timeout_seconds"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 180
	defaultJudgeFailAction       = "ask"
	defaultJudgeAskTimeoutSecs   = 180
	defaultJudgeAskTimeoutAction = "allow"
	defaultAskTimeoutSecs        = 6 * 60 * 60
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled                  bool   `json:"enabled"`
	ProfileID                int64  `json:"profile_id"` // 0 = follow active/default
	Prompt                   string `json:"prompt"`
	TimeoutSeconds           int    `json:"timeout_seconds"`
	FailAction               string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds        int    `json:"ask_timeout_seconds"`
	AskTimeoutAction         string `json:"ask_timeout_action"` // allow|deny
	AskDefaultTimeoutSeconds int    `json:"ask_default_timeout_seconds,omitempty"`
}

func defaultAskCeilingFromConfig() int {
	if snap := config.Snapshot(); snap != nil && snap.Config.Guard.AskTimeoutSec > 0 {
		return snap.Config.Guard.AskTimeoutSec
	}
	return defaultAskTimeoutSecs
}

// judgeConfig returns the resolved judge configuration, cached behind atomic.Pointer
// and invalidated on Invalidate() / SetJudgeConfig() so PreToolUse performs zero DB queries.
func (i *Interceptor) judgeConfig() JudgeConfig {
	defAskCeiling := defaultAskCeilingFromConfig()
	if i == nil || i.db == nil {
		return JudgeConfig{
			Enabled:                  false,
			ProfileID:                0,
			Prompt:                   DefaultJudgePrompt,
			TimeoutSeconds:           defaultJudgeTimeoutSecs,
			FailAction:               defaultJudgeFailAction,
			AskTimeoutSeconds:        defaultJudgeAskTimeoutSecs,
			AskTimeoutAction:         defaultJudgeAskTimeoutAction,
			AskDefaultTimeoutSeconds: defAskCeiling,
		}
	}
	if cached := i.judgeCfg.Load(); cached != nil {
		return *cached
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if cached := i.judgeCfg.Load(); cached != nil {
		return *cached
	}
	c := JudgeConfig{
		Enabled:                  i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:                int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:           i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:               i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds:        i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:         i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
		AskDefaultTimeoutSeconds: i.getSettingInt(settingAskDefaultTimeoutSecs, defAskCeiling),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	if c.AskDefaultTimeoutSeconds <= 0 {
		c.AskDefaultTimeoutSeconds = defAskCeiling
	}
	i.judgeCfg.Store(&c)
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	i.judgeCfg.Store(nil)
	return nil
}

// DefaultJudgeTimeoutSeconds returns the default wall-clock timeout for judge verdicts.
func DefaultJudgeTimeoutSeconds() int { return defaultJudgeTimeoutSecs }

// RuleTimeout is a rule's explicit timeout declaration.
type RuleTimeout struct {
	Enabled bool
	Seconds int
	Action  string
}

// Judge runs the LLM fallback judge for a tool call that matched no rule.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	return i.judge(ctx, tool, arguments, false, RuleTimeout{})
}

// JudgeRule is Judge for a rule whose action is "judge", ignoring the global enable switch.
func (i *Interceptor) JudgeRule(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	return i.judge(ctx, tool, arguments, true, RuleTimeout{})
}

// JudgeRuleWithTimeout runs JudgeRule with the triggering rule's own timeout settings.
func (i *Interceptor) JudgeRuleWithTimeout(ctx context.Context, tool string, arguments json.RawMessage, rt RuleTimeout) (Decision, bool) {
	return i.judge(ctx, tool, arguments, true, rt)
}

func (i *Interceptor) judge(ctx context.Context, tool string, arguments json.RawMessage, forced bool, rt RuleTimeout) (Decision, bool) {
	cfg := i.judgeConfig()
	if rt.Enabled {
		if rt.Seconds > 0 {
			cfg.TimeoutSeconds = rt.Seconds
		}
		switch rt.Action {
		case "allow", "deny", "ask":
			cfg.FailAction = rt.Action
		}
	}
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !forced && (!cfg.Enabled || rv == nil) {
		return Decision{}, false
	}
	if rv == nil {
		return Decision{Action: cfg.FailAction, ModelFallback: true, Message: "[模型] 裁决未接线,按失败策略处理"}, true
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "审查上下文不完整，需要人工确认：" + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "模型审批失败,按失败策略处理: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "模型输出无法解析,按失败策略处理"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[模型] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[模型]") {
		out.Message = "[模型] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "放行"
	case "deny":
		return "拦截"
	case "ask":
		return "转人工审批"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	if i == nil {
		return Decision{}, false
	}
	rules, err := i.rules()
	if err != nil || len(rules) == 0 {
		return Decision{}, false
	}
	for _, r := range rules {
		if ruleMatches(r, toolName, input) {
			msg := r.Message
			if msg == "" {
				msg = defaultMessage(r.Action, r.Name)
			}
			configJSON, _ := json.Marshal(r.InterceptRule)
			return Decision{
				RuleName: r.Name, ConfigDigest: digestInput(configJSON),
				Action:         r.Action,
				Message:        msg,
				RuleID:         r.ID,
				TimeoutEnabled: r.TimeoutEnabled,
				TimeoutSeconds: r.TimeoutSeconds,
				TimeoutAction:  r.TimeoutAction,
			}, true
		}
	}
	return Decision{}, false
}

// toolScopeAllows reports whether a rule carrying the given scope applies to toolName.
func toolScopeAllows(scope []string, toolName string) bool {
	if len(scope) == 0 {
		return true
	}
	for _, s := range scope {
		if s == toolName {
			return true
		}
	}
	return false
}

func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	if !toolScopeAllows(r.ToolScope, toolName) {
		return false
	}
	var subject string
	switch r.MatchTarget {
	case "tool_name":
		subject = toolName
	case "tool_input":
		subject = string(input)
	default:
		return false
	}
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "拦截规则 [" + name + "] 禁止执行此工具"
	case "ask":
		return "拦截规则 [" + name + "] 要求用户审批，请等待"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	if i == nil || i.db == nil {
		return
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// ClassifyDecisionScope separates host/control-plane/exfil/out-of-scope asks from
// in-scope target probing asks so timeout defaults preserve host safety without stalling
// unattended autonomous exploitation.
func ClassifyDecisionScope(dec Decision, toolName string, input []byte) string {
	combined := strings.ToLower(dec.RuleName + " " + dec.Message + " " + toolName)
	for _, marker := range []string{
		"蜜罐", "honeypot", "quarantine", "隔离", "docker.sock", "artex-secrets",
		"jwt.key", "config.json", "/etc/shadow", "/proc/", "host", "宿主",
		"exfil", "外带", "out-of-scope", "roe", "越权范围", "d1", "d2", "d3", "d4", "d5", "d6", "d7",
	} {
		if strings.Contains(combined, marker) {
			return "host_safety"
		}
	}
	_ = input
	return "target_probe"
}

func (i *Interceptor) effectiveProfile(ctx context.Context) string {
	if p := InterceptProfileFromContext(ctx); p != "" {
		return p
	}
	if p := i.Profile(); p != "" {
		return p
	}
	if snap := config.Snapshot(); snap != nil {
		switch strings.ToLower(strings.TrimSpace(snap.Config.Guard.DefaultAskAction)) {
		case "allow":
			return InterceptProfileAutonomous
		case "deny":
			return InterceptProfileStrict
		}
	}
	if ap := AutopilotFromContext(ctx); ap != nil && ap() {
		return InterceptProfileAutonomous
	}
	return InterceptProfileInteractive
}

func (i *Interceptor) resolveAskTimeoutOutcome(ctx context.Context, dec Decision, toolName string, input []byte) (allow bool, status string, reason string) {
	scope := ClassifyDecisionScope(dec, toolName, input)
	profile := i.effectiveProfile(ctx)
	if scope == "host_safety" || dec.TimeoutAction == "deny" {
		return false, "timeout", "涉及宿主机/隔离区/外带或高危边界的审批超时，按 fail-closed 拒绝处理"
	}
	if profile == InterceptProfileStrict {
		return false, "timeout", "严格审批模式超时无人处理，按拒绝处理"
	}
	if profile == InterceptProfileAutonomous || dec.TimeoutAction == "allow" {
		return true, "timeout", "自主模式作用域内目标探测审批超时，按策略放行并审计留痕"
	}
	return false, "timeout", "审批超过兜底上限无人处理，按拒绝处理"
}
// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	if i == nil || i.db == nil {
		return false
	}
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("工具 %s 请求审批 (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		ceiling := i.judgeConfig().AskDefaultTimeoutSeconds
		if ceiling <= 0 {
			ceiling = defaultAskCeilingFromConfig()
		}
		timer := time.NewTimer(time.Duration(ceiling) * time.Second)
		defer timer.Stop()
		select {
		case allowed := <-ch:
			return allowed
		case <-timer.C:
			allowed, _, reason := i.resolveAskTimeoutOutcome(ctx, dec, toolName, input)
			action := "deny"
			if allowed {
				action = "allow"
			}
			log.Printf("[intercept] ask 审批 #%d 超过兜底上限(%ds)无人处理，按 %s 收口 (%s)", pendingID, ceiling, action, reason)
			resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, reason)
			if err != nil {
				return false
			}
			if !resolved {
				detail, err := i.db.GetInterceptDetail(pendingID)
				return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
			}
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed, _, reason := i.resolveAskTimeoutOutcome(ctx, dec, toolName, input)
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, reason)
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("审批已处理或不存在，请刷新记录")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "人工拒绝执行"
	if allowed {
		action, reason = "allow", "人工允许执行"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
