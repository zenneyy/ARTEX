package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"golang.org/x/sync/singleflight"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
}

type llmAuditProfile struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Format       string `json:"format"`
	Model        string `json:"model"`
	Effort       string `json:"effort,omitempty"`
	EffortSource string `json:"effort_source,omitempty"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s        *Server
	taskID   string
	agentKey string
	pin      int64
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.Provider
	// retry 是这次选中的配置解析出来的重试参数(profile 覆盖 → 全局策略 → 内置默认)。
	// 同 provider 安全窗口重试按它走,所以换了 profile 就换一套重试节奏。
	retry agent.RetryConfig
}

type taskLLMStreamHooks struct {
	current    func() (taskLLMSelection, error)
	currentCtx func(context.Context) (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
}

func (r *taskLLMRuntime) effectiveAgentKey(ctx context.Context) string {
	if k := strings.TrimSpace(agent.AgentKeyFromContext(ctx)); k != "" {
		return k
	}
	return r.agentKey
}

func (r *taskLLMRuntime) resolveAgentBindingFor(agentKey string) (llm.Provider, agent.Config, bool) {
	if strings.TrimSpace(agentKey) != "" {
		if prov, cfg, ok := r.s.agentBindingProvider(agentKey); ok {
			return prov, cfg, true
		}
	}
	if r.agentKey != "" && r.agentKey != agentKey {
		return r.s.agentBindingProvider(r.agentKey)
	}
	return nil, agent.Config{}, false
}

// current resolves the provider this role runs on, using r.agentKey.
func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	return r.currentFor(context.Background())
}

// currentFor resolves the provider for the effective role (including specialist keys
// like worker_bypass carried via context), by precedence:
// Agent 绑定 (specialist -> worker) → 任务 LLM 配置链 → 全局/环境配置。
func (r *taskLLMRuntime) currentFor(ctx context.Context) (taskLLMSelection, error) {
	effKey := r.effectiveAgentKey(ctx)
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if r.pin > 0 {
		if prov, cfg, ok := r.s.providerForAgentProfile(effKey, r.pin); ok {
			sel.provider, sel.retry = prov, cfg.Retry
			return sel, nil
		}
	}
	if prov, cfg, ok := r.resolveAgentBindingFor(effKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = *pt.ActiveLLMProfileID
		prov, cfg, ok := r.s.providerForAgentProfile(effKey, sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		if r.s.m != nil && r.s.m.pg != nil && r.s.m.LLMPoolEnabled() {
			if chain, cerr := r.s.m.pg.TaskLLMProfiles(taskNum); cerr == nil && len(chain) > 1 {
				if p := r.s.taskChainPool(sel.profileID, prov, cfg, chain); p != nil {
					prov = p
				}
			}
		}
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	prov, cfg, ok := r.s.globalProvider()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	return r.activeCfgFor(r.agentKey)
}

func (r *taskLLMRuntime) activeCfgFor(agentKey string) (agent.Config, bool) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok := r.resolveAgentBindingFor(agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForAgentProfile(agentKey, *pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

func (r *taskLLMRuntime) nonStreaming() bool { return r.nonStreamingFor(r.agentKey) }

func (r *taskLLMRuntime) nonStreamingFor(agentKey string) bool {
	cfg, ok := r.activeCfgFor(agentKey)
	return ok && !cfg.Stream
}

func (r *taskLLMRuntime) maxTokens() int { return r.maxTokensFor(r.agentKey) }

func (r *taskLLMRuntime) maxTokensFor(agentKey string) int {
	cfg, _ := r.activeCfgFor(agentKey)
	return cfg.MaxTokens
}

func (r *taskLLMRuntime) vision() bool { return r.visionFor(r.agentKey) }

func (r *taskLLMRuntime) visionFor(agentKey string) bool {
	cfg, ok := r.activeCfgFor(agentKey)
	return ok && cfg.Vision
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, and how to emit a failover transition.
func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current:    r.current,
		currentCtx: r.currentFor,
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, transition, cause)
		},
	}
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	for {
		var (
			selection taskLLMSelection
			err       error
		)
		if hooks.currentCtx != nil {
			selection, err = hooks.currentCtx(ctx)
		} else {
			selection, err = hooks.current()
		}
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// 同 provider 安全窗口重试:非流式调用要么整体成功、要么整体失败,没有
		// 中途已交付输出的问题,所以任何瞬时失败都可原样重试。
		retries, backoffOf := sameProviderRetryPolicy(selection.retry)
		for attempt := 0; ; attempt++ {
			msg, sr, usage, callErr = selection.provider.Complete(ctx, req)
			if callErr != nil && ctx.Err() == nil &&
				attempt < retries && isRetryableStreamError(callErr) {
				backoff := jitterBackoff(backoffOf(attempt))
				log.Printf("[task-llm] task %s 非流式调用失败,%v 后同 provider 重试 (%d/%d): %v",
					taskID, backoff, attempt+1, retries, callErr)
				if sleepCtx(ctx, backoff) {
					break // 退避期间 ctx 取消 → 停止重试
				}
				continue
			}
			break
		}
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: 显式链已被清空;非额度错误:透传。二者都不改任务 failover 状态。
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", llm.Usage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.Message{}, "", llm.Usage{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
		}
		// 没有任何输出交付给调用方,换下一个 profile 重放同一逻辑请求是安全的。
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for {
			var (
				selection taskLLMSelection
				err       error
			)
			if hooks.currentCtx != nil {
				selection, err = hooks.currentCtx(ctx)
			} else {
				selection, err = hooks.current()
			}
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			retries, backoffOf := sameProviderRetryPolicy(selection.retry)
			// 同 provider 安全窗口重试:committed 之前(还没向调用方交付任何输出)
			// 的瞬时失败可以原样重放,不会重复模型输出或工具执行。committed 之后、
			// ctx 取消、或确定性/额度错误则跳出,交给下方原有的透传/故障转移逻辑。
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				for event, err := range selection.provider.Stream(ctx, req) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, buffered := range pending {
							if !yield(buffered, nil) {
								return
							}
						}
						pending = nil
						committed = true
					}
					if !yield(event, nil) {
						return
					}
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					attempt < retries && isRetryableStreamError(streamErr) {
					backoff := jitterBackoff(backoffOf(attempt))
					log.Printf("[task-llm] task %s 提交前流失败,%v 后同 provider 重试 (%d/%d): %v",
						taskID, backoff, attempt+1, retries, streamErr)
					if sleepCtx(ctx, backoff) {
						break // 退避期间 ctx 取消 → 停止重试
					}
					continue
				}
				break
			}
			if streamErr == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				return
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isQuotaExhaustedError(streamErr) {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// 提交前安全窗口内、对同一 provider 的【默认】重试次数。SDK 的 doStream 只重试建连
// 阶段(拿到 200 之前);流一旦开始,中途断流 / overloaded / 流内 429 等瞬时故障会直接
// 冒泡成 model_error,零重试。只要一个 token 都还没交给调用方(!committed),重放
// 完全相同的请求就不会重复模型输出或工具副作用,因此这里补一层同 provider 退避重试,
// 把这类抖动挡在意图整体重跑之前。可被 LLM 配置的重试覆盖/全局重试策略改写。
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff 是第 attempt 次重试前的【默认】退避(0.5s、1s…,上限 4s),
// 与 SDK 的指数梯度同风格但封顶更小,避免拖住 worker 的收尾/取消响应。
// 以变量形式暴露,便于测试将退避置零。
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

func jitterBackoff(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	jitter := time.Duration(time.Now().UnixNano()%int64(base/4+1)) - base/8
	if d := base + jitter; d > 0 {
		return d
	}
	return base
}

// sameProviderRetryPolicy 解析这次调用用哪套同 provider 重试参数:配置里设了次数就
// 用配置的(负数 = 关掉这层重试),设了间隔就把指数退避换成固定间隔,两者都没设时
// 与改可配之前逐字节一致。
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// isRetryableStreamError 判断「提交前的流失败」是否值得在同一 provider 上重放。
// 瞬时的传输中断 / 供应商过载 / 限流会自行恢复,可安全重试;而以下三类不重试:
//   - 额度耗尽:交给 profile 故障转移处理,别在这里白烧重试
//   - 上下文过长:相同请求重放也没用,交给 harness 的 reactive 压缩兜底
//   - 4xx 确定性拒绝(400/401/403/404/422):到哪个 provider 都一样会失败
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaExhaustedError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	if errors.Is(err, agent.ErrStreamIdleTimeout) {
		return true
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// 其余(传输 reset/EOF/timeout、408/429/5xx、流内 error 事件如 anthropic
	// overloaded_error 等)一律视为瞬时,允许重试。
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	return r.CompactionWindowFor(r.agentKey)
}

func (r *taskLLMRuntime) CompactionWindowFor(agentKey string) int {
	if _, cfg, ok := r.resolveAgentBindingFor(agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil || r.s == nil || r.s.m == nil || r.s.m.pg == nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, false
	}
	prov, cfg, ok := s.providerForAgentProfile(agentKey, *id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, true
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. An exhausted chain is a hard stop for unbound
// roles rather than a silent fall through to global — same as current().
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

type taskAgentCoord struct {
	sf  singleflight.Group
	gen atomic.Uint64
}

var taskAgentCoords sync.Map // *Server -> *taskAgentCoord

func (s *Server) taskAgentCoord() *taskAgentCoord {
	if s == nil {
		return nil
	}
	if v, ok := taskAgentCoords.Load(s); ok {
		return v.(*taskAgentCoord)
	}
	coord := &taskAgentCoord{}
	actual, _ := taskAgentCoords.LoadOrStore(s, coord)
	return actual.(*taskAgentCoord)
}

func (s *Server) invalidateTaskAgents() {
	if coord := s.taskAgentCoord(); coord != nil {
		coord.gen.Add(1)
	}
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		s.taskAgentMu.Unlock()
		return bundle
	}
	s.taskAgentMu.Unlock()

	coord := s.taskAgentCoord()
	startGen := coord.gen.Load()
	sfKey := fmt.Sprintf("%s#%d", t.ID, startGen)
	var egressSnap *TaskEgressSnapshot

	val, _, _ := coord.sf.Do(sfKey, func() (any, error) {
		s.taskAgentMu.Lock()
		if existing := s.taskAgents[t.ID]; existing != nil {
			s.taskAgentMu.Unlock()
			return existing, nil
		}
		s.taskAgentMu.Unlock()

		tid, tidErr := strconv.ParseInt(t.ID, 10, 64)
		if tidErr == nil && tid > 0 {
			s.hydrateTaskCRSSettings(tid)
		} else {
			tid = 0
		}

		goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
		plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
		workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
		mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
		var programProfile *db.ProgramProfile
		authBlock := ""
		if s.m != nil && s.m.PG() != nil {
			if p, found, err := s.m.PG().GetTaskProgramProfile(t.ID); err == nil && found {
				programProfile = p
			}
			if tid > 0 {
				if creds, cerr := s.m.PG().ListTaskCredentials(context.Background(), tid); cerr == nil && len(creds) > 0 {
					authBlock = taskCredentialsPromptBlock(creds)
				}
				if authBlock == "" {
					if pgTask, err2 := s.m.PG().GetTask(tid); err2 == nil && pgTask != nil && pgTask.AuthConfig != nil && pgTask.AuthConfig.Enabled {
						authBlock = pgTask.AuthConfig.PromptBlock()
					}
				}
			}
		}
		tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
		authProxy := s.m.AuthenticatedProxyAddrForTask(tid)
		workerProxy, workerCA := s.m.ProxyAddr(), s.m.ProxyCACert()
		plannerProxy, plannerCA := s.m.ProxyAddr(), s.m.ProxyCACert()
		mainProxy, mainCA := s.m.ProxyAddr(), s.m.ProxyCACert()

		hasInheritedSources := len(t.lifecycleSnapshot().SourceTaskIDs) > 0

		window := workerRuntime.CompactionWindow()
		wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
		wk.SetFindingRecorder(s.evidenceStore())
		wk.SetFindingAuditor(s.m.pg)
		wk.SetArtifactRecorder(s)
		wk.SetPrimitiveStore(s.m.PrimitiveStore())
		wk.SetProgramProfile(programProfile)
		wk.SetScopeFlags(hasInheritedSources, false, hasInheritedSources)
		wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
		wk.SetCompactionWindowForRole(workerRuntime.CompactionWindowFor)
		wk.SetNonStreaming(workerRuntime.nonStreaming) // 按任务当前激活 profile 的流式开关(每轮读)
		wk.SetNonStreamingForRole(workerRuntime.nonStreamingFor)
		wk.SetVision(workerRuntime.vision)
		wk.SetVisionForRole(workerRuntime.visionFor)
		wk.SetMaxTokens(workerRuntime.maxTokens) // 同上,输出上限也跟随当前激活 profile
		wk.SetMaxTokensForRole(workerRuntime.maxTokensFor)
		wk.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
		wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
		wk.SetBudgetResolver(func(agentKey string) (int, time.Duration) {
			if strings.TrimSpace(agentKey) == "" {
				agentKey = "worker"
			}
			return s.agentMaxTurns(agentKey), time.Duration(s.agentRunSeconds(agentKey)) * time.Second
		})
		wk.SetProxy(workerProxy, workerCA)
		wk.SetProxyAuth(authProxy)
		wk.SetWebSearch(s.webSearchFor("worker"))
		wk.SetWebSearchForRole(s.webSearchFor)
		wk.SetConstraintInject(s.constraintInjectWorker) // 操作约束注入 worker(可配置,默认开)
		wk.SetTaskAuthBlock(authBlock)
		wk.SetTaskCredentialResolver(s)

		pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
		pl.SetFindingRecorder(s.evidenceStore())
		pl.SetFindingAuditor(s.m.pg)
		pl.SetArtifactRecorder(s)
		pl.SetEnrich(s.m.Enrich())
		pl.SetPrimitiveStore(s.m.PrimitiveStore())
		pl.SetProgramProfile(programProfile)
		pl.SetScopeFlags(hasInheritedSources, false, hasInheritedSources)
		pl.SetTaskAuthBlock(authBlock)
		pl.SetTaskCredentialResolver(s)
		pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
		pl.SetNonStreaming(plannerRuntime.nonStreaming)
		pl.SetVision(plannerRuntime.vision)
		pl.SetMaxTokens(plannerRuntime.maxTokens)
		pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
		pl.SetRunTimeout(time.Duration(s.agentRunSeconds("planner")) * time.Second)
		pl.SetBudgetResolver(func() (int, time.Duration) {
			return s.agentMaxTurns("planner"), time.Duration(s.agentRunSeconds("planner")) * time.Second
		})
		pl.SetKillWork(s.engine.KillWork)
		pl.SetSteerWork(s.engine.SteerWork)
		pl.SetProxy(plannerProxy, plannerCA)
		pl.SetProxyAuth(authProxy)
		pl.SetWebSearch(s.webSearchFor("planner"))
		pl.SetConstraintInject(s.constraintInjectPlanner) // 操作约束注入 planner(可配置,默认开)
		// cold-digest §7: 冷节点后台压缩。引擎经权威解析器实际驱动的就是这套 per-task planner
		// (agentsForTask),Compactor 必须接在这里。走任务路由的 planner provider(§4:与 agent
		// 同模型,随任务 LLM 链解析),压缩用 Complete 一次性生成 body。
		compactorRuntime := plannerRuntime
		if pin := s.m.CompactorProfileID(); pin > 0 {
			compactorRuntime = &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner", pin: pin}
		}
		pl.SetCompactor(agent.NewCompactor(compactorRuntime, "task-router").SetDynamicConfig(s.m.CompactionSettings))

		main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
		main.SetFindingRecorder(s.evidenceStore())
		main.SetFindingAuditor(s.m.pg)
		main.SetArtifactRecorder(s)
		main.SetTaskAuthBlock(authBlock)
		main.SetTaskCredentialResolver(s)
		main.SetEnrich(s.m.Enrich())
		main.SetPrimitiveStore(s.m.PrimitiveStore())
		main.SetProgramProfile(programProfile)
		main.SetScopeFlags(hasInheritedSources, false, hasInheritedSources)
		main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
		main.SetNonStreaming(mainRuntime.nonStreaming)
		main.SetVision(mainRuntime.vision)
		main.SetMaxTokens(mainRuntime.maxTokens)
		main.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
		main.SetProxy(mainProxy, mainCA)
		main.SetProxyAuth(authProxy)
		main.SetWebSearch(s.webSearchFor("mainagent"))
		main.SetSteerWork(s.engine.SteerWork) // steer_work：人对运行中 work 实时纠偏
		if t.Guard != nil {
			pl.SetHooks(t.Guard.Hooks())
			pl.SetAttributions(t.Guard.AttributionStats)
			main.SetHooks(t.Guard.Hooks())
			main.SetAttributions(t.Guard.AttributionStats)
		}
		bundle := &taskAgentBundle{
			runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
			mainRuntime: mainRuntime, pl: pl, wk: wk, main: main,
		}
		egressSnap = s.captureTaskEgress(workerProxy, workerCA, plannerProxy, plannerCA, mainProxy, mainCA)

		s.taskAgentMu.Lock()
		if existing := s.taskAgents[t.ID]; existing != nil {
			s.taskAgentMu.Unlock()
			return existing, nil
		}
		if coord.gen.Load() == startGen {
			if s.taskAgents == nil {
				s.taskAgents = map[string]*taskAgentBundle{}
			}
			s.taskAgents[t.ID] = bundle
		}
		s.taskAgentMu.Unlock()
		return bundle, nil
	})
	if egressSnap != nil {
		s.persistTaskEgress(t, egressSnap)
	}
	return val.(*taskAgentBundle)
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s 额度不足", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf("，后续调用切换到 %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += "，配置链已耗尽"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	return s.llmAuditProfileFor("", id)
}

func (s *Server) llmAuditProfileFor(agentKey string, id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("配置 #%d", id)}
	}
	out := &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
	if agentKey != "" {
		out.Effort, out.EffortSource = s.resolveEffort(agentKey, p)
	}
	return out
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "默认配置"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("配置 #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s（%s）", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("用户手动将任务 LLM 从 %s 切换到 %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "用户手动切换任务 LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}
