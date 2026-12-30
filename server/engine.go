package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu  sync.Mutex
	runtimes   map[string]*taskRuntime
	onStopMu   sync.RWMutex
	onStopTask func(int64)

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 自主推进看门狗状态（server/autopilot.go）：记录 stalled 任务上次唤醒时间与只启动一次看门狗协程。
	autoTrack     sync.Map
	autopilotOnce sync.Once

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool

	// Per-round planner wall-clock backstop & escape grace (0 = derived dynamically from planner run_seconds + 5m grace, min 30m).
	plannerRoundTimeout time.Duration
	plannerEscapeGrace  time.Duration
	plannerRunSeconds   func() int

	// Closed-loop auto-recovery & cooldown hooks (Phases P2/P4).
	llmCooldownUntil  func() time.Time
	onRotateEgress    func(taskID, targetHost, reason string) bool
	onRefreshAuth     func(ctx context.Context, t *Task) bool
	blockedRecoverCnt sync.Map // intentID -> int

	// Parameterized overrides (nil = use PG setting / env / default).
	unlimitedPlannerBackstop    *time.Duration
	modelErrorRetriesOverride   *int
	emptyTurnTotalLimitOverride *int

	// Per-task cleanup & dynamic scaling tracking (SA-07).
	recoverMu       sync.Mutex
	taskRecoverIDs  map[string]map[int64]struct{}
	timersMu        sync.Mutex
	taskTimers      map[string]map[*time.Timer]struct{}
	workerScaleMu   sync.Mutex
	taskWorkerPools map[string]*taskWorkerPool
	schedWakeMu     sync.RWMutex
	schedulerWakeup func()
}

type taskWorkerPool struct {
	parentCtx  context.Context
	active     int
	nextIdx    int
	burstExtra int
	wakeCh     chan struct{}
}

const maxBlockedAutoRecover = 16

func (e *Engine) blockedAutoRecoverLimit(taskID string) (int, bool) {
	if tid, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64); err == nil && tid > 0 {
		capProf := agent.EffectiveCapabilityProfile(tid)
		if capProf.IsKnobUnlimited(capProf.MaxBlockedAutoRecover) {
			return 0, true
		}
		if capProf.MaxBlockedAutoRecover > 0 {
			return capProf.MaxBlockedAutoRecover, false
		}
	}
	return maxBlockedAutoRecover, false
}

// SetLLMCooldownResolver supplies the earliest recovering LLM profile timestamp from llmpool.Registry.
func (e *Engine) SetLLMCooldownResolver(fn func() time.Time) { e.llmCooldownUntil = fn }

// SetEgressRotateHook supplies reactive proxy/Mihomo node rotation when intents block on WAF/429.
func (e *Engine) SetEgressRotateHook(fn func(taskID, targetHost, reason string) bool) {
	e.onRotateEgress = fn
}

// SetAuthRefreshHook supplies reactive session/vault renewal when intents block on 401/AuthStale.
func (e *Engine) SetAuthRefreshHook(fn func(ctx context.Context, t *Task) bool) {
	e.onRefreshAuth = fn
}

// SetSchedulerWakeup wires an in-process non-blocking wakeup callback for the P3 Scheduler.
func (e *Engine) SetSchedulerWakeup(fn func()) {
	if e == nil {
		return
	}
	e.schedWakeMu.Lock()
	e.schedulerWakeup = fn
	e.schedWakeMu.Unlock()
}

func (e *Engine) notifySchedulerWakeup() {
	if e == nil {
		return
	}
	e.schedWakeMu.RLock()
	fn := e.schedulerWakeup
	e.schedWakeMu.RUnlock()
	if fn != nil {
		fn()
	} else {
		NotifySchedulerWakeup()
	}
}

// SetUnlimitedPlannerBackstop overrides the planner round timeout when run_seconds <= 0 (0 = no wall).
func (e *Engine) SetUnlimitedPlannerBackstop(d time.Duration) {
	if e == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	e.unlimitedPlannerBackstop = &d
}

func (e *Engine) setBlockedRecoverCount(taskID string, intentID int64, cnt int) {
	if e == nil || intentID <= 0 {
		return
	}
	e.blockedRecoverCnt.Store(intentID, cnt)
	if taskID == "" {
		return
	}
	e.recoverMu.Lock()
	if e.taskRecoverIDs == nil {
		e.taskRecoverIDs = map[string]map[int64]struct{}{}
	}
	set := e.taskRecoverIDs[taskID]
	if set == nil {
		set = map[int64]struct{}{}
		e.taskRecoverIDs[taskID] = set
	}
	set[intentID] = struct{}{}
	e.recoverMu.Unlock()
}

func (e *Engine) evictBlockedRecoverIntent(intentID int64) {
	if e == nil || intentID <= 0 {
		return
	}
	e.blockedRecoverCnt.Delete(intentID)
}

func (e *Engine) evictTaskBlockedRecover(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	e.recoverMu.Lock()
	set := e.taskRecoverIDs[taskID]
	delete(e.taskRecoverIDs, taskID)
	e.recoverMu.Unlock()
	for iid := range set {
		e.blockedRecoverCnt.Delete(iid)
	}
}

func (e *Engine) scheduleTaskTimer(taskID string, d time.Duration, fn func()) {
	if e == nil || fn == nil || taskID == "" {
		return
	}
	e.timersMu.Lock()
	if e.IsDeleting(taskID) || e.IsPaused(taskID) || e.isSettling(taskID) {
		e.timersMu.Unlock()
		return
	}
	if e.taskTimers == nil {
		e.taskTimers = map[string]map[*time.Timer]struct{}{}
	}
	set := e.taskTimers[taskID]
	if set == nil {
		set = map[*time.Timer]struct{}{}
		e.taskTimers[taskID] = set
	}
	var tm *time.Timer
	tm = time.AfterFunc(d, func() {
		e.timersMu.Lock()
		if cur := e.taskTimers[taskID]; cur != nil && tm != nil {
			delete(cur, tm)
			if len(cur) == 0 {
				delete(e.taskTimers, taskID)
			}
		}
		e.timersMu.Unlock()
		if e.IsDeleting(taskID) || e.IsPaused(taskID) || e.isSettling(taskID) {
			return
		}
		fn()
	})
	set[tm] = struct{}{}
	e.timersMu.Unlock()
}

func (e *Engine) stopTaskTimers(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	e.timersMu.Lock()
	set := e.taskTimers[taskID]
	delete(e.taskTimers, taskID)
	e.timersMu.Unlock()
	for tm := range set {
		tm.Stop()
	}
}

func (e *Engine) cleanupFinishedTaskState(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	e.stopTaskTimers(taskID)
	e.evictTaskBlockedRecover(taskID)
	e.autoTrack.Delete(taskID)
}

func (e *Engine) llmCooldownSleepDur(fallback time.Duration) time.Duration {
	if e != nil && e.llmCooldownUntil != nil {
		if until := e.llmCooldownUntil(); !until.IsZero() {
			if rem := time.Until(until); rem > 0 {
				if rem < 1*time.Second {
					return 1 * time.Second
				}
				if rem > 60*time.Second {
					return 60 * time.Second
				}
				return rem
			}
		}
	}
	return fallback
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// recordRealTaskProgress writes live fact/finding/tested counts to task_progress so autopilot
// never misclassifies active exploration with findings/facts as a zero-progress stall.
func (e *Engine) recordRealTaskProgress(t *Task, roundNo int64) {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return
	}
	var facts, findings, tested int64
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	if t.ExpID > 0 {
		if fCnt, fiCnt, err := e.m.pg.CountExplorationProgress(t.ExpID); err == nil {
			facts, findings = fCnt, fiCnt
		}
	}
	if t.Store != nil {
		if facts == 0 && findings == 0 {
			if cnt, err := t.Store.CountByKind(db.KindFact); err == nil {
				facts = int64(cnt)
			}
			if fCnt, err := t.Store.CountByKind(db.KindFinding); err == nil {
				findings = int64(fCnt)
			}
		}
		if sqlDB := t.Store.DB(); sqlDB != nil {
			var cnt int64
			if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state <> 'open'`, t.Store.ID()).Scan(&cnt); err == nil {
				tested = cnt
			}
		} else if total, err := t.Store.CountByKind(db.KindIntent); err == nil {
			if open, oErr := t.Store.CountOpenIntents(); oErr == nil && total >= open {
				tested = int64(total - open)
			}
		}
	}
	if tid > 0 && e.m.assets != nil {
		if mat := agent.CoverageMatrixForTask(e.m.assets, t.Store, tid); mat != nil {
			covered := int64(mat.Tested)
			if covered > tested {
				tested = covered
			}
		}
	}
	if roundNo > 0 {
		_, _ = e.m.pg.RecordTaskProgress(t.ID, roundNo, facts, findings, tested)
	} else {
		_ = e.m.pg.SyncExplorationProgress(t.ID, facts, findings, tested)
	}
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.stopTaskTimers(taskID)
	e.cancelExec(taskID, cause)
	if taskIDInt, err := strconv.ParseInt(taskID, 10, 64); err == nil && taskIDInt > 0 {
		agent.PauseTaskCRSDaemons(taskIDInt)
	}
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

// EngineTaskSnapshot captures a point-in-time snapshot of live Engine state per task.
type EngineTaskSnapshot struct {
	TaskID         string  `json:"task_id"`
	WorkersTarget  int64   `json:"workers_target"`
	Inflight       int64   `json:"inflight"`
	PlannerRound   int     `json:"planner_round"`
	RunningIntents []int64 `json:"running_intents"`
	Settling       bool    `json:"settling"`
	Paused         bool    `json:"paused"`
	Deleting       bool    `json:"deleting"`
	DeadlineUnix   int64   `json:"deadline_unix"`
}

// Snapshot returns live engine state per active task runtime.
func (e *Engine) Snapshot() []EngineTaskSnapshot {
	if e == nil {
		return nil
	}
	ids := make([]string, 0, 16)
	e.runtimeMu.Lock()
	for id := range e.runtimes {
		ids = append(ids, id)
	}
	e.runtimeMu.Unlock()
	sort.Strings(ids)
	out := make([]EngineTaskSnapshot, 0, len(ids))
	for _, id := range ids {
		s := EngineTaskSnapshot{TaskID: id}
		if v, ok := e.inflight.Load(id); ok {
			s.Inflight = atomic.LoadInt64(v.(*int64))
		}
		if v, ok := e.plannerRound.Load(id); ok {
			s.PlannerRound, _ = v.(int)
		}
		if v, ok := e.settling.Load(id); ok {
			s.Settling, _ = v.(bool)
		}
		if v, ok := e.paused.Load(id); ok {
			s.Paused, _ = v.(bool)
		}
		if v, ok := e.deleting.Load(id); ok {
			s.Deleting, _ = v.(bool)
		}
		if v, ok := e.deadline.Load(id); ok {
			s.DeadlineUnix, _ = v.(int64)
		}
		e.workerScaleMu.Lock()
		if pool := e.taskWorkerPools[id]; pool != nil {
			s.WorkersTarget = int64(pool.active)
		}
		e.workerScaleMu.Unlock()
		out = append(out, s)
	}
	return out
}

// IsDeleting reports whether a task is currently being deleted.
func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopAll stops every active task runtime goroutine tree and waits for exit.
func (e *Engine) StopAll() {
	if e == nil {
		return
	}
	e.runtimeMu.Lock()
	rts := make([]*taskRuntime, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		rt.cancel()
		rts = append(rts, rt)
	}
	e.runtimeMu.Unlock()
	for _, rt := range rts {
		rt.wg.Wait()
	}
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}
	if taskIDInt, err := strconv.ParseInt(taskID, 10, 64); err == nil && taskIDInt > 0 {
		agent.CloseTaskCRSRuntime(taskIDInt)
		e.onStopMu.RLock()
		stopFn := e.onStopTask
		e.onStopMu.RUnlock()
		if stopFn != nil {
			stopFn(taskIDInt)
		}
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.cleanupFinishedTaskState(taskID)
	e.workerScaleMu.Lock()
	delete(e.taskWorkerPools, taskID)
	e.workerScaleMu.Unlock()
	if e.m != nil && e.m.pg != nil {
		cleanupAutopilotTaskSettings(e.m.pg, taskID)
	}

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// SetOnStopTask registers a callback invoked when a task is stopped/deleted (e.g. closing task CDP browsers).
func (e *Engine) SetOnStopTask(fn func(int64)) {
	e.onStopMu.Lock()
	e.onStopTask = fn
	e.onStopMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	e.autoTrack.Delete(t.ID)
	if taskIDInt, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskIDInt > 0 {
		agent.ResumeTaskCRSDaemons(taskIDInt)
		var (
			ps     *db.PrimitiveStore
			assets *db.AssetStore
			dir    string
		)
		if e.m != nil {
			ps = e.m.PrimitiveStore()
			assets = e.m.Assets()
			dir = e.m.dir
		}
		if rt := agent.GetTaskCRSRuntime(taskIDInt, ps); rt != nil {
			if dir != "" {
				rt.SetWorkRoot(filepath.Join(dir, "tasks", fmt.Sprintf("%d", taskIDInt)))
			}
			if e.m != nil && e.m.pg != nil {
				if pp, found, perr := e.m.pg.GetTaskProgramProfile(t.ID); perr == nil && found && pp != nil {
					agent.RegisterTaskProgramProfile(taskIDInt, pp)
					agent.ConfigureProgramRPS(taskIDInt, pp.RPS)
				}
			}
			rt.SetEventNotifier(t.NotifyCRSEvent)
			authFn, oastFn := agent.BuildAPIFuzzCallbacksForTask(taskIDInt, assets, t.Store)
			rf, ra := rt.RestoreFromCheckpoint(authFn, oastFn)
			if rf > 0 || ra > 0 {
				log.Printf("[crs] task %s Resume 恢复持续模糊测试：fuzz=%d api_fuzz=%d", t.ID, rf, ra)
			}
		}
	}
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes:        map[string]*taskRuntime{},
		taskRecoverIDs:  map[string]map[int64]struct{}{},
		taskTimers:      map[string]map[*time.Timer]struct{}{},
		taskWorkerPools: map[string]*taskWorkerPool{}}
	if m != nil {
		m.mu.Lock()
		m.onDeadlineSync = func(id string, deadlineUnix int64) {
			if deadlineUnix > 0 {
				e.deadline.Store(id, deadlineUnix)
			}
		}
		m.mu.Unlock()
	}
	return e
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges 是本条意图连续空转续跑次数（成功调用任意工具后归零），上限 limit。
	// totalNudges 是整条意图累计空转续跑安全上限（totalLimit，默认 24），避免长时意图误判阻塞同时防病态振荡。
	nudges      *atomic.Int64
	totalNudges *atomic.Int64
	// limit 是连续空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit          int
	totalLimit     int
	totalUnlimited bool
	// label 形如 "worker-1 · #42"，只用于日志。
	label                 string
	repeats               *repeatTracker
	budgetHard            *atomic.Bool
	budgetLimit           int64
	budgetMinutes         int
	emptyExhausted        *atomic.Bool
	zeroToolStreak        *atomic.Int64
	repeatExhausted       *atomic.Bool
	toolUsed              *atomic.Bool
	requireToolBeforeStop bool
	onPostToolFail        func(name string, result []byte)
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:534)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const (
	defaultEmptyTurnNudges     = 6
	defaultEmptyTurnTotalLimit = 24
)

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

// hasAnyToolUse reports whether the session history contains at least one tool invocation.
func hasAnyToolUse(messages []llm.Message) bool {
	for _, m := range messages {
		if m.Role == llm.RoleAssistant && len(m.ToolUses()) > 0 {
			return true
		}
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.zeroToolStreak != nil {
		h.zeroToolStreak.Store(0)
	}
	if h.budgetHard != nil && h.budgetHard.Load() && !agent.IsSettlementAllowedTool(name) {
		log.Printf("[work %s] 预算 hard 拦截：%s（非收尾工具）", h.label, name)
		return true, budgetHardBlockText(h.budgetLimit, h.budgetMinutes), nil
	}
	if h.repeats != nil {
		streak, block, forceRotate := h.repeats.observeWithEscalation(name, input)
		if forceRotate {
			if streak >= 8 && h.repeatExhausted != nil {
				h.repeatExhausted.Store(true)
				return true, fmt.Sprintf("【死循环强制终止】工具 %s 已连续 %d 次原地重复同一参数，已记录重复阻塞状态以触发策略切换。", name, streak), nil
			}
			log.Printf("[work %s] 重复调用升级拦截：%s 连续 %d 次完全相同入参，强制要求切换策略", h.label, name, streak)
			return true, fmt.Sprintf("【策略强制轮换】工具 %s 已连续 %d 次使用完全相同的参数调用。禁止继续原地重试：请立即切换攻击面、编码/绕过策略、或不同工具路径；若已穷尽所有替代策略，调用 record_fact（标注阻塞签名）并结束本意图。", name, streak), nil
		}
		if block {
			log.Printf("[work %s] 重复调用拦截：%s 连续第 %d 次完全相同入参", h.label, name, streak)
			return true, repeatBlockText(streak), nil
		}
	}
	if msg, ok := h.drain(); ok {
		return true, "【规划者实时纠偏】" + msg +
			"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.toolUsed != nil {
		h.toolUsed.Store(true)
	}
	// Successful tool execution resets the consecutive empty-turn streak so long 1-2h reasoning runs
	// are not prematurely blocked by occasional thinking-only turns.
	if h.nudges != nil {
		h.nudges.Store(0)
	}
	if h.onPostToolFail != nil {
		effName := name
		if inner, ok := guard.UnwrapDeferredToolName(name, input); ok {
			effName = inner
		}
		if isErr || guard.IsSoftFailureResult(effName, result) {
			h.onPostToolFail(effName, result)
		}
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 {
		return prevent, blocking, msg
	}
	thinkingOnly := isThinkingOnlyTurn(messages)
	unworkedTextExit := !thinkingOnly && h.requireToolBeforeStop && !hasAnyToolUse(messages)
	if !thinkingOnly && !unworkedTextExit {
		if h.zeroToolStreak != nil {
			h.zeroToolStreak.Store(0)
		}
		return prevent, blocking, msg
	}
	streak := int64(1)
	if h.zeroToolStreak != nil {
		streak = h.zeroToolStreak.Add(1)
	}
	n := h.nudges.Add(1)
	total := int64(0)
	totalCap := h.totalLimit
	if totalCap <= 0 && !h.totalUnlimited {
		totalCap = defaultEmptyTurnTotalLimit
	}
	if h.totalNudges != nil {
		total = h.totalNudges.Add(1)
	}
	if n > int64(h.limit) || (!h.totalUnlimited && h.totalNudges != nil && total > int64(totalCap)) {
		log.Printf("[work %s] 连续零工具回合（含空转/未调工具正文回复）达阈值 (nudges=%d/%d, total=%d/%d, streak=%d)，转入可恢复阻塞", h.label, n, h.limit, total, totalCap, streak)
		if h.emptyExhausted != nil {
			h.emptyExhausted.Store(true)
		}
		return prevent, blocking, msg
	}
	steerPrefix := ""
	if h.drain != nil {
		if sMsg, ok := h.drain(); ok && strings.TrimSpace(sMsg) != "" {
			steerPrefix = "【规划者实时纠偏】" + sMsg + "\n\n"
		}
	}
	if thinkingOnly {
		log.Printf("[work %s] 空转回合(仅思考无正文无工具)，注入续跑指令 (%d/%d, streak=%d)", h.label, n, h.limit, streak)
		return false, []string{steerPrefix + emptyTurnNudge}, ""
	}
	log.Printf("[work %s] 未执行任何工具即纯文本结束，注入工具行动纠偏 (%d/%d, streak=%d)", h.label, n, h.limit, streak)
	return false, []string{steerPrefix + emptyTurnNudge + " 禁止尚未调用任何工具就仅回复文字说明，必须立刻调用具体探测、验证或落盘工具（http_request / record_fact / report_finding）。"}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

func (e *Engine) emptyTurnTotalLimit() (limit int, unlimited bool) {
	if e != nil && e.emptyTurnTotalLimitOverride != nil {
		if *e.emptyTurnTotalLimitOverride <= 0 {
			return 0, true
		}
		return *e.emptyTurnTotalLimitOverride, false
	}
	if e != nil && e.m != nil && e.m.pg != nil {
		if n, ok := settingInt(e.m.pg, "empty_turn_total_limit"); ok {
			if n <= 0 {
				return 0, true
			}
			return n, false
		}
	}
	return defaultEmptyTurnTotalLimit, false
}

func (e *Engine) effectiveModelErrorRetryPolicy() (retries int, backoff time.Duration) {
	retries, backoff = e.modelErrorRetryPolicy()
	if e != nil && e.modelErrorRetriesOverride != nil {
		return max(*e.modelErrorRetriesOverride, 0), backoff
	}
	if e != nil && e.m != nil && e.m.pg != nil {
		if e.m.pg.LLMRetryPolicy().Intent.Attempts == 0 {
			if n, ok := settingInt(e.m.pg, "model_error_retries"); ok {
				retries = max(n, 0)
			}
		}
	}
	return retries, backoff
}

func (e *Engine) dynamicWorkerBurstCap(base int) int {
	if e != nil && e.m != nil && e.m.pg != nil {
		if n, ok := settingInt(e.m.pg, "dynamic_worker_max"); ok {
			if n <= 0 {
				return 0 // 0 = no dynamic burst beyond base workers
			}
			return n
		}
	}
	capVal := base * 2
	if capVal < 16 {
		capVal = 16
	}
	return capVal
}

func (e *Engine) desiredWorkerCount(t *Task) int {
	base := 3
	if e != nil && e.m != nil {
		base = e.m.Workers()
	}
	if base < 1 {
		base = 1
	}
	if e == nil || t == nil {
		return base
	}
	e.workerScaleMu.Lock()
	burst := 0
	if pool := e.taskWorkerPools[t.ID]; pool != nil {
		burst = pool.burstExtra
	}
	e.workerScaleMu.Unlock()
	if burst <= 0 {
		return base
	}
	maxCap := e.dynamicWorkerBurstCap(base)
	if maxCap <= base {
		return base
	}
	target := base + burst
	if target > maxCap {
		target = maxCap
	}
	return target
}

func (e *Engine) boostWorkerBurst(t *Task, reopenCount int) {
	if e == nil || t == nil || reopenCount <= 0 {
		return
	}
	base := 3
	if e.m != nil {
		base = e.m.Workers()
	}
	maxCap := e.dynamicWorkerBurstCap(base)
	if maxCap <= base {
		return
	}
	e.workerScaleMu.Lock()
	pool := e.taskWorkerPools[t.ID]
	if pool != nil && reopenCount > pool.burstExtra {
		pool.burstExtra = reopenCount
	}
	e.workerScaleMu.Unlock()
}

func (e *Engine) workerWakeChannel(taskID string) chan struct{} {
	if e == nil || taskID == "" {
		return nil
	}
	e.workerScaleMu.Lock()
	pool := e.taskWorkerPools[taskID]
	var ch chan struct{}
	if pool != nil {
		if pool.wakeCh == nil {
			pool.wakeCh = make(chan struct{}, 1)
		}
		ch = pool.wakeCh
	}
	e.workerScaleMu.Unlock()
	return ch
}

func (e *Engine) notifyWorkers(taskID string) {
	ch := e.workerWakeChannel(taskID)
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (e *Engine) reconcileTaskWorkers(t *Task) {
	if e == nil || t == nil || e.IsDeleting(t.ID) || e.IsPaused(t.ID) || e.isSettling(t.ID) {
		return
	}
	desired := e.desiredWorkerCount(t)
	if openCnt, err := t.Store.CountOpenIntents(); err == nil && openCnt <= 0 {
		// Decay temporary burst once open backlog drains back down.
		e.workerScaleMu.Lock()
		if pool := e.taskWorkerPools[t.ID]; pool != nil && pool.burstExtra > 0 {
			pool.burstExtra = 0
		}
		e.workerScaleMu.Unlock()
		desired = e.desiredWorkerCount(t)
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	e.workerScaleMu.Lock()
	pool := e.taskWorkerPools[t.ID]
	if pool == nil || pool.parentCtx == nil || pool.parentCtx.Err() != nil {
		e.workerScaleMu.Unlock()
		e.deleteMu.RUnlock()
		return
	}
	toSpawn := desired - pool.active
	if toSpawn <= 0 {
		e.workerScaleMu.Unlock()
		e.deleteMu.RUnlock()
		return
	}
	parentCtx := pool.parentCtx
	startIdx := pool.nextIdx
	pool.nextIdx += toSpawn
	pool.active += toSpawn
	e.workerScaleMu.Unlock()

	rt := e.registerTaskRoutines(parentCtx, t.ID, toSpawn)
	e.deleteMu.RUnlock()
	for i := 0; i < toSpawn; i++ {
		idx := startIdx + i
		name := fmt.Sprintf("work#%d", idx+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name, idx) })
	}
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	workers := e.m.Workers()
	if workers < 1 {
		workers = 1
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1+workers)
	e.workerScaleMu.Lock()
	if e.taskWorkerPools == nil {
		e.taskWorkerPools = map[string]*taskWorkerPool{}
	}
	e.taskWorkerPools[t.ID] = &taskWorkerPool{
		parentCtx: ctx,
		active:    workers,
		nextIdx:   workers,
		wakeCh:    make(chan struct{}, 1),
	}
	e.workerScaleMu.Unlock()
	e.deleteMu.RUnlock()
	if taskIDInt, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskIDInt > 0 {
		rt := agent.GetTaskCRSRuntime(taskIDInt, e.m.PrimitiveStore())
		if rt != nil {
			if e.m.dir != "" {
				rt.SetWorkRoot(filepath.Join(e.m.dir, "tasks", fmt.Sprintf("%d", taskIDInt)))
			}
			rt.SetEventNotifier(t.NotifyCRSEvent)
		}
		_ = BootstrapTaskCrossDomainSurfaces(ctx, t, e.m.dir, e.m.PG(), e.m.PrimitiveStore())
	}
	// 自主推进看门狗：每个 Engine 实例仅启动一个后台循环，跟随引擎 ctx 退出。
	e.autopilotOnce.Do(func() {
		go e.startAutopilotLoop(ctx)
	})
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		idx := i
		name := fmt.Sprintf("work#%d", idx+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name, idx) })
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。0 表示关闭周期心跳；
// 正数低于 MinPlanHeartbeatSeconds (60s) 时抬至 60s。
func plannerHeartbeatInterval(t *Task) time.Duration {
	if t == nil {
		return 0
	}
	sec := t.PlanHeartbeatSeconds
	if sec <= 0 {
		return 0
	}
	if sec < db.MinPlanHeartbeatSeconds {
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

func (e *Engine) taskHeartbeatInterval(t *Task) time.Duration {
	if t != nil && t.PlanHeartbeatSeconds > 0 {
		sec := t.PlanHeartbeatSeconds
		minSec := db.MinPlanHeartbeatSeconds
		if e != nil && e.m != nil && e.m.pg != nil {
			if m, ok := settingInt(e.m.pg, "plan_heartbeat_min_seconds"); ok && m >= 0 {
				minSec = m
			}
		}
		if minSec > 0 && sec < minSec {
			sec = minSec
		}
		return time.Duration(sec) * time.Second
	}
	if e != nil && e.m != nil && e.m.pg != nil {
		if sec, ok := settingInt(e.m.pg, "plan_heartbeat_seconds"); ok {
			if sec <= 0 {
				return 0
			}
			minSec := db.MinPlanHeartbeatSeconds
			if m, mOK := settingInt(e.m.pg, "plan_heartbeat_min_seconds"); mOK && m >= 0 {
				minSec = m
			}
			if minSec > 0 && sec < minSec {
				sec = minSec
			}
			return time.Duration(sec) * time.Second
		}
	}
	return plannerHeartbeatInterval(t)
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

const (
	defaultPlannerRoundTimeout  = 30 * time.Minute
	maxUnlimitedPlannerBackstop = 2 * time.Hour
	plannerRoundBackstopGrace   = 5 * time.Minute
	defaultPlannerEscapeGrace   = 20 * time.Second
)

// SetPlannerRunSeconds wires a live callback returning the planner agent's configured
// run_seconds (0 = unlimited) so the engine round backstop never cuts off a valid planning wave prematurely.
func (e *Engine) SetPlannerRunSeconds(fn func() int) { e.plannerRunSeconds = fn }

func (e *Engine) effectiveUnlimitedPlannerBackstop() time.Duration {
	if e != nil && e.unlimitedPlannerBackstop != nil {
		return *e.unlimitedPlannerBackstop
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_PLANNER_UNLIMITED_BACKSTOP")); raw != "" {
		if raw == "0" {
			return 0
		}
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
			return d
		}
		if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}
	if e != nil && e.m != nil && e.m.pg != nil {
		if secs, ok := settingInt(e.m.pg, "planner_unlimited_backstop_seconds"); ok {
			if secs <= 0 {
				return 0
			}
			return time.Duration(secs) * time.Second
		}
	}
	return maxUnlimitedPlannerBackstop
}

func (e *Engine) effectivePlannerRoundTimeout() time.Duration {
	if e.plannerRoundTimeout > 0 {
		return e.plannerRoundTimeout
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_PLANNER_ROUND_TIMEOUT")); raw != "" {
		if raw == "0" {
			return 0
		}
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
			return d
		}
		if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}
	if e.plannerRunSeconds != nil {
		rs := e.plannerRunSeconds()
		if rs <= 0 {
			return e.effectiveUnlimitedPlannerBackstop()
		}
		d := time.Duration(rs)*time.Second + plannerRoundBackstopGrace
		if d < defaultPlannerRoundTimeout {
			return defaultPlannerRoundTimeout
		}
		return d
	}
	return defaultPlannerRoundTimeout
}

func (e *Engine) effectivePlannerEscapeGrace() time.Duration {
	if e.plannerEscapeGrace > 0 {
		return e.plannerEscapeGrace
	}
	return defaultPlannerEscapeGrace
}

func (e *Engine) runPlannerRoundWithTimeout(ectx context.Context, planner *agent.Planner, t *Task, taskIDInt int64, triggers []agent.TriggerEvent, emit func(db.Activity)) (bool, string, error) {
	return e.runPlannerFnWithTimeout(ectx, t, func(rctx context.Context) (bool, string, error) {
		return planner.Plan(rctx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
	})
}

func (e *Engine) runPlannerFnWithTimeout(ectx context.Context, t *Task, runFn func(context.Context) (bool, string, error)) (bool, string, error) {
	roundTimeout := e.effectivePlannerRoundTimeout()
	escapeGrace := e.effectivePlannerEscapeGrace()
	var (
		roundCtx context.Context
		cancel   context.CancelFunc
	)
	if roundTimeout > 0 {
		roundCtx, cancel = context.WithTimeoutCause(ectx, roundTimeout, agent.AbortPlannerRoundTimeout)
	} else {
		var cancelCause context.CancelCauseFunc
		roundCtx, cancelCause = context.WithCancelCause(ectx)
		cancel = func() { cancelCause(nil) }
	}
	defer cancel()

	e.BeginLLMCall(t.ID)
	var endOnce sync.Once
	endLLM := func() { endOnce.Do(func() { e.EndLLMCall(t.ID) }) }
	defer endLLM()

	type planRes struct {
		met    bool
		reason string
		err    error
	}
	trackedInflight := e.beginTaskOperation(t.ID)
	done := make(chan planRes, 1)
	go func() {
		if trackedInflight {
			defer e.decInflight(t.ID)
		}
		met, reason, err := runFn(roundCtx)
		endLLM()
		done <- planRes{met: met, reason: reason, err: err}
	}()

	select {
	case res := <-done:
		return res.met, res.reason, res.err
	case <-roundCtx.Done():
		graceTimer := time.NewTimer(escapeGrace)
		defer graceTimer.Stop()
		select {
		case res := <-done:
			return res.met, res.reason, res.err
		case <-graceTimer.C:
			endLLM()
			cause := context.Cause(roundCtx)
			log.Printf("[planner] task %s 单轮规划超时且在 %s 宽限后未返回（%v），执行安全 goroutine 逃逸以免任务永久阻塞", t.ID, escapeGrace, cause)
			if e.m != nil && e.m.pg != nil && t.Store != nil {
				e.emitActivity(t, db.Activity{
					Worker:  "system",
					Kind:    "text",
					Summary: fmt.Sprintf("Planner 单轮执行超过 %s 未退出（%v），已强制恢复调度循环", roundTimeout, cause),
				})
			}
			return false, "", cause
		}
	}
}

func effectivePlannerWakeIntervalWithBase(base time.Duration, t *Task, zeroIntentStreak int) time.Duration {
	if zeroIntentStreak > 0 {
		// Deadlock recovery backoff: never sleep 600s when open goals exist and 0 intents remain
		step := 15 * time.Second
		if zeroIntentStreak == 2 {
			step = 30 * time.Second
		} else if zeroIntentStreak >= 3 {
			step = 60 * time.Second
		}
		if base <= 0 || step < base {
			return step
		}
	}
	if t != nil {
		if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 {
			if rt := agent.PeekTaskCRSRuntime(tid); rt != nil && rt.HasPendingWork() {
				if base <= 0 || 90*time.Second < base {
					return 90 * time.Second
				}
			}
		}
	}
	return base
}

func effectivePlannerWakeInterval(t *Task, zeroIntentStreak int) time.Duration {
	return effectivePlannerWakeIntervalWithBase(plannerHeartbeatInterval(t), t, zeroIntentStreak)
}

func goallessCRSDispatchCap(pg *db.DB, taskIDInt int64) (cap int, unlimited bool) {
	if pg != nil {
		if n, ok := settingInt(pg, "crs_goalless_max_dispatches"); ok {
			if n <= 0 {
				return 0, true
			}
			return n, false
		}
	}
	if taskIDInt > 0 {
		capProf := agent.EffectiveCapabilityProfile(taskIDInt)
		if capProf.IsUnlimited || capProf.IsKnobUnlimited(capProf.MaxBlockedAutoRecover) {
			return 0, true
		}
		if capProf.MaxBlockedAutoRecover*2 > 32 {
			return capProf.MaxBlockedAutoRecover * 2, false
		}
	}
	return 32, false
}

func (e *Engine) dispatchGoallessQueuedCRSWork(t *Task, taskIDInt int64, attempts *int, lastSig *string) bool {
	if t == nil || taskIDInt <= 0 {
		return false
	}
	if e != nil && (e.IsPaused(t.ID) || e.isSettling(t.ID) || e.IsDeleting(t.ID)) {
		return false
	}
	if lc := t.lifecycleSnapshot(); lc.Paused || lc.PeakHold || isTerminalStatus(lc.Status) {
		return false
	}
	rt := agent.PeekTaskCRSRuntime(taskIDInt)
	if rt == nil {
		return false
	}
	// If matching daemons are already running, push queued endpoints/seeds directly into them.
	rt.FlushQueuedToRunningDaemons()
	binRun, apiRun := rt.HasRunningDaemons()
	ep, hs, bs := rt.HasQueuedWork()
	needHTTP := (ep > 0 || hs > 0) && !apiRun
	needBin := bs > 0 && !binRun

	if !binRun && !apiRun && !needHTTP && !needBin {
		if attempts != nil {
			*attempts = 0
		}
		if lastSig != nil {
			*lastSig = ""
		}
		return false
	}
	if (needHTTP || needBin) && t.Store != nil {
		if active, err := t.Store.HasActiveIntent(); err == nil && !active {
			sig := fmt.Sprintf("ep=%d|hs=%d|bs=%d", ep, hs, bs)
			if lastSig != nil && *lastSig != sig {
				*lastSig = sig
				if attempts != nil {
					*attempts = 0
				}
			}
			curAttempts := 0
			if attempts != nil {
				curAttempts = *attempts
			}
			var pg *db.DB
			if e != nil && e.m != nil {
				pg = e.m.pg
			}
			maxAttempts, unlimited := goallessCRSDispatchCap(pg, taskIDInt)
			if unlimited || curAttempts < maxAttempts {
				if attempts != nil {
					*attempts = curAttempts + 1
				}
				var parts []string
				dim := "injection"
				if needHTTP {
					eps := rt.SnapshotEndpoints()
					var sample []string
					for i, epItem := range eps {
						if i >= 6 {
							break
						}
						sample = append(sample, strings.TrimSpace(epItem.Method+" "+epItem.URL))
					}
					parts = append(parts, fmt.Sprintf("调度 api_fuzz_start_daemon 并消耗待测 HTTP 端点(%d) 与 HTTP 种子(%d)%s",
						ep, hs, func() string {
							if len(sample) == 0 {
								return ""
							}
							return " [" + strings.Join(sample, ", ") + "]"
						}()))
				}
				if needBin {
					parts = append(parts, fmt.Sprintf("调度 fuzz_start_daemon 并消耗待测二进制种子(%d)", bs))
					if !needHTTP {
						dim = "memory_corruption"
					}
				}
				_, _ = t.Store.AddIntent(map[string]any{
					"summary":    "消费 CRS 后台待测队列：" + strings.Join(parts, "；"),
					"hypothesis": "已入队端点/种子尚未被持久化模糊测试守护进程消费，需启动对应守护进程执行深度测试",
					"specialist": string(agent.RoleFuzzer),
					"dimension":  dim,
				}, 9, nil, "crs_queue")
				if e != nil {
					e.notifyWorkers(t.ID)
				}
				return true
			} else if !binRun && !apiRun {
				return false
			}
		}
	}
	return binRun || apiRun || needHTTP || needBin
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := e.taskHeartbeatInterval(t)
	heartbeat := time.NewTimer(time.Hour)
	if !heartbeat.Stop() {
		select {
		case <-heartbeat.C:
		default:
		}
	}
	var heartbeatC <-chan time.Time
	if interval > 0 {
		heartbeat.Reset(interval)
		heartbeatC = heartbeat.C
	}
	defer heartbeat.Stop()
	zeroIntentStreak := 0
	goallessQueuedAttempts := 0
	goallessQueuedSig := ""

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		if e.isSettling(t.ID) {
			return
		}
		if e.enforceTaskBudget(t) {
			return
		}
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		if taskIDInt > 0 {
			if rt := agent.PeekTaskCRSRuntime(taskIDInt); rt != nil {
				rt.FlushQueuedToRunningDaemons()
			}
		}
		// goalless（人工直投/目标已清空）分支：严禁在 CRS 后台扫描/利用链/可恢复阻塞尚活跃时过早标 done 关停。
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			if t.AutopilotEnabled() && e.maybeExtendAutopilot(t) {
				return
			}
			if e.dispatchGoallessQueuedCRSWork(t, taskIDInt, &goallessQueuedAttempts, &goallessQueuedSig) {
				return // keep continuous daemons or newly dispatched CRS queue worker intents alive cleanly
			}
			dl := t.lifecycleSnapshot().DeadlineAt
			deadlineNotExpired := dl == 0 || time.Now().Unix() < dl
			if deadlineNotExpired && !e.isSettling(t.ID) {
				if e.recoverBlockedIntents(ctx, t) > 0 {
					return
				}
				if taskIDInt > 0 {
					if rt := agent.PeekTaskCRSRuntime(taskIDInt); rt != nil && rt.PG != nil {
						tb := agent.GetTaskBlackboard(taskIDInt)
						snap := tb.ComputeSnapshot(rt.PG)
						intents, _ := t.Store.ListByKind(db.KindIntent, 300)
						capProf := agent.EffectiveCapabilityProfile(taskIDInt)
						maxChainAttempts := capProf.ChainBridgeAttempts
						chainUnlimited := capProf.IsKnobUnlimited(maxChainAttempts)
						if chainUnlimited && capProf.Protection.UnlimitedStallCutoff > 0 {
							maxChainAttempts = capProf.Protection.UnlimitedStallCutoff
						}
						hasChainIntent := func(primID, summaryMarker, primName string) bool {
							return hasActiveOrSettledChainIntent(intents, tb, primID, summaryMarker, primName, maxChainAttempts, chainUnlimited && capProf.Protection.UnlimitedStallCutoff == 0)
						}
						for _, ch := range snap.ReadyChains {
							if tb.IsChainSettled(ch.GoalPrimitive.ID) || hasChainIntent(ch.GoalPrimitive.ID, "就绪利用链", ch.GoalPrimitive.Name) {
								continue
							}
							if active, iErr := t.Store.HasActiveIntent(); iErr == nil && !active {
								_, _ = t.Store.AddIntent(map[string]any{
									"summary":           fmt.Sprintf("武器化验证黑板就绪利用链 [%s: %s]", ch.GoalPrimitive.Class, ch.GoalPrimitive.Name),
									"hypothesis":        "存在尚未闭环的就绪利用链，禁止 goalless 路径直接退出",
									"specialist":        string(agent.RoleExploitArchitect),
									"dimension":         "exploit_chain",
									"goal_primitive_id": ch.GoalPrimitive.ID,
								}, 9, nil, "goalless_chain_guard")
								return
							}
						}
						for _, inc := range snap.IncompleteChains {
							if tb.IsChainSettled(inc.GoalPrimitive.ID) || len(inc.UnsatisfiedRequirements) == 0 {
								continue
							}
							if hasChainIntent(inc.GoalPrimitive.ID, "半成利用链", inc.GoalPrimitive.Name) {
								continue
							}
							if active, iErr := t.Store.HasActiveIntent(); iErr == nil && !active {
								req := inc.UnsatisfiedRequirements[0]
								_, _ = t.Store.AddIntent(map[string]any{
									"summary":           fmt.Sprintf("补齐半成利用链前置条件 [%s: %s]（缺失 %s:%s）", inc.GoalPrimitive.Class, inc.GoalPrimitive.Name, req.Type, req.Key),
									"hypothesis":        "半成利用链尚有可猎取的前置能力，补齐后可继续推进利用",
									"specialist":        string(agent.RoleRecon),
									"dimension":         "exploit_chain",
									"goal_primitive_id": inc.GoalPrimitive.ID,
								}, 8, nil, "goalless_incomplete_chain_guard")
								return
							}
						}
					}
				}
			}
			for _, n := range t.drainTriggers() {
				// Preserve external surface/patch/finding/OAST/CRS events instead of dropping them in goalless mode.
				if n.Kind == "patch_diff" || n.Kind == "finding" || n.Kind == "hint" || strings.HasPrefix(n.Kind, "crs_") {
					t.trigMu.Lock()
					t.pendingTriggers = append(t.pendingTriggers, n)
					t.trigMu.Unlock()
				}
			}
			// Do not close a task as done while transient LLM cooldowns or quota-blocked intents await recovery.
			if deadlineNotExpired && !e.isSettling(t.ID) {
				if waitDur := e.llmCooldownSleepDur(0); waitDur > 0 && waitDur <= 10*time.Minute {
					log.Printf("[goalless] task %s 存在暂态 LLM 冷却窗口 (%s)，暂缓标 done", t.ID, waitDur)
					zeroIntentStreak++
					return
				}
				var bNodes []*db.Node
				var bErr error
				if sqlDB := t.Store.DB(); sqlDB != nil {
					bNodes, bErr = e.listRecoverableIntentsSQL(t.Store)
				} else {
					bNodes, bErr = t.Store.ListByKind(db.KindIntent, 100)
				}
				if bErr == nil {
					maxRecover, unlimitedRecover := e.blockedAutoRecoverLimit(t.ID)
					tb := agent.GetTaskBlackboard(taskIDInt)
					for _, bn := range bNodes {
						if bn != nil && (bn.State == "blocked" || bn.State == "exhausted") && isRecoverableBlockedReason(bn.BlockedReason) {
							if unlimitedRecover {
								if _, stalled := tb.RecordClosedLoopProgress("goalless_recover:"+strconv.FormatInt(bn.ID, 10), bn.BlockedReason+"|"+intentTargetHost(bn, ""), false); !stalled {
									log.Printf("[goalless] task %s 存在可恢复阻塞意图 #%d (%s · unlimited)，暂缓标 done", t.ID, bn.ID, bn.BlockedReason)
									zeroIntentStreak++
									return
								}
							} else if e.intentRecoverCount(bn) < maxRecover {
								log.Printf("[goalless] task %s 存在可恢复阻塞意图 #%d (%s)，暂缓标 done", t.ID, bn.ID, bn.BlockedReason)
								zeroIntentStreak++
								return
							}
						}
					}
				}
			}
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
				} else if won {
					e.cleanupFinishedTaskState(t.ID)
					e.warnFindingsWithoutReport(t)
					if taskIDInt > 0 {
						if rt := agent.PeekTaskCRSRuntime(taskIDInt); rt != nil {
							rt.StopAllDaemonsCleanly()
						}
						agent.CloseTaskCRSRuntime(taskIDInt)
					}
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "目标已全部达成，直投意图已执行完毕，任务结束"})
				}
			}
			return // goalless 分支永不进入 planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		roundNo := e.nextPlannerRound(t.ID)
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", roundNo)})
		triggers := t.drainTriggers()
		met, reason, err := e.runPlannerRoundWithTimeout(ectx, planner, t, taskIDInt, triggers, emit)
		e.recordRealTaskProgress(t, int64(roundNo))
		switch {
		case err != nil && (ectx.Err() == nil || errors.Is(err, agent.AbortPlannerRoundTimeout) || !taskExecutionPaused(context.Cause(ectx))):
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
			if e.recoverBlockedIntents(ectx, t) > 0 {
				zeroIntentStreak = 0
				break
			}
			hasGoal, gErr := t.Store.HasOpenGoal()
			hasActive, iErr := t.Store.HasActiveIntent()
			if gErr == nil && iErr == nil && hasGoal && !hasActive && ctx.Err() == nil && !e.IsDeleting(t.ID) {
				zeroIntentStreak++
				t.trigMu.Lock()
				t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{
					Kind:  "hint",
					Hints: []string{fmt.Sprintf("规划异常快速自愈唤醒（第 %d 次，err=%v）：禁止因短暂模型故障或超时休眠 600s，立即重估策略并派发探索意图", zeroIntentStreak, err)},
				})
				t.trigMu.Unlock()
				// On provider auth/quota errors (e.g. 401 invalid API key / 429 exhaustion)
				// or repeated consecutive errors, back off via effectivePlannerWakeInterval
				// (15s -> 30s -> 60s) instead of spinning every 1s debounce tick.
				if agent.ClassifyFailure(0, nil, err.Error()).Class != agent.FailProviderQuota && zeroIntentStreak == 1 {
					t.Notify()
				}
			}
		case met:
			if e.maybeExtendAutopilot(t) {
				zeroIntentStreak = 0
				break
			}
			if e.recoverBlockedIntents(ectx, t) > 0 {
				zeroIntentStreak = 0
				break
			}
			zeroIntentStreak = 0
			log.Printf("[planner] task %s 判定目标达成: %s", t.ID, reason)
			e.warnFindingsWithoutReport(t)
			if won, sErr := e.m.SetTaskStatusGuarded(t.ID, "done"); sErr != nil {
				log.Printf("[planner] task %s 标记完成落库失败: %v", t.ID, sErr)
			} else if !won {
				log.Printf("[planner] task %s 已是终态，跳过 done 覆盖 (%s)", t.ID, e.m.TaskStatus(t.ID))
			} else {
				e.cleanupFinishedTaskState(t.ID)
			}
			e.cancelExec(t.ID, agent.AbortGoalMet)
			if rt := agent.PeekTaskCRSRuntime(taskIDInt); rt != nil {
				rt.StopAllDaemonsCleanly()
			}
			agent.CloseTaskCRSRuntime(taskIDInt)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
			if e.recoverBlockedIntents(ectx, t) > 0 {
				zeroIntentStreak = 0
				break
			}
			hasGoal, gErr := t.Store.HasOpenGoal()
			hasActive, iErr := t.Store.HasActiveIntent()
			if gErr == nil && iErr == nil && hasGoal && !hasActive {
				zeroIntentStreak++
				t.trigMu.Lock()
				t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{
					Kind:  "hint",
					Hints: []string{fmt.Sprintf("系统防停摆唤醒（第 %d 次）：仍有未达成目标且当前开放/在跑意图数为 0，禁止空转休眠，请立即结合 blackboard 与 coverage 缺口派发新探索或利用链意图", zeroIntentStreak)},
				})
				t.trigMu.Unlock()
			} else {
				zeroIntentStreak = 0
			}
		}
		if ectx.Err() == nil && !e.isSettling(t.ID) {
			e.nudgeCoverageGaps(t)
			e.nudgeDepthGaps(t)
			e.reconcileTaskWorkers(t)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
		case <-heartbeatC:
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			runRound("heartbeat")
		}
		// 每次唤醒后按零意图死锁状态或 CRS 后台活性动态计算唤醒间隔（0 表示关闭周期心跳）。
		nextWake := effectivePlannerWakeIntervalWithBase(e.taskHeartbeatInterval(t), t, zeroIntentStreak)
		if nextWake > 0 {
			resetPlannerTimer(heartbeat, nextWake)
			heartbeatC = heartbeat.C
		} else {
			if !heartbeat.Stop() {
				select {
				case <-heartbeat.C:
				default:
				}
			}
			heartbeatC = nil
		}
	}
}

func (e *Engine) sleepTaskCooldown(ctx context.Context, taskID string, d time.Duration) (done bool) {
	if d <= 0 {
		return ctx.Err() != nil
	}
	e.execMu.Lock()
	ectx := e.execCtx[taskID]
	e.execMu.Unlock()
	var eDone <-chan struct{}
	if ectx != nil {
		eDone = ectx.Done()
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-eDone:
		return ctx.Err() != nil
	case <-tm.C:
		return false
	}
}

func (e *Engine) waitWorkerWakeup(ctx context.Context, taskID string, d time.Duration) (done bool) {
	wakeCh := e.workerWakeChannel(taskID)
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-wakeCh:
		return false
	case <-tm.C:
		return false
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string, workerIdx int) {
	defer func() {
		e.workerScaleMu.Lock()
		if pool := e.taskWorkerPools[t.ID]; pool != nil && pool.active > 0 {
			pool.active--
		}
		e.workerScaleMu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if workerIdx > 0 && workerIdx >= e.desiredWorkerCount(t) {
			return
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if e.sleepTaskCooldown(ctx, t.ID, e.llmCooldownSleepDur(1500*time.Millisecond)) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if e.enforceTaskBudget(t) {
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed, cooldown := e.runWorkerStepWithCooldown(ctx, t, name, worker)
		e.decInflight(t.ID)
		if cooldown > 0 && !e.IsPaused(t.ID) && !e.isSettling(t.ID) && !e.IsDeleting(t.ID) {
			if e.sleepTaskCooldown(ctx, t.ID, cooldown) {
				return
			}
			continue
		}
		if !claimed && e.waitWorkerWakeup(ctx, t.ID, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	claimed, _ := e.runWorkerStepWithCooldown(ctx, t, name, worker)
	return claimed
}

func (e *Engine) runWorkerStepWithCooldown(ctx context.Context, t *Task, name string, worker *agent.Worker) (bool, time.Duration) {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false, 0
	}
	log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	return e.runIntentWithCooldown(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	ok, _ := e.runIntentWithCooldown(ctx, t, name, worker, intent, requestID, message)
	return ok
}

func (e *Engine) runIntentWithCooldown(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) (bool, time.Duration) {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true, 0
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	workCtx = intercept.WithAutopilot(workCtx, t.AutopilotEnabled)
	runStart := time.Now()
	budgetCfg := intentBudgetFromPG(e.m.pg)
	budgetHard := &atomic.Bool{}
	if bw := intentBudgetWatcher(budgetCfg, func(msg string) error {
		return e.SteerWork(iid, msg)
	}, label, runStart, func() { budgetHard.Store(true) }); bw != nil {
		inner := emit
		emit = func(a db.Activity) {
			bw(a)
			inner(a)
		}
	}
	ledger := agent.NewToolOutputLedger()
	workCtx = agent.WithToolOutputs(workCtx, ledger, evidenceVerifyModeFromPG(e.m.pg))
	var emitWithLedger func(db.Activity)
	if injectionGuardFromPG(e.m.pg) {
		var injAlerts atomic.Int64
		emitWithLedger = func(a db.Activity) {
			if a.Kind == "tool_result" && a.Detail != "" {
				ledger.Add(a.Detail)
				if pat := scanInjection(a.Detail); pat != "" && injAlerts.Add(1) <= 3 {
					if err := e.SteerWork(iid, injectionAlertText(pat)); err != nil {
						log.Printf("[injection %s] 告警入队失败: %v", label, err)
					} else {
						log.Printf("[injection %s] 工具输出命中注入特征 %q，已提醒模型按数据处理", label, pat)
					}
				}
			}
			emit(a)
		}
	} else {
		emitWithLedger = func(a db.Activity) {
			if a.Kind == "tool_result" && a.Detail != "" {
				ledger.Add(a.Detail)
			}
			emit(a)
		}
	}
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	if len(intent.Payload) > 0 {
		var pMeta struct {
			PendingSteers []string `json:"pending_steers"`
		}
		if json.Unmarshal(intent.Payload, &pMeta) == nil {
			for _, ps := range pMeta.PendingSteers {
				e.queueIntentSteerLocked(iid, ps)
			}
		}
		_, _ = t.Store.ConsumeIntentSteers(iid)
	}
	totalLim, totalUnlim := e.emptyTurnTotalLimit()
	hooks := steerHooks{
		inner:                 t.Guard.Hooks(),
		drain:                 func() (string, bool) { return e.drainSteer(iid) },
		nudges:                &atomic.Int64{},
		totalNudges:           &atomic.Int64{},
		limit:                 e.emptyTurnNudgeLimit(),
		totalLimit:            totalLim,
		totalUnlimited:        totalUnlim,
		label:                 label,
		repeats:               newRepeatTracker(),
		emptyExhausted:        &atomic.Bool{},
		zeroToolStreak:        &atomic.Int64{},
		repeatExhausted:       &atomic.Bool{},
		toolUsed:              &atomic.Bool{},
		requireToolBeforeStop: true,
	}
	if budgetCfg.HardMode {
		hooks.budgetHard, hooks.budgetLimit, hooks.budgetMinutes = budgetHard, budgetCfg.Tokens, budgetCfg.Minutes
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	intentHost := intentTargetHost(intent, targetHostOf(t.Description))
	hooks.onPostToolFail = e.newWorkPostToolFailHandler(wTaskID, iid, intentHost)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emitWithLedger, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emitWithLedger, e.m.enrich, t.NotifyFinding)
	}
	e.EndLLMCall(t.ID)
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.effectiveModelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 意图 #%d model_error 收场，%v 后重试 (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		e.BeginLLMCall(t.ID)
		if hasChatMessage {
			reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emitWithLedger, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emitWithLedger, e.m.enrich, t.NotifyFinding)
		}
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true, 0
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true, 0
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true, 0
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true, 0
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true, 0
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true, 0
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		e.evictBlockedRecoverIntent(intent.ID)
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true, 0
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		e.evictBlockedRecoverIntent(intent.ID)
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true, 0
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	state := "done"
	switch {
	case err != nil:
		state = "blocked"
	case hooks.repeatExhausted != nil && hooks.repeatExhausted.Load() && wrote.Findings == 0:
		state = "blocked"
		err = errors.New("stalled_repeat: exhausted repeated identical tool invocations without confirmed finding")
	case hooks.emptyExhausted != nil && hooks.emptyExhausted.Load() && wrote.Findings == 0:
		// Never mark a thinking-only empty-turn exhaustion as "done": treat as recoverable block.
		state = "blocked"
		err = errors.New("empty_turn: exhausted empty-turn nudges without confirmed finding")
	case hooks.limit > 0 && hooks.requireToolBeforeStop && hooks.toolUsed != nil && !hooks.toolUsed.Load() && hooks.nudges != nil && hooks.nudges.Load() > 0 && wrote.Findings == 0 && reason == harness.ReasonCompleted:
		// PostToolUse never fired even after Stop nudge: norma stopHookActive ended the turn early.
		// Classify as recoverable empty turn instead of marking an untouched intent "done".
		state = "blocked"
		err = errors.New("empty_turn: worker exited after nudge without executing any tool")
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
	}
	var cooldownSleep time.Duration
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
		cooldownSleep = e.llmCooldownSleepDur(0)
	} else if state == "blocked" && err != nil {
		isZeroToolStop := hooks.limit > 0 && hooks.requireToolBeforeStop && hooks.toolUsed != nil && !hooks.toolUsed.Load() && hooks.nudges != nil && hooks.nudges.Load() > 0 && wrote.Findings == 0
		if hooks.repeatExhausted != nil && hooks.repeatExhausted.Load() && wrote.Findings == 0 {
			_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedStalledRepeat)
		} else if ((hooks.emptyExhausted != nil && hooks.emptyExhausted.Load()) || isZeroToolStop) && wrote.Findings == 0 {
			if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
				agent.GetTaskBlackboard(tid).RecordFailure(agent.FailureClassification{
					Class:     agent.FailEmptyTurn,
					Pivots:    []string{"inject_action_step", "rotate_model_or_specialist"},
					Directive: "Worker exhausted thinking-only empty turns: inject concrete next action step and reopen.",
				})
			}
			_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedEmptyTurn)
		} else {
			fc := agent.ClassifyFailureCatchAll(0, nil, err.Error(), true)
			if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
				agent.GetTaskBlackboard(tid).RecordFailure(fc)
			}
			switch fc.Class {
			case agent.FailScopeBlock:
				// Hard RoE / authorization scope block: never auto-reopen.
				if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
					log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateErr)
				}
			case agent.FailProviderQuota:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
			case agent.FailWAFBlock, agent.FailFingerprintBlock:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedWAF)
			case agent.FailRateLimited:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedRateLimited)
			case agent.FailAuthStale, agent.FailRedirectAuthGate:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedAuthStale)
			case agent.FailToolUnavailable, agent.FailMissingDep, agent.FailOASTBlocked:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedToolDown)
			case agent.FailProviderBackoff:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMExhausted)
			case agent.FailNetworkTimeout:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedNetworkTimeout)
			case agent.FailEmptyResult:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedEmptyResult)
			case agent.FailCSPOrSinkBlocked:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedCSPOrSink)
			case agent.FailSQLOrTemplateSyntax:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedSQLOrTemplateSyntax)
			case agent.FailRedirectMethodDrop:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedRedirectMethodDrop)
			case agent.FailRedirectLoop:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedRedirectLoop)
			case agent.FailProtocolOrAppReject:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedProtocolReject)
			case agent.FailSchemaReject, agent.FailContentTypeReject:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedSchemaOrCT)
			case agent.FailBuildError, agent.FailMobileHookBlocked:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedBuildOrMobile)
			default:
				_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedUnclassified)
			}
		}
		if isTaskLLMChainExhausted(err) {
			cooldownSleep = e.llmCooldownSleepDur(0)
		}
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateErr)
		}
		if state == "done" {
			e.evictBlockedRecoverIntent(intent.ID)
		}
	}
	log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	e.recordIntentReflection(t, intent, state, string(reason), wrote)
	e.recordRealTaskProgress(t, 0)
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true, cooldownSleep
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker 尚未就绪")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func (e *Engine) warnFindingsWithoutReport(t *Task) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	missing, err := e.m.pg.FindingsMissingReport(t.ID, 5)
	if err != nil || len(missing) == 0 {
		return
	}
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("收尾检查：%d 条漏洞缺少详细报告（%s…），可在漏洞页补齐后再导出", len(missing), strings.Join(missing, "、")),
	})
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_by_peak_hold", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	if t == nil || t.Store == nil {
		return nil
	}
	if sqlDB := t.Store.DB(); sqlDB != nil {
		const batchSize = 16
		for round := 0; round < 8; round++ {
			ready, err := readyFrontierSQL(t.Store, batchSize)
			if err != nil {
				break
			}
			if len(ready) == 0 {
				return nil
			}
			for _, in := range ready {
				if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
					return in
				}
			}
			if len(ready) < batchSize {
				return nil
			}
		}
	}
	// Fallback when Store has no direct SQL handle: batched precondition check across open intents.
	fr, _ := t.Store.Frontier(500)
	reqCache := make(map[int64]bool)
	for _, in := range fr {
		if !intentPreconditionsSatisfiedCached(t.Store, in, reqCache) {
			continue
		}
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			return in
		}
	}
	return nil
}

// readyFrontierSQL queries open intents whose requires_intents prerequisites are all
// settled (not 'open' or 'running') directly in PostgreSQL, avoiding Frontier(100)
// head-of-line starvation and N+1 GetNode lookups.
func readyFrontierSQL(store *db.ExplorationStore, limit int) ([]*db.Node, error) {
	if store == nil || store.DB() == nil {
		return nil, fmt.Errorf("store db unavailable")
	}
	if limit <= 0 {
		limit = 16
	}
	rows, err := store.DB().Query(`
SELECT n.id, n.kind, n.payload, n.priority, n.state,
       COALESCE(n.origin,''), COALESCE(n.owner,''),
       COALESCE(n.blocked_reason,''), COALESCE(n.delete_reason,''), n.created_at
FROM exploration_nodes n
WHERE n.exploration_id = $1
  AND n.kind = 'intent'
  AND n.state = 'open'
  AND NOT EXISTS (
      SELECT 1
      FROM jsonb_array_elements_text(
          CASE WHEN jsonb_typeof(n.payload->'requires_intents') = 'array'
               THEN n.payload->'requires_intents'
               ELSE '[]'::jsonb
          END
      ) AS req(val)
      JOIN exploration_nodes dep
        ON dep.exploration_id = n.exploration_id
       AND dep.id = (CASE WHEN req.val ~ '^[1-9][0-9]{0,18}$' THEN req.val::bigint ELSE NULL END)
      WHERE dep.state IN ('open', 'running')
  )
ORDER BY n.priority DESC, n.id ASC
LIMIT $2`, store.ID(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*db.Node
	for rows.Next() {
		var n db.Node
		var payload []byte
		if err := rows.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Payload = json.RawMessage(payload)
		out = append(out, &n)
	}
	return out, rows.Err()
}

// intentPreconditionsSatisfied ensures intents declaring requires_intents wait until every
// prerequisite intent has settled (neither 'open' nor 'running').
func intentPreconditionsSatisfied(store *db.ExplorationStore, in *db.Node) bool {
	return intentPreconditionsSatisfiedCached(store, in, nil)
}

func intentPreconditionsSatisfiedCached(store *db.ExplorationStore, in *db.Node, cache map[int64]bool) bool {
	if store == nil || in == nil || len(in.Payload) == 0 {
		return true
	}
	var p struct {
		RequiresIntents []int64 `json:"requires_intents"`
	}
	if err := json.Unmarshal(in.Payload, &p); err != nil || len(p.RequiresIntents) == 0 {
		return true
	}
	for _, rid := range p.RequiresIntents {
		if rid <= 0 {
			continue
		}
		if cache != nil {
			if ready, ok := cache[rid]; ok {
				if !ready {
					return false
				}
				continue
			}
		}
		reqNode, err := store.GetNode(rid)
		ready := true
		if err == nil && reqNode != nil && (reqNode.State == "open" || reqNode.State == "running") {
			ready = false
		}
		if cache != nil {
			cache[rid] = ready
		}
		if !ready {
			return false
		}
	}
	return true
}

func (e *Engine) queueIntentSteerLocked(intentID int64, msg string) {
	if e == nil || intentID <= 0 || strings.TrimSpace(msg) == "" {
		return
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
}

func targetHostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	for _, tok := range strings.Fields(raw) {
		tok = strings.Trim(tok, "[](),;\"'")
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
				return u.Hostname()
			}
		}
	}
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if !strings.Contains(raw, " ") && !strings.Contains(raw, "://") {
		if u, err := url.Parse("https://" + raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}

func (e *Engine) intentRecoverCount(n *db.Node) int {
	if n == nil {
		return 0
	}
	cnt := 0
	if len(n.Payload) > 0 {
		var pMeta struct {
			RecoverCount int `json:"recover_count"`
		}
		if json.Unmarshal(n.Payload, &pMeta) == nil && pMeta.RecoverCount > cnt {
			cnt = pMeta.RecoverCount
		}
	}
	if e != nil {
		if rawCnt, ok := e.blockedRecoverCnt.Load(n.ID); ok {
			if ci, ok2 := rawCnt.(int); ok2 && ci > cnt {
				cnt = ci
			}
		}
	}
	return cnt
}

func isRecoverableBlockedReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case db.IntentBlockedWAF, db.IntentBlockedRateLimited, db.IntentBlockedAuthStale,
		db.IntentBlockedToolDown, db.IntentBlockedLLMQuota, db.IntentBlockedLLMExhausted,
		db.IntentBlockedStalledRepeat, db.IntentBlockedEmptyTurn, db.IntentBlockedEmptyResult,
		db.IntentBlockedNetworkTimeout, db.IntentBlockedSchemaOrCT, db.IntentBlockedCSPOrSink,
		db.IntentBlockedSQLOrTemplateSyntax, db.IntentBlockedRedirectMethodDrop,
		db.IntentBlockedRedirectLoop, db.IntentBlockedProtocolReject,
		db.IntentBlockedBuildOrMobile, db.IntentBlockedUnclassified:
		return true
	}
	return false
}

func intentTargetHost(n *db.Node, fallback string) string {
	if n != nil && len(n.Payload) > 0 {
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) == nil {
			for _, k := range []string{"target_host", "host", "url", "target", "summary"} {
				if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
					if h := targetHostOf(v); h != "" {
						return h
					}
				}
			}
		}
	}
	return fallback
}

func intentEndpoint(n *db.Node) string {
	if n != nil && len(n.Payload) > 0 {
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) == nil {
			for _, k := range []string{"url", "endpoint", "target"} {
				if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return ""
}

func extractBypassOracleIntel(tb *agent.TaskBlackboard, host, endpoint string) string {
	if tb == nil || strings.TrimSpace(host) == "" {
		return ""
	}
	intel := tb.QueryHostIntelligence(host, endpoint)
	var survivingTokens, blockedTokens, bypassHints []string
	for _, sv := range intel.SuppressedVectors {
		switch {
		case strings.HasPrefix(sv, "surviving_chars:"):
			if tok := strings.TrimSpace(strings.TrimPrefix(sv, "surviving_chars:")); tok != "" {
				survivingTokens = append(survivingTokens, tok)
			}
		case strings.HasPrefix(sv, "surviving_token:"):
			if tok := strings.TrimSpace(strings.TrimPrefix(sv, "surviving_token:")); tok != "" {
				survivingTokens = append(survivingTokens, tok)
			}
		case strings.HasPrefix(sv, "blocked_token:"):
			if tok := strings.TrimSpace(strings.TrimPrefix(sv, "blocked_token:")); tok != "" {
				blockedTokens = append(blockedTokens, tok)
			}
		}
	}
	for i, wb := range intel.WinningBypasses {
		if i >= 2 {
			break
		}
		var parts []string
		if wb.Technique != "" {
			parts = append(parts, "tech="+wb.Technique)
		}
		if wb.Encoding != "" {
			parts = append(parts, "enc="+wb.Encoding)
		}
		if wb.ContentType != "" {
			parts = append(parts, "ct="+wb.ContentType)
		}
		if wb.HeaderTrick != "" {
			parts = append(parts, "hdr="+wb.HeaderTrick)
		}
		if len(parts) > 0 {
			bypassHints = append(bypassHints, strings.Join(parts, ","))
		}
	}
	var segs []string
	if intel.KnownWAF != "" {
		segs = append(segs, "WAF="+intel.KnownWAF)
	}
	if len(survivingTokens) > 0 {
		segs = append(segs, "surviving_tokens=["+strings.Join(survivingTokens, ",")+"]")
	}
	if len(blockedTokens) > 0 {
		if len(blockedTokens) > 8 {
			blockedTokens = blockedTokens[:8]
		}
		segs = append(segs, "blocked_tokens=["+strings.Join(blockedTokens, ",")+"]")
	}
	if len(bypassHints) > 0 {
		segs = append(segs, "winning_bypasses=["+strings.Join(bypassHints, " | ")+"]")
	}
	if len(segs) == 0 {
		return ""
	}
	return " [BypassOracle情报: " + strings.Join(segs, "; ") + " -> 优先传入 payload_craft_adaptive/复用已证绕过]"
}

func (e *Engine) listRecoverableIntentsSQL(store *db.ExplorationStore) ([]*db.Node, error) {
	if store == nil || store.DB() == nil {
		return nil, fmt.Errorf("store db unavailable")
	}
	rows, err := store.DB().Query(`
SELECT id, kind, payload, priority, state,
       COALESCE(origin,''), COALESCE(owner,''),
       COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at
FROM exploration_nodes
WHERE exploration_id = $1
  AND kind = 'intent'
  AND (state = 'exhausted' OR (state = 'blocked' AND COALESCE(blocked_reason,'') <> ''))
ORDER BY priority DESC, id ASC`, store.ID())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*db.Node
	for rows.Next() {
		var n db.Node
		var payload []byte
		if err := rows.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Payload = json.RawMessage(payload)
		out = append(out, &n)
	}
	return out, rows.Err()
}

// recoverBlockedIntents inspects intents blocked by transient/environmental causes,
// triggers matching closed-loop recovery hooks, queues targeted adaptation steering,
// and atomically reopens them up to maxBlockedAutoRecover.
func (e *Engine) recoverBlockedIntents(ctx context.Context, t *Task) int64 {
	if e == nil || t == nil || t.Store == nil || e.isSettling(t.ID) || e.IsPaused(t.ID) || e.IsDeleting(t.ID) {
		return 0
	}
	if dl := t.lifecycleSnapshot().DeadlineAt; dl > 0 && time.Now().Unix() >= dl {
		return 0
	}
	var (
		nodes []*db.Node
		err   error
	)
	if sqlDB := t.Store.DB(); sqlDB != nil {
		nodes, err = e.listRecoverableIntentsSQL(t.Store)
	} else {
		nodes, err = t.Store.ListByKind(db.KindIntent, 5000)
	}
	if err != nil || len(nodes) == 0 {
		return 0
	}
	taskHost := targetHostOf(t.Description)
	taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
	var tb *agent.TaskBlackboard
	if taskIDInt > 0 {
		tb = agent.GetTaskBlackboard(taskIDInt)
	}
	var reopened int64
	rotatedHosts := make(map[string]bool)
	authRefreshed := false
	rateSlept := false
	cooldownWakeScheduled := false
	rotateHostOnce := func(h, reason string) {
		if e.onRotateEgress == nil {
			return
		}
		key := strings.ToLower(strings.TrimSpace(h)) + "|" + reason
		if rotatedHosts[key] {
			return
		}
		rotatedHosts[key] = true
		_ = e.onRotateEgress(t.ID, h, reason)
	}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		isExhausted := n.State == "exhausted"
		isRecoverableBlocked := n.State == "blocked" && strings.TrimSpace(n.BlockedReason) != ""
		if !isExhausted && !isRecoverableBlocked {
			continue
		}
		if ctx != nil && ctx.Err() != nil {
			break
		}
		cnt := 0
		if len(n.Payload) > 0 {
			var pMeta struct {
				RecoverCount int `json:"recover_count"`
			}
			if json.Unmarshal(n.Payload, &pMeta) == nil && pMeta.RecoverCount > cnt {
				cnt = pMeta.RecoverCount
			}
		}
		if rawCnt, ok := e.blockedRecoverCnt.Load(n.ID); ok {
			if ci, ok2 := rawCnt.(int); ok2 && ci > cnt {
				cnt = ci
			}
		}
		maxRecover, unlimitedRecover := e.blockedAutoRecoverLimit(t.ID)
		if !unlimitedRecover && cnt >= maxRecover {
			continue
		}

		host := intentTargetHost(n, taskHost)
		ep := intentEndpoint(n)
		oracleIntel := extractBypassOracleIntel(tb, host, ep)
		reason := strings.TrimSpace(n.BlockedReason)
		if isExhausted && reason == "" {
			reason = "exhausted_continue"
		}
		if unlimitedRecover && tb != nil {
			sig := reason + "|" + host + "|" + string(tb.LatestFailureClassForHost(host))
			if _, shouldYield := tb.RecordClosedLoopProgress(fmt.Sprintf("intent:%d", n.ID), sig, false); shouldYield {
				continue
			}
		}
		var steerMsg string
		var targetSpecialist string
		shouldReopen := false
		switch reason {
		case "exhausted_continue":
			steerMsg = fmt.Sprintf("[闭环自愈-续跑推进#%d] 上次意图因步数或超时截断(exhausted)未能完整闭环；请直接从已落盘探索进展继续深化验证/利用，勿从零重复前期侦察。", cnt+1)
			shouldReopen = true
		case db.IntentBlockedWAF:
			rotateHostOnce(host, reason)
			switch cnt % 3 {
			case 0:
				targetSpecialist = string(agent.RoleBypassSpecialist)
			case 1:
				targetSpecialist = string(agent.RolePayloadCrafter)
			default:
				targetSpecialist = string(agent.RoleExploitArchitect)
			}
			if tb != nil && tb.IsInnerWaveExhausted(host, string(agent.FailWAFBlock)) {
				steerMsg = fmt.Sprintf("[闭环自愈-正交平面切换#%d] 内层常规 WAF 波次已打满；禁止再重跑同参数 validate_finding。已切换至 %s，请立即调用 bypass_probe_oracle / payload_craft_adaptive 或切换 HTTP/2 降级、browser_* Playwright 与 FuzzBrain 参数走私。", cnt+1, targetSpecialist)
			} else {
				switch cnt % 4 {
				case 0:
					steerMsg = fmt.Sprintf("[闭环自愈-策略#%d] 已轮换出口代理与 TLS/UA 指纹并指派 %s；请先用 bypass_probe_oracle 定位精确被拦原语，固化 WinningBypass 后用自适应变形载荷重试。", cnt+1, targetSpecialist)
				case 1:
					steerMsg = fmt.Sprintf("[闭环自愈-策略#%d] 常规编码仍受阻；请切换 Content-Type (JSON/XML/Multipart 解析差异) 与分块传输/HTTP 方法覆盖（X-HTTP-Method-Override）并由 %s 生成新多态载荷重试。", cnt+1, targetSpecialist)
				case 2:
					steerMsg = fmt.Sprintf("[闭环自愈-策略#%d] 请切换替代接口/WebSocket/GraphQL 入口点或改由原生并发/FuzzBrain 差分子网继续推进，禁止重复原请求。", cnt+1)
				default:
					steerMsg = fmt.Sprintf("[闭环自愈-策略#%d] 请尝试 HTTP/2 vs HTTP/1.1 协议降级/走私路由及浏览器上下文实测，正交切换检测平面后重试。", cnt+1)
				}
			}
			steerMsg += oracleIntel
			shouldReopen = true
		case db.IntentBlockedEmptyResult:
			steerMsg = fmt.Sprintf("[闭环自愈-空结果扩面#%d] 原入口/端口探测未命中有效面；请更换资产端点、参数字典、HTTP 方法或端口协议组合再测。", cnt+1)
			shouldReopen = true
		case db.IntentBlockedCSPOrSink:
			if cnt%2 == 0 {
				targetSpecialist = string(agent.RoleBypassSpecialist)
			} else {
				targetSpecialist = string(agent.RolePayloadCrafter)
			}
			steerMsg = fmt.Sprintf("[闭环自愈-CSP/Sink适配#%d] 命中严格 CSP 或 Sink 拦截，已调度 %s；请利用允许脚本域/JSONP/Angular/DOM Clobbering/Dangling Markup 或绕过原型污染与服务端链继续推进。", cnt+1, targetSpecialist) + oracleIntel
			shouldReopen = true
		case db.IntentBlockedSQLOrTemplateSyntax:
			if cnt%2 == 0 {
				targetSpecialist = string(agent.RolePayloadCrafter)
			} else {
				targetSpecialist = string(agent.RoleBypassSpecialist)
			}
			steerMsg = fmt.Sprintf("[闭环自愈-方言与定界符切换#%d] 目标已暴露数据库或模板引擎语法报错（High Signal），已调度 %s；请结合 payload_craft_adaptive 与具体报错字符集切换定界符（' \" ) }} ${ <%%）、注释符与空格替代编码直接跟进验证。", cnt+1, targetSpecialist) + oracleIntel
			shouldReopen = true
		case db.IntentBlockedRedirectMethodDrop:
			steerMsg = fmt.Sprintf("[闭环自愈-重定向方法保留#%d] 目标 301/302 重定向导致 POST 请求体被丢弃或降级为 GET；请改用 307/308 状态跟踪、follow_redirects=false 手动重放 Cookie 或改测目标跳转落地接口。", cnt+1)
			shouldReopen = true
		case db.IntentBlockedRedirectLoop:
			steerMsg = fmt.Sprintf("[闭环自愈-重定向环适配#%d] 陷入重定向循环；请携带最新 CookieJar / Host / X-Forwarded-Proto 头部或关闭自动重定向直接检视 Location。", cnt+1)
			shouldReopen = true
		case db.IntentBlockedProtocolReject:
			steerMsg = fmt.Sprintf("[闭环自愈-协议降级重试#%d] 遭遇 HTTP/2 / gRPC / TLS 应用层协议拒绝；请强制切换 HTTP/1.1、WebSocket 握手或原始 Socket/Burp Repeater 重试。", cnt+1)
			shouldReopen = true
		case db.IntentBlockedRateLimited:
			if !rateSlept {
				rateSlept = true
				_ = sleepCtx(ctx, 2*time.Second)
			}
			rotateHostOnce(host, reason)
			steerMsg = "[闭环自愈-限流退避] 已退避并切换出口节点，请降低并发速率、错峰或改用轻量端点探测。"
			shouldReopen = true
		case db.IntentBlockedAuthStale:
			if e.onRefreshAuth != nil && !authRefreshed {
				authRefreshed = true
				_ = e.onRefreshAuth(ctx, t)
			}
			steerMsg = "[闭环自愈-凭证刷新] 已触发认证会话/Token 刷新勾子，请先读取最新凭证后再复验。"
			shouldReopen = true
		case db.IntentBlockedToolDown:
			steerMsg = "[闭环自愈-工具降级切换] 原外部工具不可用，请自动切换至 ARTEX 原生内置探测/验证器（http_request / validate_finding / web_burp_* / FuzzBrain）完成测试。"
			shouldReopen = true
		case db.IntentBlockedLLMQuota, db.IntentBlockedLLMExhausted:
			if waitDur := e.llmCooldownSleepDur(0); waitDur > 0 {
				if waitDur > 5*time.Second {
					if !cooldownWakeScheduled {
						cooldownWakeScheduled = true
						wakeIn := waitDur
						if wakeIn > 15*time.Second {
							wakeIn = 15 * time.Second
						}
						e.scheduleTaskTimer(t.ID, wakeIn, t.Notify)
					}
					continue // Wait until provider circuit cooldown actually approaches recovery.
				}
				_ = sleepCtx(ctx, waitDur)
			}
			steerMsg = "[闭环自愈-模型恢复] 上游 LLM 退避/配额冷却窗口已过，请继续执行未完成步骤并尽早落盘事实/发现。"
			shouldReopen = true
		case db.IntentBlockedStalledRepeat:
			steerMsg = "[闭环自愈-强制破局] 上次意图因连续原地重复调用同一参数而阻断。本次强制禁止沿用原工具/参数路径，请改用替代协议、FuzzBrain/Burp/原生验证器或不同资产入口重新推进。" + oracleIntel
			shouldReopen = true
		case db.IntentBlockedEmptyTurn:
			steerMsg = "[闭环自愈-空轮次纠偏] 上次执行未调用任何工具。请立刻调用至少一个具体探测或记录工具（http_request / Bash / record_fact），禁止纯文本回复或空输出。"
			shouldReopen = true
		case db.IntentBlockedNetworkTimeout:
			rotateHostOnce(host, reason)
			steerMsg = "[闭环自愈-网络超时] 目标请求或子进程超时。已轮换出口并请调大超时或改用更轻量的单路径探针/原生验证器重试，避免大批量并发卡死。"
			shouldReopen = true
		case db.IntentBlockedSchemaOrCT:
			targetSpecialist = string(agent.RolePayloadCrafter)
			steerMsg = "[闭环自愈-契约/协议适配] 目标返回 Schema/Content-Type/协议校验拒绝，已调度 payload_crafter。请检查响应错误字段要求，对齐 JSON/XML/gRPC/GraphQL 契约或切换 HTTP/1.1 与 HTTP/2 后继续推进。" + oracleIntel
			shouldReopen = true
		case db.IntentBlockedBuildOrMobile:
			pLow := strings.ToLower(string(n.Payload) + " " + n.BlockedReason)
			if strings.Contains(pLow, "frida") || strings.Contains(pLow, "mobile") || strings.Contains(pLow, "android") ||
				strings.Contains(pLow, "apk") || strings.Contains(pLow, "pinning") || strings.Contains(pLow, "adb") {
				targetSpecialist = string(agent.RoleBypassSpecialist)
			}
			steerMsg = "[闭环自愈-构建/移动端受阻] 编译或移动端 Hook 受阻。请读取具体报错行号修复构建依赖，或在移动端切换 spawn/attach、Frida Gadget 重打包方案及静态 JNI 分析。"
			shouldReopen = true
		case db.IntentBlockedUnclassified:
			if cnt >= 1 {
				rotateHostOnce(host, reason)
			}
			steerMsg = fmt.Sprintf("[闭环自愈-通用屏障适配#%d] 遇到未归类阻塞响应。禁止重复上次完全相同的请求；请检查近期黑板 FailureIntelligence 报错摘要，沿传输层/编码/鉴权/工具平面正交切换策略后重试。", cnt+1) + oracleIntel
			shouldReopen = true
		}
		if !shouldReopen {
			continue
		}
		if targetSpecialist != "" {
			_ = t.Store.SetIntentSpecialist(n.ID, targetSpecialist)
		}
		ok, rErr := t.Store.ReopenBlockedIntentByID(n.ID)
		if rErr != nil || !ok {
			continue
		}
		e.setBlockedRecoverCount(t.ID, n.ID, cnt+1)
		if steerMsg != "" {
			if sErr := t.Store.AppendIntentSteer(n.ID, steerMsg); sErr != nil {
				e.queueIntentSteerLocked(n.ID, steerMsg)
			}
		}
		reopened++
	}
	if reopened > 0 {
		e.boostWorkerBurst(t, int(reopened))
		e.reconcileTaskWorkers(t)
		e.notifyWorkers(t.ID)
		e.notifySchedulerWakeup()
		e.emitActivity(t, db.Activity{
			Worker:  "engine",
			Kind:    "text",
			Summary: fmt.Sprintf("闭环自愈引擎自动解封并重开 %d 条受阻意图（WAF/429/Auth/ToolDown/EmptyTurn）", reopened),
		})
		t.Notify()
	}
	return reopened
}

func hasActiveOrSettledChainIntent(intents []*db.Node, tb *agent.TaskBlackboard, primID, summaryMarker, primName string, maxAttempts int, unlimited bool) bool {
	if !unlimited && maxAttempts <= 0 {
		maxAttempts = 1
	}
	failCount := 0
	for _, it := range intents {
		if it == nil {
			continue
		}
		var ip struct {
			Summary         string `json:"summary"`
			GoalPrimitiveID string `json:"goal_primitive_id"`
		}
		_ = json.Unmarshal(it.Payload, &ip)
		matches := (primID != "" && ip.GoalPrimitiveID == primID) ||
			(ip.GoalPrimitiveID == "" && summaryMarker != "" && strings.Contains(ip.Summary, summaryMarker) && strings.Contains(ip.Summary, primName))
		if !matches {
			continue
		}
		switch it.State {
		case "open", "running", "blocked", "paused":
			return true
		case "done":
			if tb != nil && primID != "" {
				tb.MarkChainSettled(primID)
			}
			return true
		case "failed", "exhausted", "stopped":
			failCount++
		}
	}
	if !unlimited && failCount >= maxAttempts {
		if tb != nil && primID != "" {
			tb.MarkChainSettled(primID)
		}
		return true
	}
	return false
}

func (e *Engine) newWorkPostToolFailHandler(taskID, intentID int64, intentHost string) func(toolName string, resBytes []byte) {
	var lastMidSteerCls string
	var midSteerMu sync.Mutex
	return func(toolName string, resBytes []byte) {
		fc := agent.ClassifyFailureCatchAll(extractSoftHTTPStatus(resBytes), nil, string(resBytes), true)
		switch fc.Class {
		case agent.FailNone, agent.FailScopeBlock, agent.FailProviderQuota, agent.FailProviderBackoff:
			return
		default:
			if taskID > 0 {
				tb := agent.GetTaskBlackboard(taskID)
				tb.RecordFailure(fc)
				switch fc.Class {
				case agent.FailWAFBlock, agent.FailRateLimited, agent.FailSchemaReject,
					agent.FailFingerprintBlock, agent.FailContentTypeReject, agent.FailCSPOrSinkBlocked:
					tb.RecordInnerExhaustion(intentHost, string(fc.Class))
				}
			}
			midSteerMu.Lock()
			same := lastMidSteerCls == string(fc.Class)
			if !same {
				lastMidSteerCls = string(fc.Class)
			}
			midSteerMu.Unlock()
			if !same && fc.Directive != "" {
				_ = e.SteerWork(intentID, fmt.Sprintf("[实时失败自适应-%s] 工具 %s 遭遇 %s：%s 禁止原样重发。", fc.Class, toolName, fc.Class, fc.Directive))
			}
		}
	}
}

var reSoftHTTPStatus = regexp.MustCompile(`(?i)(?:HTTP/\d(?:\.\d)?\s+|"(?:status|status_code|code)"\s*:\s*)(4\d{2}|5\d{2})\b`)

func extractSoftHTTPStatus(resBytes []byte) int {
	if len(resBytes) == 0 {
		return 0
	}
	if m := reSoftHTTPStatus.FindSubmatch(resBytes); len(m) == 2 {
		if code, err := strconv.Atoi(string(m[1])); err == nil && code >= 400 && code <= 599 {
			return code
		}
	}
	return 0
}
