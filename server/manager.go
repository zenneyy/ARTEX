package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/mihomo"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/payload"
	"github.com/Autumn-27/artex/port_oast"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/vulnintel"
	actool "github.com/Autumn-27/norma/tool"
)

// vulnSyncDisabled may be toggled by tests so NewManager does not start background syncs.
var vulnSyncDisabled bool

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // 可选任务名称;空=未命名
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // 进入终态的 unix 秒;0=未完成
	Paused       bool   `json:"paused"`
	PeakHold     bool   `json:"peak_hold,omitempty"`
	Queued       bool   `json:"queued"` // 因并发上限被挂起、等待空位自动启动;true=尚未开跑
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // 父任务 id(编排 spawn 记录)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // 指定运行本任务 planner/worker 的 LLM 配置;nil=用全局激活配置
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // persisted lifecycle status (done/failed/timeout 为终态；空/其它则由运行态推导)
	// 任务级超时(见 docs/任务级超时与收尾设计.md)。DeadlineAt/FirstRunAt 为 unix 秒,0=未设/未运行。
	TimeoutSeconds       int                       `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                       `json:"plan_heartbeat_seconds"` // planner 心跳触发间隔(秒)
	CoverageEnabled      bool                      `json:"coverage_enabled"`       // 资产覆盖度功能开关(创建时定,默认开)
	CapabilityLevel      int                       `json:"capability_level,omitempty"`
	CapabilityOverrides  *pgdb.CapabilityOverrides `json:"capability_overrides,omitempty"`
	StealthMode          string                    `json:"stealth_mode,omitempty"`
	FirstRunAt           int64                     `json:"first_run_at,omitempty"`
	DeadlineAt           int64                     `json:"deadline_at,omitempty"`
	Store                *pgdb.ExplorationStore    `json:"-"`
	Guard                *guard.Guard              `json:"-"`
	notify               chan struct{}
	lifecycleMu          sync.RWMutex
	llmMu                sync.RWMutex

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu              sync.Mutex
	pendingTriggers     []agent.TriggerEvent
	autopilot           atomic.Bool
	settleMu            sync.Mutex
	pendingSettleReason string
	pendingSettleDetail string
}

func (t *Task) requestSettle(reason, detail string) {
	if t == nil || reason == "" {
		return
	}
	t.settleMu.Lock()
	t.pendingSettleReason, t.pendingSettleDetail = reason, detail
	t.settleMu.Unlock()
}

func (t *Task) peekSettle() (string, string) {
	if t == nil {
		return "", ""
	}
	t.settleMu.Lock()
	defer t.settleMu.Unlock()
	return t.pendingSettleReason, t.pendingSettleDetail
}

func (t *Task) clearSettle() {
	if t == nil {
		return
	}
	t.settleMu.Lock()
	t.pendingSettleReason, t.pendingSettleDetail = "", ""
	t.settleMu.Unlock()
}

// AutopilotEnabled reports whether this task is running in autopilot mode.
func (t *Task) AutopilotEnabled() bool { return t != nil && t.autopilot.Load() }

// SetAutopilot flips the runtime mirror (persistence happens in db.SetTaskAutopilot).
func (t *Task) SetAutopilot(on bool) { t.autopilot.Store(on) }

// NotifyAutopilotStall wakes the planner with an autopilot stall trigger.
func (t *Task) NotifyAutopilotStall(detail string) {
	if t == nil || strings.TrimSpace(detail) == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "autopilot_stall", Detail: detail})
	t.trigMu.Unlock()
	t.Notify()
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	Name          string
	PinnedAt      int64
	Status        string
	Paused        bool
	PeakHold      bool
	Queued        bool
	QueuedAt      int64
	QueueMode     string
	CompletedAt   int64
	FirstRunAt    int64
	DeadlineAt    int64
	SourceTaskIDs []int64
	CompanyIDs    []int64
	CategoryID    *int64
	CategoryName  string
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name:          t.Name,
		PinnedAt:      t.PinnedAt,
		Status:        t.Status,
		Paused:        t.Paused,
		PeakHold:      t.PeakHold,
		Queued:        t.Queued,
		QueuedAt:      t.QueuedAt,
		QueueMode:     t.QueueMode,
		CompletedAt:   t.CompletedAt,
		FirstRunAt:    t.FirstRunAt,
		DeadlineAt:    t.DeadlineAt,
		SourceTaskIDs: append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:    append([]int64(nil), t.CompanyIDs...),
		CategoryID:    cloneInt64Ptr(t.CategoryID),
		CategoryName:  t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.PeakHold = state.PeakHold
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir                string
	pg                 *pgdb.DB
	assets             *pgdb.AssetStore
	traffic            *traffic.Traffic       // process-wide recording proxy (may be nil)
	mihomo             *mihomo.Manager        // managed local mihomo core (nil in tests unless opened)
	transparent        *egress.Transparent    // optional transparent SOCKS5/REDIRECT/DNS egress forwarder
	enrich             *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor        *intercept.Interceptor // user-configured tool-call interception rules
	oast               *port_oast.OAST        // OAST callback listener (nil unless oast.enabled)
	vulnintel          *vulnintel.Store       // public CVE/KEV intel store (agent search_vulns reads it)
	nucleiDir          string                 // local nuclei-templates checkout (synced on demand)
	pattDir            string                 // local full-history PayloadsAllTheThings checkout
	pattSyncRunning    atomic.Bool
	pattSyncPhase      atomic.Value // string
	pattSyncCancel     atomic.Value // context.CancelFunc
	vulnSyncMu         sync.Mutex
	vulnSyncRunning    atomic.Bool
	vulnSyncStartedAt  atomic.Int64
	vulnSyncCancel     atomic.Value // context.CancelFunc
	vulnSyncPhase      atomic.Value // string
	vulnFastLaneMu     sync.Mutex
	proxyCheckInFlight atomic.Bool
	proxyCheckMu       sync.Mutex
	proxyCheckLast     map[string]any

	companyMu sync.Mutex // serializes task/company-scope commits with live handle registration
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu     sync.Mutex
	mu              sync.RWMutex
	tasks           map[string]*Task
	active          string
	trafficOn       bool   // 流量捕获开关（默认关；settings.traffic_capture）
	resourceWorkers int    // resource-plan derived workers when settingWorkers is unset
	trafficMode     string // 三段式流量模式：off | evidence | full
	llmRecOn        bool   // LLM 录制开关（默认关；settings.llm_record）
	llmRecBodyMode  string
	// 联网搜索开关与来源（默认关；settings.web_search_*）。brave-free 需要 braveKey；tavily 需要 tavilyKey。
	// webSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关。
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on it becomes the MITM's upstream; when capture is off it is
	// injected into agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy    string
	lifeCtx        context.Context
	lifeCancel     context.CancelFunc
	recorderDown   atomic.Bool
	recorderErr    atomic.Value
	onDeadlineSync func(id string, deadlineUnix int64)
}

// RecorderReady reports whether the recording proxy is actually listening.
func (m *Manager) RecorderReady() bool {
	return m != nil && m.traffic != nil && !m.recorderDown.Load()
}

// RecorderError returns the last recorder start/exit error (may be empty).
func (m *Manager) RecorderError() string {
	if m == nil {
		return ""
	}
	v, _ := m.recorderErr.Load().(string)
	return v
}

// RecorderAddr returns the recording proxy URL when a Traffic object exists.
func (m *Manager) RecorderAddr() string {
	if m == nil || m.traffic == nil {
		return ""
	}
	return m.traffic.ProxyAddr()
}

func chooseRecorderAddr(raw string) string {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return raw
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65515 {
		return raw
	}
	if host == "" {
		host = "127.0.0.1"
	}
	for i := 0; i < 20; i++ {
		addr := net.JoinHostPort(host, strconv.Itoa(port+i))
		ln, lerr := net.Listen("tcp", addr)
		if lerr != nil {
			continue
		}
		_ = ln.Close()
		if i > 0 {
			log.Printf("[traffic] 录制端口 %s 被占用，改用 %s", raw, addr)
		}
		return addr
	}
	log.Printf("[traffic] 录制端口 %s 及后续 19 个端口均被占用，仍尝试原端口", raw)
	return raw
}

func (m *Manager) startRecordingProxy(tr *traffic.Traffic) {
	go func() {
		delay := 5 * time.Second
		for {
			if m.lifeCtx != nil && m.lifeCtx.Err() != nil {
				return
			}
			m.recorderDown.Store(true)
			m.recorderErr.Store("")
			log.Printf("[traffic] starting recording proxy on %s", tr.ProxyAddr())
			errCh := make(chan error, 1)
			go func() { errCh <- tr.Start() }()
			var err error
			select {
			case err = <-errCh:
			case <-time.After(300 * time.Millisecond):
				m.recorderDown.Store(false)
				m.recorderErr.Store("")
				delay = 5 * time.Second
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", tr.ProxyAddr(), tr.ProxyAddr())
				err = <-errCh
			}
			if err == nil {
				return
			}
			m.recorderDown.Store(true)
			m.recorderErr.Store(err.Error())
			log.Printf("[traffic] 录制代理异常停止: %v（工具出口已回退池/全局，%s 后重试）", err, delay)
			var done <-chan struct{}
			if m.lifeCtx != nil {
				done = m.lifeCtx.Done()
			}
			select {
			case <-time.After(delay):
			case <-done:
				return
			}
			if delay < time.Minute {
				delay *= 2
			}
		}
	}()
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture       = "traffic_capture"
	settingTrafficMode          = "traffic_mode"
	settingEgressStrict         = "egress_strict_proxy"
	settingEgressDirectFallback = "traffic_direct_record_fallback"
	settingAgentTrafficBinding  = "agent_traffic_binding"
	settingWebSearchOn          = "web_search_enabled"
	settingWebSearchBackend     = "web_search_backend"
	settingBraveKey             = "brave_search_api_key"
	settingTavilyKey            = "tavily_search_api_key"
	settingWebSearchProxy       = "web_search_proxy"
	settingInstallProxy         = "install_proxy"
	settingVulnIntelOn          = "vulnintel_enabled"
	settingNvdApiKey            = "nvd_api_key"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy = "global_proxy"
	settingWorkers     = "workers"
	settingLLMRecord   = "llm_record"
	// LLM 轮询(故障转移)。默认关闭——开启后走「全局激活配置」的 agent 在当前配置
	// 不可用(余额不足/key 失效/限流/服务异常)时自动切到下一个配置。
	// settingLLMPoolBindFallback 仅在轮询开启时有意义:默认关闭,即 agent/任务显式
	// 绑定了某个配置就只用它、失败即失败;开启后绑定的配置失败也会回落到轮询链。
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// 任务并发上限:开关 + 上限数。默认关闭;开启后默认上限 5(见 defaultConcurrencyLimit)。
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// 实验功能:noa 模型驱动上下文压缩(norma v0.4.0)。默认关闭——开启后平台接入的四类
	// agent(planner/worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction。
	// 每 run 读一次,切换只影响之后启动的 run。
	settingNoaCompaction = "noa_compaction"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend borrows the active LLM profile instead of its own
	// key, so it only works on an anthropic-format profile pointed at DeepSeek.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 5
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

func (m *Manager) SetResourceWorkers(n int, enabled bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	if enabled && n > 0 {
		m.resourceWorkers = n
	} else {
		m.resourceWorkers = 0
	}
	m.mu.Unlock()
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	if m == nil {
		return defaultWorkers
	}
	if m.pg != nil {
		v, ok, err := m.pg.GetSetting(settingWorkers)
		if err == nil && ok {
			if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
				return n
			}
		}
	}
	m.mu.RLock()
	rw := m.resourceWorkers
	m.mu.RUnlock()
	if rw > 0 {
		return rw
	}
	return defaultWorkers
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers 必须 >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

const settingCompactorProfileID = "compactor_profile_id"
const (
	settingLLMRecordBodyMode    = "llm_record_body_mode"
	settingCompactionMaxTokens  = "compaction_max_tokens"
	settingCompactionTimeoutSec = "compaction_timeout_seconds"
	settingCompactionMaxMembers = "compaction_max_members"
)

// LLMRecordBodyMode returns the persisted LLM body capture mode ("off" | "errors" | "full"), defaulting to "errors".
func (m *Manager) LLMRecordBodyMode() string {
	if m == nil || m.pg == nil {
		return "errors"
	}
	v, ok, err := m.pg.GetSetting(settingLLMRecordBodyMode)
	if err != nil || !ok {
		return "errors"
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off":
		return "off"
	case "full":
		return "full"
	case "errors":
		return "errors"
	default:
		return "errors"
	}
}

// SetLLMRecordBodyMode validates and persists the LLM body recording strategy.
func (m *Manager) SetLLMRecordBodyMode(mode string) error {
	if m == nil || m.pg == nil {
		return fmt.Errorf("数据库未就绪")
	}
	norm := strings.ToLower(strings.TrimSpace(mode))
	switch norm {
	case "off", "errors", "full":
		return m.pg.SetSetting(settingLLMRecordBodyMode, norm)
	default:
		return fmt.Errorf("llm_record_body_mode 仅支持 off / errors / full")
	}
}

// CompactionSettings returns the configured (maxTokens, timeoutSeconds, maxMembers); 0 = use defaults.
func (m *Manager) CompactionSettings() (int, int, int) {
	if m == nil || m.pg == nil {
		return 0, 0, 0
	}
	readInt := func(k string) int {
		v, ok, err := m.pg.GetSetting(k)
		if err != nil || !ok {
			return 0
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return 0
		}
		return n
	}
	return readInt(settingCompactionMaxTokens), readInt(settingCompactionTimeoutSec), readInt(settingCompactionMaxMembers)
}

// CompactorProfileID returns the pinned LLM profile id for cold-node compaction (0 = follow task planner).
func (m *Manager) CompactorProfileID() int64 {
	if m == nil || m.pg == nil {
		return 0
	}
	v, ok, err := m.pg.GetSetting(settingCompactorProfileID)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// SetCompactorProfileID persists the pinned LLM profile id for compaction (<=0 clears).
func (m *Manager) SetCompactorProfileID(id int64) error {
	if m == nil || m.pg == nil {
		return fmt.Errorf("数据库未就绪")
	}
	if id <= 0 {
		return m.pg.SetSetting(settingCompactorProfileID, "")
	}
	return m.pg.SetSetting(settingCompactorProfileID, strconv.FormatInt(id, 10))
}

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] 数据库配置来源: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	ensureLLMQuotaSchema(pg)
	if err := opsec.EnsureIdentityHome(filepath.Join(dir, "opsec_identities")); err != nil {
		log.Printf("[opsec] init identity home: %v", err)
	}
	mihomoMgr := mihomo.New(dir)
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg), mihomo: mihomoMgr}
	m.lifeCtx, m.lifeCancel = context.WithCancel(context.Background())
	if proxyAddr != "" {
		proxyAddr = chooseRecorderAddr(proxyAddr)
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("归档流量暂存日志缺少任务 ID")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Archived/permanently deleted tasks are hidden from GetTask. A
				// restored task is visible and needs the staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			m.startRecordingProxy(tr)
		}
	}
	tc := config.Load().Egress.Transparent
	if tc.Enabled {
		ec := egress.TransparentConfig{
			Enabled:       true,
			ListenSocks5:  tc.ListenSocks5,
			ListenTCP:     tc.ListenTCP,
			ListenDNS:     tc.ListenDNS,
			Upstream:      tc.Upstream,
			RemoteDNS:     tc.RemoteDNS,
			NetNS:         tc.NetNS,
			ApplyIPTables: tc.ApplyIPTables,
			ExcludeCIDRs:  tc.ExcludeCIDRs,
		}
		if strings.EqualFold(strings.TrimSpace(ec.Upstream), "mihomo") {
			st := mihomoMgr.Status()
			if !st.Running || st.Port <= 0 {
				log.Printf("[egress] 透明代理 upstream=mihomo 但 mihomo 未运行：透明代理 fail-closed（目标请求失败，不直连）")
				ec.Upstream = ""
			} else {
				ec.Upstream = fmt.Sprintf("socks5://127.0.0.1:%d", st.Port)
			}
		}
		m.transparent = egress.NewTransparent(ec)
		if err := m.transparent.Open(); err != nil {
			log.Printf("[egress] 透明代理转发启动失败（fail-closed，绝不回退直连）: %v", err)
		}
	}
	mode := ""
	if v, ok, _ := pg.GetSetting(settingTrafficMode); ok && strings.TrimSpace(v) != "" {
		mode = strings.ToLower(strings.TrimSpace(v))
		if mode != "off" && mode != "evidence" && mode != "full" {
			mode = ""
		}
	}
	if mode == "" {
		if pg.GetBool(settingTrafficCapture, false) {
			mode = "full"
		} else {
			mode = "off"
		}
	}
	m.trafficMode = mode
	m.trafficOn = mode != "off"
	// LLM 录制开关（默认关）。录制器每次调用时读取此标志。
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	// Global egress proxy (default: direct). When capture is on, feed it to the
	// MITM as its upstream so recorded traffic exits through it; when capture is
	// off, ProxyAddr hands it to agents directly (bash env / WebFetch).
	if v, ok, _ := pg.GetSetting(settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
	if m.traffic != nil {
		// Load upstream Burp CA BEFORE setting any HTTPS upstream proxy so TLS verification uses upstreamCAPool.
		if rawCA, ok, _ := pg.GetSetting(settingBurpChainCA); ok && strings.TrimSpace(rawCA) != "" {
			if _, err := applyUpstreamBurpCA(pg, m.traffic, m.dir, rawCA); err != nil {
				log.Printf("[burp] 恢复上游 Burp CA 失败，已忽略: %v", err)
			}
		}
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] 全局代理 %q 无效，已忽略: %v", m.globalProxy, err)
		}
		if chainProxy, ok, _ := pg.GetSetting(settingBurpChainProxy); ok && strings.TrimSpace(chainProxy) != "" {
			if err := m.traffic.SetUpstreamProxy(strings.TrimSpace(chainProxy)); err != nil {
				log.Printf("[burp] 恢复 Burp 链式上游代理 %q 失败，已忽略: %v", chainProxy, err)
			}
		} else if pg.GetBool(settingBurpAutoChain, false) {
			pURL := agent.DefaultBurpProxyURL()
			if err := m.traffic.SetUpstreamProxy(pURL); err != nil {
				log.Printf("[burp] 自动链式上游代理 %q 失败: %v", pURL, err)
			}
		}
		strict := pg.GetBool(settingEgressStrict, false)
		m.traffic.SetStrictEgress(strict)
		m.traffic.SetDirectRecordFallback(pg.GetBool(settingEgressDirectFallback, false))
		if pool := loadProxyPoolState(pg); pool != nil {
			entries := pool.Entries
			if !pg.GetBool(settingProxyAllowSocks5, true) {
				kept := make([]traffic.PoolEntry, 0, len(entries))
				for _, e := range entries {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(e.URL)), "socks5://") {
						continue
					}
					kept = append(kept, e)
				}
				entries = kept
			}
			if !pool.Enabled {
				entries = nil
			}
			if err := m.traffic.SetProxyPool(entries, pool.Strategy); err != nil {
				log.Printf("[proxypool] 池恢复失败: %v", err)
			} else if len(entries) > 0 {
				log.Printf("[proxypool] 已恢复 %d 个上游代理(策略 %s,池优先于全局代理)", len(entries), pool.Strategy)
				m.restoreProxyBreaks()
			}
		}
		go autoDetectLocalProxyForManager(m.lifeCtx, m)
	}
	m.enrich = enrich.New(m.assets, m.AuthenticatedProxyAddr, 4)
	allowLab := config.AllowInternalTargets()
	enrGov, gErr := guard.NewBountyScopeGovernor(guard.BountyScopePolicy{
		ProgramName:        "EnrichGate",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: !allowLab,
		AllowPrivateLab:    allowLab,
		StrictDNS:          !allowLab,
		MaxRequestsPerSec:  0,
	})
	labGov, lErr := guard.NewBountyScopeGovernor(guard.BountyScopePolicy{
		ProgramName:        "EnrichGateLab",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: false,
		AllowPrivateLab:    true,
		StrictDNS:          false,
		MaxRequestsPerSec:  0,
	})
	if gErr == nil && enrGov != nil {
		m.enrich.SetGate(func(rawURL string) bool {
			if config.AllowInternalTargets() && lErr == nil && labGov != nil {
				ok, _ := labGov.ValidateTarget(rawURL)
				return ok
			}
			ok, _ := enrGov.ValidateTarget(rawURL)
			return ok
		})
	} else {
		m.enrich.SetGate(func(rawURL string) bool { return false })
	}
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	m.vulnintel = vulnintel.New(m.pg)
	m.nucleiDir = vulnintel.TemplatesDir(m.dir)
	m.pattDir = payload.DefaultPATTDir(m.dir)
	agent.SetVulnIntelStore(m.vulnintel)
	agent.SetNucleiTemplatesDir(m.nucleiDir)
	agent.SetPATTRepoDir(m.pattDir)
	if m.enrich != nil {
		m.enrich.SetVulnIntel(m.vulnintel, m.nucleiDir)
		m.enrich.SetOnEnriched(m.handleEnrichedEvent)
	}
	if !vulnSyncDisabled && (strings.TrimSpace(os.Getenv("ARTEX_PATT_AUTO_SYNC")) == "1" || pg.GetBool("patt_auto_sync", false)) {
		go m.runPATTAutoSync()
	}
	if pg.GetBool(settingVulnIntelOn, true) && !vulnSyncDisabled {
		go m.runVulnIntelSync()
		go m.runVulnIntelFastLane()
	} else {
		log.Printf("[vulnintel] 同步已关闭（settings.%s=false），后台同步暂未启动", settingVulnIntelOn)
	}
	if cfg := config.Load().OAST; cfg.Enabled {
		addr := strings.TrimSpace(cfg.ListenAddr)
		if addr == "" {
			addr = "127.0.0.1:16515"
		}
		o, err := port_oast.Open(m.pg, port_oast.Config{
			ListenAddr:     addr,
			ExternalBase:   strings.TrimSpace(cfg.ExternalBase),
			Zone:           strings.TrimSpace(cfg.Zone),
			DNSListenAddr:  strings.TrimSpace(cfg.DNSListenAddr),
			LDAPListenAddr: strings.TrimSpace(cfg.LDAPListenAddr),
			SMTPListenAddr: strings.TrimSpace(cfg.SMTPListenAddr),
			RMIListenAddr:  strings.TrimSpace(cfg.RMIListenAddr),
			SMBListenAddr:  strings.TrimSpace(cfg.SMBListenAddr),
		})
		if err != nil {
			log.Printf("[oast] 启动失败（agent 的 oast_token/oast_poll 将报未启用）: %v", err)
		} else {
			m.oast = o
			o.SetCallbackHook(m.oastFindingDraft)
			ext := o.ExternalBase()
			if ext == "" {
				ext = "未配置（仅 loopback 可达，同机验证）"
			}
			log.Printf("[oast] 带外回调监听已就绪：%s（外部回连地址 %s）", o.Addr(), ext)
		}
	}
	return m, nil
}

// OAST returns the out-of-band callback listener (nil unless config oast.enabled).
func (m *Manager) OAST() *port_oast.OAST {
	if m == nil {
		return nil
	}
	return m.oast
}

// handleEnrichedEvent forwards HTTP enrichment technologies and discovered endpoints
// to active scoped tasks' CRSRuntime and PatchWatchStore SBOM without violating task isolation.
func (m *Manager) handleEnrichedEvent(ev enrich.EnrichedEvent) {
	if m == nil || (len(ev.Technologies) == 0 && len(ev.Endpoints) == 0) {
		return
	}
	baseCtx := m.lifeCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
	defer cancel()

	m.mu.RLock()
	activeTasks := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		if t != nil {
			activeTasks = append(activeTasks, t)
		}
	}
	m.mu.RUnlock()
	if len(activeTasks) == 0 {
		return
	}

	var pw *pgdb.PatchWatchStore
	if m.pg != nil {
		pw = pgdb.NewPatchWatchStore(m.pg)
	}

	for _, t := range activeTasks {
		life := t.lifecycleSnapshot()
		if life.Paused || isTerminalStatus(life.Status) {
			continue
		}
		taskID, err := strconv.ParseInt(t.ID, 10, 64)
		if err != nil || taskID <= 0 {
			continue
		}
		if t.Guard != nil && t.Guard.ScopeEngine() != nil {
			if err := t.Guard.ScopeEngine().CheckTarget(ctx, ev.URL); err != nil {
				continue
			}
			// If this task has AllowUnlistedHosts (no explicit scope rows), only attribute when its CRSRuntime is already live and this is the sole active task or host matches.
			if t.Guard.ScopeEngine().GetPolicy().AllowUnlistedHosts && len(activeTasks) > 1 && agent.PeekTaskCRSRuntime(taskID) == nil {
				continue
			}
		} else if len(activeTasks) > 1 && agent.PeekTaskCRSRuntime(taskID) == nil {
			continue
		}

		if rt := agent.PeekTaskCRSRuntime(taskID); rt != nil {
			for _, tech := range ev.Technologies {
				_, prod, ver := vulnintel.ParseTechBanner(tech)
				if prod == "" {
					prod = strings.TrimSpace(tech)
				}
				if prod != "" {
					rt.RecordTechFingerprint(agent.CRSTechFingerprint{
						Target:  ev.URL,
						Tech:    prod,
						Version: ver,
					})
				}
			}
			for _, ep := range ev.Endpoints {
				if ep.URL == "" {
					continue
				}
				rt.QueueEndpoint(agent.CRSSeedEndpoint{
					Method: ep.Method,
					URL:    ep.URL,
					Source: "enrich",
				})
			}
		}

		if pw != nil {
			for _, tech := range ev.Technologies {
				vendor, prod, ver := vulnintel.ParseTechBanner(tech)
				if prod == "" {
					prod = strings.TrimSpace(tech)
				}
				if prod == "" {
					continue
				}
				_ = pw.UpsertTechSBOM(ctx, pgdb.AssetTechSBOM{
					TaskID:      taskID,
					AssetID:     ev.AssetID,
					Domain:      ev.Host,
					Ecosystem:   "web",
					Vendor:      vendor,
					Product:     prod,
					Version:     ver,
					SourceProbe: "enrich",
					PatchStatus: "unknown",
					Evidence: map[string]any{
						"url":    ev.URL,
						"banner": tech,
					},
				})
			}
		}
	}
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// TrafficMode returns off/evidence/full.
func (m *Manager) TrafficMode() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.trafficMode == "" {
		return "off"
	}
	return m.trafficMode
}

// SetTrafficEnabled toggles capture between full and off.
func (m *Manager) SetTrafficEnabled(on bool) error {
	mode := "off"
	if on {
		mode = "full"
	}
	return m.SetTrafficMode(mode)
}

// SetTrafficMode persists the three-state policy (off/evidence/full) and syncs the browser MCP proxy.
func (m *Manager) SetTrafficMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "off", "evidence", "full":
	default:
		return fmt.Errorf("traffic_mode 必须是 off/evidence/full")
	}
	if err := m.pg.SetSetting(settingTrafficMode, mode); err != nil {
		return err
	}
	if err := m.pg.SetBool(settingTrafficCapture, mode != "off"); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficMode = mode
	m.trafficOn = mode != "off"
	m.mu.Unlock()
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (默认关；settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (默认关；settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// LLMPoolEnabled reports whether LLM failover ("轮询") is on (默认关；
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (默认关：绑定即
// 独占，失败即失败). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// ProxyDisplayAddr returns a read-only proxy address for static previews with
// credentials masked.
func (m *Manager) ProxyDisplayAddr() string {
	if m == nil {
		return ""
	}
	if m.traffic != nil && m.TrafficEnabled() {
		return proxyDisplayAddr(m.traffic.ProxyAddr())
	}
	if m.traffic != nil && m.traffic.ProxyPoolConfigured() {
		return "<运行时按代理池选择>"
	}
	m.mu.RLock()
	g := m.globalProxy
	m.mu.RUnlock()
	return proxyDisplayAddr(g)
}

func proxyDisplayAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := traffic.ValidateProxyURL(raw); err != nil {
		return "<出口代理已配置（地址不可展示）>"
	}
	return maskProxyURL(raw)
}

func maskProxyURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("***")
	return u.String()
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	return o
}

// deepSeekSearchCreds resolves the credentials the "deepseek" search backend
// borrows from the active LLM profile (it has no key of its own). Whether that
// profile can actually drive server-side search — DeepSeek exposes it only on
// the Anthropic-format endpoint — is deliberately NOT validated here: the UI
// states the requirement and the user decides. A profile that can't serve it
// simply fails at search time (or at the settings page's 测试 button), which is
// the same feedback every other backend gives for a bad key.
func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	p, err := m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", "", ""
	}
	return p.BaseURL, p.APIKey, p.Model
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		bk := *braveKey
		storedBK := bk
		if storedBK != "" {
			config.RegisterSecret(storedBK)
			sealedBK, err := pgdb.SealSecret(storedBK)
			if err != nil {
				return fmt.Errorf("seal brave api_key: %w", err)
			}
			storedBK = sealedBK
		}
		if err := m.pg.SetSetting(settingBraveKey, storedBK); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = bk
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		tk := *tavilyKey
		storedTK := tk
		if storedTK != "" {
			config.RegisterSecret(storedTK)
			sealedTK, err := pgdb.SealSecret(storedTK)
			if err != nil {
				return fmt.Errorf("seal tavily api_key: %w", err)
			}
			storedTK = sealedTK
		}
		if err := m.pg.SetSetting(settingTavilyKey, storedTK); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = tk
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		storedP := p
		if storedP != "" {
			config.RegisterSecret(storedP)
			sealedP, err := pgdb.SealSecret(storedP)
			if err != nil {
				return fmt.Errorf("seal web search proxy: %w", err)
			}
			storedP = sealedP
		}
		if err := m.pg.SetSetting(settingWebSearchProxy, storedP); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env +
// storageState profile are kept in sync with runtime state.
const browserMCPName = "browser"

// SyncBrowserMCP re-syncs the seeded Playwright MCP server arguments (proxy, CA,
// and active task storageState profile) on demand.
func (m *Manager) SyncBrowserMCP() {
	m.syncBrowserMCPProxy()
}

// TaskPlaywrightProfile returns the persisted Playwright auth profile name for taskID.
func (m *Manager) TaskPlaywrightProfile(taskID int64) string {
	if m == nil || m.pg == nil || taskID <= 0 {
		return ""
	}
	v, ok, err := m.pg.GetSetting(fmt.Sprintf("task_playwright_profile:%d", taskID))
	if err != nil || !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func (m *Manager) resolveStorageStatePath(profile string) string {
	profile = strings.TrimSpace(profile)
	if m == nil || profile == "" {
		return ""
	}
	clean := strings.TrimSuffix(filepath.Base(profile), ".json")
	if clean == "" || clean == "." || clean == ".." {
		return ""
	}
	for _, cand := range []string{
		filepath.Join(m.dir, "playwright_sessions", clean+".json"),
		filepath.Join(".artex_build", "auth_states", clean+".json"),
	} {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			if abs, aErr := filepath.Abs(cand); aErr == nil {
				return abs
			}
			return cand
		}
	}
	return ""
}

func (m *Manager) resolveActiveBrowserStorageState() string {
	if m == nil || m.pg == nil {
		return ""
	}
	var profile string
	if at := m.ActiveTask(); at != nil {
		if n, err := strconv.ParseInt(at.ID, 10, 64); err == nil && n > 0 {
			profile = m.TaskPlaywrightProfile(n)
		}
	}
	if profile == "" {
		if v, ok, _ := m.pg.GetSetting("browser_mcp_storage_state"); ok {
			profile = strings.TrimSpace(v)
		}
	}
	return m.resolveStorageStatePath(profile)
}

// browserRuntimeOverlay computes runtime proxy/CA/storageState args+env for browser/playwright
// MCP connections in memory without ever mutating global PostgreSQL mcp_servers rows.
func (m *Manager) browserRuntimeOverlay(mCfg *pgdb.MCPServer, taskID int64, cdpEndpoint string) *pgdb.MCPServer {
	if m == nil || mCfg == nil {
		return mCfg
	}
	cloned := *mCfg
	authProxy := m.AuthenticatedProxyAddrForTask(taskID)
	cert := m.ProxyCACert()

	var storageState string
	if taskID > 0 {
		if stPath := strings.TrimSpace(agent.GetTaskPlaywrightProfile(taskID)); stPath != "" {
			if fi, err := os.Stat(stPath); err == nil && !fi.IsDir() {
				storageState = stPath
			}
		}
		if storageState == "" {
			if prof := m.TaskPlaywrightProfile(taskID); prof != "" {
				storageState = m.resolveStorageStatePath(prof)
			}
		}
	}
	if storageState == "" && m.pg != nil {
		if v, ok, _ := m.pg.GetSetting("browser_mcp_storage_state"); ok {
			storageState = m.resolveStorageStatePath(strings.TrimSpace(v))
		}
	}

	args := stripStorageStateArgs(stripProxyArgs(decodeStrSlice(mCfg.Args)))
	joined := strings.ToLower(strings.Join(args, " "))
	isChromeDevTools := strings.Contains(joined, "chrome-devtools-mcp") || strings.EqualFold(mCfg.Name, "chrome-devtools")
	if cdpEndpoint != "" {
		args = stripCDPConflictingArgs(args)
		if isChromeDevTools {
			args = append(args, "--browserUrl", cdpEndpoint)
		} else {
			args = append(args, "--cdp-endpoint", cdpEndpoint)
		}
	}
	if authProxy != "" && cdpEndpoint == "" {
		args = append(args, "--proxy-server", authProxy)
	}
	if storageState != "" && cdpEndpoint == "" && !isChromeDevTools {
		args = append(args, "--storage-state", storageState)
	}

	env := decodeStrMap(mCfg.Env)
	if env == nil {
		env = map[string]string{}
	}
	if authProxy != "" {
		env["HTTP_PROXY"] = authProxy
		env["HTTPS_PROXY"] = authProxy
		env["http_proxy"] = authProxy
		env["https_proxy"] = authProxy
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	cloned.Args = encodeJSON(args)
	cloned.Env = encodeJSON(env)
	return &cloned
}

// syncBrowserMCPProxy logs active runtime browser proxy/CA/storageState configuration
// without mutating PostgreSQL mcp_servers rows (overlays are applied per task in memory).
func (m *Manager) syncBrowserMCPProxy() {
	if m == nil || m.pg == nil {
		return
	}
	proxy := m.ProxyAddr()
	cert := m.ProxyCACert()
	storageState := m.resolveActiveBrowserStorageState()
	if proxy != "" {
		log.Printf("[mcp] browser MCP 运行时捕获代理就绪: %s (CA %s, state %s)", proxy, cert, storageState)
	} else {
		log.Printf("[mcp] browser MCP 运行时直连就绪 (state %s)", storageState)
	}
}

func stripStorageStateArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--storage-state" {
			i++
			continue
		}
		if strings.HasPrefix(a, "--storage-state=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

// stripCDPConflictingArgs removes flags that conflict with connecting to an existing CDP endpoint.
func stripCDPConflictingArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--headless" {
			continue
		}
		if a == "--cdp-endpoint" || a == "--browserUrl" {
			i++
			continue
		}
		if strings.HasPrefix(a, "--cdp-endpoint=") || strings.HasPrefix(a, "--browserUrl=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
const strictEgressBlockProxy = "http://127.0.0.1:1"

func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		if m.recorderDown.Load() {
			if p := m.traffic.ProxyPoolPick(""); p != "" {
				return p
			}
			m.mu.RLock()
			g := m.globalProxy
			m.mu.RUnlock()
			if g != "" {
				return g
			}
			if m.traffic.StrictEgress() {
				return strictEgressBlockProxy
			}
			return ""
		}
		return m.traffic.ProxyAddr()
	}
	if t := m.transparent; t != nil {
		if t.Running() {
			return t.Socks5URL()
		}
		return strictEgressBlockProxy
	}
	if m.traffic != nil {
		if p := m.traffic.ProxyPoolPick(""); p != "" {
			return p
		}
		if m.traffic.StrictEgress() && m.traffic.ProxyPoolConfigured() {
			m.mu.RLock()
			g := m.globalProxy
			m.mu.RUnlock()
			if g != "" {
				return g
			}
			return strictEgressBlockProxy
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// AuthenticatedProxyAddr returns the proxy URL with per-boot credentials embedded
// for trusted child toolchains, WebFetch, enrich, and Playwright bridges.
func (m *Manager) AuthenticatedProxyAddr() string {
	return m.AuthenticatedProxyAddrForTask(0)
}

// AuthenticatedProxyAddrForTask returns the proxy URL with per-boot credentials
// (and optional +t<taskID> tag when traffic capture is active) for task-scoped attribution.
func (m *Manager) AuthenticatedProxyAddrForTask(taskID int64) string {
	if m.traffic != nil && m.TrafficEnabled() {
		if m.recorderDown.Load() {
			if p := m.traffic.ProxyPoolPick(""); p != "" {
				return p
			}
			m.mu.RLock()
			g := m.globalProxy
			m.mu.RUnlock()
			if g != "" {
				return g
			}
			if m.traffic.StrictEgress() {
				return strictEgressBlockProxy
			}
			return ""
		}
		return m.traffic.AuthenticatedProxyAddrForTask(taskID)
	}
	if t := m.transparent; t != nil {
		if t.Running() {
			return t.Socks5URL()
		}
		return strictEgressBlockProxy
	}
	if m.traffic != nil {
		if p := m.traffic.ProxyPoolPick(""); p != "" {
			return p
		}
		if m.traffic.StrictEgress() && m.traffic.ProxyPoolConfigured() {
			m.mu.RLock()
			g := m.globalProxy
			m.mu.RUnlock()
			if g != "" {
				return g
			}
			return strictEgressBlockProxy
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// runVulnIntelSync drives periodic CVE/KEV/PoC/template synchronization when enabled.
func (m *Manager) runVulnIntelSync() {
	lifeCtx := context.Background()
	if m != nil && m.lifeCtx != nil {
		lifeCtx = m.lifeCtx
	}
	initTimer := time.NewTimer(90 * time.Second)
	select {
	case <-lifeCtx.Done():
		initTimer.Stop()
		return
	case <-initTimer.C:
	}
	for {
		if lifeCtx.Err() != nil {
			return
		}
		if !m.pg.GetBool(settingVulnIntelOn, true) {
			if m.vulnSyncMu.TryLock() {
				m.refreshNucleiTemplates(m.vulnIntelProxy())
				m.vulnSyncMu.Unlock()
			}
		} else {
			ctx, cancel := context.WithTimeout(lifeCtx, 45*time.Minute)
			if err := m.runVulnIntelPass(ctx); err != nil {
				log.Printf("[vulnintel] 本轮跳过: %v", err)
			}
			cancel()
		}
		waitTimer := time.NewTimer(defaultVulnIntelInterval)
		select {
		case <-lifeCtx.Done():
			waitTimer.Stop()
			return
		case <-waitTimer.C:
		}
	}
}

// maintenanceProxy resolves the egress proxy for maintenance traffic (vulnintel sync,
// nuclei templates, self-update). Falls back: install_proxy -> env -> global_proxy -> web_search_proxy.
func (m *Manager) maintenanceProxy() string {
	if m == nil || m.pg == nil {
		return ""
	}
	if v, _, _ := m.pg.GetSetting(settingInstallProxy); strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	for _, k := range []string{"ARTEX_INSTALL_PROXY", "POJUN_INSTALL_PROXY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	if p := m.GlobalProxy(); p != "" {
		return p
	}
	if v, ok, _ := m.pg.GetSetting(settingWebSearchProxy); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	// Keep the browser MCP's egress in sync with the new global proxy too.
	m.syncBrowserMCPProxy()
	return nil
}

// PrimitiveStore returns the PostgreSQL exploit primitive store, or nil when PG is absent.
func (m *Manager) PrimitiveStore() *pgdb.PrimitiveStore {
	if m == nil || m.pg == nil {
		return nil
	}
	return m.pg.Primitives()
}

func (m *Manager) Close() error {
	agent.CloseAllCRSRuntimes()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lifeCancel != nil {
		m.lifeCancel()
	}
	if m.mihomo != nil {
		_ = m.mihomo.Stop()
	}
	if m.transparent != nil {
		_ = m.transparent.Close()
	}
	if m.oast != nil {
		_ = m.oast.Close()
	}
	if m.traffic != nil {
		m.traffic.Close()
	}
	if m.enrich != nil {
		m.enrich.Close()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	t := &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, PeakHold: pt.PeakHold, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		CoverageEnabled:     pt.CoverageEnabled,
		CapabilityLevel:     pt.CapabilityLevel,
		CapabilityOverrides: pt.CapabilityOverrides,
		StealthMode:         pt.StealthMode,
		FirstRunAt:          unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guard.NewWithDefaultScope(ic), notify: make(chan struct{}, 1),
	}
	t.Guard.SetTaskID(pt.ID)
	t.Guard.SetHoneypotPolicy(honeyguard.PolicyFromEnv())
	t.Guard.SetOnBlock(func(attr guard.GuardBlockAttribution) {
		cls := agent.FailureClass(attr.FailureHint)
		if cls == "" {
			cls = agent.FailScopeBlock
		}
		tb := agent.GetTaskBlackboard(pt.ID)
		fc := agent.FailureClassification{
			Class:     cls,
			Directive: attr.Reason,
		}
		tb.RecordFailure(fc)
		tb.RecordAttemptOutcome(agent.AttemptOutcome{
			ToolName:    attr.Tool,
			Class:       cls,
			Success:     false,
			Technique:   attr.Command,
			Directive:   attr.Reason,
			ErrorSample: string(attr.Class),
		})
	})
	t.Guard.SetOnPostTool(func(toolName, class, sample string) {
		tb := agent.GetTaskBlackboard(pt.ID)
		host := ""
		bodySample := sample
		if strings.HasPrefix(bodySample, "[HOST:") {
			if end := strings.Index(bodySample, "] "); end > 6 {
				host = strings.TrimSpace(bodySample[6:end])
				bodySample = bodySample[end+2:]
			}
		}
		fc := agent.ClassifyFailureCatchAll(0, nil, bodySample, true)
		if class == "blocked" && fc.Class == agent.FailUnclassifiedBarrier {
			fc.Class = agent.FailWAFBlock
		}
		tb.RecordFailure(fc)
		tb.RecordAttemptOutcome(agent.AttemptOutcome{
			Host:        host,
			WAFVendor:   fc.WAFVendor,
			ToolName:    toolName,
			Class:       fc.Class,
			Success:     false,
			Directive:   fc.Directive,
			ErrorSample: bodySample,
		})
	})
	t.autopilot.Store(pt.Autopilot)
	return t
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
	})
	return task, nil
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = 不限时).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	agent.RegisterTaskCapabilityWithOverrides(pt.ID, pt.CapabilityLevel, pt.StealthMode, pt.CapabilityOverrides)
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// UpdateTaskCapability persists per-task capability level, stealth mode, and optional overrides,
// updating the live Task struct, active agent registry, and OPSEC/RPS limits cleanly.
func (m *Manager) UpdateTaskCapability(taskID string, level int, stealth string, overrides *pgdb.CapabilityOverrides, updateOverrides bool) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, fmt.Errorf("invalid task id")
	}
	if err := m.pg.SetTaskCapabilityConfigWithOverrides(id, level, stealth, overrides, updateOverrides); err != nil {
		return nil, err
	}
	normLvl := pgdb.NormalizeTaskCapabilityLevel(level)
	normStealth, _ := pgdb.ValidateStealthModeInput(stealth, true)
	m.mu.Lock()
	task := m.tasks[taskID]
	var effOv *pgdb.CapabilityOverrides
	if task != nil {
		task.CapabilityLevel = normLvl
		task.StealthMode = normStealth
		if updateOverrides {
			task.CapabilityOverrides = overrides
		}
		effOv = task.CapabilityOverrides
	} else if updateOverrides {
		effOv = overrides
	}
	m.mu.Unlock()
	agent.RegisterTaskCapabilityWithOverrides(id, normLvl, normStealth, effOv)
	agent.SyncTaskStealthRPS(id)
	if task == nil {
		return nil, fmt.Errorf("task not found")
	}
	return task, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// their 主 Agent 对话 keeps running on the chain after the task finishes.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	// 终态任务不重开额度阻塞意图:任务已经没有 worker 在跑,重开只会把它们从
	// blocked 挪到 open——那里既没人执行,也不再满足「重跑意图」的可重跑条件,
	// 反而变成死状态。终态任务想接着跑,走重跑意图/新增目标,那条路会把任务重新
	// admit 回运行态。
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		agent.RegisterTaskCapabilityWithOverrides(pt.ID, pt.CapabilityLevel, pt.StealthMode, pt.CapabilityOverrides)
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPaused(n, paused); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false,
	    paused_at=NULL,
	    paused_total_seconds=paused_total_seconds + CASE
	        WHEN paused_at IS NOT NULL
	        THEN GREATEST(0, EXTRACT(EPOCH FROM (now() - paused_at))::bigint)
	        ELSE 0
	    END,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    first_run_at=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        WHEN paused_at IS NOT NULL AND deadline_at IS NOT NULL THEN deadline_at + (now() - paused_at)
	        ELSE deadline_at
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at`, n, status, queued, mode, preservePosition, expectedStatus).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	var syncedDL int64
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
				syncedDL = state.DeadlineAt
			}
		})
	}
	cb := m.onDeadlineSync
	m.mu.Unlock()
	if cb != nil && syncedDL > 0 {
		cb(id, syncedDL)
	}
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, paused_at=COALESCE(paused_at, now()), queued=false, queued_at=NULL
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,'')`, n).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
		})
	}
	m.mu.Unlock()
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = 不限).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskAutopilot persists the per-task autopilot switch, updates the runtime mirror,
// and logs an audit event.
func (m *Manager) SetTaskAutopilot(id string, on bool) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, err
	}
	if err := m.pg.SetTaskAutopilot(n, on); err != nil {
		return nil, err
	}
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t != nil {
		t.autopilot.Store(on)
	}
	kind, detail := "disabled", "自主推进已关闭"
	if on {
		kind, detail = "enabled", "自主推进已开启"
	}
	_ = m.pg.InsertAutopilotEvent(id, kind, detail)
	return t, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	return true, nil
}

// SetTaskPeakHold persists the system-level peak-valley hold and syncs the in-memory lifecycle & deadline clock.
func (m *Manager) SetTaskPeakHold(id string, hold bool) error {
	m.taskStateMu.Lock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		m.taskStateMu.Unlock()
		return err
	}
	if err := m.pg.SetPeakHold(n, hold); err != nil {
		m.taskStateMu.Unlock()
		return err
	}
	var updatedDL int64
	if pt, gErr := m.pg.GetTask(n); gErr == nil && pt != nil && pt.DeadlineAt != nil {
		updatedDL = pt.DeadlineAt.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.PeakHold = hold
			if updatedDL > 0 {
				state.DeadlineAt = updatedDL
			}
		})
	}
	cb := m.onDeadlineSync
	m.mu.Unlock()
	m.taskStateMu.Unlock()
	if cb != nil && updatedDL > 0 {
		cb(id, updatedDL)
	}
	return nil
}

// RestartTimeoutTask flips a timeout task back to running and mirrors the committed row on the live handle.
func (m *Manager) RestartTimeoutTask(id, restartNote string) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err := m.pg.RestartTimeoutTask(n, restartNote)
	if err != nil || !won {
		return won, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil {
		return true, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil && pt != nil {
		t.Description = pt.Description
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = pt.Status
			state.Paused = pt.Paused
			state.Queued = pt.Queued
			state.QueuedAt = 0
			if pt.QueuedAt != nil {
				state.QueuedAt = pt.QueuedAt.UnixNano()
			}
			state.QueueMode = pt.QueueMode
			state.PeakHold = pt.PeakHold
			state.CompletedAt = 0
			if pt.CompletedAt != nil {
				state.CompletedAt = pt.CompletedAt.Unix()
			}
			state.FirstRunAt = 0
			if pt.FirstRunAt != nil {
				state.FirstRunAt = pt.FirstRunAt.Unix()
			}
			state.DeadlineAt = 0
			if pt.DeadlineAt != nil {
				state.DeadlineAt = pt.DeadlineAt.Unix()
			}
		})
	}
	m.mu.Unlock()
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatus(n, status); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts)
			if err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	// PostgreSQL is now authoritative: finalize the staged external deletion and
	// forget the live task even if a final purge reports an error. Such errors are
	// typed so the HTTP layer can still tear down the task runtime instead of
	// incorrectly reviving a task whose database row is already gone.
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

type taskFileDeleteJournal struct {
	Version       int                   `json:"version"`
	TaskID        string                `json:"task_id"`
	ExplorationID int64                 `json:"exploration_id"`
	Moves         []taskFileJournalMove `json:"moves"`
	CreatedAt     time.Time             `json:"created_at"`
}

type taskFileJournalMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const taskFileDeleteJournalName = "journal.json"

// stageTaskFiles atomically renames the task workspace and owned transcripts to
// a same-filesystem staging directory. The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	planned := make([]taskFileJournalMove, 0, len(targets))
	for i, source := range targets {
		planned = append(planned, taskFileJournalMove{
			Source: source,
			Staged: filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(source))),
		})
	}
	journal := taskFileDeleteJournal{
		Version: 1, TaskID: taskID, ExplorationID: explorationID,
		CreatedAt: time.Now(), Moves: planned,
	}
	if err := writeTaskFileJournal(filepath.Join(stage.stageDir, taskFileDeleteJournalName), journal); err != nil {
		_ = os.RemoveAll(stage.stageDir)
		return nil, err
	}
	for _, move := range planned {
		if err := os.Rename(move.Source, move.Staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", move.Source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: move.Source, staged: move.Staged})
	}
	stage.deleted = true
	return stage, nil
}

func writeTaskFileJournal(path string, journal taskFileDeleteJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func recoverTaskFileStaging(dataDir string, taskExists func(string) bool) (int, error) {
	return recoverTaskFileStagingChecked(dataDir, func(id string) (bool, error) {
		if taskExists == nil {
			return true, nil
		}
		return taskExists(id), nil
	})
}

func recoverTaskFileStagingChecked(dataDir string, taskExists func(string) (bool, error)) (int, error) {
	parent := filepath.Join(dataDir, ".delete-staging")
	entries, err := os.ReadDir(parent)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	recovered := 0
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "task-") {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		journalPath := filepath.Join(stageDir, taskFileDeleteJournalName)
		raw, readErr := os.ReadFile(journalPath)
		if readErr != nil {
			if !os.IsNotExist(readErr) {
				errs = append(errs, fmt.Errorf("读取任务文件暂存日志 %s: %w", journalPath, readErr))
				continue
			}
			taskID := strings.TrimPrefix(entry.Name(), "task-")
			if i := strings.IndexByte(taskID, '-'); i > 0 {
				taskID = taskID[:i]
			}
			if taskID != "" {
				exists, checkErr := taskExists(taskID)
				if checkErr != nil {
					errs = append(errs, fmt.Errorf("校验任务 %s 是否存在失败: %w", taskID, checkErr))
					continue
				}
				if !exists {
					if rmErr := os.RemoveAll(filepath.Join(dataDir, "tasks", taskID)); rmErr != nil {
						errs = append(errs, fmt.Errorf("清理旧任务目录 %s: %w", taskID, rmErr))
						continue
					}
					if rmErr := os.RemoveAll(stageDir); rmErr != nil {
						errs = append(errs, fmt.Errorf("清理旧任务文件暂存 %s: %w", stageDir, rmErr))
						continue
					}
					recovered++
				}
			}
			continue
		}
		var journal taskFileDeleteJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("解析任务文件暂存日志 %s: %w", journalPath, err))
			continue
		}
		if !taskFileJournalSafe(dataDir, stageDir, journal) {
			errs = append(errs, fmt.Errorf("拒绝越界的任务文件暂存日志 %s", journalPath))
			continue
		}
		exists, checkErr := taskExists(journal.TaskID)
		if checkErr != nil {
			errs = append(errs, fmt.Errorf("校验任务 %s 是否存在失败: %w", journal.TaskID, checkErr))
			continue
		}
		if exists {
			if err := restoreTaskFileJournal(journal); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if err := removeAllRetry(stageDir, 4); err != nil {
			errs = append(errs, fmt.Errorf("清理任务文件暂存 %s: %w", stageDir, err))
			continue
		}
		recovered++
	}
	return recovered, errors.Join(errs...)
}

func taskFileJournalSafe(dataDir, stageDir string, journal taskFileDeleteJournal) bool {
	if journal.Version != 1 || strings.TrimSpace(journal.TaskID) == "" {
		return false
	}
	if !pathInsideDir(dataDir, stageDir) {
		return false
	}
	taskRoot := filepath.Join(dataDir, "tasks", journal.TaskID)
	transcriptRoot := filepath.Join(dataDir, "transcripts")
	expPrefix := fmt.Sprintf("exp%d-", journal.ExplorationID)
	for _, move := range journal.Moves {
		if !pathInsideDir(stageDir, move.Staged) {
			return false
		}
		if pathInsideDir(taskRoot, move.Source) {
			continue
		}
		if filepath.Dir(move.Source) == transcriptRoot &&
			strings.HasPrefix(filepath.Base(move.Source), expPrefix) {
			continue
		}
		return false
	}
	return len(journal.Moves) > 0
}

func restoreTaskFileJournal(journal taskFileDeleteJournal) error {
	var errs []error
	for i := len(journal.Moves) - 1; i >= 0; i-- {
		move := journal.Moves[i]
		if _, err := os.Lstat(move.Source); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.Source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.Source, err))
			continue
		}
		if err := os.Rename(move.Staged, move.Source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.Source, err))
		}
	}
	return errors.Join(errs...)
}

func removeAllRetry(path string, attempts int) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = os.RemoveAll(path); err == nil {
			return nil
		}
		time.Sleep(time.Duration(25*(i+1)) * time.Millisecond)
	}
	return err
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := removeAllRetry(s.stageDir, 4)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// 置顶任务优先，组内按置顶时间倒序；普通任务按 id 倒序。m.tasks 是 map，
	// 每次轮询都必须重排，id 则为同刻创建任务提供稳定且唯一的兜底顺序。
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCRSEvent records an autonomous background CRS event (binary crash, API anomaly,
// or fuzzer stagnation plateau) and wakes the planner without blocking caller goroutines.
func (t *Task) NotifyCRSEvent(kind, detail string) {
	if t == nil {
		return
	}
	t.trigMu.Lock()
	// Avoid duplicating an identical unconsumed CRS trigger bursting before planner wakes.
	duplicate := false
	for _, ev := range t.pendingTriggers {
		if ev.Kind == kind && ev.Detail == detail {
			duplicate = true
			break
		}
	}
	if !duplicate {
		if len(t.pendingTriggers) >= 64 {
			t.pendingTriggers = append([]agent.TriggerEvent{}, t.pendingTriggers[len(t.pendingTriggers)-63:]...)
		}
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: kind, Detail: detail})
	}
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "人新增了 N 个目标：…" instead of the planner having to spot new open goals in
// the overview. One call → one trigger event (set_goals 的一次批量算一条，不逐条刷屏).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent, or by cross-task orchestration — then wakes the
// planner, so the next round is told "人新增了 N 条战略提示：…" and looks at them
// directly instead of having to spot the new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted records that the human deleted a goal (via 总览的目标管理), then
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal (via 总览的目标管理), then wakes
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = 删除原因), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}
