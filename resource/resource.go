// Package resource 探测宿主/容器的真实容量，并据此推导保守的资源计划。
//
// 设计约束（公开版下放）：探测永远是只读的，失败只降级对应维度并留下可操作
// 警告，绝不阻断启动；计划只有在设置页显式开启「资源自适应」或填写了手工覆盖
// 后才生效，未开启时所有调用方看到的都是中性值（不限制作业、不缩放扫描）。
// 这样升级前后公开版的默认行为完全一致。
package resource

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Capacity 是一次资源探测的结果。MemTotal/MemCurrent 在容器内取 cgroup 限额。
// 派生字段（MemFromCgroup/CPUFromCgroup）用于设置页解释「依据」。
type Capacity struct {
	CPUCores      float64   `json:"cpu_cores"`
	MemTotal      uint64    `json:"mem_total"`
	MemAvailable  uint64    `json:"mem_available"`
	MemCurrent    uint64    `json:"mem_current"`
	DiskTotal     uint64    `json:"disk_total"`
	DiskFree      uint64    `json:"disk_free"`
	Load1         float64   `json:"load1"`
	CgroupV2      bool      `json:"cgroup_v2"`
	InContainer   bool      `json:"in_container"`
	MemFromCgroup bool      `json:"mem_from_cgroup"`
	CPUFromCgroup bool      `json:"cpu_from_cgroup"`
	Warnings      []string  `json:"warnings,omitempty"`
	DetectedAt    time.Time `json:"detected_at"`
}

// Manual 是用户对自动计划的覆盖项（nil = 不覆盖）。手工覆盖是整对象替换：
// PUT /api/resource 里省略的字段即「恢复跟随自动计划」。
type Manual struct {
	Workers           *int     `json:"workers,omitempty"`
	TaskConcurrency   *int     `json:"task_concurrency,omitempty"`
	MaxJobs           *int     `json:"max_jobs,omitempty"`
	JobMaxPerTask     *int     `json:"job_max_per_task,omitempty"`
	JobMemoryMB       *int     `json:"job_memory_mb,omitempty"`
	JobCPUPercent     *int     `json:"job_cpu_percent,omitempty"`
	JobRuntimeS       *int     `json:"job_runtime_s,omitempty"`
	ScannerScale      *float64 `json:"scanner_scale,omitempty"`
	GoMemLimitMB      *int     `json:"gomemlimit_mb,omitempty"`
	GOMAXPROCS        *int     `json:"gomaxprocs,omitempty"`
	CrackerWorkload   *int     `json:"cracker_workload,omitempty"`
	CrackerRuntimeS   *int     `json:"cracker_runtime_s,omitempty"`
	ThresholdHigh     *int     `json:"threshold_high,omitempty"`
	ThresholdCritical *int     `json:"threshold_critical,omitempty"`
	AutoPauseScans    *bool    `json:"auto_pause_scans,omitempty"`
	NiceLevel         *int     `json:"nice_level,omitempty"`
	KillAfterSec      *int     `json:"kill_after_sec,omitempty"`
}

// Plan 是落到运行时各处的资源上限。
type Plan struct {
	// Enabled 表示计划是否真正生效。未开启自动调优且没有手工覆盖时为 false，
	// 所有闸门/缩放都按中性值处理（与升级前完全一致）。
	Enabled           bool      `json:"enabled"`
	Mode              string    `json:"mode"` // auto|manual|offensive|unthrottled
	Workers           int       `json:"workers"`
	TaskConcurrency   int       `json:"task_concurrency"`
	MaxJobs           int       `json:"max_jobs"`
	JobMaxPerTask     int       `json:"job_max_per_task"`
	JobMemoryMB       int       `json:"job_memory_mb"`
	JobCPUPercent     int       `json:"job_cpu_percent"`
	JobRuntimeS       int       `json:"job_runtime_s"`
	ScannerScale      float64   `json:"scanner_scale"`
	GoMemLimitMB      int       `json:"gomemlimit_mb"`
	GOMAXPROCS        int       `json:"gomaxprocs"`
	CrackerWorkload   int       `json:"cracker_workload"`
	CrackerRuntimeS   int       `json:"cracker_runtime_s"`
	ThresholdHigh     int       `json:"threshold_high"`
	ThresholdCritical int       `json:"threshold_critical"`
	AutoPauseScans    bool      `json:"auto_pause_scans"`
	NiceLevel         int       `json:"nice_level"`
	KillAfterSec      int       `json:"kill_after_sec"`
	Reasons           []string  `json:"reasons,omitempty"`
	GeneratedAt       time.Time `json:"generated_at"`
}

const (
	defaultThresholdHigh     = 85
	defaultThresholdCritical = 95
	defaultNiceLevel         = 10
	defaultKillAfterSec      = 30
)

// PressureLevel summarizes current host resource saturation against Plan thresholds.
type PressureLevel string

const (
	PressureNormal   PressureLevel = "normal"
	PressureHigh     PressureLevel = "high"
	PressureCritical PressureLevel = "critical"
)

// PressureStatus captures instantaneous memory/CPU saturation and pause state.
type PressureStatus struct {
	Level      PressureLevel `json:"level"`
	MemUsedPct float64       `json:"mem_used_pct"`
	CPULoadPct float64       `json:"cpu_load_pct"`
	Paused     bool          `json:"paused"`
	Reasons    []string      `json:"reasons,omitempty"`
}

var (
	stateMu     sync.RWMutex
	capacity    Capacity
	plan        Plan
	initialized bool
)

// Init 在进程启动早期调用：只探测容量并装上中性计划，不改任何运行时限制。
// 真正按设置生成计划由 server 在读到数据库后调用 Replan（见 applyResourcePlan）。
func Init(dataDir string) Plan {
	c := Detect(dataDir)
	stateMu.Lock()
	capacity = c
	plan = NeutralPlan()
	initialized = true
	p := plan
	stateMu.Unlock()
	return p
}

// NeutralPlan 是「未开启自动调优且没有手工覆盖」时的中性计划：不限制作业、
// 不缩放扫描、不改 Go 运行时。
func NeutralPlan() Plan {
	return Plan{
		Mode:              "manual",
		ScannerScale:      1,
		ThresholdHigh:     defaultThresholdHigh,
		ThresholdCritical: defaultThresholdCritical,
		AutoPauseScans:    true,
		NiceLevel:         defaultNiceLevel,
		KillAfterSec:      defaultKillAfterSec,
		GeneratedAt:       time.Now(),
	}
}

// SetCapacity 更新容量快照（不重算计划）。
func SetCapacity(c Capacity) {
	stateMu.Lock()
	capacity = c
	initialized = true
	stateMu.Unlock()
}

// Replan 用新容量 + 手工覆盖重新生成计划。mode 支持 auto|manual|offensive|unthrottled，空值按 auto。
// manual 模式下先取中性计划再套覆盖：用户选择手动就只用手工值。
func Replan(c Capacity, m Manual, mode string) Plan {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "manual":
		mode = "manual"
	case "offensive", "unthrottled":
		mode = strings.ToLower(strings.TrimSpace(mode))
	default:
		mode = "auto"
	}
	var p Plan
	switch mode {
	case "manual":
		p = NeutralPlan()
	case "offensive", "unthrottled":
		p = BuildOffensive(c)
		p.Mode = mode
	default:
		p = Build(c)
	}
	p.Mode = mode
	p.Enabled = mode != "manual" || HasManualOverrides(m)
	applyManual(&p, m)
	if mode == "manual" && p.Enabled && p.MaxJobs > 0 && p.JobRuntimeS <= 0 && m.JobRuntimeS == nil {
		p.JobRuntimeS = 6 * 3600
	}
	p.GeneratedAt = time.Now()
	stateMu.Lock()
	capacity = c
	plan = p
	initialized = true
	stateMu.Unlock()
	notifyJobGateWaiters()
	return p
}

// Snapshot 返回当前容量、计划与是否已初始化。
func Snapshot() (Capacity, Plan, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return capacity, plan, initialized
}

// PlanNow 返回当前计划（零值表示未初始化）。
func PlanNow() Plan {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return plan
}

// Initialized 报告 Init/Replan 是否已经跑过。
func Initialized() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return initialized
}

// SetPlan 仅供测试/重算使用。
func SetPlan(p Plan) {
	stateMu.Lock()
	plan = p
	initialized = true
	stateMu.Unlock()
	notifyJobGateWaiters()
}

// BuildOffensive computes an unthrottled resource plan scaling to full hardware
// capacity without conservative workers/taskConc/maxJobs/JobMemoryMB/ScannerScale clamps.
func BuildOffensive(c Capacity) Plan {
	effCPU := c.CPUCores
	if effCPU <= 0 {
		effCPU = float64(runtime.NumCPU())
	}
	if effCPU <= 0 {
		effCPU = 2
	}
	effMem := c.MemTotal
	reasons := append([]string{}, c.Warnings...)
	if effMem == 0 {
		effMem = 8 << 30
		reasons = append(reasons, "未探测到内存总量，按 8G 估算")
	}
	workers := clampInt(int(math.Ceil(effCPU)), 2, 64)
	maxJobs := clampInt(workers*2, 2, 128)
	taskConc := clampInt(workers, 1, 128)
	jobMem := clampInt(int(float64(effMem)*0.85/float64(maxJobs))>>20, 256, 128*1024)
	jobCPU := clampInt(int(effCPU*100), 100, 6400)
	goMem := clampInt(int(float64(effMem)*0.80)>>20, 512, 256*1024)
	procs := clampInt(int(math.Ceil(effCPU)), 1, 256)
	reasons = append(reasons,
		"offensive 全量资源档：CPU "+formatFloat(effCPU)+" 核 / 内存 "+formatBytes(effMem),
	)
	return Plan{
		Enabled:           true,
		Mode:              "offensive",
		Workers:           workers,
		TaskConcurrency:   taskConc,
		MaxJobs:           maxJobs,
		JobMaxPerTask:     maxJobs,
		JobMemoryMB:       jobMem,
		JobCPUPercent:     jobCPU,
		JobRuntimeS:       0,
		ScannerScale:      1,
		GoMemLimitMB:      goMem,
		GOMAXPROCS:        procs,
		CrackerWorkload:   3,
		CrackerRuntimeS:   0,
		ThresholdHigh:     defaultThresholdHigh,
		ThresholdCritical: defaultThresholdCritical,
		AutoPauseScans:    false,
		NiceLevel:         0,
		KillAfterSec:      0,
		Reasons:           reasons,
		GeneratedAt:       time.Now(),
	}
}

// Build 按容量推导保守计划（不含手工覆盖）。整机规模分档而不是连续公式：
// 小机器保守、大机器可控，也避免在档位边界抖动。
func Build(c Capacity) Plan {
	effCPU := c.CPUCores
	if effCPU <= 0 {
		effCPU = float64(runtime.NumCPU())
	}
	if effCPU <= 0 {
		effCPU = 2
	}
	effMem := c.MemTotal
	reasons := append([]string{}, c.Warnings...)
	if effMem == 0 {
		effMem = 8 << 30
		reasons = append(reasons, "未探测到内存总量，按 8G 保守估算")
	}
	usableCPU := effCPU * 0.80
	usableMem := float64(effMem) * 0.70

	workers := 2
	switch {
	case effCPU <= 2:
		workers = 2
	case effCPU <= 4:
		workers = 3
	case effCPU <= 8:
		workers = 4
	case effCPU <= 16:
		workers = 6
	default:
		workers = 8
	}
	if effMem <= 4<<30 && workers > 2 {
		workers = 2
	}
	maxJobs := clampInt(workers*2, 2, 12)
	if effCPU <= 2 {
		maxJobs = workers // 2 核机器上每个 worker 一个作业，避免扫描互相抢核
	}
	taskConc := clampInt(workers/2, 1, 4)
	// 单作业内存/CPU 建议值只用于提示与破解器低负载参数，不做硬性 cgroup 限制。
	jobMem := clampInt(int(usableMem/float64(maxJobs)/2)>>20, 256, 8192)
	if capMB := int(usableMem / float64(maxJobs) / float64(1<<20)); capMB > 0 && jobMem > capMB {
		jobMem = capMB
	}
	jobCPU := clampInt(int(usableCPU*100/float64(maxJobs)), 100, 400)
	scale := usableCPU / 8
	if scale > 1 {
		scale = 1
	}
	if scale < 0.3 {
		scale = 0.3
	}
	goMem := clampInt(int(usableMem*0.55)>>20, 512, 28*1024)
	procs := int(math.Ceil(effCPU))
	if procs < 1 {
		procs = 1
	}
	crackW, crackT := 1, 1800
	if effCPU >= 8 && effMem >= 16<<30 {
		crackW, crackT = 2, 3600
	}
	reasons = append(reasons,
		"CPU "+formatFloat(effCPU)+" 核（含 cgroup 限额）",
		"内存 "+formatBytes(effMem)+"（含 cgroup 限额）",
	)
	if c.DiskFree > 0 {
		reasons = append(reasons, "数据目录磁盘剩余 "+formatBytes(c.DiskFree))
	}
	return Plan{
		Enabled: true, Mode: "auto", Workers: workers, TaskConcurrency: taskConc,
		MaxJobs: maxJobs, JobMaxPerTask: clampInt(maxJobs/2, 1, 6),
		JobMemoryMB: jobMem, JobCPUPercent: jobCPU, JobRuntimeS: 6 * 3600,
		ScannerScale: scale, GoMemLimitMB: goMem, GOMAXPROCS: procs,
		CrackerWorkload: crackW, CrackerRuntimeS: crackT,
		ThresholdHigh: defaultThresholdHigh, ThresholdCritical: defaultThresholdCritical,
		AutoPauseScans: true, NiceLevel: defaultNiceLevel, KillAfterSec: defaultKillAfterSec,
		Reasons: reasons, GeneratedAt: time.Now(),
	}
}

// applyManual 把手工覆盖应用到计划上。超界值在这里钳制（server 的 API 层
// 会先做显式校验并返回 400，这里只兜底数据库里的脏数据）。
func applyManual(p *Plan, m Manual) {
	if m.Workers != nil && *m.Workers > 0 {
		p.Workers = clampInt(*m.Workers, 1, 64)
	}
	if m.TaskConcurrency != nil && *m.TaskConcurrency > 0 {
		p.TaskConcurrency = clampInt(*m.TaskConcurrency, 1, 128)
	}
	if m.MaxJobs != nil && *m.MaxJobs > 0 {
		p.MaxJobs = clampInt(*m.MaxJobs, 1, 128)
	}
	if m.JobMaxPerTask != nil && *m.JobMaxPerTask > 0 {
		p.JobMaxPerTask = clampInt(*m.JobMaxPerTask, 1, 32)
	}
	if m.JobMemoryMB != nil && *m.JobMemoryMB > 0 {
		p.JobMemoryMB = clampInt(*m.JobMemoryMB, 128, 128*1024)
	}
	if m.JobCPUPercent != nil && *m.JobCPUPercent > 0 {
		p.JobCPUPercent = clampInt(*m.JobCPUPercent, 10, 6400)
	}
	if m.JobRuntimeS != nil && *m.JobRuntimeS >= 0 {
		p.JobRuntimeS = clampInt(*m.JobRuntimeS, 0, 7*24*3600)
	}
	if m.ScannerScale != nil && *m.ScannerScale > 0 {
		p.ScannerScale = clampFloat(*m.ScannerScale, 0.1, 1)
	}
	if m.GoMemLimitMB != nil && *m.GoMemLimitMB > 0 {
		p.GoMemLimitMB = clampInt(*m.GoMemLimitMB, 256, 256*1024)
	}
	if m.GOMAXPROCS != nil && *m.GOMAXPROCS > 0 {
		p.GOMAXPROCS = clampInt(*m.GOMAXPROCS, 1, 256)
	}
	if m.CrackerWorkload != nil && *m.CrackerWorkload > 0 {
		p.CrackerWorkload = clampInt(*m.CrackerWorkload, 1, 3)
	}
	if m.CrackerRuntimeS != nil && *m.CrackerRuntimeS > 0 {
		p.CrackerRuntimeS = clampInt(*m.CrackerRuntimeS, 60, 24*3600)
	}
	if m.ThresholdHigh != nil && *m.ThresholdHigh > 0 {
		p.ThresholdHigh = clampInt(*m.ThresholdHigh, 50, 95)
	}
	if m.ThresholdCritical != nil && *m.ThresholdCritical > 0 {
		p.ThresholdCritical = clampInt(*m.ThresholdCritical, 60, 99)
	}
	if p.ThresholdCritical > 0 && p.ThresholdCritical <= p.ThresholdHigh {
		p.ThresholdCritical = min(99, p.ThresholdHigh+5)
		if p.ThresholdCritical <= p.ThresholdHigh {
			p.ThresholdHigh = 94
			p.ThresholdCritical = 99
		}
	}
	if m.AutoPauseScans != nil {
		p.AutoPauseScans = *m.AutoPauseScans
	}
	if m.NiceLevel != nil && *m.NiceLevel >= 0 {
		p.NiceLevel = clampInt(*m.NiceLevel, 0, 19)
	}
	if m.KillAfterSec != nil && *m.KillAfterSec >= 0 {
		p.KillAfterSec = clampInt(*m.KillAfterSec, 0, 3600)
	}
}

// HasManualOverrides 报告手工覆盖里是否至少有一项有效值。
func HasManualOverrides(m Manual) bool {
	return (m.Workers != nil && *m.Workers > 0) ||
		(m.TaskConcurrency != nil && *m.TaskConcurrency > 0) ||
		(m.MaxJobs != nil && *m.MaxJobs > 0) ||
		(m.JobMaxPerTask != nil && *m.JobMaxPerTask > 0) ||
		(m.JobMemoryMB != nil && *m.JobMemoryMB > 0) ||
		(m.JobCPUPercent != nil && *m.JobCPUPercent > 0) ||
		(m.JobRuntimeS != nil && *m.JobRuntimeS > 0) ||
		(m.ScannerScale != nil && *m.ScannerScale > 0) ||
		(m.GoMemLimitMB != nil && *m.GoMemLimitMB > 0) ||
		(m.GOMAXPROCS != nil && *m.GOMAXPROCS > 0) ||
		(m.CrackerWorkload != nil && *m.CrackerWorkload > 0) ||
		(m.CrackerRuntimeS != nil && *m.CrackerRuntimeS > 0) ||
		(m.ThresholdHigh != nil && *m.ThresholdHigh > 0) ||
		(m.ThresholdCritical != nil && *m.ThresholdCritical > 0) ||
		m.AutoPauseScans != nil ||
		m.NiceLevel != nil ||
		m.KillAfterSec != nil
}

// EvaluatePressure evaluates Capacity saturation against Plan ThresholdHigh /
// ThresholdCritical and AutoPauseScans.
func EvaluatePressure(c Capacity, p Plan) PressureStatus {
	high := p.ThresholdHigh
	if high <= 0 {
		high = defaultThresholdHigh
	}
	crit := p.ThresholdCritical
	if crit <= high {
		crit = max(defaultThresholdCritical, high+1)
	}
	var memPct, cpuPct float64
	if c.MemTotal > 0 {
		used := c.MemCurrent
		if used == 0 && c.MemAvailable <= c.MemTotal {
			used = c.MemTotal - c.MemAvailable
		}
		memPct = (float64(used) / float64(c.MemTotal)) * 100.0
	}
	if c.CPUCores > 0 && c.Load1 > 0 {
		cpuPct = (c.Load1 / c.CPUCores) * 100.0
	}
	st := PressureStatus{
		Level:      PressureNormal,
		MemUsedPct: memPct,
		CPULoadPct: cpuPct,
	}
	if memPct >= float64(crit) || cpuPct >= float64(crit) {
		st.Level = PressureCritical
		st.Paused = p.Enabled && p.AutoPauseScans
		st.Reasons = append(st.Reasons, fmt.Sprintf("critical threshold %d%% reached (mem=%.1f%% cpu=%.1f%%)", crit, memPct, cpuPct))
	} else if memPct >= float64(high) || cpuPct >= float64(high) {
		st.Level = PressureHigh
		st.Reasons = append(st.Reasons, fmt.Sprintf("high threshold %d%% reached (mem=%.1f%% cpu=%.1f%%)", high, memPct, cpuPct))
	}
	return st
}

// MonitorPressure runs a periodic pressure evaluation loop with hysteresis (only
// fires onPause when transitioning into Paused, and onResume when recovering to Normal).
func MonitorPressure(ctx context.Context, dataDir string, interval time.Duration, onPause, onResume func(PressureStatus)) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	paused := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c := Detect(dataDir)
			stateMu.Lock()
			capacity = c
			p := plan
			initd := initialized
			stateMu.Unlock()
			if !initd || !p.Enabled {
				continue
			}
			st := EvaluatePressure(c, p)
			if st.Paused && !paused {
				paused = true
				if onPause != nil {
					onPause(st)
				}
			} else if paused && st.Level == PressureNormal {
				paused = false
				if onResume != nil {
					onResume(st)
				}
			}
		}
	}
}

// ScannerScaleNow 返回扫描器速率缩放；未启用计划时返回 1（行为不变）。
func ScannerScaleNow() float64 {
	stateMu.RLock()
	defer stateMu.RUnlock()
	if !initialized || !plan.Enabled || plan.ScannerScale <= 0 {
		return 1
	}
	return plan.ScannerScale
}

// NucleiRateLimit 把调用方的基准速率（req/s）按计划缩放；未启用时返回 0，
// 表示调用方不要添加 -rate-limit，命令与升级前完全一致。
func NucleiRateLimit(base int) int {
	if base <= 0 {
		return 0
	}
	scale := ScannerScaleNow()
	if scale >= 1 {
		return 0
	}
	n := int(math.Round(float64(base) * scale))
	if n < 10 {
		n = 10
	}
	if n > base {
		n = base
	}
	return n
}

// MemoryTotal 返回探测到的内存总量（0=未知）。
func MemoryTotal() uint64 {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return capacity.MemTotal
}

// JobGateEnabled 报告后台作业闸门是否生效。
func JobGateEnabled() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return initialized && plan.Enabled && plan.MaxJobs > 0
}

// ---- 作业闸门 ----

// jobQueueTimeout 是排队等槽位的上限：长时间拿不到槽位说明并发配置不合理，
// 返回可行动的错误比让工具调用无限挂起更好。
const jobQueueTimeout = 10 * time.Minute

var jobGate = struct {
	mu       sync.Mutex
	inflight int
	perTask  map[int64]int
	notifyCh chan struct{}
}{perTask: map[int64]int{}}

func notifyJobGateWaiters() {
	jobGate.mu.Lock()
	if jobGate.notifyCh != nil {
		close(jobGate.notifyCh)
		jobGate.notifyCh = nil
	}
	jobGate.mu.Unlock()
}

// AcquireJob 获取一个后台作业槽位；超过计划上限时排队等待。
// 返回的 release 必须在作业进程退出后调用（job_start 在 Wait 之后调用）。
// 计划未启用时立即返回空 release，调用方无需分支。
func AcquireJob(ctx context.Context, taskID int64) (func(), error) {
	deadline := time.Now().Add(jobQueueTimeout)
	var deadlineTimer *time.Timer
	defer func() {
		if deadlineTimer != nil {
			deadlineTimer.Stop()
		}
	}()
	for {
		p := PlanNow()
		if !Initialized() || !p.Enabled || p.MaxJobs <= 0 {
			return func() {}, nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, fmt.Errorf("后台作业排队超过 %s 仍未获得槽位（全局上限 %d，单任务上限 %d）", jobQueueTimeout, p.MaxJobs, p.JobMaxPerTask)
		}
		jobGate.mu.Lock()
		ok := jobGate.inflight < p.MaxJobs
		if ok && p.JobMaxPerTask > 0 && jobGate.perTask[taskID] >= p.JobMaxPerTask {
			ok = false
		}
		if ok {
			jobGate.inflight++
			jobGate.perTask[taskID]++
			jobGate.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					jobGate.mu.Lock()
					jobGate.inflight--
					jobGate.perTask[taskID]--
					if jobGate.perTask[taskID] <= 0 {
						delete(jobGate.perTask, taskID)
					}
					if jobGate.notifyCh != nil {
						close(jobGate.notifyCh)
						jobGate.notifyCh = nil
					}
					jobGate.mu.Unlock()
				})
			}, nil
		}
		ch := jobGate.notifyCh
		if ch == nil {
			ch = make(chan struct{})
			jobGate.notifyCh = ch
		}
		jobGate.mu.Unlock()
		if deadlineTimer == nil {
			deadlineTimer = time.NewTimer(rem)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ch:
		case <-deadlineTimer.C:
			return nil, fmt.Errorf("后台作业排队超过 %s 仍未获得槽位（全局上限 %d，单任务上限 %d）", jobQueueTimeout, p.MaxJobs, p.JobMaxPerTask)
		}
	}
}

func resolveNiceLevel() int {
	if v := strings.TrimSpace(os.Getenv("ARTEX_JOB_NICE")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return clampInt(n, 0, 19)
		}
	}
	p := PlanNow()
	if strings.EqualFold(p.Mode, "offensive") || strings.EqualFold(p.Mode, "unthrottled") {
		return p.NiceLevel
	}
	if p.Enabled {
		return p.NiceLevel
	}
	return defaultNiceLevel
}

func resolveKillAfterSec() int {
	if v := strings.TrimSpace(os.Getenv("ARTEX_JOB_KILL_AFTER")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return clampInt(n, 0, 3600)
		}
	}
	p := PlanNow()
	if strings.EqualFold(p.Mode, "offensive") || strings.EqualFold(p.Mode, "unthrottled") {
		return p.KillAfterSec
	}
	if p.Enabled {
		return p.KillAfterSec
	}
	return defaultKillAfterSec
}

// WrapJobCommand 给后台作业套 nice（Linux），降低与主服务/扫描器的抢核。
// 未启用资源计划或 nice_level==0 时原样返回。
func WrapJobCommand(name string, args []string) (string, []string) {
	if !JobGateEnabled() {
		return name, args
	}
	nice := resolveNiceLevel()
	if nice <= 0 {
		return name, args
	}
	if runtime.GOOS != "linux" {
		return name, args
	}
	if _, err := exec.LookPath("nice"); err != nil {
		return name, args
	}
	out := append([]string{"nice", "-n", strconv.Itoa(nice), name}, args...)
	return out[0], out[1:]
}

var (
	timeoutForegroundOnce sync.Once
	timeoutForegroundOK   bool
)

// TimeoutPrefix 返回套在作业内层命令前的 timeout 前缀（含尾随空格），不支持时返回空串。
// 必须用 --foreground：默认模式下 GNU timeout 会把子命令放进新的进程组，
// 任务暂停/删除时按原进程组 kill 就漏掉真正的扫描进程；--foreground 保持同组。
// BusyBox 等无该选项的 timeout 直接放弃墙钟（返回空串），避免作业启动即报参数错误。
func TimeoutPrefix(secs int) string {
	if secs <= 0 {
		return ""
	}
	path, err := exec.LookPath("timeout")
	if err != nil {
		return ""
	}
	timeoutForegroundOnce.Do(func() {
		out, err := exec.Command(path, "--help").CombinedOutput()
		timeoutForegroundOK = err == nil && strings.Contains(string(out), "--foreground") &&
			strings.Contains(string(out), "--kill-after")
	})
	if !timeoutForegroundOK {
		return ""
	}
	if ka := resolveKillAfterSec(); ka > 0 {
		return fmt.Sprintf("timeout --foreground --kill-after=%d %d ", ka, secs)
	}
	return fmt.Sprintf("timeout --foreground %d ", secs)
}

// PlanTimeoutPrefix 只在后台作业闸门生效时返回 timeout 前缀；手工只覆盖
// worker/扫描等字段、没有作业上限时不应顺手给作业加墙钟。
func PlanTimeoutPrefix() string {
	if !JobGateEnabled() {
		return ""
	}
	return TimeoutPrefix(PlanNow().JobRuntimeS)
}

// MarshalPlan 便于把计划写入 settings / 日志。
func MarshalPlan(p Plan) string {
	b, _ := json.Marshal(p)
	return string(b)
}

// ParseManual 解析 settings 里的手工覆盖。坏数据返回空 Manual（等价于跟随自动）。
func ParseManual(raw string) Manual {
	var m Manual
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func formatFloat(v float64) string {
	if v == math.Trunc(v) {
		return strconv.Itoa(int(v))
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func formatBytes(v uint64) string {
	const g = 1 << 30
	if v >= g {
		return formatFloat(float64(v)/float64(g)) + "G"
	}
	return formatFloat(float64(v)/(1<<20)) + "M"
}
