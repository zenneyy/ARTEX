package agent

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

type taskCapabilityOverride struct {
	Level     int
	Stealth   string
	Overrides *db.CapabilityOverrides
}

var (
	taskCapMu        sync.RWMutex
	taskCapOverrides = map[int64]taskCapabilityOverride{}

	globalCapMu         sync.RWMutex
	globalCapFn         func() (int, string)
	globalCapOverrideFn func() *db.CapabilityOverrides
	globalProtFn        func() db.ProtectionGuardConfig
)

// SetGlobalCapabilityDefaults registers a live callback returning global (capability_level, stealth_mode).
func SetGlobalCapabilityDefaults(fn func() (int, string)) {
	globalCapMu.Lock()
	globalCapFn = fn
	globalCapMu.Unlock()
}

// SetGlobalCapabilityExtensions registers live callbacks returning global per-knob overrides
// and the dual-plane anti-block/anti-ban ProtectionGuardConfig.
func SetGlobalCapabilityExtensions(ovFn func() *db.CapabilityOverrides, protFn func() db.ProtectionGuardConfig) {
	globalCapMu.Lock()
	globalCapOverrideFn = ovFn
	globalProtFn = protFn
	globalCapMu.Unlock()
}

// RegisterTaskCapability sets a task's optional (capability_level, stealth_mode) override,
// preserving any previously registered per-knob CapabilityOverrides.
func RegisterTaskCapability(taskID int64, level int, stealth string) {
	if taskID <= 0 {
		return
	}
	lvl := db.NormalizeTaskCapabilityLevel(level)
	st := db.NormalizeTaskStealthMode(stealth)
	taskCapMu.Lock()
	existing := taskCapOverrides[taskID]
	if lvl == 0 && st == "" && (existing.Overrides == nil || existing.Overrides.IsEmpty()) {
		delete(taskCapOverrides, taskID)
	} else {
		taskCapOverrides[taskID] = taskCapabilityOverride{
			Level:     lvl,
			Stealth:   st,
			Overrides: existing.Overrides,
		}
	}
	taskCapMu.Unlock()
}

// RegisterTaskCapabilityWithOverrides sets a task's capability level, stealth mode, and optional overrides.
func RegisterTaskCapabilityWithOverrides(taskID int64, level int, stealth string, ov *db.CapabilityOverrides) {
	if taskID <= 0 {
		return
	}
	lvl := db.NormalizeTaskCapabilityLevel(level)
	st := db.NormalizeTaskStealthMode(stealth)
	normOv, _ := db.NormalizeCapabilityOverrides(ov)
	taskCapMu.Lock()
	if lvl == 0 && st == "" && (normOv == nil || normOv.IsEmpty()) {
		delete(taskCapOverrides, taskID)
	} else {
		taskCapOverrides[taskID] = taskCapabilityOverride{
			Level:     lvl,
			Stealth:   st,
			Overrides: normOv,
		}
	}
	taskCapMu.Unlock()
}

// EffectiveCapabilityProfile resolves the effective (1..22 level, stealth_mode),
// optional per-knob overrides, ProtectionGuardConfig, and all derived closed-loop budgets for taskID.
func EffectiveCapabilityProfile(taskID int64) db.CapabilityProfile {
	level := db.DefaultCapabilityLevel
	stealth := db.StealthOff

	if rc := RuntimeConfigSnapshot(); rc != nil && rc.DefaultCapabilityLevel > 0 {
		level = db.NormalizeGlobalCapabilityLevel(rc.DefaultCapabilityLevel)
	} else if snap := config.Snapshot(); snap != nil && snap.Config.Agent.DefaultCapabilityLevel > 0 {
		level = db.NormalizeGlobalCapabilityLevel(snap.Config.Agent.DefaultCapabilityLevel)
	}

	if raw := strings.TrimSpace(os.Getenv("ARTEX_CAPABILITY_LEVEL")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			level = db.NormalizeGlobalCapabilityLevel(n)
		}
	}
	if strings.TrimSpace(os.Getenv("ARTEX_UNLIMITED_MODE")) == "1" {
		level = db.CapabilityLevelUnlimited
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_STEALTH_MODE")); raw != "" {
		stealth = db.NormalizeStealthMode(raw)
	}

	var globalOv *db.CapabilityOverrides
	var protCfg *db.ProtectionGuardConfig

	globalCapMu.RLock()
	gfn := globalCapFn
	govFn := globalCapOverrideFn
	gprotFn := globalProtFn
	globalCapMu.RUnlock()

	if gfn != nil {
		glvl, gst := gfn()
		if glvl > 0 {
			level = db.NormalizeGlobalCapabilityLevel(glvl)
		}
		if gst != "" {
			stealth = db.NormalizeStealthMode(gst)
		}
	}
	if govFn != nil {
		globalOv = govFn()
	}
	if gprotFn != nil {
		p := gprotFn()
		protCfg = &p
	}

	var taskOv *db.CapabilityOverrides
	if taskID > 0 {
		taskCapMu.RLock()
		ov, ok := taskCapOverrides[taskID]
		taskCapMu.RUnlock()
		if ok {
			if ov.Level > 0 {
				level = ov.Level
			}
			if ov.Stealth != "" {
				stealth = ov.Stealth
			}
			taskOv = ov.Overrides
		}
	}

	mergedOv := db.MergeCapabilityOverrides(globalOv, taskOv)
	return db.ResolveCapabilityProfileFull(level, stealth, mergedOv, protCfg)
}

// EffectiveCapabilityEnv exports resolved capability, stealth, bypass/patch, and anti-ban
// guard budgets to Python/Bash child tools.
func EffectiveCapabilityEnv(taskID int64) []string {
	p := EffectiveCapabilityProfile(taskID)
	boolEnv := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	return []string{
		"ARTEX_CAPABILITY_LEVEL=" + strconv.Itoa(p.Level),
		"ARTEX_CAPABILITY_TIER=" + p.Tier,
		"ARTEX_UNLIMITED_MODE=" + boolEnv(p.IsUnlimited),
		"ARTEX_STEALTH_MODE=" + p.StealthMode,
		"ARTEX_INTRUDER_MAX_REQUESTS=" + strconv.Itoa(p.IntruderMaxRequests),
		"ARTEX_INTRUDER_RATE_RETRIES=" + strconv.Itoa(p.IntruderRateRetries),
		"ARTEX_API_FUZZ_SCHEMA_RETRIES=" + strconv.Itoa(p.APIFuzzSchemaRetries),
		"ARTEX_CRAWLER_MAX_PAGES=" + strconv.Itoa(p.CrawlerMaxPages),
		"ARTEX_CRAWLER_MAX_DEPTH=" + strconv.Itoa(p.CrawlerMaxDepth),
		"ARTEX_CRAWLER_AUTH_RETRIES=" + strconv.Itoa(p.CrawlerAuthRetries),
		"ARTEX_HARNESS_COMPILE_ROUNDS=" + strconv.Itoa(p.HarnessCompileRounds),
		"ARTEX_BYPASS_PROBE_WAVES=" + strconv.Itoa(p.BypassProbeWaves),
		"ARTEX_PAYLOAD_CRAFT_MAX=" + strconv.Itoa(p.PayloadCraftMaxLimit),
		"ARTEX_PATT_SEARCH_LIMIT=" + strconv.Itoa(p.PATTSearchLimit),
		"ARTEX_PATCH_OUTER_WAVES=" + strconv.Itoa(p.PatchOuterWaves),
		"ARTEX_PATCH_ORACLE_PROBES=" + strconv.Itoa(p.PatchOracleProbes),
		"ARTEX_CLI_EVASIVE_RETRIES=" + strconv.Itoa(p.CLIEvasiveRetries),
		"ARTEX_STALL_CUTOFF=" + strconv.Itoa(p.Protection.UnlimitedStallCutoff),
		"ARTEX_TARGET_BAN_GUARD=" + boolEnv(p.Protection.TargetBanGuardEnabled),
		"ARTEX_TARGET_AIMD_MIN_RPS=" + strconv.FormatFloat(p.Protection.TargetAIMDMinRPS, 'f', 2, 64),
		"ARTEX_TARGET_PAUSE_SEC=" + strconv.Itoa(p.Protection.TargetAdaptivePauseSec),
		"ARTEX_AUTH_LOCKOUT_GUARD=" + boolEnv(p.Protection.AuthLockoutGuard),
		"ARTEX_FRONTIER_PATTERN_MAX=" + strconv.Itoa(p.Protection.FrontierPatternMaxRepeats),
		"ARTEX_STEALTH_MAX_CONCURRENT=" + strconv.Itoa(p.StealthMaxConcurrent),
		"ARTEX_STEALTH_MAX_RPS=" + strconv.FormatFloat(p.StealthMaxRPS, 'f', 2, 64),
		"ARTEX_STEALTH_JITTER_PCT=" + strconv.Itoa(p.StealthJitterPct),
		"ARTEX_STEALTH_BACKOFF_MIN_MS=" + strconv.Itoa(p.StealthBackoffMinMs),
		"ARTEX_STEALTH_BACKOFF_MAX_MS=" + strconv.Itoa(p.StealthBackoffMaxMs),
		"ARTEX_STEALTH_SUPPRESS_BRUTE=" + boolEnv(p.StealthSuppressBrute),
	}
}

// WaitStealthJitter applies randomized 30-50% inter-request pacing jitter when StealthMode != off.
func WaitStealthJitter(ctx context.Context, taskID int64, baseMs int) error {
	p := EffectiveCapabilityProfile(taskID)
	if p.StealthMode == db.StealthOff {
		return nil
	}
	if baseMs <= 0 {
		if p.StealthMaxRPS > 0 {
			baseMs = int(1000.0 / p.StealthMaxRPS)
		} else {
			baseMs = 500
		}
	}
	// Randomized jitter around baseMs scaled by StealthJitterPct (e.g. +/- 35..50%, min 100ms).
	pct := p.StealthJitterPct
	if pct < 30 {
		pct = 30
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	frac := float64(binary.LittleEndian.Uint32(rb[:])) / float64(^uint32(0)) // [0, 1]
	mult := 0.70 + frac*float64(pct)/50.0                                    // [0.70, 1.40..1.70]
	delay := time.Duration(float64(baseMs)*mult) * time.Millisecond
	if delay < 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	if delay > 5*time.Second {
		delay = 5 * time.Second
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// StealthPromptBlock renders orthogonal Stealth Mode guidance when enabled; returns "" when off.
func StealthPromptBlock(p db.CapabilityProfile) string {
	if p.StealthMode == "" || p.StealthMode == db.StealthOff {
		return ""
	}
	return fmt.Sprintf(
		"\n\n【Stealth Mode: %s（正交通信降噪；不降低任何漏洞挖掘、验证与利用链深度）】"+
			"\n- 侦察与测试顺序：优先走被动流量、JS 静态分析、OpenAPI/GraphQL 契约解析、Burp 代理历史与既有资产；再按最低噪声精准探测。"+
			"\n- 禁止高噪突发行为：抑制大规模暴力目录扫描与高频并发竞态脉冲；控制单主机并发 ≤ %d、目标速率 ≤ %.2f RPS、退避区间 %d–%dms。"+
			"\n- 身份一致性：保持单宿主连贯 OPSEC TLS/JA3/UA 画像，仅在命中真实 WAF/指纹拦截时经代理池轮换。",
		p.StealthMode, p.StealthMaxConcurrent, p.StealthMaxRPS, p.StealthBackoffMinMs, p.StealthBackoffMaxMs,
	)
}

// ResolveStealthExecTimeout scales subprocess timeouts according to CapabilityLevel,
// StealthMode pacing overhead, and optional expected request/page budget, bounded by parent ctx deadline.
func ResolveStealthExecTimeout(ctx context.Context, base time.Duration, p db.CapabilityProfile, expectedRequests int) time.Duration {
	rc := RuntimeConfigSnapshot()
	if base <= 0 {
		base = rc.EffectivePythonExecTimeout()
	} else if rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
		base = time.Duration(float64(base) * rc.TimeoutScale)
		if base < time.Second {
			base = time.Second
		}
	}
	scaled := base
	switch p.StealthMode {
	case db.StealthBalanced:
		scaled = base * 4
	case db.StealthStrict:
		scaled = base * 12
	default:
		if p.Level >= 13 {
			scaled = (base * 3) / 2
		}
	}
	if p.IsUnlimited && expectedRequests == 0 {
		expectedRequests = 15000
	}
	if expectedRequests > 0 {
		rps := p.StealthMaxRPS
		if rps <= 0 {
			if p.StealthMode == db.StealthOff {
				rps = 5.0
			} else {
				rps = 0.5
			}
		}
		jitterFactor := 1.0 + float64(max(p.StealthJitterPct, 0))/100.0
		if p.StealthMode == db.StealthOff {
			jitterFactor = 1.0
		}
		budgetSec := float64(expectedRequests)/math.Max(rps, 0.25)*jitterFactor*1.5 + 30.0
		budgetDur := time.Duration(budgetSec * float64(time.Second))
		if budgetDur > scaled {
			scaled = budgetDur
		}
	}
	if !p.IsUnlimited {
		const maxStealthExecTimeout = 6 * time.Hour
		if scaled > maxStealthExecTimeout {
			scaled = maxStealthExecTimeout
		}
	}
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 && rem < scaled {
				scaled = rem
			}
		}
	}
	if scaled < time.Second {
		scaled = time.Second
	}
	return scaled
}

// ResolvePythonExecTimeout derives CapabilityProfile overrides from child extraEnv (or process env
// and config.Snapshot()), and computes a stealth- and budget-aware ExecRequest.Timeout.
func ResolvePythonExecTimeout(ctx context.Context, extraEnv []string, base time.Duration, expectedRequests int) time.Duration {
	envVal := func(key string) string {
		prefix := key + "="
		for i := len(extraEnv) - 1; i >= 0; i-- {
			if strings.HasPrefix(extraEnv[i], prefix) {
				return strings.TrimSpace(strings.TrimPrefix(extraEnv[i], prefix))
			}
		}
		return strings.TrimSpace(os.Getenv(key))
	}
	p := EffectiveCapabilityProfile(0)
	lvl := p.Level
	st := p.StealthMode
	if raw := envVal("ARTEX_CAPABILITY_LEVEL"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			lvl = db.NormalizeGlobalCapabilityLevel(n)
		}
	}
	if envVal("ARTEX_UNLIMITED_MODE") == "1" {
		lvl = db.CapabilityLevelUnlimited
	}
	if raw := envVal("ARTEX_STEALTH_MODE"); raw != "" {
		st = db.NormalizeStealthMode(raw)
	}
	if lvl != p.Level || st != p.StealthMode {
		p = db.ResolveCapabilityProfile(lvl, st)
	}
	if raw := envVal("ARTEX_PYTHON_EXEC_TIMEOUT_SEC"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			if n == 0 && ctx != nil {
				if dl, ok := ctx.Deadline(); ok {
					if rem := time.Until(dl); rem > time.Second {
						return rem
					}
				}
			} else if n > 0 {
				base = time.Duration(n) * time.Second
			}
		}
	}
	if raw := envVal("ARTEX_STEALTH_MAX_RPS"); raw != "" {
		if f, err := strconv.ParseFloat(raw, 64); err == nil && f > 0 {
			p.StealthMaxRPS = f
		}
	}
	if raw := envVal("ARTEX_STEALTH_JITTER_PCT"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			p.StealthJitterPct = n
		}
	}
	return ResolveStealthExecTimeout(ctx, base, p, expectedRequests)
}

func (t *ToolSet) scaledExecTimeout(ctx context.Context, base time.Duration) time.Duration {
	var tid int64
	if t != nil {
		tid = t.taskID
	}
	return ResolveStealthExecTimeout(ctx, base, EffectiveCapabilityProfile(tid), 0)
}

// ApplyCapabilityToTargetSpec populates all closed-loop validator depth, rate-retry,
// backoff, and Unlimited wave flags consistently across validate_finding, patch_execute_loop,
// CLI failover, and Burp active scan.
func ApplyCapabilityToTargetSpec(spec *validators.TargetSpec, capProf db.CapabilityProfile) {
	if spec == nil {
		return
	}
	spec.AdaptiveWAFWaves = capProf.ValidatorWAFWaves
	spec.AdaptiveCSPWaves = capProf.ValidatorCSPWaves
	spec.DOMCandidates = capProf.ValidatorDOMCandidates
	spec.UnlimitedWAFWaves = capProf.IsKnobUnlimited(capProf.ValidatorWAFWaves)
	spec.UnlimitedCSPWaves = capProf.IsKnobUnlimited(capProf.ValidatorCSPWaves)
	spec.UnlimitedDOMCands = capProf.IsKnobUnlimited(capProf.ValidatorDOMCandidates)
	spec.RateRetryLimit = capProf.ValidatorRateRetries
	spec.BackoffMaxMs = capProf.ValidatorBackoffMaxMs
	spec.StealthMode = capProf.StealthMode
}
