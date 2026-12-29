package agent

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	defaultPythonExecTimeoutSec    = 120
	defaultMaxFieldBytes           = 16384
	defaultTruncateLimit           = 30000
	defaultEmptyTurnLimit          = 2
	defaultUnlimitedPlannerBackSec = 7200
	defaultMaxSkillIndexRunes      = 6000
	defaultBashTimeoutSec          = 300
	defaultBashMaxTimeoutSec       = 1800
	defaultMaxIntentRetirePerRun   = 24
)

// RuntimeConfig holds lock-free snapshot settings for package agent backed by config.Snapshot().
// Pointer fields distinguish unset (nil -> package/tier default) from an explicit 0 (off / unlimited).
type RuntimeConfig struct {
	AllowUnsandboxedBash           bool
	DefaultCapabilityLevel         int
	MaxUnlimitedPlannerBackstopSec int
	EmptyTurnLimit                 int
	MaxFieldBytes                  int
	PythonExecTimeoutSec           int
	TimeoutScale                   float64
	TruncateLimit                  int
	ToolVisibilityLimitValue       *int
	MaxSkillIndexRunesValue        *int
	HarnessCompileRoundsValue      *int
	BashDefaultTimeoutSec          *int
	BashMaxTimeoutSec              *int
	MaxIntentRetirePerRun          int
	EssentialToolPatterns          []string
	SkillDir                       string
}

var (
	runtimeConfigPtr atomic.Pointer[RuntimeConfig]

	toolVisibilityHookMu sync.RWMutex
	toolVisibilityHook   func() int

	precompiledTemplateCache sync.Map // tmplCacheKey -> *template.Template
)

type tmplCacheKey struct {
	key  string
	text string
}

// SetToolVisibilityLimitHook registers an optional dynamic override for ToolVisibilityLimit().
func SetToolVisibilityLimitHook(fn func() int) {
	toolVisibilityHookMu.Lock()
	toolVisibilityHook = fn
	toolVisibilityHookMu.Unlock()
}

func intPtr(v int) *int {
	c := v
	return &c
}

func cloneRuntimeConfig(src *RuntimeConfig) *RuntimeConfig {
	if src == nil {
		return nil
	}
	cp := *src
	if src.ToolVisibilityLimitValue != nil {
		cp.ToolVisibilityLimitValue = intPtr(*src.ToolVisibilityLimitValue)
	}
	if src.MaxSkillIndexRunesValue != nil {
		cp.MaxSkillIndexRunesValue = intPtr(*src.MaxSkillIndexRunesValue)
	}
	if src.HarnessCompileRoundsValue != nil {
		cp.HarnessCompileRoundsValue = intPtr(*src.HarnessCompileRoundsValue)
	}
	if src.BashDefaultTimeoutSec != nil {
		cp.BashDefaultTimeoutSec = intPtr(*src.BashDefaultTimeoutSec)
	}
	if src.BashMaxTimeoutSec != nil {
		cp.BashMaxTimeoutSec = intPtr(*src.BashMaxTimeoutSec)
	}
	if len(src.EssentialToolPatterns) > 0 {
		cp.EssentialToolPatterns = append([]string(nil), src.EssentialToolPatterns...)
	}
	return &cp
}

func buildRuntimeConfigFromSnapshot(snap *config.RuntimeSnapshot) *RuntimeConfig {
	rc := &RuntimeConfig{}
	if snap != nil {
		ac := snap.Config.Agent
		rc.AllowUnsandboxedBash = ac.AllowUnsandboxedBash
		rc.DefaultCapabilityLevel = ac.DefaultCapabilityLevel
		rc.MaxUnlimitedPlannerBackstopSec = ac.MaxUnlimitedPlannerBackstopSec
		rc.EmptyTurnLimit = ac.EmptyTurnLimit
		rc.MaxFieldBytes = ac.MaxFieldBytes
		rc.PythonExecTimeoutSec = ac.PythonExecTimeoutSec
		rc.TimeoutScale = ac.TimeoutScale
		rc.TruncateLimit = ac.TruncateLimit
		rc.SkillDir = snap.SkillDir
	}
	return rc
}

// RuntimeConfigSnapshot returns the active immutable RuntimeConfig lock-free.
func RuntimeConfigSnapshot() *RuntimeConfig {
	if cur := runtimeConfigPtr.Load(); cur != nil {
		return cur
	}
	fresh := buildRuntimeConfigFromSnapshot(config.Snapshot())
	if runtimeConfigPtr.CompareAndSwap(nil, fresh) {
		return fresh
	}
	if cur := runtimeConfigPtr.Load(); cur != nil {
		return cur
	}
	return fresh
}

// ReloadRuntimeConfig rebuilds RuntimeConfig from config.Snapshot() and publishes it atomically.
func ReloadRuntimeConfig() *RuntimeConfig {
	fresh := buildRuntimeConfigFromSnapshot(config.Snapshot())
	runtimeConfigPtr.Store(fresh)
	return fresh
}

// SetRuntimeConfig publishes a cloned copy of cfg atomically (nil resets from config.Snapshot()).
func SetRuntimeConfig(cfg *RuntimeConfig) *RuntimeConfig {
	var next *RuntimeConfig
	if cfg == nil {
		next = buildRuntimeConfigFromSnapshot(config.Snapshot())
	} else {
		next = cloneRuntimeConfig(cfg)
	}
	runtimeConfigPtr.Store(next)
	return next
}

func parseEnvInt(keys ...string) (int, bool) {
	for _, k := range keys {
		if raw := strings.TrimSpace(os.Getenv(k)); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

// EffectivePythonExecTimeout returns the effective default Python tool execution timeout.
func (rc *RuntimeConfig) EffectivePythonExecTimeout() time.Duration {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	sec := rc.PythonExecTimeoutSec
	if envSec, ok := parseEnvInt("ARTEX_PYTHON_EXEC_TIMEOUT_SEC"); ok {
		sec = envSec
	}
	if sec <= 0 {
		sec = defaultPythonExecTimeoutSec
	}
	d := time.Duration(sec) * time.Second
	if rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
		d = time.Duration(float64(d) * rc.TimeoutScale)
		if d < time.Second {
			d = time.Second
		}
	}
	return d
}

// EffectivePythonExecTimeout returns the effective default Python tool execution timeout.
func EffectivePythonExecTimeout() time.Duration {
	return RuntimeConfigSnapshot().EffectivePythonExecTimeout()
}

// EffectiveMaxFieldBytes returns the max field byte cap for structured primitive/audit payloads.
func (rc *RuntimeConfig) EffectiveMaxFieldBytes() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_MAX_FIELD_BYTES"); ok && v > 0 {
		return v
	}
	if rc.MaxFieldBytes > 0 {
		return rc.MaxFieldBytes
	}
	return defaultMaxFieldBytes
}

// EffectiveMaxFieldBytes returns the max field byte cap for structured primitive/audit payloads.
func EffectiveMaxFieldBytes() int {
	return RuntimeConfigSnapshot().EffectiveMaxFieldBytes()
}

// EffectiveTruncateLimit returns the rune/char truncation budget for large tool outputs.
func (rc *RuntimeConfig) EffectiveTruncateLimit() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_TRUNCATE_LIMIT"); ok && v > 0 {
		return v
	}
	if rc.TruncateLimit > 0 {
		return rc.TruncateLimit
	}
	return defaultTruncateLimit
}

// EffectiveTruncateLimit returns the rune/char truncation budget for large tool outputs.
func EffectiveTruncateLimit() int {
	return RuntimeConfigSnapshot().EffectiveTruncateLimit()
}

// EffectiveEmptyTurnLimit returns the maximum consecutive zero-tool planner turns before nudging stops.
func (rc *RuntimeConfig) EffectiveEmptyTurnLimit() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_EMPTY_TURN_LIMIT"); ok && v > 0 {
		return v
	}
	if rc.EmptyTurnLimit > 0 {
		return rc.EmptyTurnLimit
	}
	return defaultEmptyTurnLimit
}

// EffectiveEmptyTurnLimit returns the maximum consecutive zero-tool planner turns before nudging stops.
func EffectiveEmptyTurnLimit() int {
	return RuntimeConfigSnapshot().EffectiveEmptyTurnLimit()
}

// UnlimitedPlannerBackstopSec returns the safety backstop in seconds for unlimited planner rounds.
func (rc *RuntimeConfig) UnlimitedPlannerBackstopSec() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_MAX_UNLIMITED_PLANNER_BACKSTOP_SEC"); ok && v > 0 {
		return v
	}
	if rc.MaxUnlimitedPlannerBackstopSec > 0 {
		return rc.MaxUnlimitedPlannerBackstopSec
	}
	return defaultUnlimitedPlannerBackSec
}

// UnlimitedPlannerBackstopSec returns the safety backstop in seconds for unlimited planner rounds.
func UnlimitedPlannerBackstopSec() int {
	return RuntimeConfigSnapshot().UnlimitedPlannerBackstopSec()
}

// ToolVisibilityLimit returns the visible schema cap (0 = off / all tools visible).
func (rc *RuntimeConfig) ToolVisibilityLimit() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	toolVisibilityHookMu.RLock()
	hook := toolVisibilityHook
	toolVisibilityHookMu.RUnlock()
	if hook != nil {
		v := hook()
		if v <= 0 {
			return 0
		}
		return v
	}
	if v, ok := parseEnvInt("ARTEX_TOOL_VISIBILITY_LIMIT", "POJUN_TOOL_VISIBILITY_LIMIT"); ok {
		if v <= 0 {
			return 0
		}
		return v
	}
	if rc.ToolVisibilityLimitValue != nil {
		if *rc.ToolVisibilityLimitValue <= 0 {
			return 0
		}
		return *rc.ToolVisibilityLimitValue
	}
	return defaultToolVisibilityLimit
}

// ToolVisibilityLimit returns the visible schema cap (0 = off / all tools visible).
func ToolVisibilityLimit() int {
	return RuntimeConfigSnapshot().ToolVisibilityLimit()
}

// MaxSkillIndexRunes returns the rune cap for the injected skill index block (0 = uncapped).
func (rc *RuntimeConfig) MaxSkillIndexRunes() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_MAX_SKILL_INDEX_RUNES"); ok {
		if v <= 0 {
			return 0
		}
		return v
	}
	if rc.MaxSkillIndexRunesValue != nil {
		if *rc.MaxSkillIndexRunesValue <= 0 {
			return 0
		}
		return *rc.MaxSkillIndexRunesValue
	}
	return defaultMaxSkillIndexRunes
}

// MaxSkillIndexRunes returns the rune cap for the injected skill index block (0 = uncapped).
func MaxSkillIndexRunes() int {
	return RuntimeConfigSnapshot().MaxSkillIndexRunes()
}

// HarnessCompileRounds returns the global effective harness compile repair round budget (0 = unlimited).
func (rc *RuntimeConfig) HarnessCompileRounds() int {
	return rc.harnessCompileRoundsForTask(0)
}

func (rc *RuntimeConfig) harnessCompileRoundsForTask(taskID int64) int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_HARNESS_COMPILE_ROUNDS"); ok {
		if v <= 0 {
			return 0
		}
		return v
	}
	if rc.HarnessCompileRoundsValue != nil {
		if *rc.HarnessCompileRoundsValue <= 0 {
			return 0
		}
		return *rc.HarnessCompileRoundsValue
	}
	p := EffectiveCapabilityProfile(taskID)
	if p.IsKnobUnlimited(p.HarnessCompileRounds) {
		return 0
	}
	return p.HarnessCompileRounds
}

// HarnessCompileRounds returns the global effective harness compile repair round budget (0 = unlimited).
func HarnessCompileRounds() int {
	return RuntimeConfigSnapshot().HarnessCompileRounds()
}

// HarnessCompileRoundsFor returns the task-scoped effective harness compile repair round budget (0 = unlimited).
func HarnessCompileRoundsFor(taskID int64) int {
	return RuntimeConfigSnapshot().harnessCompileRoundsForTask(taskID)
}

// EffectiveBashTimeouts returns (defaultTimeout, maxTimeout) for Bash commands.
// Either returned duration being 0 means defer to parent ctx deadline without a fixed cap.
func (rc *RuntimeConfig) EffectiveBashTimeouts() (defaultTimeout, maxTimeout time.Duration) {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	defSec := defaultBashTimeoutSec
	if v, ok := parseEnvInt("ARTEX_BASH_TIMEOUT_SEC"); ok {
		defSec = v
	} else if rc.BashDefaultTimeoutSec != nil {
		defSec = *rc.BashDefaultTimeoutSec
	}
	maxSec := defaultBashMaxTimeoutSec
	if v, ok := parseEnvInt("ARTEX_BASH_MAX_TIMEOUT_SEC"); ok {
		maxSec = v
	} else if rc.BashMaxTimeoutSec != nil {
		maxSec = *rc.BashMaxTimeoutSec
	}

	scale := rc.TimeoutScale
	if defSec > 0 {
		defaultTimeout = time.Duration(defSec) * time.Second
		if scale > 0 && scale != 1.0 {
			defaultTimeout = time.Duration(float64(defaultTimeout) * scale)
			if defaultTimeout < time.Second {
				defaultTimeout = time.Second
			}
		}
	}
	if maxSec > 0 {
		maxTimeout = time.Duration(maxSec) * time.Second
		if scale > 0 && scale != 1.0 {
			maxTimeout = time.Duration(float64(maxTimeout) * scale)
			if maxTimeout < time.Second {
				maxTimeout = time.Second
			}
		}
	}
	return defaultTimeout, maxTimeout
}

// EffectiveBashTimeouts returns (defaultTimeout, maxTimeout) for Bash commands.
func EffectiveBashTimeouts() (defaultTimeout, maxTimeout time.Duration) {
	return RuntimeConfigSnapshot().EffectiveBashTimeouts()
}

// EffectiveMaxIntentRetirePerRun returns the per-planner-round intent retirement budget.
func (rc *RuntimeConfig) EffectiveMaxIntentRetirePerRun() int {
	if rc == nil {
		rc = RuntimeConfigSnapshot()
	}
	if v, ok := parseEnvInt("ARTEX_MAX_INTENT_RETIRE_PER_RUN"); ok && v > 0 {
		return v
	}
	if rc.MaxIntentRetirePerRun > 0 {
		return rc.MaxIntentRetirePerRun
	}
	return defaultMaxIntentRetirePerRun
}

// EffectiveMaxIntentRetirePerRun returns the per-planner-round intent retirement budget.
func EffectiveMaxIntentRetirePerRun() int {
	return RuntimeConfigSnapshot().EffectiveMaxIntentRetirePerRun()
}

// PrecompiledTemplate returns a cached *template.Template parsed with missingkey=error.
func PrecompiledTemplate(key, text string) (*template.Template, error) {
	ck := tmplCacheKey{key: key, text: text}
	if v, ok := precompiledTemplateCache.Load(ck); ok {
		return v.(*template.Template), nil
	}
	name := key
	if name == "" {
		name = "p"
	}
	t, err := template.New(name).Option("missingkey=error").Parse(text)
	if err != nil {
		return nil, err
	}
	actual, _ := precompiledTemplateCache.LoadOrStore(ck, t)
	return actual.(*template.Template), nil
}

func executePrecompiledTemplate(key, tmpl string, vars any) (string, error) {
	t, err := PrecompiledTemplate(key, tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
