package db

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// DefaultCapabilityLevel defaults to 20 (Max CRS / strategy exhaustion, bounded only
// by genuine hard scope blocks, ProgramProfile limits, and repeat-guard checks).
// Levels 21 and 22 represent Finite Max and Unlimited modes respectively, while 0 in
// task overrides continues to mean "inherit global setting".
const (
	DefaultCapabilityLevel   = 20
	MinCapabilityLevel       = 1
	MaxSliderCapabilityLevel = 20
	CapabilityLevelFiniteMax = 21
	CapabilityLevelUnlimited = 22
	MaxCapabilityLevel       = 22

	TierFast      = "fast"
	TierBalanced  = "balanced"
	TierDeep      = "deep"
	TierMaxCRS    = "max_crs"
	TierFiniteMax = "finite_max"
	TierUnlimited = "unlimited"

	SettingCapabilityLevel      = "capability_level"
	SettingStealthMode          = "stealth_mode"
	SettingCapabilityOverrides  = "capability_overrides"
	SettingCapabilityProtection = "capability_protection"

	StealthOff      = "off"
	StealthBalanced = "balanced"
	StealthStrict   = "strict"

	GuardModeAuto = "auto"
	GuardModeOn   = "on"
	GuardModeOff  = "off"
)

// ProtectionGuardConfig configures the dual-plane LLM Provider Anti-Block and
// Target/IP/Auth Anti-Ban shields, defaulting to "auto" (enabled automatically
// when running Tier Finite Max or Unlimited, and switchable to always-on/off).
type ProtectionGuardConfig struct {
	// Plane 1: LLM Provider Anti-Block & Anti-Account-Ban Shield
	ProviderGuardMode          string `json:"provider_guard_mode"` // auto | on | off
	ProviderGuardEnabled       bool   `json:"provider_guard_enabled"`
	ProviderMaxConcurrentCalls int    `json:"provider_max_concurrent_calls"`
	ProviderMinIntervalMs      int    `json:"provider_min_interval_ms"`
	ProviderRateCooldownSec    int    `json:"provider_rate_cooldown_sec"`
	ProviderJitterPct          int    `json:"provider_jitter_pct"`
	ProviderSingleFlightProbe  bool   `json:"provider_single_flight_probe"`
	UnlimitedStallCutoff       int    `json:"unlimited_stall_cutoff"`

	// Plane 2: Target / WAF / Proxy / Account Anti-Ban Shield
	TargetBanGuardMode        string  `json:"target_ban_guard_mode"` // auto | on | off
	TargetBanGuardEnabled     bool    `json:"target_ban_guard_enabled"`
	TargetAIMDMinRPS          float64 `json:"target_aimd_min_rps"`
	TargetAdaptivePauseSec    int     `json:"target_adaptive_pause_sec"`
	ProxyExhaustCooldownSec   int     `json:"proxy_exhaust_cooldown_sec"`
	AuthLockoutGuard          bool    `json:"auth_lockout_guard"`
	FrontierPatternMaxRepeats int     `json:"frontier_pattern_max_repeats"`
}

// CapabilityOverrides allows fine-grained per-knob overrides over any tier preset.
// A nil pointer inherits the resolved tier value; 0 means unlimited for knobs
// that support convergence-driven unbounded execution.
type CapabilityOverrides struct {
	MaxBlockedAutoRecover  *int `json:"max_blocked_auto_recover,omitempty"`
	ChainBridgeAttempts    *int `json:"chain_bridge_attempts,omitempty"`
	FuzzPlateauStages      *int `json:"fuzz_plateau_stages,omitempty"`
	ValidatorWAFWaves      *int `json:"validator_waf_waves,omitempty"`
	ValidatorCSPWaves      *int `json:"validator_csp_waves,omitempty"`
	ValidatorDOMCandidates *int `json:"validator_dom_candidates,omitempty"`
	ValidatorRateRetries   *int `json:"validator_rate_retries,omitempty"`
	ValidatorBackoffMaxMs  *int `json:"validator_backoff_max_ms,omitempty"`
	APIFuzzMaxTotalRetries *int `json:"api_fuzz_max_total_retries,omitempty"`
	APIFuzzAuthRetries     *int `json:"api_fuzz_auth_retries,omitempty"`
	APIFuzzWAFRetries      *int `json:"api_fuzz_waf_retries,omitempty"`
	APIFuzzRateRetries     *int `json:"api_fuzz_rate_retries,omitempty"`
	APIFuzzSchemaRetries   *int `json:"api_fuzz_schema_retries,omitempty"`
	FuzzParamWaves         *int `json:"fuzz_param_waves,omitempty"`
	FuzzParamWaveSize      *int `json:"fuzz_param_wave_size,omitempty"`
	FuzzParamRateRetries   *int `json:"fuzz_param_rate_retries,omitempty"`
	IntruderMaxRequests    *int `json:"intruder_max_requests,omitempty"`
	IntruderRateRetries    *int `json:"intruder_rate_retries,omitempty"`
	EgressRotationsBurst   *int `json:"egress_rotations_burst,omitempty"`
	CrawlerMaxPages        *int `json:"crawler_max_pages,omitempty"`
	CrawlerMaxDepth        *int `json:"crawler_max_depth,omitempty"`
	CrawlerAuthRetries     *int `json:"crawler_auth_retries,omitempty"`
	VariantFanoutMax       *int `json:"variant_fanout_max,omitempty"`
	HarnessCompileRounds   *int `json:"harness_compile_rounds,omitempty"`
	RemediationRepairIters *int `json:"remediation_repair_iters,omitempty"`

	// Extended closed-loop knobs for Bypass, Payload Crafter, Patch Intel & CLI failover
	BypassProbeWaves     *int `json:"bypass_probe_waves,omitempty"`
	PayloadCraftMaxLimit *int `json:"payload_craft_max_limit,omitempty"`
	PATTSearchLimit      *int `json:"patt_search_limit,omitempty"`
	PatchOuterWaves      *int `json:"patch_outer_waves,omitempty"`
	PatchOracleProbes    *int `json:"patch_oracle_probes,omitempty"`
	CLIEvasiveRetries    *int `json:"cli_evasive_retries,omitempty"`

	// Orthogonal stealth pacing overrides (nil = inherit stealth preset default).
	StealthMaxConcurrent *int     `json:"stealth_max_concurrent,omitempty"`
	StealthMaxRPS        *float64 `json:"stealth_max_rps,omitempty"`
	StealthJitterPct     *int     `json:"stealth_jitter_pct,omitempty"`
	StealthBackoffMinMs  *int     `json:"stealth_backoff_min_ms,omitempty"`
	StealthBackoffMaxMs  *int     `json:"stealth_backoff_max_ms,omitempty"`
	StealthSuppressBrute *bool    `json:"stealth_suppress_brute,omitempty"`
}

// CapabilitySchema describes authoritative tiers, budget knobs, stealth presets,
// and protection guard bounds served by /api/capability/schema.
type CapabilitySchemaSpec struct {
	DefaultLevel     int                    `json:"default_level"`
	MinLevel         int                    `json:"min_level"`
	MaxSliderLevel   int                    `json:"max_slider_level"`
	FiniteMaxLevel   int                    `json:"finite_max_level"`
	UnlimitedLevel   int                    `json:"unlimited_level"`
	Knobs            []CapabilityKnobSchema `json:"knobs"`
	StealthPresets   []StealthPresetSchema  `json:"stealth_presets"`
	StealthBounds    StealthBoundsSchema    `json:"stealth_bounds"`
	ProtectionBounds ProtectionBoundsSchema `json:"protection_bounds"`
}

// CapabilityKnobSchema describes one editable capability budget knob.
type CapabilityKnobSchema struct {
	Name      string `json:"name"`
	MinFinite int    `json:"min_finite"`
	MaxFinite int    `json:"max_finite"`
	AllowZero bool   `json:"allow_zero"`
	Unit      string `json:"unit,omitempty"`
}

// StealthPresetSchema describes one named stealth preset and its resolved defaults.
type StealthPresetSchema struct {
	Mode          string  `json:"mode"`
	MaxConcurrent int     `json:"max_concurrent"`
	MaxRPS        float64 `json:"max_rps"`
	JitterPct     int     `json:"jitter_pct"`
	BackoffMinMs  int     `json:"backoff_min_ms"`
	BackoffMaxMs  int     `json:"backoff_max_ms"`
	SuppressBrute bool    `json:"suppress_brute"`
}

// StealthBoundsSchema bounds editable orthogonal stealth override fields (0 = unlimited where valid).
type StealthBoundsSchema struct {
	MaxConcurrentMin int     `json:"max_concurrent_min"`
	MaxConcurrentMax int     `json:"max_concurrent_max"`
	MaxRPSMin        float64 `json:"max_rps_min"`
	MaxRPSMax        float64 `json:"max_rps_max"`
	JitterPctMin     int     `json:"jitter_pct_min"`
	JitterPctMax     int     `json:"jitter_pct_max"`
	BackoffMinMsMax  int     `json:"backoff_min_ms_max"`
	BackoffMaxMsMax  int     `json:"backoff_max_ms_max"`
}

// ProtectionBoundsSchema bounds dual-plane guard settings (0 = disabled).
type ProtectionBoundsSchema struct {
	GuardModes                []string `json:"guard_modes"`
	ProviderMaxConcurrentMin  int      `json:"provider_max_concurrent_min"`
	ProviderMaxConcurrentMax  int      `json:"provider_max_concurrent_max"`
	ProviderMinIntervalMsMax  int      `json:"provider_min_interval_ms_max"`
	ProviderRateCooldownMin   int      `json:"provider_rate_cooldown_min"`
	ProviderRateCooldownMax   int      `json:"provider_rate_cooldown_max"`
	UnlimitedStallCutoffMin   int      `json:"unlimited_stall_cutoff_min"`
	UnlimitedStallCutoffMax   int      `json:"unlimited_stall_cutoff_max"`
	TargetAIMDMinRPSMin       float64  `json:"target_aimd_min_rps_min"`
	TargetAIMDMinRPSMax       float64  `json:"target_aimd_min_rps_max"`
	TargetAdaptivePauseMin    int      `json:"target_adaptive_pause_min"`
	TargetAdaptivePauseMax    int      `json:"target_adaptive_pause_max"`
	ProxyExhaustCooldownMin   int      `json:"proxy_exhaust_cooldown_min"`
	ProxyExhaustCooldownMax   int      `json:"proxy_exhaust_cooldown_max"`
	FrontierPatternRepeatsMin int      `json:"frontier_pattern_repeats_min"`
	FrontierPatternRepeatsMax int      `json:"frontier_pattern_repeats_max"`
}

// CapabilityProfile resolves every closed-loop retry, adaptive wave, fuzz budget,
// and orthogonal stealth pacing knob deterministically from a 1..22 CapabilityLevel,
// StealthMode ("off" | "balanced" | "strict"), optional per-knob overrides, and protection guards.
type CapabilityProfile struct {
	Level       int    `json:"level"`
	Tier        string `json:"tier"` // fast | balanced | deep | max_crs | finite_max | unlimited
	StealthMode string `json:"stealth_mode"`
	IsUnlimited bool   `json:"is_unlimited"`
	Resolved    bool   `json:"-"`

	MaxBlockedAutoRecover  int `json:"max_blocked_auto_recover"`
	ChainBridgeAttempts    int `json:"chain_bridge_attempts"`
	FuzzPlateauStages      int `json:"fuzz_plateau_stages"`
	ValidatorWAFWaves      int `json:"validator_waf_waves"`
	ValidatorCSPWaves      int `json:"validator_csp_waves"`
	ValidatorDOMCandidates int `json:"validator_dom_candidates"`
	ValidatorRateRetries   int `json:"validator_rate_retries"`
	ValidatorBackoffMaxMs  int `json:"validator_backoff_max_ms"`
	APIFuzzMaxTotalRetries int `json:"api_fuzz_max_total_retries"`
	APIFuzzAuthRetries     int `json:"api_fuzz_auth_retries"`
	APIFuzzWAFRetries      int `json:"api_fuzz_waf_retries"`
	APIFuzzRateRetries     int `json:"api_fuzz_rate_retries"`
	APIFuzzSchemaRetries   int `json:"api_fuzz_schema_retries"`
	FuzzParamWaves         int `json:"fuzz_param_waves"`
	FuzzParamWaveSize      int `json:"fuzz_param_wave_size"`
	FuzzParamRateRetries   int `json:"fuzz_param_rate_retries"`
	IntruderMaxRequests    int `json:"intruder_max_requests"`
	IntruderRateRetries    int `json:"intruder_rate_retries"`
	EgressRotationsBurst   int `json:"egress_rotations_burst"`
	CrawlerMaxPages        int `json:"crawler_max_pages"`
	CrawlerMaxDepth        int `json:"crawler_max_depth"`
	CrawlerAuthRetries     int `json:"crawler_auth_retries"`
	VariantFanoutMax       int `json:"variant_fanout_max"`
	HarnessCompileRounds   int `json:"harness_compile_rounds"`
	RemediationRepairIters int `json:"remediation_repair_iters"`

	BypassProbeWaves     int `json:"bypass_probe_waves"`
	PayloadCraftMaxLimit int `json:"payload_craft_max_limit"`
	PATTSearchLimit      int `json:"patt_search_limit"`
	PatchOuterWaves      int `json:"patch_outer_waves"`
	PatchOracleProbes    int `json:"patch_oracle_probes"`
	CLIEvasiveRetries    int `json:"cli_evasive_retries"`

	// Orthogonal stealth pacing (never weakens discovery, chain, or validation depth).
	StealthMaxConcurrent int     `json:"stealth_max_concurrent"`
	StealthMaxRPS        float64 `json:"stealth_max_rps"`
	StealthJitterPct     int     `json:"stealth_jitter_pct"`
	StealthBackoffMinMs  int     `json:"stealth_backoff_min_ms"`
	StealthBackoffMaxMs  int     `json:"stealth_backoff_max_ms"`
	StealthSuppressBrute bool    `json:"stealth_suppress_brute"`

	Protection ProtectionGuardConfig `json:"protection"`
}

// IsKnobUnlimited reports whether a resolved knob value represents Unlimited (0).
// Uninitialized literal CapabilityProfile structs (Resolved == false) return false so
// legacy default fallbacks remain safe.
func (p CapabilityProfile) IsKnobUnlimited(val int) bool {
	return val == 0 && (p.Resolved || p.IsUnlimited)
}

// NormalizeGlobalCapabilityLevel clamps a global setting to 1..22 (<=0 defaults to 20).
func NormalizeGlobalCapabilityLevel(level int) int {
	if level <= 0 {
		return DefaultCapabilityLevel
	}
	if level > MaxCapabilityLevel {
		return MaxCapabilityLevel
	}
	return level
}

// NormalizeTaskCapabilityLevel clamps a task override to 0..22 (0 = inherit global setting).
func NormalizeTaskCapabilityLevel(level int) int {
	if level <= 0 {
		return 0
	}
	if level > MaxCapabilityLevel {
		return MaxCapabilityLevel
	}
	return level
}

// NormalizeStealthMode normalizes a global stealth mode to off | balanced | strict.
func NormalizeStealthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StealthBalanced:
		return StealthBalanced
	case StealthStrict:
		return StealthStrict
	default:
		return StealthOff
	}
}

// NormalizeTaskStealthMode normalizes a per-task override to "" (inherit) | off | balanced | strict.
func NormalizeTaskStealthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "inherit":
		return ""
	case StealthOff:
		return StealthOff
	case StealthBalanced:
		return StealthBalanced
	case StealthStrict:
		return StealthStrict
	default:
		return ""
	}
}

// ValidateStealthModeInput validates API input for stealth_mode.
func ValidateStealthModeInput(raw string, allowInherit bool) (string, error) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || low == "inherit" {
		if allowInherit {
			return "", nil
		}
		if low == "" {
			return StealthOff, nil
		}
		return "", fmt.Errorf("stealth_mode must be off, balanced, or strict")
	}
	switch low {
	case StealthOff, StealthBalanced, StealthStrict:
		return low, nil
	default:
		if allowInherit {
			return "", fmt.Errorf("stealth_mode must be inherit, off, balanced, or strict")
		}
		return "", fmt.Errorf("stealth_mode must be off, balanced, or strict")
	}
}

type knobRule struct {
	name      string
	getOv     func(*CapabilityOverrides) **int
	setProf   func(*CapabilityProfile, int)
	minFinite int
	maxFinite int
	allowZero bool
	unit      string
}

var capabilityKnobTable = []knobRule{
	{"max_blocked_auto_recover", func(o *CapabilityOverrides) **int { return &o.MaxBlockedAutoRecover }, func(p *CapabilityProfile, v int) { p.MaxBlockedAutoRecover = v }, 1, 500, true, "attempts"},
	{"chain_bridge_attempts", func(o *CapabilityOverrides) **int { return &o.ChainBridgeAttempts }, func(p *CapabilityProfile, v int) { p.ChainBridgeAttempts = v }, 1, 200, true, "attempts"},
	{"fuzz_plateau_stages", func(o *CapabilityOverrides) **int { return &o.FuzzPlateauStages }, func(p *CapabilityProfile, v int) { p.FuzzPlateauStages = v }, 1, 100, true, "stages"},
	{"validator_waf_waves", func(o *CapabilityOverrides) **int { return &o.ValidatorWAFWaves }, func(p *CapabilityProfile, v int) { p.ValidatorWAFWaves = v }, 1, 100, true, "waves"},
	{"validator_csp_waves", func(o *CapabilityOverrides) **int { return &o.ValidatorCSPWaves }, func(p *CapabilityProfile, v int) { p.ValidatorCSPWaves = v }, 1, 100, true, "waves"},
	{"validator_dom_candidates", func(o *CapabilityOverrides) **int { return &o.ValidatorDOMCandidates }, func(p *CapabilityProfile, v int) { p.ValidatorDOMCandidates = v }, 1, 200, true, "candidates"},
	{"validator_rate_retries", func(o *CapabilityOverrides) **int { return &o.ValidatorRateRetries }, func(p *CapabilityProfile, v int) { p.ValidatorRateRetries = v }, 1, 500, true, "retries"},
	{"validator_backoff_max_ms", func(o *CapabilityOverrides) **int { return &o.ValidatorBackoffMaxMs }, func(p *CapabilityProfile, v int) { p.ValidatorBackoffMaxMs = v }, 0, 300000, true, "ms"},
	{"api_fuzz_max_total_retries", func(o *CapabilityOverrides) **int { return &o.APIFuzzMaxTotalRetries }, func(p *CapabilityProfile, v int) { p.APIFuzzMaxTotalRetries = v }, 1, 500, true, "retries"},
	{"api_fuzz_auth_retries", func(o *CapabilityOverrides) **int { return &o.APIFuzzAuthRetries }, func(p *CapabilityProfile, v int) { p.APIFuzzAuthRetries = v }, 1, 100, true, "retries"},
	{"api_fuzz_waf_retries", func(o *CapabilityOverrides) **int { return &o.APIFuzzWAFRetries }, func(p *CapabilityProfile, v int) { p.APIFuzzWAFRetries = v }, 1, 200, true, "retries"},
	{"api_fuzz_rate_retries", func(o *CapabilityOverrides) **int { return &o.APIFuzzRateRetries }, func(p *CapabilityProfile, v int) { p.APIFuzzRateRetries = v }, 1, 500, true, "retries"},
	{"api_fuzz_schema_retries", func(o *CapabilityOverrides) **int { return &o.APIFuzzSchemaRetries }, func(p *CapabilityProfile, v int) { p.APIFuzzSchemaRetries = v }, 1, 100, true, "retries"},
	{"fuzz_param_waves", func(o *CapabilityOverrides) **int { return &o.FuzzParamWaves }, func(p *CapabilityProfile, v int) { p.FuzzParamWaves = v }, 1, 100, true, "waves"},
	{"fuzz_param_wave_size", func(o *CapabilityOverrides) **int { return &o.FuzzParamWaveSize }, func(p *CapabilityProfile, v int) { p.FuzzParamWaveSize = v }, 8, 10000, true, "items"},
	{"fuzz_param_rate_retries", func(o *CapabilityOverrides) **int { return &o.FuzzParamRateRetries }, func(p *CapabilityProfile, v int) { p.FuzzParamRateRetries = v }, 1, 500, true, "retries"},
	{"intruder_max_requests", func(o *CapabilityOverrides) **int { return &o.IntruderMaxRequests }, func(p *CapabilityProfile, v int) { p.IntruderMaxRequests = v }, 10, 500000, true, "requests"},
	{"intruder_rate_retries", func(o *CapabilityOverrides) **int { return &o.IntruderRateRetries }, func(p *CapabilityProfile, v int) { p.IntruderRateRetries = v }, 1, 500, true, "retries"},
	{"egress_rotations_burst", func(o *CapabilityOverrides) **int { return &o.EgressRotationsBurst }, func(p *CapabilityProfile, v int) { p.EgressRotationsBurst = v }, 1, 500, true, "rotations"},
	{"crawler_max_pages", func(o *CapabilityOverrides) **int { return &o.CrawlerMaxPages }, func(p *CapabilityProfile, v int) { p.CrawlerMaxPages = v }, 10, 100000, true, "pages"},
	{"crawler_max_depth", func(o *CapabilityOverrides) **int { return &o.CrawlerMaxDepth }, func(p *CapabilityProfile, v int) { p.CrawlerMaxDepth = v }, 1, 50, true, "depth"},
	{"crawler_auth_retries", func(o *CapabilityOverrides) **int { return &o.CrawlerAuthRetries }, func(p *CapabilityProfile, v int) { p.CrawlerAuthRetries = v }, 1, 100, true, "retries"},
	{"variant_fanout_max", func(o *CapabilityOverrides) **int { return &o.VariantFanoutMax }, func(p *CapabilityProfile, v int) { p.VariantFanoutMax = v }, 1, 1000, true, "variants"},
	{"harness_compile_rounds", func(o *CapabilityOverrides) **int { return &o.HarnessCompileRounds }, func(p *CapabilityProfile, v int) { p.HarnessCompileRounds = v }, 1, 100, true, "rounds"},
	{"remediation_repair_iters", func(o *CapabilityOverrides) **int { return &o.RemediationRepairIters }, func(p *CapabilityProfile, v int) { p.RemediationRepairIters = v }, 1, 100, true, "iters"},
	{"bypass_probe_waves", func(o *CapabilityOverrides) **int { return &o.BypassProbeWaves }, func(p *CapabilityProfile, v int) { p.BypassProbeWaves = v }, 1, 50, true, "waves"},
	{"payload_craft_max_limit", func(o *CapabilityOverrides) **int { return &o.PayloadCraftMaxLimit }, func(p *CapabilityProfile, v int) { p.PayloadCraftMaxLimit = v }, 5, 2000, true, "payloads"},
	{"patt_search_limit", func(o *CapabilityOverrides) **int { return &o.PATTSearchLimit }, func(p *CapabilityProfile, v int) { p.PATTSearchLimit = v }, 1, 500, true, "results"},
	{"patch_outer_waves", func(o *CapabilityOverrides) **int { return &o.PatchOuterWaves }, func(p *CapabilityProfile, v int) { p.PatchOuterWaves = v }, 1, 50, true, "waves"},
	{"patch_oracle_probes", func(o *CapabilityOverrides) **int { return &o.PatchOracleProbes }, func(p *CapabilityProfile, v int) { p.PatchOracleProbes = v }, 1, 100, true, "probes"},
	{"cli_evasive_retries", func(o *CapabilityOverrides) **int { return &o.CLIEvasiveRetries }, func(p *CapabilityProfile, v int) { p.CLIEvasiveRetries = v }, 1, 30, true, "retries"},
}

// CapabilitySchema returns the authoritative capability tier metadata, knob bounds,
// stealth presets, and protection guard ranges for API/UI schema discovery.
func CapabilitySchema() CapabilitySchemaSpec {
	knobs := make([]CapabilityKnobSchema, 0, len(capabilityKnobTable))
	for _, r := range capabilityKnobTable {
		knobs = append(knobs, CapabilityKnobSchema{
			Name:      r.name,
			MinFinite: r.minFinite,
			MaxFinite: r.maxFinite,
			AllowZero: r.allowZero,
			Unit:      r.unit,
		})
	}
	return CapabilitySchemaSpec{
		DefaultLevel:   DefaultCapabilityLevel,
		MinLevel:       MinCapabilityLevel,
		MaxSliderLevel: MaxSliderCapabilityLevel,
		FiniteMaxLevel: CapabilityLevelFiniteMax,
		UnlimitedLevel: CapabilityLevelUnlimited,
		Knobs:          knobs,
		StealthPresets: []StealthPresetSchema{
			{Mode: StealthOff, MaxConcurrent: 0, MaxRPS: 0, JitterPct: 0, BackoffMinMs: 0, BackoffMaxMs: 0, SuppressBrute: false},
			{Mode: StealthBalanced, MaxConcurrent: 3, MaxRPS: 2.0, JitterPct: 35, BackoffMinMs: 2000, BackoffMaxMs: 8000, SuppressBrute: true},
			{Mode: StealthStrict, MaxConcurrent: 1, MaxRPS: 0.5, JitterPct: 50, BackoffMinMs: 4000, BackoffMaxMs: 15000, SuppressBrute: true},
		},
		StealthBounds: StealthBoundsSchema{
			MaxConcurrentMin: 0,
			MaxConcurrentMax: 1024,
			MaxRPSMin:        0,
			MaxRPSMax:        10000,
			JitterPctMin:     0,
			JitterPctMax:     100,
			BackoffMinMsMax:  300000,
			BackoffMaxMsMax:  600000,
		},
		ProtectionBounds: ProtectionBoundsSchema{
			GuardModes:                []string{GuardModeAuto, GuardModeOn, GuardModeOff},
			ProviderMaxConcurrentMin:  1,
			ProviderMaxConcurrentMax:  64,
			ProviderMinIntervalMsMax:  10000,
			ProviderRateCooldownMin:   2,
			ProviderRateCooldownMax:   600,
			UnlimitedStallCutoffMin:   0,
			UnlimitedStallCutoffMax:   1000,
			TargetAIMDMinRPSMin:       0,
			TargetAIMDMinRPSMax:       50,
			TargetAdaptivePauseMin:    1,
			TargetAdaptivePauseMax:    300,
			ProxyExhaustCooldownMin:   5,
			ProxyExhaustCooldownMax:   600,
			FrontierPatternRepeatsMin: 0,
			FrontierPatternRepeatsMax: 1000,
		},
	}
}

// IsEmpty reports whether every override pointer in o is nil.
func (o *CapabilityOverrides) IsEmpty() bool {
	if o == nil {
		return true
	}
	for _, r := range capabilityKnobTable {
		if *r.getOv(o) != nil {
			return false
		}
	}
	return o.StealthMaxConcurrent == nil && o.StealthMaxRPS == nil &&
		o.StealthJitterPct == nil && o.StealthBackoffMinMs == nil &&
		o.StealthBackoffMaxMs == nil && o.StealthSuppressBrute == nil
}

// NormalizeCapabilityOverrides validates and clones o, enforcing per-knob ranges
// and zero-as-unlimited eligibility.
func NormalizeCapabilityOverrides(in *CapabilityOverrides) (*CapabilityOverrides, error) {
	if in == nil {
		return nil, nil
	}
	out := &CapabilityOverrides{}
	for _, r := range capabilityKnobTable {
		ptr := *r.getOv(in)
		if ptr == nil {
			continue
		}
		v := *ptr
		if v == 0 {
			if !r.allowZero {
				return nil, fmt.Errorf("%s cannot be 0 (unlimited): minimum safe value is %d", r.name, r.minFinite)
			}
		} else {
			if v < r.minFinite || v > r.maxFinite {
				return nil, fmt.Errorf("%s must be %d..%d (got %d)", r.name, r.minFinite, r.maxFinite, v)
			}
		}
		cp := v
		*r.getOv(out) = &cp
	}
	if in.StealthMaxConcurrent != nil {
		v := *in.StealthMaxConcurrent
		if v < 0 || v > 1024 {
			return nil, fmt.Errorf("stealth_max_concurrent must be 0..1024 (got %d)", v)
		}
		cp := v
		out.StealthMaxConcurrent = &cp
	}
	if in.StealthMaxRPS != nil {
		v := *in.StealthMaxRPS
		if v < 0 || v > 10000 || v != v {
			return nil, fmt.Errorf("stealth_max_rps must be 0..10000 (got %v)", v)
		}
		cp := v
		out.StealthMaxRPS = &cp
	}
	if in.StealthJitterPct != nil {
		v := *in.StealthJitterPct
		if v < 0 || v > 100 {
			return nil, fmt.Errorf("stealth_jitter_pct must be 0..100 (got %d)", v)
		}
		cp := v
		out.StealthJitterPct = &cp
	}
	if in.StealthBackoffMinMs != nil {
		v := *in.StealthBackoffMinMs
		if v < 0 || v > 300000 {
			return nil, fmt.Errorf("stealth_backoff_min_ms must be 0..300000 (got %d)", v)
		}
		cp := v
		out.StealthBackoffMinMs = &cp
	}
	if in.StealthBackoffMaxMs != nil {
		v := *in.StealthBackoffMaxMs
		if v < 0 || v > 600000 {
			return nil, fmt.Errorf("stealth_backoff_max_ms must be 0..600000 (got %d)", v)
		}
		cp := v
		out.StealthBackoffMaxMs = &cp
	}
	if in.StealthSuppressBrute != nil {
		cp := *in.StealthSuppressBrute
		out.StealthSuppressBrute = &cp
	}
	if out.IsEmpty() {
		return nil, nil
	}
	return out, nil
}

// MergeCapabilityOverrides overlays task overrides onto global overrides.
func MergeCapabilityOverrides(base, overlay *CapabilityOverrides) *CapabilityOverrides {
	if (base == nil || base.IsEmpty()) && (overlay == nil || overlay.IsEmpty()) {
		return nil
	}
	out := &CapabilityOverrides{}
	for _, r := range capabilityKnobTable {
		var src *int
		if base != nil {
			src = *r.getOv(base)
		}
		if overlay != nil {
			if ov := *r.getOv(overlay); ov != nil {
				src = ov
			}
		}
		if src != nil {
			cp := *src
			*r.getOv(out) = &cp
		}
	}
	pickIntPtr := func(a, b *int) *int {
		src := a
		if b != nil {
			src = b
		}
		if src == nil {
			return nil
		}
		cp := *src
		return &cp
	}
	var baseConc, ovConc, baseJit, ovJit, baseBMin, ovBMin, baseBMax, ovBMax *int
	var baseRPS, ovRPS *float64
	var baseSup, ovSup *bool
	if base != nil {
		baseConc, baseRPS, baseJit, baseBMin, baseBMax, baseSup = base.StealthMaxConcurrent, base.StealthMaxRPS, base.StealthJitterPct, base.StealthBackoffMinMs, base.StealthBackoffMaxMs, base.StealthSuppressBrute
	}
	if overlay != nil {
		ovConc, ovRPS, ovJit, ovBMin, ovBMax, ovSup = overlay.StealthMaxConcurrent, overlay.StealthMaxRPS, overlay.StealthJitterPct, overlay.StealthBackoffMinMs, overlay.StealthBackoffMaxMs, overlay.StealthSuppressBrute
	}
	out.StealthMaxConcurrent = pickIntPtr(baseConc, ovConc)
	out.StealthJitterPct = pickIntPtr(baseJit, ovJit)
	out.StealthBackoffMinMs = pickIntPtr(baseBMin, ovBMin)
	out.StealthBackoffMaxMs = pickIntPtr(baseBMax, ovBMax)
	if ovRPS != nil {
		cp := *ovRPS
		out.StealthMaxRPS = &cp
	} else if baseRPS != nil {
		cp := *baseRPS
		out.StealthMaxRPS = &cp
	}
	if ovSup != nil {
		cp := *ovSup
		out.StealthSuppressBrute = &cp
	} else if baseSup != nil {
		cp := *baseSup
		out.StealthSuppressBrute = &cp
	}
	return out
}

// ParseCapabilityOverrides parses JSONB/string JSON into CapabilityOverrides, returning nil on empty/invalid.
func ParseCapabilityOverrides(raw []byte) *CapabilityOverrides {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return nil
	}
	var parsed CapabilityOverrides
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil
	}
	norm, err := NormalizeCapabilityOverrides(&parsed)
	if err != nil {
		return nil
	}
	return norm
}

func normalizeGuardMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case GuardModeOn:
		return GuardModeOn
	case GuardModeOff:
		return GuardModeOff
	default:
		return GuardModeAuto
	}
}

func clampRangeInt(v, minV, maxV, def int) int {
	if v <= 0 {
		return def
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

// DefaultProtectionGuardConfig builds the default Dual-Plane Anti-Block / Anti-Ban
// shield configuration for a given resolved capability level. In offensive-first mode
// (stealth=off), GuardModeAuto disables target ban throttling and local provider
// spacing so Tier 21/22 never run slower than Tier 20 unless explicitly enabled or stealth is active.
func DefaultProtectionGuardConfig(level int) ProtectionGuardConfig {
	_ = level
	return ProtectionGuardConfig{
		ProviderGuardMode:          GuardModeAuto,
		ProviderGuardEnabled:       false,
		ProviderMaxConcurrentCalls: 16,
		ProviderMinIntervalMs:      0,
		ProviderRateCooldownSec:    30,
		ProviderJitterPct:          0,
		ProviderSingleFlightProbe:  true,
		UnlimitedStallCutoff:       8,

		TargetBanGuardMode:        GuardModeAuto,
		TargetBanGuardEnabled:     false,
		TargetAIMDMinRPS:          0,
		TargetAdaptivePauseSec:    25,
		ProxyExhaustCooldownSec:   45,
		AuthLockoutGuard:          false,
		FrontierPatternMaxRepeats: 8,
	}
}

func resolveProtectionGuardConfig(level int, stealth string, in *ProtectionGuardConfig) ProtectionGuardConfig {
	def := DefaultProtectionGuardConfig(level)
	stealthActive := NormalizeStealthMode(stealth) != StealthOff
	if stealthActive {
		def.ProviderGuardEnabled = true
		def.ProviderMaxConcurrentCalls = 6
		def.ProviderMinIntervalMs = 150
		def.ProviderJitterPct = 30
		def.TargetBanGuardEnabled = true
		def.TargetAIMDMinRPS = 0.5
		def.AuthLockoutGuard = true
	}
	if in == nil {
		return def
	}
	out := *in
	if out.ProviderGuardMode == "" {
		if in.ProviderGuardEnabled {
			out.ProviderGuardMode = GuardModeOn
		} else {
			out.ProviderGuardMode = GuardModeAuto
		}
	} else {
		out.ProviderGuardMode = normalizeGuardMode(out.ProviderGuardMode)
	}
	if out.TargetBanGuardMode == "" {
		if in.TargetBanGuardEnabled {
			out.TargetBanGuardMode = GuardModeOn
		} else {
			out.TargetBanGuardMode = GuardModeAuto
		}
	} else {
		out.TargetBanGuardMode = normalizeGuardMode(out.TargetBanGuardMode)
	}

	out.ProviderGuardEnabled = out.ProviderGuardMode == GuardModeOn ||
		(out.ProviderGuardMode == GuardModeAuto && stealthActive)
	out.TargetBanGuardEnabled = out.TargetBanGuardMode == GuardModeOn ||
		(out.TargetBanGuardMode == GuardModeAuto && stealthActive)

	out.ProviderMaxConcurrentCalls = clampRangeInt(out.ProviderMaxConcurrentCalls, 1, 64, def.ProviderMaxConcurrentCalls)
	if out.ProviderMinIntervalMs < 0 {
		out.ProviderMinIntervalMs = 0
	} else if out.ProviderMinIntervalMs > 10000 {
		out.ProviderMinIntervalMs = 10000
	}
	out.ProviderRateCooldownSec = clampRangeInt(out.ProviderRateCooldownSec, 2, 600, def.ProviderRateCooldownSec)
	if out.ProviderJitterPct < 0 {
		out.ProviderJitterPct = 0
	} else if out.ProviderJitterPct > 100 {
		out.ProviderJitterPct = 100
	}
	if out.UnlimitedStallCutoff < 0 {
		out.UnlimitedStallCutoff = 0
	} else if out.UnlimitedStallCutoff > 1000 {
		out.UnlimitedStallCutoff = 1000
	}
	if out.TargetAIMDMinRPS < 0 || out.TargetAIMDMinRPS != out.TargetAIMDMinRPS {
		out.TargetAIMDMinRPS = 0
	} else if out.TargetAIMDMinRPS > 50.0 {
		out.TargetAIMDMinRPS = 50.0
	}
	out.TargetAdaptivePauseSec = clampRangeInt(out.TargetAdaptivePauseSec, 1, 300, def.TargetAdaptivePauseSec)
	out.ProxyExhaustCooldownSec = clampRangeInt(out.ProxyExhaustCooldownSec, 5, 600, def.ProxyExhaustCooldownSec)
	if out.FrontierPatternMaxRepeats < 0 {
		out.FrontierPatternMaxRepeats = 0
	} else if out.FrontierPatternMaxRepeats > 1000 {
		out.FrontierPatternMaxRepeats = 1000
	}
	return out
}

// NormalizeProtectionGuardConfig normalizes and validates a ProtectionGuardConfig against level.
func NormalizeProtectionGuardConfig(level int, in *ProtectionGuardConfig) ProtectionGuardConfig {
	return resolveProtectionGuardConfig(level, StealthOff, in)
}

func lerpInt(level, minLvl, maxLvl, minVal, maxVal int) int {
	if maxLvl <= minLvl || level <= minLvl {
		return minVal
	}
	if level >= maxLvl {
		return maxVal
	}
	num := (level-minLvl)*(maxVal-minVal) + (maxLvl-minLvl)/2
	return minVal + num/(maxLvl-minLvl)
}

// ResolveCapabilityProfile maps (1..22, stealth_mode) deterministically into concrete closed-loop budgets.
func ResolveCapabilityProfile(level int, stealth string) CapabilityProfile {
	return ResolveCapabilityProfileFull(level, stealth, nil, nil)
}

// ResolveCapabilityProfileFull maps (1..22, stealth_mode, optional overrides, protection)
// deterministically into a complete runtime CapabilityProfile.
func ResolveCapabilityProfileFull(level int, stealth string, overrides *CapabilityOverrides, prot *ProtectionGuardConfig) CapabilityProfile {
	lvl := NormalizeGlobalCapabilityLevel(level)
	st := NormalizeStealthMode(stealth)

	p := CapabilityProfile{
		Level:       lvl,
		StealthMode: st,
		Resolved:    true,
	}

	switch {
	case lvl <= 5:
		p.Tier = TierFast
		p.MaxBlockedAutoRecover = 2
		p.ChainBridgeAttempts = 1
		p.FuzzPlateauStages = lerpInt(lvl, 1, 5, 1, 2)
		p.ValidatorWAFWaves = 1
		p.ValidatorCSPWaves = 1
		p.ValidatorDOMCandidates = 1
		p.ValidatorRateRetries = 1
		p.ValidatorBackoffMaxMs = 5000
		p.APIFuzzMaxTotalRetries = 3
		p.APIFuzzAuthRetries = 1
		p.APIFuzzWAFRetries = 1
		p.APIFuzzRateRetries = 1
		p.APIFuzzSchemaRetries = 1
		p.FuzzParamWaves = 1
		p.FuzzParamWaveSize = 64
		p.FuzzParamRateRetries = 1
		p.IntruderMaxRequests = lerpInt(lvl, 1, 5, 50, 100)
		p.IntruderRateRetries = 1
		p.EgressRotationsBurst = lerpInt(lvl, 1, 5, 2, 3)
		p.CrawlerMaxPages = lerpInt(lvl, 1, 5, 60, 100)
		p.CrawlerMaxDepth = 3
		p.CrawlerAuthRetries = 2
		p.VariantFanoutMax = 3
		p.HarnessCompileRounds = lerpInt(lvl, 1, 5, 2, 3)
		p.RemediationRepairIters = 2
		p.BypassProbeWaves = 1
		p.PayloadCraftMaxLimit = 20
		p.PATTSearchLimit = 5
		p.PatchOuterWaves = 2
		p.PatchOracleProbes = 6
		p.CLIEvasiveRetries = 1
	case lvl <= 12:
		p.Tier = TierBalanced
		p.MaxBlockedAutoRecover = 4
		p.ChainBridgeAttempts = 3
		p.FuzzPlateauStages = lerpInt(lvl, 6, 12, 2, 3)
		p.ValidatorWAFWaves = lerpInt(lvl, 6, 12, 2, 3)
		p.ValidatorCSPWaves = 2
		p.ValidatorDOMCandidates = lerpInt(lvl, 6, 12, 2, 3)
		p.ValidatorRateRetries = 3
		p.ValidatorBackoffMaxMs = 5000
		p.APIFuzzMaxTotalRetries = 6
		p.APIFuzzAuthRetries = 2
		p.APIFuzzWAFRetries = 3
		p.APIFuzzRateRetries = 3
		p.APIFuzzSchemaRetries = 2
		p.FuzzParamWaves = 2
		p.FuzzParamWaveSize = 96
		p.FuzzParamRateRetries = 3
		p.IntruderMaxRequests = lerpInt(lvl, 6, 12, 150, 300)
		p.IntruderRateRetries = 3
		p.EgressRotationsBurst = lerpInt(lvl, 6, 12, 4, 6)
		p.CrawlerMaxPages = lerpInt(lvl, 6, 12, 180, 300)
		p.CrawlerMaxDepth = 4
		p.CrawlerAuthRetries = 3
		p.VariantFanoutMax = 5
		p.HarnessCompileRounds = 5
		p.RemediationRepairIters = 4
		p.BypassProbeWaves = 2
		p.PayloadCraftMaxLimit = 40
		p.PATTSearchLimit = 8
		p.PatchOuterWaves = 3
		p.PatchOracleProbes = 8
		p.CLIEvasiveRetries = 1
	case lvl <= 17:
		p.Tier = TierDeep
		p.MaxBlockedAutoRecover = lerpInt(lvl, 13, 17, 6, 8)
		p.ChainBridgeAttempts = lerpInt(lvl, 13, 17, 4, 5)
		p.FuzzPlateauStages = 4
		p.ValidatorWAFWaves = lerpInt(lvl, 13, 17, 4, 5)
		p.ValidatorCSPWaves = 3
		p.ValidatorDOMCandidates = 4
		p.ValidatorRateRetries = 4
		p.ValidatorBackoffMaxMs = 7500
		p.APIFuzzMaxTotalRetries = lerpInt(lvl, 13, 17, 10, 12)
		p.APIFuzzAuthRetries = 3
		p.APIFuzzWAFRetries = 4
		p.APIFuzzRateRetries = 4
		p.APIFuzzSchemaRetries = 3
		p.FuzzParamWaves = lerpInt(lvl, 13, 17, 3, 4)
		p.FuzzParamWaveSize = 192
		p.FuzzParamRateRetries = 4
		p.IntruderMaxRequests = lerpInt(lvl, 13, 17, 400, 750)
		p.IntruderRateRetries = 4
		p.EgressRotationsBurst = lerpInt(lvl, 13, 17, 8, 10)
		p.CrawlerMaxPages = lerpInt(lvl, 13, 17, 350, 480)
		p.CrawlerMaxDepth = 5
		p.CrawlerAuthRetries = 4
		p.VariantFanoutMax = 10
		p.HarnessCompileRounds = lerpInt(lvl, 13, 17, 6, 7)
		p.RemediationRepairIters = 6
		p.BypassProbeWaves = 3
		p.PayloadCraftMaxLimit = 60
		p.PATTSearchLimit = 12
		p.PatchOuterWaves = 4
		p.PatchOracleProbes = 10
		p.CLIEvasiveRetries = 2
	case lvl <= MaxSliderCapabilityLevel:
		p.Tier = TierMaxCRS
		p.MaxBlockedAutoRecover = lerpInt(lvl, 18, 20, 10, 16)
		p.ChainBridgeAttempts = lerpInt(lvl, 18, 20, 6, 10)
		p.FuzzPlateauStages = lerpInt(lvl, 18, 20, 5, 6)
		p.ValidatorWAFWaves = lerpInt(lvl, 18, 20, 6, 8)
		p.ValidatorCSPWaves = lerpInt(lvl, 18, 20, 4, 5)
		p.ValidatorDOMCandidates = lerpInt(lvl, 18, 20, 6, 8)
		p.ValidatorRateRetries = lerpInt(lvl, 18, 20, 5, 6)
		p.ValidatorBackoffMaxMs = 10000
		p.APIFuzzMaxTotalRetries = lerpInt(lvl, 18, 20, 16, 20)
		p.APIFuzzAuthRetries = 4
		p.APIFuzzWAFRetries = 6
		p.APIFuzzRateRetries = 6
		p.APIFuzzSchemaRetries = 4
		p.FuzzParamWaves = lerpInt(lvl, 18, 20, 5, 6)
		p.FuzzParamWaveSize = 256
		p.FuzzParamRateRetries = 5
		p.IntruderMaxRequests = lerpInt(lvl, 18, 20, 1000, 2000)
		p.IntruderRateRetries = 5
		p.EgressRotationsBurst = lerpInt(lvl, 18, 20, 12, 15)
		p.CrawlerMaxPages = lerpInt(lvl, 18, 20, 500, 1000)
		p.CrawlerMaxDepth = 6
		p.CrawlerAuthRetries = 5
		p.VariantFanoutMax = 15
		p.HarnessCompileRounds = lerpInt(lvl, 18, 20, 8, 10)
		p.RemediationRepairIters = lerpInt(lvl, 18, 20, 8, 10)
		p.BypassProbeWaves = 4
		p.PayloadCraftMaxLimit = 100
		p.PATTSearchLimit = 15
		p.PatchOuterWaves = 4
		p.PatchOracleProbes = 12
		p.CLIEvasiveRetries = 3
	case lvl == CapabilityLevelFiniteMax:
		p.Tier = TierFiniteMax
		p.MaxBlockedAutoRecover = 100
		p.ChainBridgeAttempts = 50
		p.FuzzPlateauStages = 24
		p.ValidatorWAFWaves = 24
		p.ValidatorCSPWaves = 15
		p.ValidatorDOMCandidates = 50
		p.ValidatorRateRetries = 50
		p.ValidatorBackoffMaxMs = 60000
		p.APIFuzzMaxTotalRetries = 100
		p.APIFuzzAuthRetries = 15
		p.APIFuzzWAFRetries = 30
		p.APIFuzzRateRetries = 25
		p.APIFuzzSchemaRetries = 15
		p.FuzzParamWaves = 20
		p.FuzzParamWaveSize = 2048
		p.FuzzParamRateRetries = 25
		p.IntruderMaxRequests = 100000
		p.IntruderRateRetries = 30
		p.EgressRotationsBurst = 50
		p.CrawlerMaxPages = 25000
		p.CrawlerMaxDepth = 15
		p.CrawlerAuthRetries = 15
		p.VariantFanoutMax = 100
		p.HarnessCompileRounds = 30
		p.RemediationRepairIters = 30
		p.BypassProbeWaves = 8
		p.PayloadCraftMaxLimit = 250
		p.PATTSearchLimit = 40
		p.PatchOuterWaves = 12
		p.PatchOracleProbes = 20
		p.CLIEvasiveRetries = 6
	default: // CapabilityLevelUnlimited (22)
		p.Tier = TierUnlimited
		p.IsUnlimited = true
		p.MaxBlockedAutoRecover = 0
		p.ChainBridgeAttempts = 0
		p.FuzzPlateauStages = 0
		p.ValidatorWAFWaves = 0
		p.ValidatorCSPWaves = 0
		p.ValidatorDOMCandidates = 0
		p.ValidatorRateRetries = 0
		p.ValidatorBackoffMaxMs = 0
		p.APIFuzzMaxTotalRetries = 0
		p.APIFuzzAuthRetries = 0
		p.APIFuzzWAFRetries = 0
		p.APIFuzzRateRetries = 0
		p.APIFuzzSchemaRetries = 0
		p.FuzzParamWaves = 0
		p.FuzzParamWaveSize = 0
		p.FuzzParamRateRetries = 0
		p.IntruderMaxRequests = 0
		p.IntruderRateRetries = 0
		p.EgressRotationsBurst = 0
		p.CrawlerMaxPages = 0
		p.CrawlerMaxDepth = 0
		p.CrawlerAuthRetries = 0
		p.VariantFanoutMax = 0
		p.HarnessCompileRounds = 0
		p.RemediationRepairIters = 0
		p.BypassProbeWaves = 0
		p.PayloadCraftMaxLimit = 0
		p.PATTSearchLimit = 0
		p.PatchOuterWaves = 0
		p.PatchOracleProbes = 0
		p.CLIEvasiveRetries = 0
	}

	var normOv *CapabilityOverrides
	if overrides != nil {
		if parsed, err := NormalizeCapabilityOverrides(overrides); err == nil && parsed != nil {
			normOv = parsed
			for _, r := range capabilityKnobTable {
				if ptr := *r.getOv(normOv); ptr != nil {
					r.setProf(&p, *ptr)
				}
			}
		}
	}

	switch st {
	case StealthBalanced:
		p.StealthMaxConcurrent = 3
		p.StealthMaxRPS = 2.0
		p.StealthJitterPct = 35
		p.StealthBackoffMinMs = 2000
		p.StealthBackoffMaxMs = 8000
		p.StealthSuppressBrute = true
	case StealthStrict:
		p.StealthMaxConcurrent = 1
		p.StealthMaxRPS = 0.5
		p.StealthJitterPct = 50
		p.StealthBackoffMinMs = 4000
		p.StealthBackoffMaxMs = 15000
		p.StealthSuppressBrute = true
	}

	if normOv != nil {
		if normOv.StealthMaxConcurrent != nil {
			p.StealthMaxConcurrent = *normOv.StealthMaxConcurrent
		}
		if normOv.StealthMaxRPS != nil {
			p.StealthMaxRPS = *normOv.StealthMaxRPS
		}
		if normOv.StealthJitterPct != nil {
			p.StealthJitterPct = *normOv.StealthJitterPct
		}
		if normOv.StealthBackoffMinMs != nil {
			p.StealthBackoffMinMs = *normOv.StealthBackoffMinMs
		}
		if normOv.StealthBackoffMaxMs != nil {
			p.StealthBackoffMaxMs = *normOv.StealthBackoffMaxMs
		}
		if normOv.StealthSuppressBrute != nil {
			p.StealthSuppressBrute = *normOv.StealthSuppressBrute
		}
	}

	if p.StealthBackoffMaxMs > 0 && p.ValidatorBackoffMaxMs > 0 && p.ValidatorBackoffMaxMs < p.StealthBackoffMaxMs {
		p.ValidatorBackoffMaxMs = p.StealthBackoffMaxMs
	}

	p.Protection = resolveProtectionGuardConfig(lvl, st, prot)
	return p
}

// GlobalCapabilityLevel reads the persisted global capability_level setting (default 20).
func (d *DB) GlobalCapabilityLevel() int {
	if d == nil {
		return DefaultCapabilityLevel
	}
	raw, ok, err := d.GetSetting(SettingCapabilityLevel)
	if err != nil || !ok {
		return DefaultCapabilityLevel
	}
	n, perr := strconv.Atoi(strings.TrimSpace(raw))
	if perr != nil || n <= 0 {
		return DefaultCapabilityLevel
	}
	return NormalizeGlobalCapabilityLevel(n)
}

// SetGlobalCapabilityLevel persists the global capability_level setting (1..22).
func (d *DB) SetGlobalCapabilityLevel(level int) error {
	if d == nil {
		return fmt.Errorf("db not initialized")
	}
	return d.SetSetting(SettingCapabilityLevel, strconv.Itoa(NormalizeGlobalCapabilityLevel(level)))
}

// GlobalStealthMode reads the persisted global stealth_mode setting (default off).
func (d *DB) GlobalStealthMode() string {
	if d == nil {
		return StealthOff
	}
	raw, ok, err := d.GetSetting(SettingStealthMode)
	if err != nil || !ok {
		return StealthOff
	}
	return NormalizeStealthMode(raw)
}

// SetGlobalStealthMode persists the global stealth_mode setting (off | balanced | strict).
func (d *DB) SetGlobalStealthMode(mode string) error {
	if d == nil {
		return fmt.Errorf("db not initialized")
	}
	norm, err := ValidateStealthModeInput(mode, false)
	if err != nil {
		return err
	}
	return d.SetSetting(SettingStealthMode, norm)
}

// GlobalCapabilityOverrides reads persisted global per-knob overrides (nil when unset).
func (d *DB) GlobalCapabilityOverrides() *CapabilityOverrides {
	if d == nil {
		return nil
	}
	raw, ok, err := d.GetSetting(SettingCapabilityOverrides)
	if err != nil || !ok {
		return nil
	}
	return ParseCapabilityOverrides([]byte(raw))
}

// SetGlobalCapabilityOverrides validates and persists global per-knob overrides (nil clears them).
func (d *DB) SetGlobalCapabilityOverrides(ov *CapabilityOverrides) error {
	if d == nil {
		return fmt.Errorf("db not initialized")
	}
	norm, err := NormalizeCapabilityOverrides(ov)
	if err != nil {
		return err
	}
	if norm == nil || norm.IsEmpty() {
		return d.SetSetting(SettingCapabilityOverrides, "{}")
	}
	b, merr := json.Marshal(norm)
	if merr != nil {
		return merr
	}
	return d.SetSetting(SettingCapabilityOverrides, string(b))
}

// GlobalProtectionConfig reads persisted global ProtectionGuardConfig merged with active level defaults.
func (d *DB) GlobalProtectionConfig() ProtectionGuardConfig {
	lvl := d.GlobalCapabilityLevel()
	if d == nil {
		return DefaultProtectionGuardConfig(lvl)
	}
	raw, ok, err := d.GetSetting(SettingCapabilityProtection)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return DefaultProtectionGuardConfig(lvl)
	}
	var parsed ProtectionGuardConfig
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return DefaultProtectionGuardConfig(lvl)
	}
	return NormalizeProtectionGuardConfig(lvl, &parsed)
}

// SetGlobalProtectionConfig validates and persists global anti-block/anti-ban protection config.
func (d *DB) SetGlobalProtectionConfig(cfg *ProtectionGuardConfig) error {
	if d == nil {
		return fmt.Errorf("db not initialized")
	}
	norm := NormalizeProtectionGuardConfig(d.GlobalCapabilityLevel(), cfg)
	b, err := json.Marshal(norm)
	if err != nil {
		return err
	}
	return d.SetSetting(SettingCapabilityProtection, string(b))
}

// SetTaskCapabilityConfig updates a task's capability_level (0=inherit, 1..22) and stealth_mode (""=inherit, off, balanced, strict).
func (d *DB) SetTaskCapabilityConfig(taskID int64, level int, stealth string) error {
	return d.SetTaskCapabilityConfigWithOverrides(taskID, level, stealth, nil, false)
}

// SetTaskCapabilityConfigWithOverrides updates capability_level, stealth_mode, and optionally capability_overrides.
func (d *DB) SetTaskCapabilityConfigWithOverrides(taskID int64, level int, stealth string, overrides *CapabilityOverrides, updateOverrides bool) error {
	if d == nil || taskID <= 0 {
		return fmt.Errorf("invalid task id")
	}
	normLvl := NormalizeTaskCapabilityLevel(level)
	normStealth, err := ValidateStealthModeInput(stealth, true)
	if err != nil {
		return err
	}
	if !updateOverrides {
		_, err = d.Exec(`UPDATE tasks SET capability_level=$2, stealth_mode=$3 WHERE id=$1 AND deleted_at IS NULL`,
			taskID, normLvl, normStealth)
		return err
	}
	normOv, oerr := NormalizeCapabilityOverrides(overrides)
	if oerr != nil {
		return oerr
	}
	ovJSON := "{}"
	if normOv != nil && !normOv.IsEmpty() {
		if b, merr := json.Marshal(normOv); merr == nil {
			ovJSON = string(b)
		}
	}
	_, err = d.Exec(`UPDATE tasks SET capability_level=$2, stealth_mode=$3, capability_overrides=$4::jsonb WHERE id=$1 AND deleted_at IS NULL`,
		taskID, normLvl, normStealth, ovJSON)
	return err
}
