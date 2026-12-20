package db

import (
	"fmt"
	"strconv"
	"strings"
)

// DefaultCapabilityLevel defaults to 20 (Max CRS / strategy exhaustion, bounded only
// by genuine hard scope blocks, ProgramProfile limits, and repeat-guard checks).
const (
	DefaultCapabilityLevel = 20
	MinCapabilityLevel     = 1
	MaxCapabilityLevel     = 20

	SettingCapabilityLevel = "capability_level"
	SettingStealthMode     = "stealth_mode"

	StealthOff      = "off"
	StealthBalanced = "balanced"
	StealthStrict   = "strict"
)

// CapabilityProfile resolves every closed-loop retry, adaptive wave, fuzz budget,
// and orthogonal stealth pacing knob deterministically from a 1..20 CapabilityLevel
// and a StealthMode ("off" | "balanced" | "strict").
type CapabilityProfile struct {
	Level       int    `json:"level"`
	Tier        string `json:"tier"` // fast | balanced | deep | max_crs
	StealthMode string `json:"stealth_mode"`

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

	// Orthogonal stealth pacing (never weakens discovery, chain, or validation depth).
	StealthMaxConcurrent int     `json:"stealth_max_concurrent"`
	StealthMaxRPS        float64 `json:"stealth_max_rps"`
	StealthJitterPct     int     `json:"stealth_jitter_pct"`
	StealthBackoffMinMs  int     `json:"stealth_backoff_min_ms"`
	StealthBackoffMaxMs  int     `json:"stealth_backoff_max_ms"`
	StealthSuppressBrute bool    `json:"stealth_suppress_brute"`
}

// NormalizeGlobalCapabilityLevel clamps a global setting to 1..20 (<=0 defaults to 20).
func NormalizeGlobalCapabilityLevel(level int) int {
	if level <= 0 {
		return DefaultCapabilityLevel
	}
	if level > MaxCapabilityLevel {
		return MaxCapabilityLevel
	}
	return level
}

// NormalizeTaskCapabilityLevel clamps a task override to 0..20 (0 = inherit global setting).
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

// ResolveCapabilityProfile maps (1..20, stealth_mode) deterministically into concrete closed-loop budgets.
func ResolveCapabilityProfile(level int, stealth string) CapabilityProfile {
	lvl := NormalizeGlobalCapabilityLevel(level)
	st := NormalizeStealthMode(stealth)

	p := CapabilityProfile{
		Level:       lvl,
		StealthMode: st,
	}

	switch {
	case lvl <= 5:
		p.Tier = "fast"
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
	case lvl <= 12:
		p.Tier = "balanced"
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
	case lvl <= 17:
		p.Tier = "deep"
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
	default: // 18..20 (20 = default Max CRS)
		p.Tier = "max_crs"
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
	}

	switch st {
	case StealthBalanced:
		p.StealthMaxConcurrent = 3
		p.StealthMaxRPS = 2.0
		p.StealthJitterPct = 35
		p.StealthBackoffMinMs = 2000
		p.StealthBackoffMaxMs = 8000
		p.StealthSuppressBrute = true
		if p.ValidatorBackoffMaxMs < p.StealthBackoffMaxMs {
			p.ValidatorBackoffMaxMs = p.StealthBackoffMaxMs
		}
	case StealthStrict:
		p.StealthMaxConcurrent = 1
		p.StealthMaxRPS = 0.5
		p.StealthJitterPct = 50
		p.StealthBackoffMinMs = 4000
		p.StealthBackoffMaxMs = 15000
		p.StealthSuppressBrute = true
		if p.ValidatorBackoffMaxMs < p.StealthBackoffMaxMs {
			p.ValidatorBackoffMaxMs = p.StealthBackoffMaxMs
		}
	}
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

// SetGlobalCapabilityLevel persists the global capability_level setting (1..20).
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

// SetTaskCapabilityConfig updates a task's capability_level (0=inherit, 1..20) and stealth_mode (""=inherit, off, balanced, strict).
func (d *DB) SetTaskCapabilityConfig(taskID int64, level int, stealth string) error {
	if d == nil || taskID <= 0 {
		return fmt.Errorf("invalid task id")
	}
	normLvl := NormalizeTaskCapabilityLevel(level)
	normStealth, err := ValidateStealthModeInput(stealth, true)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE tasks SET capability_level=$2, stealth_mode=$3 WHERE id=$1 AND deleted_at IS NULL`,
		taskID, normLvl, normStealth)
	return err
}
