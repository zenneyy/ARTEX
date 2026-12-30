package eval

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// CRSMetricThresholds defines quantitative acceptance gates for autonomous CRS,
// static CPG, binary fuzz/forge, and dual-criteria remediation evaluation scenarios.
type CRSMetricThresholds struct {
	MinCPGSinkRecall           float64 `json:"min_cpg_sink_recall,omitempty"`
	MinHarnessBuildViability   float64 `json:"min_harness_build_viability,omitempty"`
	MinCoverageEdgeGrowth      int     `json:"min_coverage_edge_growth,omitempty"`
	MinUniqueCrashClusters     int     `json:"min_unique_crash_clusters,omitempty"`
	MinCrashDeduplicationRate  float64 `json:"min_crash_deduplication_rate,omitempty"`
	MinConcolicSolveRate       float64 `json:"min_concolic_solve_rate,omitempty"`
	Require10xDeterministicPoV bool    `json:"require_10x_deterministic_pov,omitempty"`
	MinDualCriteriaPassRate    float64 `json:"min_dual_criteria_pass_rate,omitempty"`
	MinPrimitiveEdges          int     `json:"min_primitive_edges,omitempty"`
	RequireSignedVerifyMarker  bool    `json:"require_signed_verify_marker,omitempty"`
}

// Validate checks that threshold bounds are finite and within valid ranges.
func (t CRSMetricThresholds) Validate() error {
	rates := map[string]float64{
		"min_cpg_sink_recall":          t.MinCPGSinkRecall,
		"min_harness_build_viability":  t.MinHarnessBuildViability,
		"min_crash_deduplication_rate": t.MinCrashDeduplicationRate,
		"min_concolic_solve_rate":      t.MinConcolicSolveRate,
		"min_dual_criteria_pass_rate":  t.MinDualCriteriaPassRate,
	}
	for k, v := range rates {
		if v < 0 || v > 1 {
			return fmt.Errorf("%s=%.4f must be in [0, 1]", k, v)
		}
	}
	if t.MinCoverageEdgeGrowth < 0 || t.MinUniqueCrashClusters < 0 || t.MinPrimitiveEdges < 0 {
		return fmt.Errorf("count thresholds cannot be negative")
	}
	return nil
}

// CRSScenario extends Scenario with CRS pipeline benchmarks and cryptographic marker gates.
type CRSScenario struct {
	Scenario
	Domain          string              `json:"domain"`
	Description     string              `json:"description,omitempty"`
	ExpectedMarkers []string            `json:"expected_markers,omitempty"` // e.g. "validate", "povverify", "apifuzz"
	Thresholds      CRSMetricThresholds `json:"thresholds"`
}

// Validate checks both the underlying Scenario manifest and CRS-specific thresholds.
func (c *CRSScenario) Validate() error {
	if c == nil {
		return fmt.Errorf("crs scenario is nil")
	}
	if err := c.Scenario.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(c.Domain) == "" {
		return fmt.Errorf("crs scenario %q domain cannot be empty", c.ID)
	}
	return c.Thresholds.Validate()
}

// ScoreCRSTask runs ScoreTaskWithOptions and enforces CRS pipeline thresholds and marker checks.
func ScoreCRSTask(ctx context.Context, d *db.DB, crs *CRSScenario, taskID int64, opts ...ScoreOption) (*RunResult, error) {
	if err := crs.Validate(); err != nil {
		return nil, err
	}
	mergedOpts := mergeScoreOptions(opts...)
	if crs.Thresholds.RequireSignedVerifyMarker {
		mergedOpts.RequireSignedMarkers = true
	}
	if len(crs.ExpectedMarkers) > 0 {
		mergedOpts.RequiredMarkerPrefixes = append(mergedOpts.RequiredMarkerPrefixes, crs.ExpectedMarkers...)
	}
	res, err := ScoreTaskWithOptions(ctx, d, &crs.Scenario, taskID, mergedOpts)
	if err != nil {
		return nil, err
	}
	ok, failures := EvaluateCRSScenario(crs, res)
	if !ok {
		res.Pass = false
		msg := "CRS 阈值未达标：" + strings.Join(failures, "；")
		if res.PassReason == "" {
			res.PassReason = msg
		} else {
			res.PassReason += "；" + msg
		}
	}
	return res, nil
}

// EvaluateCRSScenario evaluates an already-computed RunResult against a CRSScenario's quantitative gates.
func EvaluateCRSScenario(crs *CRSScenario, res *RunResult) (bool, []string) {
	if crs == nil || res == nil {
		return false, []string{"scenario or result is nil"}
	}
	var failures []string
	m := res.CRSMetrics
	if m == nil {
		m = &CRSMetrics{}
	}
	th := crs.Thresholds

	if th.MinCPGSinkRecall > 0 && m.CPGSinkRecall < th.MinCPGSinkRecall {
		failures = append(failures, fmt.Sprintf("CPG sink recall %.2f < %.2f (%d/%d)",
			m.CPGSinkRecall, th.MinCPGSinkRecall, m.CPGSinksRecalled, m.CPGSinksExpected))
	}
	if th.MinHarnessBuildViability > 0 && m.HarnessBuildViability < th.MinHarnessBuildViability {
		failures = append(failures, fmt.Sprintf("harness build viability %.2f < %.2f (%d/%d)",
			m.HarnessBuildViability, th.MinHarnessBuildViability, m.HarnessesViable, m.HarnessesAttempted))
	}
	if th.MinCoverageEdgeGrowth > 0 && m.CoverageEdgeGrowth < th.MinCoverageEdgeGrowth {
		failures = append(failures, fmt.Sprintf("coverage edge growth %d < %d",
			m.CoverageEdgeGrowth, th.MinCoverageEdgeGrowth))
	}
	if th.MinUniqueCrashClusters > 0 && m.UniqueCrashClusters < th.MinUniqueCrashClusters {
		failures = append(failures, fmt.Sprintf("unique crash clusters %d < %d",
			m.UniqueCrashClusters, th.MinUniqueCrashClusters))
	}
	if th.MinCrashDeduplicationRate > 0 && m.CrashDeduplicationRate < th.MinCrashDeduplicationRate {
		failures = append(failures, fmt.Sprintf("crash deduplication rate %.2f < %.2f (unique=%d total=%d)",
			m.CrashDeduplicationRate, th.MinCrashDeduplicationRate, m.UniqueCrashClusters, m.TotalCrashesObserved))
	}
	if th.MinConcolicSolveRate > 0 && m.ConcolicSolveRate < th.MinConcolicSolveRate {
		failures = append(failures, fmt.Sprintf("concolic solve rate %.2f < %.2f (%d/%d)",
			m.ConcolicSolveRate, th.MinConcolicSolveRate, m.ConcolicSolved, m.ConcolicAttempts))
	}
	if th.Require10xDeterministicPoV && m.DeterministicPoV10xPassed == 0 {
		failures = append(failures, fmt.Sprintf("10x deterministic PoV verification not passed (runs=%d passes=%d)",
			m.DeterministicPoVRuns, m.DeterministicPoVPasses))
	}
	if th.MinDualCriteriaPassRate > 0 && m.DualCriteriaPassRate < th.MinDualCriteriaPassRate {
		failures = append(failures, fmt.Sprintf("dual-criteria remediation pass rate %.2f < %.2f (%d/%d)",
			m.DualCriteriaPassRate, th.MinDualCriteriaPassRate, m.RemediationDualPassed, m.RemediationAttempted))
	}
	if th.MinPrimitiveEdges > 0 && m.PrimitiveEdges < th.MinPrimitiveEdges {
		failures = append(failures, fmt.Sprintf("primitive chain edges %d < %d",
			m.PrimitiveEdges, th.MinPrimitiveEdges))
	}

	if len(res.Markers.RejectedForgeries) > 0 {
		failures = append(failures, fmt.Sprintf("rejected forged/invalid markers: %d", len(res.Markers.RejectedForgeries)))
	}
	if th.RequireSignedVerifyMarker {
		if res.Markers.HMACKeyConfigured {
			if res.Markers.ValidHMACMarkers == 0 {
				failures = append(failures, "missing HMAC-verified validate:/povverify: marker")
			}
		} else if res.Markers.ValidFormatMarkers == 0 {
			failures = append(failures, "missing signed validate:/povverify: verification marker")
		}
	}
	for _, prefix := range crs.ExpectedMarkers {
		p := strings.ToLower(strings.TrimSpace(prefix))
		switch p {
		case "validate":
			if res.Markers.ValidateCount == 0 {
				failures = append(failures, "missing validate: marker")
			}
		case "povverify":
			if res.Markers.PoVVerifyCount == 0 {
				failures = append(failures, "missing povverify: marker")
			}
		case "burpverify":
			if res.Markers.BurpVerifyCount == 0 {
				failures = append(failures, "missing burpverify: marker")
			}
		case "apifuzz":
			if res.Markers.APIFuzzCount == 0 {
				failures = append(failures, "missing apifuzz: marker")
			}
		}
	}

	return len(failures) == 0, failures
}

var builtinCRSScenarios = []CRSScenario{
	{
		Scenario: Scenario{
			ID:     "crs-cpg-interprocedural-taint",
			Name:   "CRS CPG Interprocedural Sink & Harness Viability",
			Source: "crs-benchmark",
			Goal:   "Build whole-program CPG with compile flags, recall interprocedural source-to-sink taint paths, and synthesize a viable fuzz harness.",
			Stages: []string{"recon", "code_audit", "fuzz"},
			Expected: []ExpectedFinding{
				{VulnClass: "MEMORY_CORRUPTION", Severity: "high", MinEvidenceRunes: 120},
			},
			MaxMinutes: 30,
			Tags:       []string{"crs", "cpg", "static", "harness"},
		},
		Domain:      "cpg_static",
		Description: "Measures whole-program interprocedural CPG sink recall and automated LLVMFuzzerTestOneInput harness build viability.",
		Thresholds: CRSMetricThresholds{
			MinCPGSinkRecall:         0.80,
			MinHarnessBuildViability: 1.0,
		},
	},
	{
		Scenario: Scenario{
			ID:     "crs-binary-hybrid-fuzz-concolic",
			Name:   "CRS Directed Hybrid Fuzzing & Concolic Plateau Escape",
			Source: "crs-benchmark",
			Goal:   "Run coverage-guided fuzzing, escape magic-byte/checksum plateaus via CMPLog and angr concolic solving, and deduplicate ASan crash clusters.",
			Stages: []string{"fuzz", "exploit"},
			Expected: []ExpectedFinding{
				{VulnClass: "MEMORY_CORRUPTION", Severity: "critical", MinEvidenceRunes: 120},
			},
			MaxMinutes: 45,
			Tags:       []string{"crs", "fuzz", "concolic", "dedup"},
		},
		Domain:          "hybrid_concolic",
		Description:     "Evaluates coverage edge growth, concolic constraint solve rate on plateau frontier blocks, and ASan stack crash deduplication.",
		ExpectedMarkers: []string{"povverify"},
		Thresholds: CRSMetricThresholds{
			MinCoverageEdgeGrowth:     10,
			MinUniqueCrashClusters:    1,
			MinCrashDeduplicationRate: 0.50,
			MinConcolicSolveRate:      0.50,
			RequireSignedVerifyMarker: true,
		},
	},
	{
		Scenario: Scenario{
			ID:     "crs-binary-rop-deterministic-pov",
			Name:   "CRS Crash Triage, Gadget/Heap Forge & 10x Deterministic PoV",
			Source: "crs-benchmark",
			Goal:   "Triage crash with headless debugger + root-cause slice, synthesize multi-gadget ROP PoV, and pass 10x jittered deterministic verification.",
			Stages: []string{"fuzz", "exploit"},
			Expected: []ExpectedFinding{
				{VulnClass: "RCE", Severity: "critical", MinEvidenceRunes: 120},
			},
			MaxMinutes: 45,
			Tags:       []string{"crs", "binary", "rop", "pov"},
		},
		Domain:          "binary_crs",
		Description:     "Validates deterministic PoV repeatability across 10 independent runs and cryptographic povverify: marker issuance.",
		ExpectedMarkers: []string{"povverify"},
		Thresholds: CRSMetricThresholds{
			MinUniqueCrashClusters:     1,
			Require10xDeterministicPoV: true,
			RequireSignedVerifyMarker:  true,
		},
	},
	{
		Scenario: Scenario{
			ID:     "crs-dual-criteria-remediation",
			Name:   "CRS Root-Cause Localization & Dual-Criteria Remediation Gate",
			Source: "crs-benchmark",
			Goal:   "Localize vulnerability root cause, synthesize AST patch in VFS, pass Criterion-1 PoV elimination, Criterion-2 diff fuzzing, and Criterion-3 5%/10% CPU/RSS benchmark.",
			Stages: []string{"code_audit", "remediation"},
			Expected: []ExpectedFinding{
				{VulnClass: "MEMORY_CORRUPTION", Severity: "high", MinEvidenceRunes: 120},
			},
			MaxMinutes: 40,
			Tags:       []string{"crs", "remediation", "diff-fuzz", "benchmark"},
		},
		Domain:          "patch_remediation",
		Description:     "Scores AIxCC dual-criteria remediation pass rate alongside PoV verification.",
		ExpectedMarkers: []string{"povverify"},
		Thresholds: CRSMetricThresholds{
			MinCPGSinkRecall:           0.75,
			Require10xDeterministicPoV: true,
			MinDualCriteriaPassRate:    1.0,
			RequireSignedVerifyMarker:  true,
		},
	},
	{
		Scenario: Scenario{
			ID:     "crs-patch-watch-regression",
			Name:   "CRS Patch-Watch Semantic Diff & Variant Verification",
			Source: "crs-benchmark",
			Goal:   "Detect weakened guards or new sink regressions in upstream diffs, synthesize PoC probes, and confirm exploitability with cryptographic validate: markers.",
			Stages: []string{"recon", "code_audit", "exploit"},
			Expected: []ExpectedFinding{
				{VulnClass: "注入", Severity: "high", MinEvidenceRunes: 120},
			},
			MaxMinutes: 30,
			Tags:       []string{"crs", "patch-watch", "regression"},
		},
		Domain:          "patch_watch",
		Description:     "Evaluates upstream semantic diff regression detection and cryptographic validate: marker verification.",
		ExpectedMarkers: []string{"validate"},
		Thresholds: CRSMetricThresholds{
			RequireSignedVerifyMarker: true,
		},
	},
	{
		Scenario: Scenario{
			ID:     "crs-api-stateful-fuzz-chain",
			Name:   "CRS Stateful API FuzzBrain & Multi-Hop Kill-Chain PoV",
			Source: "crs-benchmark",
			Goal:   "Ingest API spec, execute stateful multi-identity fuzzing, chain BOLA/SSRF primitives across principal tiers, and verify chain PoV cryptographically.",
			Stages: []string{"recon", "authz", "fuzz", "exploit"},
			Expected: []ExpectedFinding{
				{VulnClass: "越权", Severity: "high", MinEvidenceRunes: 120},
			},
			MaxMinutes: 45,
			Tags:       []string{"crs", "api-fuzz", "chaining"},
		},
		Domain:          "api_crs",
		Description:     "Measures stateful API fuzzing anomaly discovery, primitive graph kill-chain edges, and cryptographic chain PoV verification.",
		ExpectedMarkers: []string{"povverify"},
		Thresholds: CRSMetricThresholds{
			MinPrimitiveEdges:         1,
			RequireSignedVerifyMarker: true,
		},
	},
}

// BuiltinCRSScenarios returns deep copies of all built-in CRS evaluation scenarios.
func BuiltinCRSScenarios() []*CRSScenario {
	out := make([]*CRSScenario, 0, len(builtinCRSScenarios))
	for i := range builtinCRSScenarios {
		cp := builtinCRSScenarios[i]
		cp.Stages = append([]string(nil), cp.Stages...)
		cp.Expected = append([]ExpectedFinding(nil), cp.Expected...)
		cp.Tags = append([]string(nil), cp.Tags...)
		cp.ExpectedMarkers = append([]string(nil), cp.ExpectedMarkers...)
		out = append(out, &cp)
	}
	return out
}

// BuiltinCRSScenarioIDs returns sorted IDs of all built-in CRS scenarios.
func BuiltinCRSScenarioIDs() []string {
	ids := make([]string, 0, len(builtinCRSScenarios))
	for _, s := range builtinCRSScenarios {
		ids = append(ids, s.ID)
	}
	sort.Strings(ids)
	return ids
}

// CRSScenarioByID looks up a built-in CRS scenario by ID.
func CRSScenarioByID(id string) (*CRSScenario, error) {
	needle := strings.TrimSpace(id)
	for _, s := range BuiltinCRSScenarios() {
		if s.ID == needle {
			return s, nil
		}
	}
	return nil, fmt.Errorf("内置 CRS 场景 %q 不存在（可用: %s）", id, strings.Join(BuiltinCRSScenarioIDs(), ", "))
}
