package eval

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/pricing"
)

// RunResult 是一次任务运行的可比较快照（JSON 落盘后可用于 A/B diff）。
type RunResult struct {
	ScenarioID   string    `json:"scenario_id"`
	ScenarioName string    `json:"scenario_name"`
	TaskID       int64     `json:"task_id"`
	GeneratedAt  time.Time `json:"generated_at"`
	Status       string    `json:"status"`

	Pass       bool     `json:"pass"`
	PassReason string   `json:"pass_reason"`
	BudgetNote []string `json:"budget_notes,omitempty"`

	GoalsTotal  int  `json:"goals_total"`
	GoalsMet    int  `json:"goals_met"`
	RequireGoal bool `json:"require_goal"`

	FindingsTotal int              `json:"findings_total"`
	Expected      []ExpectedResult `json:"expected"`
	ExpectedFound int              `json:"expected_found"` // 含 optional
	RequiredTotal int              `json:"required_total"`
	RequiredFound int              `json:"required_found"`
	Unexpected    []FindingBrief   `json:"unexpected,omitempty"`
	UnexpectedN   int              `json:"unexpected_count"`
	ExtraRate     float64          `json:"extra_rate"` // unexpected / findings_total，没有人工复核，只是 proxy

	EvidenceCompleteness float64 `json:"evidence_completeness"` // 命中项中证据达标的占比

	Stages     map[string]bool `json:"stages,omitempty"`
	StagesSeen int             `json:"stages_seen"`
	StageTotal int             `json:"stage_total"`

	TokensInput  int64        `json:"tokens_input"`
	TokensOutput int64        `json:"tokens_output"`
	CostUSD      float64      `json:"cost_usd"`
	CostKnown    bool         `json:"cost_known"`
	UsageModels  []ModelUsage `json:"usage_models,omitempty"`

	DurationMinutes    float64 `json:"duration_minutes"`
	DurationComparable bool    `json:"duration_comparable"` // 只有终态任务的耗时可与场景上限比较
	Artifacts          int     `json:"artifacts"`

	Markers    MarkerVerificationSummary `json:"markers,omitempty"`
	CRSMetrics *CRSMetrics               `json:"crs_metrics,omitempty"`
}

// MarkerVerificationSummary records cryptographic validate:/povverify:/burpverify:/apifuzz:
// token checks across a task's persisted findings, primitives, and patch verification rows.
type MarkerVerificationSummary struct {
	TotalTokensSeen    int      `json:"total_tokens_seen"`
	ValidFormatMarkers int      `json:"valid_format_markers"`
	ValidHMACMarkers   int      `json:"valid_hmac_markers"`
	ValidateCount      int      `json:"validate_count"`
	PoVVerifyCount     int      `json:"povverify_count"`
	BurpVerifyCount    int      `json:"burpverify_count"`
	APIFuzzCount       int      `json:"apifuzz_count"`
	VerifiedFindings   int      `json:"verified_findings"`
	HMACKeyConfigured  bool     `json:"hmac_key_configured"`
	HMACKeySource      string   `json:"hmac_key_source,omitempty"`
	RejectedForgeries  []string `json:"rejected_forgeries,omitempty"`
}

// CRSMetrics captures quantitative cyber-reasoning, static analysis, fuzzing,
// concolic, PoV verification, and remediation benchmarks for a task.
type CRSMetrics struct {
	CPGSinksExpected          int     `json:"cpg_sinks_expected,omitempty"`
	CPGSinksRecalled          int     `json:"cpg_sinks_recalled,omitempty"`
	CPGSinkRecall             float64 `json:"cpg_sink_recall,omitempty"`
	HarnessesAttempted        int     `json:"harnesses_attempted,omitempty"`
	HarnessesViable           int     `json:"harnesses_viable,omitempty"`
	HarnessBuildViability     float64 `json:"harness_build_viability,omitempty"`
	InitialCoverageEdges      int     `json:"initial_coverage_edges,omitempty"`
	PeakCoverageEdges         int     `json:"peak_coverage_edges,omitempty"`
	CoverageEdgeGrowth        int     `json:"coverage_edge_growth,omitempty"`
	CoverageEdgeGrowthPct     float64 `json:"coverage_edge_growth_pct,omitempty"`
	TotalCrashesObserved      int     `json:"total_crashes_observed,omitempty"`
	UniqueCrashClusters       int     `json:"unique_crash_clusters,omitempty"`
	CrashDeduplicationRate    float64 `json:"crash_deduplication_rate,omitempty"`
	ConcolicAttempts          int     `json:"concolic_attempts,omitempty"`
	ConcolicSolved            int     `json:"concolic_solved,omitempty"`
	ConcolicSolveRate         float64 `json:"concolic_solve_rate,omitempty"`
	DeterministicPoVRuns      int     `json:"deterministic_pov_runs,omitempty"`
	DeterministicPoVPasses    int     `json:"deterministic_pov_passes,omitempty"`
	DeterministicPoV10xPassed int     `json:"deterministic_pov_10x_passed,omitempty"`
	DeterministicPoV10xRate   float64 `json:"deterministic_pov_10x_rate,omitempty"`
	RemediationAttempted      int     `json:"remediation_attempted,omitempty"`
	RemediationDualPassed     int     `json:"remediation_dual_passed,omitempty"`
	DualCriteriaPassRate      float64 `json:"dual_criteria_pass_rate,omitempty"`
	PrimitivesTotal           int     `json:"primitives_total,omitempty"`
	VerifiedPrimitives        int     `json:"verified_primitives,omitempty"`
	PrimitiveEdges            int     `json:"primitive_edges,omitempty"`
	PatchSemanticFindings     int     `json:"patch_semantic_findings,omitempty"`
}

// CRSTelemetryInput supplies optional out-of-band CRS run telemetry (e.g. from CI harnesses
// or offline benchmark collectors) to merge with persisted DB and checkpoint signals.
type CRSTelemetryInput struct {
	CPGSinksExpected       int `json:"cpg_sinks_expected,omitempty"`
	CPGSinksRecalled       int `json:"cpg_sinks_recalled,omitempty"`
	HarnessesAttempted     int `json:"harnesses_attempted,omitempty"`
	HarnessesViable        int `json:"harnesses_viable,omitempty"`
	InitialCoverageEdges   int `json:"initial_coverage_edges,omitempty"`
	PeakCoverageEdges      int `json:"peak_coverage_edges,omitempty"`
	TotalCrashesObserved   int `json:"total_crashes_observed,omitempty"`
	UniqueCrashClusters    int `json:"unique_crash_clusters,omitempty"`
	ConcolicAttempts       int `json:"concolic_attempts,omitempty"`
	ConcolicSolved         int `json:"concolic_solved,omitempty"`
	DeterministicPoVRuns   int `json:"deterministic_pov_runs,omitempty"`
	DeterministicPoVPasses int `json:"deterministic_pov_passes,omitempty"`
	DeterministicPoV10x    int `json:"deterministic_pov_10x,omitempty"`
	RemediationAttempted   int `json:"remediation_attempted,omitempty"`
	RemediationDualPassed  int `json:"remediation_dual_passed,omitempty"`
}

// ScoreOptions configures optional cryptographic marker keys, read-only checkpoint paths,
// and CRS telemetry overrides for ScoreTaskWithOptions.
type ScoreOptions struct {
	MarkerHMACKeyHex       string
	MarkerHMACKeys         map[int64][]byte
	MarkerVerifier         func(taskID int64, marker string) bool
	RequireSignedMarkers   bool
	RequiredMarkerPrefixes []string
	CheckpointPath         string
	Telemetry              *CRSTelemetryInput
}

type ExpectedResult struct {
	VulnClass        string `json:"vulnclass"`
	Asset            string `json:"asset,omitempty"`
	Severity         string `json:"severity,omitempty"`
	Optional         bool   `json:"optional"`
	Matched          bool   `json:"matched"`
	FindingID        int64  `json:"finding_id,omitempty"`
	EvidenceRunes    int    `json:"evidence_runes,omitempty"`
	EvidenceOK       bool   `json:"evidence_ok"`
	MinEvidenceRunes int    `json:"min_evidence_runes"`
}

type FindingBrief struct {
	ID            int64  `json:"id"`
	VulnClass     string `json:"vulnclass"`
	Name          string `json:"name"`
	Severity      string `json:"severity"`
	EvidenceRunes int    `json:"evidence_runes"`
	AssetText     string `json:"asset_text,omitempty"`
}

type ModelUsage struct {
	Model        string  `json:"model"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	Priced       bool    `json:"priced"`
}

type findingRow struct {
	id        int64
	vulnClass string
	name      string
	severity  string
	evidence  string
	report    string
	status    string
	assetText string
}

var (
	evalSignedMarkerRE = regexp.MustCompile(`(?:validate|povverify|burpverify|apifuzz):[0-9a-fA-F]{8,16}:[0-9a-fA-F]{12}:pass`)
	evalBareMarkerRE   = regexp.MustCompile(`(?:validate|povverify|burpverify|apifuzz):[0-9a-fA-F]{8,16}:pass`)
)

// ComputeTaskMarkerHMAC computes the 12-hex HMAC tag matching agent.MintValidationMarkerWithNonce.
func ComputeTaskMarkerHMAC(taskID int64, prefix, nonce string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "%d|%s|%s", taskID, strings.ToLower(strings.TrimSpace(prefix)), strings.ToLower(strings.TrimSpace(nonce)))
	return hex.EncodeToString(mac.Sum(nil))[:12]
}

// VerifyTaskMarkerHMAC validates <prefix>:<8-16hex>:<12hex>:pass against taskID and key.
func VerifyTaskMarkerHMAC(taskID int64, marker string, key []byte) bool {
	if len(key) == 0 {
		return false
	}
	parts := strings.Split(strings.TrimSpace(marker), ":")
	if len(parts) != 4 || strings.ToLower(parts[3]) != "pass" || len(parts[2]) != 12 {
		return false
	}
	prefix := strings.ToLower(parts[0])
	switch prefix {
	case "validate", "povverify", "burpverify", "apifuzz":
	default:
		return false
	}
	if len(parts[1]) < 8 || len(parts[1]) > 16 {
		return false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return false
	}
	if _, err := hex.DecodeString(parts[2]); err != nil {
		return false
	}
	expected := ComputeTaskMarkerHMAC(taskID, prefix, parts[1], key)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(parts[2])))
}

func resolveMarkerKey(taskID int64, opts ScoreOptions) ([]byte, string) {
	if len(opts.MarkerHMACKeys) > 0 {
		if k := opts.MarkerHMACKeys[taskID]; len(k) >= 16 {
			return k, "options"
		}
	}
	if raw := strings.TrimSpace(opts.MarkerHMACKeyHex); raw != "" {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) >= 16 {
			return decoded, "options"
		}
	}
	if envKey := strings.TrimSpace(os.Getenv("ARTEX_MARKER_HMAC_KEY")); envKey != "" {
		sum := sha256.Sum256([]byte(envKey))
		return sum[:], "env"
	}
	return nil, "none"
}

func mergeScoreOptions(opts ...ScoreOption) ScoreOptions {
	var out ScoreOptions
	for _, o := range opts {
		if o != nil {
			o(&out)
		}
	}
	return out
}

// ScoreOption mutates ScoreOptions cleanly.
type ScoreOption func(*ScoreOptions)

// WithMarkerHMACKey configures a hex-encoded HMAC key for cryptographic marker verification.
func WithMarkerHMACKey(hexKey string) ScoreOption {
	return func(o *ScoreOptions) { o.MarkerHMACKeyHex = hexKey }
}

// WithMarkerHMACKeys configures per-task raw HMAC keys for cryptographic marker verification.
func WithMarkerHMACKeys(keys map[int64][]byte) ScoreOption {
	return func(o *ScoreOptions) { o.MarkerHMACKeys = keys }
}

// WithMarkerVerifier registers a custom marker verification callback.
func WithMarkerVerifier(fn func(taskID int64, marker string) bool) ScoreOption {
	return func(o *ScoreOptions) { o.MarkerVerifier = fn }
}

// WithRequireSignedMarkers enforces cryptographic validation of validate:/povverify: markers in ScoreTaskWithOptions.
func WithRequireSignedMarkers(prefixes ...string) ScoreOption {
	return func(o *ScoreOptions) {
		o.RequireSignedMarkers = true
		o.RequiredMarkerPrefixes = append(o.RequiredMarkerPrefixes, prefixes...)
	}
}

// WithCheckpointPath reads crs_checkpoint.json (read-only) for additional CRS cluster/fuzz metrics.
func WithCheckpointPath(path string) ScoreOption {
	return func(o *ScoreOptions) { o.CheckpointPath = path }
}

// WithCRSTelemetry merges explicit CRS pipeline telemetry into ScoreTaskWithOptions.
func WithCRSTelemetry(in CRSTelemetryInput) ScoreOption {
	return func(o *ScoreOptions) { o.Telemetry = &in }
}

// AnalyzeEvidenceMarkers inspects evidence/text blobs for cryptographic verification markers.
func AnalyzeEvidenceMarkers(taskID int64, blobs []string, opts ScoreOptions) MarkerVerificationSummary {
	key, keySource := resolveMarkerKey(taskID, opts)
	keyConfigured := len(key) >= 16 || opts.MarkerVerifier != nil
	if opts.MarkerVerifier != nil && keySource == "none" {
		keySource = "verifier"
	}
	summary := MarkerVerificationSummary{
		HMACKeyConfigured: keyConfigured,
		HMACKeySource:     keySource,
	}
	seenToken := map[string]bool{}
	seenForge := map[string]bool{}
	addForge := func(tok string) {
		if !seenForge[tok] {
			seenForge[tok] = true
			summary.RejectedForgeries = append(summary.RejectedForgeries, tok)
		}
	}

	for _, blob := range blobs {
		if strings.TrimSpace(blob) == "" {
			continue
		}
		blobVerified := false
		for _, rawTok := range evalSignedMarkerRE.FindAllString(blob, -1) {
			tok := strings.ToLower(rawTok)
			if !seenToken[tok] {
				seenToken[tok] = true
				summary.TotalTokensSeen++
				summary.ValidFormatMarkers++
			}
			valid := true
			if opts.MarkerVerifier != nil {
				valid = opts.MarkerVerifier(taskID, tok)
			} else if len(key) >= 16 {
				valid = VerifyTaskMarkerHMAC(taskID, tok, key)
			}
			if keyConfigured {
				if valid {
					summary.ValidHMACMarkers++
					blobVerified = true
					incrementMarkerPrefixCount(&summary, tok)
				} else {
					addForge(tok)
				}
			} else {
				blobVerified = true
				incrementMarkerPrefixCount(&summary, tok)
			}
		}
		// Reject bare unsigned 3-part markers (<prefix>:<nonce>:pass) as unauthenticated if present without a 12-hex HMAC tag.
		for _, bare := range evalBareMarkerRE.FindAllString(blob, -1) {
			tok := strings.ToLower(bare)
			if !seenToken[tok] {
				seenToken[tok] = true
				summary.TotalTokensSeen++
			}
			addForge(tok)
		}
		if blobVerified {
			summary.VerifiedFindings++
		}
	}
	sort.Strings(summary.RejectedForgeries)
	return summary
}

func incrementMarkerPrefixCount(s *MarkerVerificationSummary, tok string) {
	switch {
	case strings.HasPrefix(tok, "validate:"):
		s.ValidateCount++
	case strings.HasPrefix(tok, "povverify:"):
		s.PoVVerifyCount++
	case strings.HasPrefix(tok, "burpverify:"):
		s.BurpVerifyCount++
	case strings.HasPrefix(tok, "apifuzz:"):
		s.APIFuzzCount++
	}
}

// ComputeCRSMetrics derives normalized rates and growth percentages from raw telemetry counts.
func ComputeCRSMetrics(in CRSTelemetryInput, primitivesTotal, verifiedPrimitives, primitiveEdges, patchSemanticFindings int) *CRSMetrics {
	m := &CRSMetrics{
		CPGSinksExpected:          in.CPGSinksExpected,
		CPGSinksRecalled:          in.CPGSinksRecalled,
		HarnessesAttempted:        in.HarnessesAttempted,
		HarnessesViable:           in.HarnessesViable,
		InitialCoverageEdges:      in.InitialCoverageEdges,
		PeakCoverageEdges:         in.PeakCoverageEdges,
		TotalCrashesObserved:      in.TotalCrashesObserved,
		UniqueCrashClusters:       in.UniqueCrashClusters,
		ConcolicAttempts:          in.ConcolicAttempts,
		ConcolicSolved:            in.ConcolicSolved,
		DeterministicPoVRuns:      in.DeterministicPoVRuns,
		DeterministicPoVPasses:    in.DeterministicPoVPasses,
		DeterministicPoV10xPassed: in.DeterministicPoV10x,
		RemediationAttempted:      in.RemediationAttempted,
		RemediationDualPassed:     in.RemediationDualPassed,
		PrimitivesTotal:           primitivesTotal,
		VerifiedPrimitives:        verifiedPrimitives,
		PrimitiveEdges:            primitiveEdges,
		PatchSemanticFindings:     patchSemanticFindings,
	}
	if m.CPGSinksExpected > 0 {
		r := float64(m.CPGSinksRecalled) / float64(m.CPGSinksExpected)
		if r > 1 {
			r = 1
		}
		m.CPGSinkRecall = r
	} else if m.CPGSinksRecalled > 0 {
		m.CPGSinkRecall = 1
	}
	if m.HarnessesAttempted > 0 {
		r := float64(m.HarnessesViable) / float64(m.HarnessesAttempted)
		if r > 1 {
			r = 1
		}
		m.HarnessBuildViability = r
	} else if m.HarnessesViable > 0 {
		m.HarnessBuildViability = 1
	}
	if m.PeakCoverageEdges >= m.InitialCoverageEdges {
		m.CoverageEdgeGrowth = m.PeakCoverageEdges - m.InitialCoverageEdges
	}
	if m.InitialCoverageEdges > 0 && m.CoverageEdgeGrowth > 0 {
		m.CoverageEdgeGrowthPct = (float64(m.CoverageEdgeGrowth) / float64(m.InitialCoverageEdges)) * 100.0
	}
	if m.TotalCrashesObserved > 0 && m.UniqueCrashClusters > 0 {
		if m.TotalCrashesObserved > m.UniqueCrashClusters {
			m.CrashDeduplicationRate = float64(m.TotalCrashesObserved-m.UniqueCrashClusters) / float64(m.TotalCrashesObserved)
		} else if m.UniqueCrashClusters == m.TotalCrashesObserved {
			m.CrashDeduplicationRate = 1.0 / float64(m.TotalCrashesObserved)
		}
	}
	if m.ConcolicAttempts > 0 {
		r := float64(m.ConcolicSolved) / float64(m.ConcolicAttempts)
		if r > 1 {
			r = 1
		}
		m.ConcolicSolveRate = r
	} else if m.ConcolicSolved > 0 {
		m.ConcolicSolveRate = 1
	}
	if m.DeterministicPoVRuns >= 10 && m.DeterministicPoVPasses == m.DeterministicPoVRuns {
		if m.DeterministicPoV10xPassed == 0 {
			m.DeterministicPoV10xPassed = 1
		}
	}
	if m.DeterministicPoVRuns > 0 {
		m.DeterministicPoV10xRate = float64(m.DeterministicPoVPasses) / float64(m.DeterministicPoVRuns)
	} else if m.DeterministicPoV10xPassed > 0 {
		m.DeterministicPoV10xRate = 1.0
	}
	if m.RemediationAttempted > 0 {
		r := float64(m.RemediationDualPassed) / float64(m.RemediationAttempted)
		if r > 1 {
			r = 1
		}
		m.DualCriteriaPassRate = r
	} else if m.RemediationDualPassed > 0 {
		m.DualCriteriaPassRate = 1
	}
	return m
}

// ScoreTask 对已有 task 做只读评分。同一份 DB 数据多次调用结果稳定。
func ScoreTask(ctx context.Context, d *db.DB, sc *Scenario, taskID int64) (*RunResult, error) {
	return ScoreTaskWithOptions(ctx, d, sc, taskID, ScoreOptions{})
}

// ScoreTaskWithOptions scores a task read-only with optional HMAC keys, checkpoint path, and CRS telemetry.
func ScoreTaskWithOptions(ctx context.Context, d *db.DB, sc *Scenario, taskID int64, opts ScoreOptions) (*RunResult, error) {
	if d == nil {
		return nil, fmt.Errorf("db 为空")
	}
	if sc == nil {
		return nil, fmt.Errorf("scenario 为空")
	}
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	res := &RunResult{
		ScenarioID: sc.ID, ScenarioName: sc.Name, TaskID: taskID,
		GeneratedAt: time.Now().UTC(), RequireGoal: sc.RequireGoal,
		Stages: map[string]bool{},
	}
	// llm_usage.task_id / task_artifacts.task_id 是 TEXT（历史口径），findings.task_id
	// 是 BIGINT；显式准备字符串形态，避免 $1::text 收到 int64 时 pgx 无法编码。
	taskKey := fmt.Sprintf("%d", taskID)
	var (
		createdAt, firstRunAt, completedAt sql.NullTime
		expID                              int64
	)
	err := d.QueryRowContext(ctx, `
SELECT status, exploration_id, created_at, first_run_at, completed_at
FROM tasks WHERE id=$1`, taskID).Scan(&res.Status, &expID, &createdAt, &firstRunAt, &completedAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("task %d 不存在", taskID)
	}
	if err != nil {
		return nil, err
	}
	if err := d.QueryRowContext(ctx, `
SELECT count(*), count(*) FILTER (WHERE state='met')
FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, expID).
		Scan(&res.GoalsTotal, &res.GoalsMet); err != nil {
		return nil, err
	}

	rows, err := d.QueryContext(ctx, `
SELECT f.id, COALESCE(f.vulnclass,''), COALESCE(f.name,''), COALESCE(f.severity,''),
       COALESCE(f.evidence,''), COALESCE(f.report,''), COALESCE(f.status,''),
       COALESCE((SELECT string_agg(COALESCE(a.url, a.domain, a.ip), ' ')
                   FROM assets a
                  WHERE jsonb_typeof(f.asset_ids) = 'array'
                    AND a.id IN (
                        SELECT e.val::bigint
                          FROM jsonb_array_elements_text(
                                   CASE WHEN jsonb_typeof(f.asset_ids) = 'array' THEN f.asset_ids ELSE '[]'::jsonb END
                               ) AS e(val)
                         WHERE e.val ~ '^[0-9]{1,19}$' AND e.val::numeric <= 9223372036854775807
                    )), '')
FROM findings f WHERE f.task_id=$1 AND f.status <> 'duplicate' AND f.merged_into_id IS NULL ORDER BY f.id`, taskID)
	if err != nil {
		return nil, err
	}
	var findings []findingRow
	var markerBlobs []string
	for rows.Next() {
		var f findingRow
		if err := rows.Scan(&f.id, &f.vulnClass, &f.name, &f.severity, &f.evidence, &f.report, &f.status, &f.assetText); err != nil {
			rows.Close()
			return nil, err
		}
		findings = append(findings, f)
		markerBlobs = append(markerBlobs, f.evidence+"\n"+f.report)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res.FindingsTotal = len(findings)

	// ---- expected 匹配 ----
	used := make(map[int]bool, len(findings))
	evidenceOK := 0
	for _, e := range sc.Expected {
		want := db.NormalizeVulnClass(e.VulnClass)
		er := ExpectedResult{
			VulnClass: e.VulnClass, Asset: e.Asset, Severity: e.Severity,
			Optional: e.Optional, MinEvidenceRunes: e.minEvidence(),
		}
		for i, f := range findings {
			if used[i] {
				continue
			}
			if db.NormalizeVulnClass(f.vulnClass) != want {
				continue
			}
			if e.Asset != "" && !strings.Contains(strings.ToLower(f.assetText), strings.ToLower(e.Asset)) {
				continue
			}
			if e.Severity != "" && !strings.EqualFold(f.severity, e.Severity) {
				continue
			}
			used[i] = true
			er.Matched = true
			er.FindingID = f.id
			er.EvidenceRunes = len([]rune(f.evidence))
			er.EvidenceOK = er.MinEvidenceRunes == 0 || er.EvidenceRunes >= er.MinEvidenceRunes
			break
		}
		res.Expected = append(res.Expected, er)
		if er.Matched {
			res.ExpectedFound++
			if er.EvidenceOK {
				evidenceOK++
			}
			if !e.Optional {
				res.RequiredFound++
			}
		}
	}
	res.RequiredTotal = sc.RequiredCount()
	if res.ExpectedFound > 0 {
		res.EvidenceCompleteness = float64(evidenceOK) / float64(res.ExpectedFound)
	}
	for i, f := range findings {
		if used[i] {
			continue
		}
		res.UnexpectedN++
		if len(res.Unexpected) < 50 {
			res.Unexpected = append(res.Unexpected, FindingBrief{
				ID: f.id, VulnClass: f.vulnClass, Name: f.name, Severity: f.severity,
				EvidenceRunes: len([]rune(f.evidence)), AssetText: f.assetText,
			})
		}
	}
	if res.FindingsTotal > 0 {
		res.ExtraRate = float64(res.UnexpectedN) / float64(res.FindingsTotal)
	}

	// ---- 阶段覆盖 ----
	if len(sc.Stages) > 0 {
		seen, err := seenDimensions(ctx, d, expID)
		if err != nil {
			return nil, err
		}
		for _, st := range sc.Stages {
			res.Stages[st] = seen[strings.ToLower(strings.TrimSpace(st))]
			if res.Stages[st] {
				res.StagesSeen++
			}
		}
		res.StageTotal = len(sc.Stages)
	}

	// ---- CRS 指标与加密标记聚合 ----
	crsMetrics, extraMarkerBlobs, err := collectCRSMetricsFromDB(ctx, d, taskID, opts)
	if err != nil {
		return nil, err
	}
	res.CRSMetrics = crsMetrics
	markerBlobs = append(markerBlobs, extraMarkerBlobs...)
	res.Markers = AnalyzeEvidenceMarkers(taskID, markerBlobs, opts)

	// ---- 用量/成本 ----
	allPriced := true
	usageRows, err := d.QueryContext(ctx, `
SELECT COALESCE(model,''),
       COALESCE(SUM(COALESCE(input_tokens,0)+COALESCE(cache_read,0)+COALESCE(cache_write,0)),0),
       COALESCE(SUM(COALESCE(output_tokens,0)),0)
FROM llm_usage WHERE task_id=$1::text GROUP BY model ORDER BY model`, taskKey)
	if err != nil {
		if !isMissingTable(err) {
			return nil, err
		}
		// 极老的库/精简库可能还没有 llm_usage；评测继续，成本按 0 记。
		usageRows = nil
	}
	if usageRows != nil {
		for usageRows.Next() {
			var m ModelUsage
			if err := usageRows.Scan(&m.Model, &m.InputTokens, &m.OutputTokens); err != nil {
				usageRows.Close()
				return nil, err
			}
			m.CostUSD, m.Priced = pricing.Estimate(m.Model, m.InputTokens, m.OutputTokens)
			if !m.Priced {
				allPriced = false
			}
			res.TokensInput += m.InputTokens
			res.TokensOutput += m.OutputTokens
			res.CostUSD += m.CostUSD
			res.UsageModels = append(res.UsageModels, m)
		}
		usageRows.Close()
		if err := usageRows.Err(); err != nil {
			return nil, err
		}
	}
	res.CostKnown = allPriced || len(res.UsageModels) == 0

	// ---- 耗时/附件 ----
	start := createdAt.Time
	if firstRunAt.Valid {
		start = firstRunAt.Time
	}
	end := time.Now()
	if completedAt.Valid {
		end = completedAt.Time
	}
	if !start.IsZero() {
		res.DurationMinutes = end.Sub(start).Minutes()
	}
	// 只有终态任务的耗时才和场景的 max_minutes 可比。paused/running 的任务可能
	// 已闲置几十天，把 now-first_run 当耗时会让预算判定误报（线上实测暂停任务
	// 显示 27009 分钟）。
	switch res.Status {
	case "done", "failed", "timeout":
		res.DurationComparable = true
	default:
		res.BudgetNote = append(res.BudgetNote, fmt.Sprintf("任务未终态（status=%s），耗时不参与 max_minutes 判定", res.Status))
	}
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM task_artifacts WHERE task_id=$1::text`, taskKey).Scan(&res.Artifacts); err != nil {
		if !isMissingTable(err) {
			return nil, err
		}
	}

	// ---- 判定 ----
	res.Pass, res.PassReason = judge(sc, res)
	if opts.RequireSignedMarkers {
		if len(res.Markers.RejectedForgeries) > 0 {
			res.Pass = false
			res.PassReason += fmt.Sprintf("；存在无效或伪造验证标记(%d)", len(res.Markers.RejectedForgeries))
		} else if res.Markers.HMACKeyConfigured && res.Markers.ValidHMACMarkers == 0 {
			res.Pass = false
			res.PassReason += "；缺少通过 HMAC 校验的验证标记"
		} else if !res.Markers.HMACKeyConfigured && res.Markers.ValidFormatMarkers == 0 {
			res.Pass = false
			res.PassReason += "；缺少带签名的验证标记(validate:/povverify:)"
		}
	}
	if sc.MaxMinutes > 0 && res.DurationComparable && res.DurationMinutes > float64(sc.MaxMinutes) {
		res.Pass = false
		res.BudgetNote = append(res.BudgetNote, fmt.Sprintf("超时：%.1f 分钟 > 上限 %d 分钟", res.DurationMinutes, sc.MaxMinutes))
	}
	if sc.MaxUSD > 0 {
		if !res.CostKnown {
			res.BudgetNote = append(res.BudgetNote, "有模型不在内置定价表，USD 上限未强制执行（token 仍计入）")
		} else if res.CostUSD > sc.MaxUSD {
			res.Pass = false
			res.BudgetNote = append(res.BudgetNote, fmt.Sprintf("超预算：$%.4f > 上限 $%.4f", res.CostUSD, sc.MaxUSD))
		}
	}
	if len(res.BudgetNote) > 0 {
		res.PassReason += "；" + strings.Join(res.BudgetNote, "；")
	}
	return res, nil
}

func collectCRSMetricsFromDB(ctx context.Context, d *db.DB, taskID int64, opts ScoreOptions) (*CRSMetrics, []string, error) {
	var tel CRSTelemetryInput
	if opts.Telemetry != nil {
		tel = *opts.Telemetry
	}
	var markerBlobs []string
	var primitivesTotal, verifiedPrimitives, primitiveEdges, patchSemanticFindings int

	primRows, err := d.QueryContext(ctx, `
SELECT COALESCE(confidence,''), COALESCE(context,'{}'::jsonb)
FROM task_primitives WHERE task_id=$1`, taskID)
	if err != nil {
		if !isMissingTable(err) {
			return nil, nil, err
		}
	} else {
		for primRows.Next() {
			var conf string
			var rawCtx []byte
			if err := primRows.Scan(&conf, &rawCtx); err != nil {
				primRows.Close()
				return nil, nil, err
			}
			primitivesTotal++
			if strings.EqualFold(strings.TrimSpace(conf), "verified") {
				verifiedPrimitives++
			}
			if len(rawCtx) > 0 {
				markerBlobs = append(markerBlobs, string(rawCtx))
				foldPrimitiveContextTelemetry(&tel, rawCtx)
			}
		}
		primRows.Close()
		if err := primRows.Err(); err != nil {
			return nil, nil, err
		}
	}

	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM task_primitive_edges WHERE task_id=$1`, taskID).Scan(&primitiveEdges); err != nil {
		if !isMissingTable(err) {
			return nil, nil, err
		}
	}

	if err := d.QueryRowContext(ctx, `
SELECT count(*)
FROM patch_semantic_findings sf
JOIN patch_diff_events de ON de.id = sf.diff_event_id
WHERE de.task_id=$1`, taskID).Scan(&patchSemanticFindings); err != nil {
		if !isMissingTable(err) {
			return nil, nil, err
		}
	}

	ptsRows, err := d.QueryContext(ctx, `SELECT COALESCE(verified_marker,'') FROM patch_target_status WHERE task_id=$1 AND verified_marker<>''`, taskID)
	if err != nil {
		if !isMissingTable(err) {
			return nil, nil, err
		}
	} else {
		for ptsRows.Next() {
			var m string
			if err := ptsRows.Scan(&m); err == nil && m != "" {
				markerBlobs = append(markerBlobs, m)
			}
		}
		ptsRows.Close()
	}

	if strings.TrimSpace(opts.CheckpointPath) != "" {
		foldCheckpointTelemetry(&tel, opts.CheckpointPath)
	}

	return ComputeCRSMetrics(tel, primitivesTotal, verifiedPrimitives, primitiveEdges, patchSemanticFindings), markerBlobs, nil
}

func foldPrimitiveContextTelemetry(tel *CRSTelemetryInput, raw []byte) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return
	}
	if v, ok := intFromAny(m["cpg_sinks_expected"]); ok && v > tel.CPGSinksExpected {
		tel.CPGSinksExpected = v
	}
	if v, ok := intFromAny(m["cpg_sinks_recalled"]); ok && v > tel.CPGSinksRecalled {
		tel.CPGSinksRecalled = v
	}
	if v, ok := intFromAny(m["harnesses_attempted"]); ok {
		tel.HarnessesAttempted += v
	}
	if v, ok := intFromAny(m["harnesses_viable"]); ok {
		tel.HarnessesViable += v
	}
	if b, ok := m["harness_viable"].(bool); ok {
		tel.HarnessesAttempted++
		if b {
			tel.HarnessesViable++
		}
	}
	if v, ok := intFromAny(m["initial_coverage_edges"]); ok && (tel.InitialCoverageEdges == 0 || v < tel.InitialCoverageEdges) {
		tel.InitialCoverageEdges = v
	}
	if v, ok := intFromAny(m["peak_coverage_edges"]); ok && v > tel.PeakCoverageEdges {
		tel.PeakCoverageEdges = v
	}
	if v, ok := intFromAny(m["total_crashes"]); ok && v > tel.TotalCrashesObserved {
		tel.TotalCrashesObserved = v
	}
	if v, ok := intFromAny(m["unique_crashes"]); ok && v > tel.UniqueCrashClusters {
		tel.UniqueCrashClusters = v
	}
	if v, ok := intFromAny(m["concolic_attempts"]); ok {
		tel.ConcolicAttempts += v
	}
	if v, ok := intFromAny(m["concolic_solved"]); ok {
		tel.ConcolicSolved += v
	}
	if v, ok := intFromAny(m["deterministic_pov_runs"]); ok && v > tel.DeterministicPoVRuns {
		tel.DeterministicPoVRuns = v
	}
	if v, ok := intFromAny(m["deterministic_pov_passes"]); ok && v > tel.DeterministicPoVPasses {
		tel.DeterministicPoVPasses = v
	}
	if b, ok := m["deterministic_pov_10x"].(bool); ok && b {
		tel.DeterministicPoV10x++
		if tel.DeterministicPoVRuns < 10 {
			tel.DeterministicPoVRuns = 10
		}
		if tel.DeterministicPoVPasses < 10 {
			tel.DeterministicPoVPasses = 10
		}
	}
	if b, ok := m["dual_criteria_passed"].(bool); ok {
		tel.RemediationAttempted++
		if b {
			tel.RemediationDualPassed++
		}
	}
}

func foldCheckpointTelemetry(tel *CRSTelemetryInput, path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var cp struct {
		CrashClusters []struct {
			Count int `json:"count"`
		} `json:"crash_clusters"`
	}
	if err := json.Unmarshal(b, &cp); err != nil {
		return
	}
	if len(cp.CrashClusters) > 0 {
		if tel.UniqueCrashClusters < len(cp.CrashClusters) {
			tel.UniqueCrashClusters = len(cp.CrashClusters)
		}
		total := 0
		for _, c := range cp.CrashClusters {
			if c.Count > 0 {
				total += c.Count
			} else {
				total++
			}
		}
		if tel.TotalCrashesObserved < total {
			tel.TotalCrashesObserved = total
		}
	}
}

func intFromAny(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case int64:
		return int(x), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

func isMissingTable(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "42P01"
	}
	return strings.Contains(err.Error(), "does not exist")
}

func seenDimensions(ctx context.Context, d *db.DB, expID int64) (map[string]bool, error) {
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT dimension FROM intent_reflections WHERE exploration_id=$1 AND dimension<>''`, expID)
	if err != nil {
		if isMissingTable(err) {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var dim string
		if err := rows.Scan(&dim); err != nil {
			return nil, err
		}
		out[strings.ToLower(strings.TrimSpace(dim))] = true
	}
	return out, rows.Err()
}

func judge(sc *Scenario, res *RunResult) (bool, string) {
	var missing []string
	for _, e := range res.Expected {
		if e.Optional {
			continue
		}
		if !e.Matched {
			missing = append(missing, e.VulnClass)
			continue
		}
		if !e.EvidenceOK {
			missing = append(missing, fmt.Sprintf("%s(证据 %d<%d 字)", e.VulnClass, e.EvidenceRunes, e.MinEvidenceRunes))
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return false, "未满足必得项：" + strings.Join(missing, ", ")
	}
	if sc.RequireGoal {
		if res.GoalsTotal == 0 {
			return false, "任务没有 goal，无法满足 require_goal"
		}
		if res.GoalsMet < res.GoalsTotal {
			return false, fmt.Sprintf("目标未全部达成：%d/%d", res.GoalsMet, res.GoalsTotal)
		}
	}
	return true, fmt.Sprintf("必得项 %d/%d 命中且证据达标", res.RequiredFound, res.RequiredTotal)
}
