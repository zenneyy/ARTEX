package eval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBuiltinCRSScenariosValidAndUnique(t *testing.T) {
	scs := BuiltinCRSScenarios()
	if len(scs) < 6 {
		t.Fatalf("expected >= 6 builtin CRS scenarios, got %d", len(scs))
	}
	seen := map[string]bool{}
	for _, sc := range scs {
		if err := sc.Validate(); err != nil {
			t.Fatalf("builtin CRS scenario %q failed validation: %v", sc.ID, err)
		}
		if seen[sc.ID] {
			t.Fatalf("duplicate builtin CRS scenario ID %q", sc.ID)
		}
		seen[sc.ID] = true
		got, err := CRSScenarioByID(sc.ID)
		if err != nil || got.ID != sc.ID {
			t.Fatalf("CRSScenarioByID(%q) = (%v, %v)", sc.ID, got, err)
		}
	}
	if _, err := CRSScenarioByID("nonexistent-crs"); err == nil {
		t.Fatal("expected error for unknown CRS scenario ID")
	}
}

func TestCRSMetricThresholdsValidateBounds(t *testing.T) {
	bad := CRSMetricThresholds{MinCPGSinkRecall: 1.5}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for MinCPGSinkRecall > 1")
	}
	bad2 := CRSMetricThresholds{MinCoverageEdgeGrowth: -1}
	if err := bad2.Validate(); err == nil {
		t.Fatal("expected error for negative edge growth")
	}
}

func TestCryptographicMarkerVerificationAndForgeryRejection(t *testing.T) {
	key := sha256.Sum256([]byte("unit-test-marker-secret"))
	keyHex := hex.EncodeToString(key[:])
	taskID := int64(4242)

	valTag := ComputeTaskMarkerHMAC(taskID, "validate", "a1b2c3d4", key[:])
	valMarker := "validate:a1b2c3d4:" + valTag + ":pass"
	povTag := ComputeTaskMarkerHMAC(taskID, "povverify", "deadbeef", key[:])
	povMarker := "povverify:deadbeef:" + povTag + ":pass"

	if !VerifyTaskMarkerHMAC(taskID, valMarker, key[:]) {
		t.Fatalf("valid validate marker failed HMAC check: %s", valMarker)
	}
	if !VerifyTaskMarkerHMAC(taskID, povMarker, key[:]) {
		t.Fatalf("valid povverify marker failed HMAC check: %s", povMarker)
	}
	// Cross-task reuse must fail.
	if VerifyTaskMarkerHMAC(taskID+1, valMarker, key[:]) {
		t.Fatal("cross-task marker reuse must fail HMAC check")
	}
	// Forged HMAC tag must fail.
	forged := "povverify:deadbeef:000000000000:pass"
	if VerifyTaskMarkerHMAC(taskID, forged, key[:]) {
		t.Fatal("forged marker must fail HMAC check")
	}

	// AnalyzeEvidenceMarkers with configured key rejects both forged 4-part and bare 3-part tokens.
	opts := ScoreOptions{MarkerHMACKeyHex: keyHex}
	summary := AnalyzeEvidenceMarkers(taskID, []string{
		"HTTP/1.1 200 OK " + valMarker,
		"Crash PoV verified " + povMarker,
		"Forged attempt " + forged + " and bare validate:1234abcd:pass",
	}, opts)
	if !summary.HMACKeyConfigured || summary.HMACKeySource != "options" {
		t.Fatalf("unexpected key metadata: %+v", summary)
	}
	if summary.ValidHMACMarkers != 2 || summary.ValidateCount != 1 || summary.PoVVerifyCount != 1 {
		t.Fatalf("unexpected valid marker counts: %+v", summary)
	}
	if len(summary.RejectedForgeries) != 2 {
		t.Fatalf("expected 2 rejected forgeries (forged + bare), got %v", summary.RejectedForgeries)
	}
}

func TestComputeCRSMetricsAndEvaluateThresholds(t *testing.T) {
	in := CRSTelemetryInput{
		CPGSinksExpected:       10,
		CPGSinksRecalled:       9,
		HarnessesAttempted:     2,
		HarnessesViable:        2,
		InitialCoverageEdges:   20,
		PeakCoverageEdges:      85,
		TotalCrashesObserved:   12,
		UniqueCrashClusters:    3,
		ConcolicAttempts:       4,
		ConcolicSolved:         3,
		DeterministicPoVRuns:   10,
		DeterministicPoVPasses: 10,
		RemediationAttempted:   1,
		RemediationDualPassed:  1,
	}
	m := ComputeCRSMetrics(in, 4, 3, 2, 1)
	if m.CPGSinkRecall != 0.9 {
		t.Fatalf("CPGSinkRecall = %v, want 0.9", m.CPGSinkRecall)
	}
	if m.HarnessBuildViability != 1.0 {
		t.Fatalf("HarnessBuildViability = %v, want 1.0", m.HarnessBuildViability)
	}
	if m.CoverageEdgeGrowth != 65 {
		t.Fatalf("CoverageEdgeGrowth = %d, want 65", m.CoverageEdgeGrowth)
	}
	if m.CrashDeduplicationRate != 0.75 {
		t.Fatalf("CrashDeduplicationRate = %v, want 0.75", m.CrashDeduplicationRate)
	}
	if m.ConcolicSolveRate != 0.75 {
		t.Fatalf("ConcolicSolveRate = %v, want 0.75", m.ConcolicSolveRate)
	}
	if m.DeterministicPoV10xPassed != 1 || m.DeterministicPoV10xRate != 1.0 {
		t.Fatalf("unexpected deterministic PoV 10x metrics: %+v", m)
	}
	if m.DualCriteriaPassRate != 1.0 {
		t.Fatalf("DualCriteriaPassRate = %v, want 1.0", m.DualCriteriaPassRate)
	}

	sc, err := CRSScenarioByID("crs-binary-rop-deterministic-pov")
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("eval-crs-key"))
	povMarker := "povverify:cafebabe:" + ComputeTaskMarkerHMAC(77, "povverify", "cafebabe", key[:]) + ":pass"
	res := &RunResult{
		Pass:       true,
		CRSMetrics: m,
		Markers: AnalyzeEvidenceMarkers(77, []string{povMarker}, ScoreOptions{
			MarkerHMACKeyHex: hex.EncodeToString(key[:]),
		}),
	}
	ok, failures := EvaluateCRSScenario(sc, res)
	if !ok || len(failures) != 0 {
		t.Fatalf("expected scenario pass, got ok=%v failures=%v", ok, failures)
	}

	// Regression: forged marker + failed 10x PoV must fail.
	resBad := &RunResult{
		Pass: true,
		CRSMetrics: ComputeCRSMetrics(CRSTelemetryInput{
			UniqueCrashClusters:    1,
			DeterministicPoVRuns:   10,
			DeterministicPoVPasses: 8,
		}, 1, 0, 0, 0),
		Markers: AnalyzeEvidenceMarkers(77, []string{"povverify:cafebabe:111111111111:pass"}, ScoreOptions{
			MarkerHMACKeyHex: hex.EncodeToString(key[:]),
		}),
	}
	okBad, failuresBad := EvaluateCRSScenario(sc, resBad)
	if okBad || len(failuresBad) < 2 {
		t.Fatalf("expected failures for 10x PoV and forged marker, got ok=%v failures=%v", okBad, failuresBad)
	}
}

func TestFoldCheckpointAndPrimitiveContextTelemetry(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "crs_checkpoint.json")
	cpBody := `{"task_id":9,"crash_clusters":[{"signature":"s1","count":5},{"signature":"s2","count":3}]}`
	if err := os.WriteFile(cpPath, []byte(cpBody), 0o644); err != nil {
		t.Fatal(err)
	}
	var tel CRSTelemetryInput
	foldPrimitiveContextTelemetry(&tel, []byte(`{"cpg_sinks_expected":5,"cpg_sinks_recalled":4,"harness_viable":true,"initial_coverage_edges":10,"peak_coverage_edges":45,"concolic_attempts":2,"concolic_solved":2,"deterministic_pov_10x":true,"dual_criteria_passed":true}`))
	foldCheckpointTelemetry(&tel, cpPath)

	m := ComputeCRSMetrics(tel, 1, 1, 1, 0)
	if m.UniqueCrashClusters != 2 || m.TotalCrashesObserved != 8 || m.CrashDeduplicationRate != 0.75 {
		t.Fatalf("unexpected checkpoint crash metrics: %+v", m)
	}
	if m.CoverageEdgeGrowth != 35 || m.ConcolicSolveRate != 1.0 || m.DeterministicPoV10xPassed != 1 || m.DualCriteriaPassRate != 1.0 {
		t.Fatalf("unexpected folded primitive context metrics: %+v", m)
	}
}

func TestScoreCRSTask_DB(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTask("crs eval fixture", "verify crs metrics", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	key := sha256.Sum256([]byte("db-eval-secret"))
	keyHex := hex.EncodeToString(key[:])
	povMarker := "povverify:aabbccdd:" + ComputeTaskMarkerHMAC(task.ID, "povverify", "aabbccdd", key[:]) + ":pass"
	ev := strings.Repeat("ASan crash reproduced reliably across 10 runs ", 4) + povMarker
	if _, err := d.Exec(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,status,asset_ids)
VALUES ($1,'RCE','heap overflow','critical','s',$2,'pending','[]')`, task.ID, ev); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_primitives(task_id,class,name,confidence,yields,requires,context,state)
VALUES ($1,'CODE_EXECUTION','rop_chain','verified','[]','[]','{"unique_crashes":1,"total_crashes":4,"deterministic_pov_10x":true}'::jsonb,'active')`, task.ID); err != nil {
		t.Fatal(err)
	}

	sc, err := CRSScenarioByID("crs-binary-rop-deterministic-pov")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ScoreCRSTask(context.Background(), d, sc, task.ID, WithMarkerHMACKey(keyHex))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Pass || res.Markers.ValidHMACMarkers != 1 || res.CRSMetrics.DeterministicPoV10xPassed != 1 {
		t.Fatalf("expected CRS DB score pass, got pass=%v reason=%q markers=%+v crs=%+v", res.Pass, res.PassReason, res.Markers, res.CRSMetrics)
	}
}
