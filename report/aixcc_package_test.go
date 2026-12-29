package report

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/sandbox"
)

func TestGenerateAIxCCPackage(t *testing.T) {
	tmpDir := t.TempDir()

	targetBin := filepath.Join(tmpDir, "target")
	_ = os.WriteFile(targetBin, []byte("\x7fELFfake_binary"), 0o755)

	patchedBin := filepath.Join(tmpDir, "target_patched")
	_ = os.WriteFile(patchedBin, []byte("\x7fELFfake_patched_binary"), 0o755)

	povScript := filepath.Join(tmpDir, "exploit.py")
	_ = os.WriteFile(povScript, []byte("import sys; sys.exit(0)\n"), 0o755)

	patchDiff := `--- a/target.c
+++ b/target.c
@@ -1,1 +1,2 @@
+/* ARTEX Hardened */
 int main() { return 0; }
`

	req := AIxCCPackageRequest{
		TaskID:        "vuln_42",
		TargetBinary:  targetBin,
		PatchedBinary: patchedBin,
		PatchDiff:     patchDiff,
		PoVScript:     povScript,
		Receipt: &sandbox.VerificationReceipt{
			ReceiptID:    "rcpt_test_12345",
			Verified:     true,
			OracleStatus: "SUCCESS",
			SuccessRate:  1.0,
			Trials:       10,
		},
		Benchmark: &remediation.BenchmarkReceipt{
			Passed:       true,
			TimeDeltaPct: 1.2,
			RSSDeltaPct:  0.5,
			Evaluation:   "PASSED_PERFORMANCE_GATE",
		},
		Differential: &remediation.DifferentialReport{
			Status:             "success",
			TotalInputsTested:  50,
			RegressionDetected: false,
		},
		OutDir: tmpDir,
	}

	res, err := GenerateAIxCCPackage(req)
	if err != nil {
		t.Fatalf("GenerateAIxCCPackage failed: %v", err)
	}

	if !res.Success || res.PackageDir == "" {
		t.Fatalf("unexpected package result: %+v", res)
	}

	// Verify required files exist
	expectedFiles := []string{
		"manifest.json",
		"patch.diff",
		"pov.py",
		"verification_receipt.json",
		"benchmark.json",
		"differential_report.json",
		"checksums.sha256",
	}

	for _, ef := range expectedFiles {
		fPath := filepath.Join(res.PackageDir, ef)
		if _, err := os.Stat(fPath); os.IsNotExist(err) {
			t.Errorf("expected package file missing: %s", ef)
		}
	}

	// Verify checksums.sha256 matches actual hash of patch.diff
	chkData, err := os.ReadFile(filepath.Join(res.PackageDir, "checksums.sha256"))
	if err != nil {
		t.Fatalf("failed to read checksums: %v", err)
	}

	patchData, _ := os.ReadFile(filepath.Join(res.PackageDir, "patch.diff"))
	h := sha256.Sum256(patchData)
	expectedHash := hex.EncodeToString(h[:])

	if !strings.Contains(string(chkData), expectedHash) {
		t.Errorf("checksum file does not contain patch.diff hash %s: %s", expectedHash, string(chkData))
	}

	if res.Manifest.ReceiptID != "rcpt_test_12345" {
		t.Errorf("manifest receipt ID mismatch: %s", res.Manifest.ReceiptID)
	}
	if !res.Manifest.DifferentialClean {
		t.Errorf("expected DifferentialClean=true")
	}
}

func TestGenerateAIxCCPackage_PathValidationAndErrors(t *testing.T) {
	tmpDir := t.TempDir()

	// Missing PoVScript must fail loudly instead of silently skipping.
	if _, err := GenerateAIxCCPackage(AIxCCPackageRequest{
		TaskID:    "../../escape_attempt",
		PoVScript: filepath.Join(tmpDir, "missing_pov.py"),
		OutDir:    tmpDir,
	}); err == nil {
		t.Fatal("expected error for missing PoVScript")
	}

	// Path traversal in TaskID must be sanitized so package stays inside OutDir.
	res, err := GenerateAIxCCPackage(AIxCCPackageRequest{
		TaskID:    "../../escape_attempt",
		PatchDiff: "--- a/x.c\n+++ b/x.c\n",
		OutDir:    tmpDir,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rel, rerr := filepath.Rel(tmpDir, res.PackageDir)
	if rerr != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("package escaped OutDir: %q (rel=%q)", res.PackageDir, rel)
	}
}
