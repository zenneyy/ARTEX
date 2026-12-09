package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/sandbox"
)

// AIxCCPackageRequest specifies all required artifacts for an official DARPA AIxCC submission package.
type AIxCCPackageRequest struct {
	TaskID          string                          `json:"task_id"`
	TargetBinary    string                          `json:"target_binary"`
	PatchedBinary   string                          `json:"patched_binary"`
	PatchDiff       string                          `json:"patch_diff"`
	PoVScript       string                          `json:"pov_script"`
	Receipt         *sandbox.VerificationReceipt   `json:"receipt,omitempty"`
	Benchmark       *remediation.BenchmarkReceipt   `json:"benchmark,omitempty"`
	Differential    *remediation.DifferentialReport `json:"differential,omitempty"`
	ExploitChain    []string                        `json:"exploit_chain,omitempty"`
	OutDir          string                          `json:"out_dir,omitempty"`
}

// AIxCCPackageManifest is the root metadata descriptor inside the AIxCC submission package.
type AIxCCPackageManifest struct {
	PackageID            string            `json:"package_id"`
	GeneratedAt          string            `json:"generated_at"`
	TargetBinaryHash     string            `json:"target_binary_hash"`
	PatchedBinaryHash    string            `json:"patched_binary_hash"`
	PatchDiffHash        string            `json:"patch_diff_hash"`
	PoVHash              string            `json:"pov_hash"`
	ReceiptID            string            `json:"receipt_id,omitempty"`
	DeterministicPoVRate float64           `json:"deterministic_pov_rate"`
	DifferentialClean    bool              `json:"differential_clean"`
	DualCriteriaVerified bool              `json:"dual_criteria_verified"`
	ExploitChain         []string          `json:"exploit_chain,omitempty"`
	CPUOverheadPct       float64           `json:"cpu_overhead_pct"`
	MemoryOverheadPct    float64           `json:"memory_overhead_pct"`
	Files                []string          `json:"files"`
	Checksums            map[string]string `json:"checksums"`
}

// AIxCCPackageResult summarizes the created submission package.
type AIxCCPackageResult struct {
	PackageDir   string               `json:"package_dir"`
	Manifest     AIxCCPackageManifest `json:"manifest"`
	FilesCreated []string             `json:"files_created"`
	ChecksumFile string               `json:"checksum_file"`
	Success      bool                 `json:"success"`
}

// GenerateAIxCCPackage bundles all verified CRS artifacts into the official DARPA AIxCC submission layout.
func GenerateAIxCCPackage(req AIxCCPackageRequest) (*AIxCCPackageResult, error) {
	outDir := req.OutDir
	if outDir == "" {
		outDir = filepath.Join(os.TempDir(), "artex_work", "artifacts", "submissions")
	}

	taskTag := req.TaskID
	if taskTag == "" {
		taskTag = "crs"
	}
	ts := time.Now().UTC().Format("20060102_150405")
	pkgID := fmt.Sprintf("aixcc_submission_%s_%s", taskTag, ts)
	pkgDir := filepath.Join(outDir, pkgID)

	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create submission package dir: %w", err)
	}

	manifest := AIxCCPackageManifest{
		PackageID:   pkgID,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Checksums:   make(map[string]string),
	}
	filesCreated := make([]string, 0)

	// Hash file helper
	hashFile := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:])
	}

	// 1. Target and Patched binary hashes
	if req.TargetBinary != "" {
		manifest.TargetBinaryHash = hashFile(req.TargetBinary)
	}
	if req.PatchedBinary != "" {
		manifest.PatchedBinaryHash = hashFile(req.PatchedBinary)
	}

	// 2. Write patch.diff
	if req.PatchDiff != "" {
		patchPath := filepath.Join(pkgDir, "patch.diff")
		if err := os.WriteFile(patchPath, []byte(req.PatchDiff), 0o644); err != nil {
			return nil, fmt.Errorf("failed to write patch.diff: %w", err)
		}
		manifest.PatchDiffHash = hashFile(patchPath)
		manifest.Checksums["patch.diff"] = manifest.PatchDiffHash
		filesCreated = append(filesCreated, "patch.diff")
	}

	// 3. Stage PoV script
	if req.PoVScript != "" {
		povData, err := os.ReadFile(req.PoVScript)
		if err == nil {
			povExt := filepath.Ext(req.PoVScript)
			povName := "pov" + povExt
			if povExt == "" {
				povName = "pov.py"
			}
			destPoV := filepath.Join(pkgDir, povName)
			if err := os.WriteFile(destPoV, povData, 0o755); err == nil {
				manifest.PoVHash = hashFile(destPoV)
				manifest.Checksums[povName] = manifest.PoVHash
				filesCreated = append(filesCreated, povName)
			}
		}
	}

	// 4. Write verification receipt
	if req.Receipt != nil {
		manifest.ReceiptID = req.Receipt.ReceiptID
		manifest.DeterministicPoVRate = req.Receipt.SuccessRate

		rcptPath := filepath.Join(pkgDir, "verification_receipt.json")
		data, err := json.MarshalIndent(req.Receipt, "", "  ")
		if err == nil {
			_ = os.WriteFile(rcptPath, data, 0o644)
			manifest.Checksums["verification_receipt.json"] = hashFile(rcptPath)
			filesCreated = append(filesCreated, "verification_receipt.json")
		}
	}

	// 5. Write benchmark receipt
	if req.Benchmark != nil {
		manifest.CPUOverheadPct = req.Benchmark.TimeDeltaPct
		manifest.MemoryOverheadPct = req.Benchmark.RSSDeltaPct

		benchPath := filepath.Join(pkgDir, "benchmark.json")
		data, err := json.MarshalIndent(req.Benchmark, "", "  ")
		if err == nil {
			_ = os.WriteFile(benchPath, data, 0o644)
			manifest.Checksums["benchmark.json"] = hashFile(benchPath)
			filesCreated = append(filesCreated, "benchmark.json")
		}
	}

	// 6. Write differential fuzzing report
	if req.Differential != nil {
		manifest.DifferentialClean = !req.Differential.RegressionDetected && !req.Differential.IncompleteFixDetected

		diffPath := filepath.Join(pkgDir, "differential_report.json")
		data, err := json.MarshalIndent(req.Differential, "", "  ")
		if err == nil {
			_ = os.WriteFile(diffPath, data, 0o644)
			manifest.Checksums["differential_report.json"] = hashFile(diffPath)
			filesCreated = append(filesCreated, "differential_report.json")
		}
	}
	manifest.DualCriteriaVerified = req.Receipt != nil && req.Receipt.Verified && req.Benchmark != nil && req.Benchmark.Passed && manifest.DifferentialClean
	if len(req.ExploitChain) > 0 {
		manifest.ExploitChain = append([]string(nil), req.ExploitChain...)
		chainPath := filepath.Join(pkgDir, "exploit_chain.json")
		if data, cerr := json.MarshalIndent(map[string]any{"exploit_chain": req.ExploitChain}, "", "  "); cerr == nil {
			_ = os.WriteFile(chainPath, data, 0o644)
			manifest.Checksums["exploit_chain.json"] = hashFile(chainPath)
			filesCreated = append(filesCreated, "exploit_chain.json")
		}
	}

	// 7. Write checksums.sha256
	var checksumLines []string
	for fname, hashVal := range manifest.Checksums {
		checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", hashVal, fname))
	}
	sort.Strings(checksumLines)

	chkPath := filepath.Join(pkgDir, "checksums.sha256")
	_ = os.WriteFile(chkPath, []byte(strings.Join(checksumLines, "\n")+"\n"), 0o644)
	filesCreated = append(filesCreated, "checksums.sha256")

	// 8. Write manifest.json
	manifest.Files = filesCreated
	manifestPath := filepath.Join(pkgDir, "manifest.json")
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err == nil {
		_ = os.WriteFile(manifestPath, manifestBytes, 0o644)
		filesCreated = append(filesCreated, "manifest.json")
	}

	return &AIxCCPackageResult{
		PackageDir:   pkgDir,
		Manifest:     manifest,
		FilesCreated: filesCreated,
		ChecksumFile: chkPath,
		Success:      true,
	}, nil
}
