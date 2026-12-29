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
	TaskID        string                          `json:"task_id"`
	TargetBinary  string                          `json:"target_binary"`
	PatchedBinary string                          `json:"patched_binary"`
	PatchDiff     string                          `json:"patch_diff"`
	PoVScript     string                          `json:"pov_script"`
	Receipt       *sandbox.VerificationReceipt    `json:"receipt,omitempty"`
	Benchmark     *remediation.BenchmarkReceipt   `json:"benchmark,omitempty"`
	Differential  *remediation.DifferentialReport `json:"differential,omitempty"`
	ExploitChain  []string                        `json:"exploit_chain,omitempty"`
	OutDir        string                          `json:"out_dir,omitempty"`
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
	outDir := strings.TrimSpace(req.OutDir)
	if outDir == "" {
		outDir = filepath.Join(os.TempDir(), "artex_work", "artifacts", "submissions")
	}
	absOutDir, err := filepath.Abs(filepath.Clean(outDir))
	if err != nil {
		return nil, fmt.Errorf("invalid out_dir %q: %w", outDir, err)
	}

	taskTag := sanitizeFilename(req.TaskID)
	if strings.TrimSpace(req.TaskID) == "" || taskTag == "report" {
		taskTag = "crs"
	}
	ts := time.Now().UTC().Format("20060102_150405")
	pkgID := fmt.Sprintf("aixcc_submission_%s_%s", taskTag, ts)
	pkgDir := filepath.Join(absOutDir, pkgID)
	relPkg, relErr := filepath.Rel(absOutDir, pkgDir)
	if relErr != nil || relPkg == "." || relPkg == ".." || strings.HasPrefix(relPkg, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("invalid submission package directory %q", pkgDir)
	}

	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create submission package dir: %w", err)
	}

	manifest := AIxCCPackageManifest{
		PackageID:   pkgID,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Checksums:   make(map[string]string),
	}
	filesCreated := make([]string, 0)

	validateRegularPath := func(raw string) (string, error) {
		clean := filepath.Clean(strings.TrimSpace(raw))
		if clean == "" || clean == "." {
			return "", fmt.Errorf("empty file path")
		}
		if strings.ContainsRune(clean, '\x00') {
			return "", fmt.Errorf("invalid path containing null byte")
		}
		info, serr := os.Stat(clean)
		if serr != nil {
			return "", serr
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("path %q is not a regular file", clean)
		}
		return clean, nil
	}

	hashFile := func(path string) (string, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:]), nil
	}

	// 1. Target and Patched binary hashes
	if strings.TrimSpace(req.TargetBinary) != "" {
		cleanBin, verr := validateRegularPath(req.TargetBinary)
		if verr != nil {
			return nil, fmt.Errorf("invalid target_binary: %w", verr)
		}
		h, herr := hashFile(cleanBin)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash target_binary: %w", herr)
		}
		manifest.TargetBinaryHash = h
	}
	if strings.TrimSpace(req.PatchedBinary) != "" {
		cleanPat, verr := validateRegularPath(req.PatchedBinary)
		if verr != nil {
			return nil, fmt.Errorf("invalid patched_binary: %w", verr)
		}
		h, herr := hashFile(cleanPat)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash patched_binary: %w", herr)
		}
		manifest.PatchedBinaryHash = h
	}

	// 2. Write patch.diff
	if req.PatchDiff != "" {
		patchPath := filepath.Join(pkgDir, "patch.diff")
		if err := os.WriteFile(patchPath, []byte(req.PatchDiff), 0o644); err != nil {
			return nil, fmt.Errorf("failed to write patch.diff: %w", err)
		}
		h, herr := hashFile(patchPath)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash patch.diff: %w", herr)
		}
		manifest.PatchDiffHash = h
		manifest.Checksums["patch.diff"] = manifest.PatchDiffHash
		filesCreated = append(filesCreated, "patch.diff")
	}

	// 3. Stage PoV script
	if strings.TrimSpace(req.PoVScript) != "" {
		cleanPoV, verr := validateRegularPath(req.PoVScript)
		if verr != nil {
			return nil, fmt.Errorf("invalid pov_script: %w", verr)
		}
		povData, err := os.ReadFile(cleanPoV)
		if err != nil {
			return nil, fmt.Errorf("failed to read pov_script: %w", err)
		}
		povExt := filepath.Ext(cleanPoV)
		if povExt == "" || strings.ContainsAny(povExt, `/\`) {
			povExt = ".py"
		}
		povName := "pov" + povExt
		destPoV := filepath.Join(pkgDir, povName)
		if err := os.WriteFile(destPoV, povData, 0o755); err != nil {
			return nil, fmt.Errorf("failed to write %s: %w", povName, err)
		}
		h, herr := hashFile(destPoV)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash %s: %w", povName, herr)
		}
		manifest.PoVHash = h
		manifest.Checksums[povName] = manifest.PoVHash
		filesCreated = append(filesCreated, povName)
	}

	// 4. Write verification receipt
	if req.Receipt != nil {
		manifest.ReceiptID = req.Receipt.ReceiptID
		manifest.DeterministicPoVRate = req.Receipt.SuccessRate

		rcptPath := filepath.Join(pkgDir, "verification_receipt.json")
		data, err := json.MarshalIndent(req.Receipt, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("failed to serialize verification_receipt.json: %w", err)
		}
		if err := os.WriteFile(rcptPath, data, 0o644); err != nil {
			return nil, fmt.Errorf("failed to write verification_receipt.json: %w", err)
		}
		h, herr := hashFile(rcptPath)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash verification_receipt.json: %w", herr)
		}
		manifest.Checksums["verification_receipt.json"] = h
		filesCreated = append(filesCreated, "verification_receipt.json")
	}

	// 5. Write benchmark receipt
	if req.Benchmark != nil {
		manifest.CPUOverheadPct = req.Benchmark.TimeDeltaPct
		manifest.MemoryOverheadPct = req.Benchmark.RSSDeltaPct

		benchPath := filepath.Join(pkgDir, "benchmark.json")
		data, err := json.MarshalIndent(req.Benchmark, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("failed to serialize benchmark.json: %w", err)
		}
		if err := os.WriteFile(benchPath, data, 0o644); err != nil {
			return nil, fmt.Errorf("failed to write benchmark.json: %w", err)
		}
		h, herr := hashFile(benchPath)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash benchmark.json: %w", herr)
		}
		manifest.Checksums["benchmark.json"] = h
		filesCreated = append(filesCreated, "benchmark.json")
	}

	// 6. Write differential fuzzing report
	if req.Differential != nil {
		manifest.DifferentialClean = !req.Differential.RegressionDetected && !req.Differential.IncompleteFixDetected

		diffPath := filepath.Join(pkgDir, "differential_report.json")
		data, err := json.MarshalIndent(req.Differential, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("failed to serialize differential_report.json: %w", err)
		}
		if err := os.WriteFile(diffPath, data, 0o644); err != nil {
			return nil, fmt.Errorf("failed to write differential_report.json: %w", err)
		}
		h, herr := hashFile(diffPath)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash differential_report.json: %w", herr)
		}
		manifest.Checksums["differential_report.json"] = h
		filesCreated = append(filesCreated, "differential_report.json")
	}
	manifest.DualCriteriaVerified = req.Receipt != nil && req.Receipt.Verified && req.Benchmark != nil && req.Benchmark.Passed && manifest.DifferentialClean
	if len(req.ExploitChain) > 0 {
		manifest.ExploitChain = append([]string(nil), req.ExploitChain...)
		chainPath := filepath.Join(pkgDir, "exploit_chain.json")
		data, cerr := json.MarshalIndent(map[string]any{"exploit_chain": req.ExploitChain}, "", "  ")
		if cerr != nil {
			return nil, fmt.Errorf("failed to serialize exploit_chain.json: %w", cerr)
		}
		if err := os.WriteFile(chainPath, data, 0o644); err != nil {
			return nil, fmt.Errorf("failed to write exploit_chain.json: %w", err)
		}
		h, herr := hashFile(chainPath)
		if herr != nil {
			return nil, fmt.Errorf("failed to hash exploit_chain.json: %w", herr)
		}
		manifest.Checksums["exploit_chain.json"] = h
		filesCreated = append(filesCreated, "exploit_chain.json")
	}

	// 7. Write checksums.sha256
	var checksumLines []string
	for fname, hashVal := range manifest.Checksums {
		checksumLines = append(checksumLines, fmt.Sprintf("%s  %s", hashVal, fname))
	}
	sort.Strings(checksumLines)

	chkPath := filepath.Join(pkgDir, "checksums.sha256")
	if err := os.WriteFile(chkPath, []byte(strings.Join(checksumLines, "\n")+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("failed to write checksums.sha256: %w", err)
	}
	filesCreated = append(filesCreated, "checksums.sha256")

	// 8. Write manifest.json
	manifest.Files = filesCreated
	manifestPath := filepath.Join(pkgDir, "manifest.json")
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to serialize manifest.json: %w", err)
	}
	if err := os.WriteFile(manifestPath, manifestBytes, 0o644); err != nil {
		return nil, fmt.Errorf("failed to write manifest.json: %w", err)
	}
	filesCreated = append(filesCreated, "manifest.json")

	return &AIxCCPackageResult{
		PackageDir:   pkgDir,
		Manifest:     manifest,
		FilesCreated: filesCreated,
		ChecksumFile: chkPath,
		Success:      true,
	}, nil
}
