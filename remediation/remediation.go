package remediation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// PatchRequest specifies parameters for autonomous remediation and dual-criteria verification.
type PatchRequest struct {
	SourceFile          string `json:"source_file"`           // Path to target source code file to patch
	TargetBinary        string `json:"target_binary"`         // Path to compiled binary executable
	BuildCommand        string `json:"build_command"`         // Command to recompile target after patching
	TestCommand         string `json:"test_command"`          // Benign regression test suite command (Criterion 2)
	PoVScript           string `json:"pov_script"`            // Verified PoV script that triggers the vulnerability (Criterion 1)
	VulnClass           string `json:"vuln_class"`            // Bug class e.g. "heap-buffer-overflow", "use-after-free"
	CrashTrace          string `json:"crash_trace,omitempty"` // Raw AddressSanitizer/debugger crash trace
	FaultLine           int    `json:"fault_line,omitempty"`  // Exact line number where defect manifests
	PrimitiveID         string `json:"primitive_id"`          // Associated Primitive ID to update
	MaxRepairIterations int    `json:"max_repair_iterations"` // Max self-repair attempts (default 3)
	ApplyToDisk         bool   `json:"apply_to_disk"`         // Whether to apply dual-verified patch to host workspace
	OutDir              string `json:"out_dir,omitempty"`     // Directory for output patch files
}

// PatchReceipt represents cryptographic and technical verification of a synthesized patch.
type PatchReceipt struct {
	ReceiptID             string   `json:"receipt_id"`
	TransactionID         string   `json:"transaction_id,omitempty"`
	FilesTouched          []string `json:"files_touched,omitempty"`
	DualVerified          bool     `json:"dual_verified"`           // True only if BOTH Criterion 1 and Criterion 2 pass
	PoVNeutralized        bool     `json:"pov_neutralized"`         // Criterion 1: PoV now fails / exploit defeated
	RegressionTestsPassed bool     `json:"regression_tests_passed"` // Criterion 2: Benign test suite passes cleanly
	PatchDiff             string   `json:"patch_diff"`              // Unified diff format (remediation.patch)
	PatchFilePath         string   `json:"patch_file_path"`         // Absolute path to patch file
	OriginalSourceHash    string   `json:"original_source_hash"`    // SHA-256 of original source
	PatchedSourceHash     string   `json:"patched_source_hash"`     // SHA-256 of patched source
	IterationsUsed        int      `json:"iterations_used"`
	CompilationOutput     string   `json:"compilation_output,omitempty"`
	TestOutput            string   `json:"test_output,omitempty"`
	PoVOutput             string   `json:"pov_output,omitempty"`
	VerifiedAt            string   `json:"verified_at"`
}

// RemediationEngine automates patch synthesis and DARPA AIxCC dual-criteria verification.
type RemediationEngine struct {
	sandboxMgr *sandbox.SandboxManager
	txMgr      *TransactionManager
}

// NewRemediationEngine creates a new RemediationEngine instance.
func NewRemediationEngine(mgr *sandbox.SandboxManager) *RemediationEngine {
	if mgr == nil {
		mgr = sandbox.NewSandboxManager()
	}
	return &RemediationEngine{
		sandboxMgr: mgr,
		txMgr:      DefaultTxManager,
	}
}

// TxManager returns the active TransactionManager.
func (e *RemediationEngine) TxManager() *TransactionManager {
	if e.txMgr == nil {
		e.txMgr = DefaultTxManager
	}
	return e.txMgr
}

// resolveSkillScript locates a script path either from current directory, parent directory, or /app container path.
func resolveSkillScript(parts ...string) string {
	p := filepath.Join(parts...)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	parentP := filepath.Join(append([]string{".."}, parts...)...)
	if _, err := os.Stat(parentP); err == nil {
		return parentP
	}
	appP := filepath.Join(append([]string{"/app"}, parts...)...)
	if _, err := os.Stat(appP); err == nil {
		return appP
	}
	if envPath := os.Getenv("ARTEX_SKILLS_PATH"); envPath != "" {
		if len(parts) > 1 && parts[0] == "skills" {
			customP := filepath.Join(append([]string{envPath}, parts[1:]...)...)
			if _, err := os.Stat(customP); err == nil {
				return customP
			}
		}
	}
	return p
}

// SynthesizePatch invokes the Python AST patch synthesizer script to generate a minimal surgical diff.
func (e *RemediationEngine) SynthesizePatch(ctx context.Context, sourceFile string, line int, vulnClass, traceFile, outDir string, apply bool) (map[string]any, error) {
	scriptPath := resolveSkillScript("skills", "remediation", "scripts", "patch_synthesizer.py")
	args := []string{
		scriptPath,
		"--source-file", sourceFile,
		"--vuln-class", vulnClass,
	}
	if line > 0 {
		args = append(args, "--line", strconv.Itoa(line))
	}
	if traceFile != "" {
		args = append(args, "--trace-file", traceFile)
	}
	if outDir != "" {
		args = append(args, "--out-dir", outDir)
	}
	if apply {
		args = append(args, "--apply")
	}

	cmd := sandbox.CommandContext(ctx, sandbox.ResolvePythonBin(), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("patch synthesizer failed: %v\noutput: %s", err, string(out))
	}

	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("invalid synthesizer json output: %w\nraw: %s", err, string(out))
	}

	return res, nil
}

// VerifyDualCriteria executes the complete DARPA AIxCC dual-criteria verification gate:
//   - Stages patch into an in-memory transactional VFS overlay (zero disk contamination).
//   - Materializes shadow workspace for compilation and testing.
//   - Rebuilds target with BuildCommand.
//   - Criterion 2: Runs TestCommand (benign regression suite). MUST PASS (Exit 0).
//   - Criterion 1: Runs PoVScript. MUST FAIL (PoV neutralized).
//   - Atomic commit on success if ApplyToDisk=true, otherwise atomic rollback.
func (e *RemediationEngine) VerifyDualCriteria(ctx context.Context, req PatchRequest) (*PatchReceipt, error) {
	maxIterations := req.MaxRepairIterations
	if maxIterations <= 0 {
		maxIterations = 3
	}

	outDir := req.OutDir
	if outDir == "" {
		outDir = "./fuzz_workspace"
	}

	receipt := &PatchReceipt{
		VerifiedAt: time.Now().UTC().Format(time.RFC3339),
	}

	// Read and hash original source
	origSourceBytes, err := os.ReadFile(req.SourceFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read source file: %w", err)
	}
	origHash := sha256.Sum256(origSourceBytes)
	receipt.OriginalSourceHash = hex.EncodeToString(origHash[:])

	// Optional crash trace temp file for line extraction
	var traceFile string
	if req.CrashTrace != "" {
		tmpTrace, err := os.CreateTemp("", "trace_*.txt")
		if err == nil {
			_, _ = tmpTrace.WriteString(req.CrashTrace)
			_ = tmpTrace.Close()
			traceFile = tmpTrace.Name()
			defer os.Remove(traceFile)
		}
	}

	// Base project dir for transactional VFS
	projDir := filepath.Dir(req.SourceFile)
	if projDir == "" || projDir == "." {
		projDir, _ = os.Getwd()
	}

	for iter := 1; iter <= maxIterations; iter++ {
		receipt.IterationsUsed = iter

		// 1. Synthesize candidate patch
		patchRes, err := e.SynthesizePatch(ctx, req.SourceFile, req.FaultLine, req.VulnClass, traceFile, outDir, false)
		if err != nil {
			return nil, fmt.Errorf("patch synthesis iteration %d failed: %w", iter, err)
		}

		patchDiff, _ := patchRes["unified_diff"].(string)
		patchFile, _ := patchRes["patch_file"].(string)
		receipt.PatchDiff = patchDiff
		receipt.PatchFilePath = patchFile
		receipt.PatchedSourceHash, _ = patchRes["patched_hash"].(string)

		// 2. Begin in-memory VFS transaction
		tx, err := e.TxManager().BeginTransaction(projDir)
		if err != nil {
			return nil, fmt.Errorf("failed to begin VFS transaction: %w", err)
		}
		receipt.TransactionID = tx.ID

		// 3. Stage candidate patch into in-memory VFS (disk untouched)
		stageRes, err := e.TxManager().StageDiff(tx.ID, patchDiff)
		if err != nil {
			_ = e.TxManager().RollbackTransaction(tx.ID)
			if iter == maxIterations {
				receipt.DualVerified = false
				return receipt, nil
			}
			continue
		}
		receipt.FilesTouched = stageRes.FilesTouched

		// 4. Provision Ephemeral Sandbox for Compilation and Testing
		sbx, err := e.sandboxMgr.CreateSandbox(sandbox.SandboxConfig{
			Timeout: 45 * time.Second,
		})
		if err != nil {
			_ = e.TxManager().RollbackTransaction(tx.ID)
			return nil, fmt.Errorf("failed to provision sandbox: %w", err)
		}

		// Materialize full project directory + staged VFS overlay into the sandbox so
		// headers, Makefiles, sibling source files, and relative paths all resolve intact.
		if matErr := tx.VFS.MaterializeToDir(sbx.WorkDir()); matErr != nil {
			patchedBytes, err := tx.VFS.ReadFile(filepath.Base(req.SourceFile))
			if err != nil {
				patchedBytes, err = tx.VFS.ReadFile(req.SourceFile)
				if err != nil {
					patchedBytes = origSourceBytes
				}
			}
			_ = sbx.WriteFile(filepath.Base(req.SourceFile), patchedBytes, 0o644)
		}

		buildStartedAt := time.Now().Add(-10 * time.Millisecond)

		// 5. Compilation Rebuild Gate
		if req.BuildCommand != "" {
			buildArgs := splitCommandArgs(req.BuildCommand)
			buildRes, err := sbx.Execute(ctx, buildArgs, nil, nil)
			if err != nil || buildRes.ExitCode != 0 {
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if buildRes != nil {
					receipt.CompilationOutput = string(buildRes.Stderr)
				} else if err != nil {
					receipt.CompilationOutput = err.Error()
				}
				if iter == maxIterations {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			receipt.CompilationOutput = string(buildRes.Stdout)
		}

		// 6. Criterion 2: Functional Non-Regression Gate (Benign test suite)
		// MUST PASS (Exit 0)
		if req.TestCommand != "" {
			testArgs := splitCommandArgs(req.TestCommand)
			testRes, err := sbx.Execute(ctx, testArgs, nil, nil)
			if err != nil || testRes.ExitCode != 0 {
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				receipt.RegressionTestsPassed = false
				if testRes != nil {
					receipt.TestOutput = string(testRes.Stderr)
				} else if err != nil {
					receipt.TestOutput = err.Error()
				}
				if iter == maxIterations {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			receipt.RegressionTestsPassed = true
			receipt.TestOutput = string(testRes.Stdout)
		} else {
			receipt.RegressionTestsPassed = true
		}

		// 7. Criterion 1: PoV Neutralization Gate
		// MUST FAIL (PoV must NOT trigger exploitation) against the REBUILT PATCHED binary.
		if req.PoVScript != "" {
			patchedTarget := resolvePatchedTargetBinary(projDir, sbx.WorkDir(), req.TargetBinary, buildStartedAt)
			verifier := sandbox.NewPoVVerifier(e.sandboxMgr)
			povReq := sandbox.VerificationRequest{
				TargetBinary:      patchedTarget,
				PoVScript:         req.PoVScript,
				ExpectedVulnClass: req.VulnClass,
				TimeoutSec:        10,
			}
			povReceipt, err := verifier.Verify(ctx, povReq)
			if err != nil {
				receipt.PoVOutput = err.Error()
			} else {
				receipt.PoVOutput = fmt.Sprintf("PoV ExitCode: %d, Status: %s, Verified: %v", povReceipt.ExitCode, povReceipt.OracleStatus, povReceipt.Verified)
				if !povReceipt.Verified {
					receipt.PoVNeutralized = true
				} else {
					receipt.PoVNeutralized = false
					_ = e.sandboxMgr.DestroySandbox(sbx.ID())
					_ = e.TxManager().RollbackTransaction(tx.ID)
					if iter == maxIterations {
						receipt.DualVerified = false
						return receipt, nil
					}
					continue
				}
			}
		} else {
			receipt.PoVNeutralized = true
		}

		_ = e.sandboxMgr.DestroySandbox(sbx.ID())

		// If BOTH Criterion 1 and Criterion 2 hold:
		if receipt.RegressionTestsPassed && receipt.PoVNeutralized {
			receipt.DualVerified = true

			// Generate Receipt ID
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s", receipt.OriginalSourceHash, receipt.PatchedSourceHash, time.Now().String())))
			receipt.ReceiptID = "patch_rcpt_" + hex.EncodeToString(sum[:12])

			// Apply to host workspace if requested via atomic transaction commit
			if req.ApplyToDisk {
				_, err = e.TxManager().CommitTransaction(tx.ID, true)
				if err != nil {
					// Fallback to legacy applicator if needed
					_, _ = e.SynthesizePatch(ctx, req.SourceFile, req.FaultLine, req.VulnClass, traceFile, outDir, true)
				}
			} else {
				// Rollback in-memory VFS cleanly
				_ = e.TxManager().RollbackTransaction(tx.ID)
			}

			return receipt, nil
		}

		_ = e.TxManager().RollbackTransaction(tx.ID)
	}

	receipt.DualVerified = false
	return receipt, nil
}

// applyDiffToBuffer parses a unified diff and applies it to a byte buffer using the multi-hunk diff engine.
func (e *RemediationEngine) applyDiffToBuffer(orig []byte, diffStr string) ([]byte, error) {
	ud, err := ParseUnifiedDiff(diffStr)
	if err != nil || len(ud.Patches) == 0 {
		return orig, err
	}

	// Apply first matching patch
	res, err := ApplyPatch(orig, ud.Patches[0], 3)
	if err != nil {
		return orig, err
	}
	return res.PatchedBytes, nil
}

// resolvePatchedTargetBinary locates the newly compiled binary produced inside sbxDir
// so Criterion 1 verifies the patched artifact rather than the unpatched host binary.
func resolvePatchedTargetBinary(projDir, sbxDir, targetBinary string, since time.Time) string {
	if sbxDir == "" {
		return targetBinary
	}
	if targetBinary != "" {
		absProj, err1 := filepath.Abs(projDir)
		absTarget, err2 := filepath.Abs(targetBinary)
		if err1 == nil && err2 == nil {
			if rel, err := filepath.Rel(absProj, absTarget); err == nil && !strings.HasPrefix(rel, "..") {
				cand := filepath.Join(sbxDir, rel)
				if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
					return cand
				}
			}
		}
		baseCand := filepath.Join(sbxDir, filepath.Base(targetBinary))
		if fi, err := os.Stat(baseCand); err == nil && !fi.IsDir() {
			return baseCand
		}
	}

	// Scan for newly modified/created executable artifacts in sandbox WorkDir.
	var newestPath string
	var newestTime time.Time
	_ = filepath.Walk(sbxDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if info.ModTime().Before(since) {
			return nil
		}
		isExec := info.Mode()&0o111 != 0 || strings.HasSuffix(strings.ToLower(info.Name()), ".exe")
		if isExec && info.ModTime().After(newestTime) {
			newestPath = path
			newestTime = info.ModTime()
		}
		return nil
	})
	if newestPath != "" {
		return newestPath
	}
	return targetBinary
}

// splitCommandArgs splits a command string into argv tokens respecting single and
// double quoted segments without relying on a host shell.
func splitCommandArgs(cmd string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	inToken := false

	for _, r := range cmd {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
		case r == '\'' || r == '"':
			quote = r
			inToken = true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}
