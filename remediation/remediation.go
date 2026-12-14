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
	CorpusDir           string `json:"corpus_dir,omitempty"`  // Optional corpus dir to drive post-PoV differential fuzz feedback
	EnableDiffFuzz      bool   `json:"enable_diff_fuzz,omitempty"`
	DiffMaxInputs       int    `json:"diff_max_inputs,omitempty"`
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

// LLMRepairRequest provides AST/crash/compiler/diff context for LLM-guided patch synthesis fallback.
type LLMRepairRequest struct {
	SourceFile   string `json:"source_file"`
	VulnClass    string `json:"vuln_class"`
	FaultLine    int    `json:"fault_line"`
	OriginalCode string `json:"original_code"`
	Diagnostics  string `json:"diagnostics"`
	Attempt      int    `json:"attempt"`
}

// LLMRepairFunc returns a unified diff patch targeting SourceFile when structural AST synthesis falls short.
type LLMRepairFunc func(ctx context.Context, req LLMRepairRequest) (unifiedDiff string, err error)

// RemediationEngine automates patch synthesis and DARPA AIxCC dual-criteria verification.
type RemediationEngine struct {
	sandboxMgr    *sandbox.SandboxManager
	txMgr         *TransactionManager
	llmRepairHook LLMRepairFunc
}

// SetLLMRepairHook registers an LLM-backed patch repair fallback invoked after deterministic AST repair fails or returns an empty diff.
func (e *RemediationEngine) SetLLMRepairHook(fn LLMRepairFunc) {
	if e != nil {
		e.llmRepairHook = fn
	}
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
	if outDir == "" {
		outDir = filepath.Join(os.TempDir(), "artex_work", "fuzz_workspace")
	}
	args = append(args, "--out-dir", outDir)
	if apply {
		args = append(args, "--apply")
	}

	out, err := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args:    args,
	})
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
		outDir = filepath.Join(os.TempDir(), "artex_work", "fuzz_workspace")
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

	// Base project dir for transactional VFS (discover multi-dir build root without escaping tmp/root)
	projDir := resolveProjectBuildRoot(req.SourceFile)

	var lastRepairFeedback string
	for iter := 1; iter <= maxIterations; iter++ {
		receipt.IterationsUsed = iter
		receipt.PoVNeutralized = false
		receipt.DualVerified = false

		iterTraceFile := traceFile
		if lastRepairFeedback != "" {
			if fbTmp, fbErr := os.CreateTemp("", "repair_feedback_*.txt"); fbErr == nil {
				if traceFile != "" {
					if origTrace, rErr := os.ReadFile(traceFile); rErr == nil {
						_, _ = fbTmp.Write(origTrace)
						_, _ = fbTmp.WriteString("\n\n")
					}
				}
				_, _ = fbTmp.WriteString("=== PREVIOUS REPAIR ITERATION FAILURE DIAGNOSTICS ===\n")
				_, _ = fbTmp.WriteString(lastRepairFeedback)
				_ = fbTmp.Close()
				iterTraceFile = fbTmp.Name()
				defer os.Remove(iterTraceFile)
			}
		}

		// 1. Synthesize candidate patch (with LLM repair fallback on failed retry iterations or empty structural diff)
		patchRes, err := e.SynthesizePatch(ctx, req.SourceFile, req.FaultLine, req.VulnClass, iterTraceFile, outDir, false)
		if err != nil && e.llmRepairHook == nil {
			return nil, fmt.Errorf("patch synthesis iteration %d failed: %w", iter, err)
		}

		patchDiff, _ := patchRes["unified_diff"].(string)
		patchFile, _ := patchRes["patch_file"].(string)
		patchedHash, _ := patchRes["patched_hash"].(string)
		if (err != nil || strings.TrimSpace(patchDiff) == "" || (iter > 1 && lastRepairFeedback != "")) && e.llmRepairHook != nil {
			if llmDiff, lerr := e.llmRepairHook(ctx, LLMRepairRequest{
				SourceFile:   req.SourceFile,
				VulnClass:    req.VulnClass,
				FaultLine:    req.FaultLine,
				OriginalCode: string(origSourceBytes),
				Diagnostics:  lastRepairFeedback,
				Attempt:      iter,
			}); lerr == nil && strings.Contains(llmDiff, "@@") {
				patchDiff = llmDiff
				if patchFile == "" {
					patchFile = filepath.Join(outDir, "remediation_"+filepath.Base(req.SourceFile)+".llm.patch")
					_ = os.MkdirAll(outDir, 0o755)
				}
				_ = os.WriteFile(patchFile, []byte(patchDiff), 0o644)
			}
		}
		patchDiff = normalizeDiffPathForRoot(patchDiff, projDir, req.SourceFile)
		receipt.PatchDiff = patchDiff
		receipt.PatchFilePath = patchFile
		receipt.PatchedSourceHash = patchedHash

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
			lastRepairFeedback = fmt.Sprintf("PATCH_STAGE_FAILURE (iter %d):\n%v\nEnsure unified diff headers match exact existing file paths and lines.", iter, err)
			if iter == maxIterations {
				receipt.DualVerified = false
				return receipt, nil
			}
			continue
		}
		receipt.FilesTouched = stageRes.FilesTouched
		for _, candRel := range append(append([]string(nil), stageRes.FilesTouched...), req.SourceFile, filepath.Base(req.SourceFile)) {
			if strings.TrimSpace(candRel) == "" {
				continue
			}
			if stagedBytes, rerr := tx.VFS.ReadFile(candRel); rerr == nil && len(stagedBytes) > 0 {
				sum := sha256.Sum256(stagedBytes)
				receipt.PatchedSourceHash = hex.EncodeToString(sum[:])
				break
			}
		}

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
				lastRepairFeedback = "BUILD_FAILURE:\n" + receipt.CompilationOutput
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
				lastRepairFeedback = "REGRESSION_TEST_FAILURE:\n" + receipt.TestOutput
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

		// 7. Criterion 1: PoV Neutralization Gate + Optional Differential Fuzz Counterexample Check
		// MUST FAIL (PoV must NOT trigger exploitation) against the REBUILT PATCHED binary.
		var patchedTarget string
		if req.PoVScript != "" || req.EnableDiffFuzz || req.CorpusDir != "" {
			patchedTarget = resolvePatchedTargetBinary(projDir, sbx.WorkDir(), req.TargetBinary, buildStartedAt)
		}
		if req.PoVScript != "" {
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
				if !povReceipt.Verified && povReceipt.OracleStatus == "EXPLOIT_FAILED" {
					receipt.PoVNeutralized = true
				} else {
					receipt.PoVNeutralized = false
					lastRepairFeedback = fmt.Sprintf("POV_STILL_EXPLOITABLE_OR_UNVERIFIED (%s):\n%s", povReceipt.OracleStatus, receipt.PoVOutput)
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

		// Optional Criterion 3: Differential Fuzz Counterexample Loop (unpatched vs patched)
		if (req.EnableDiffFuzz || req.CorpusDir != "") && req.TargetBinary != "" && patchedTarget != "" {
			maxIn := req.DiffMaxInputs
			if maxIn <= 0 {
				if req.CorpusDir != "" {
					maxIn = 750
				} else {
					maxIn = 500
				}
			}
			if diffRep, derr := e.RunDifferentialFuzz(ctx, DifferentialFuzzRequest{
				UnpatchedBinary: req.TargetBinary,
				PatchedBinary:   patchedTarget,
				CorpusDir:       req.CorpusDir,
				MaxInputs:       maxIn,
				OutDir:          filepath.Join(outDir, fmt.Sprintf("diff_iter_%d", iter)),
			}); derr == nil && diffRep != nil {
				if diffRep.IncompleteFixDetected || diffRep.RegressionDetected {
					receipt.PoVNeutralized = !diffRep.IncompleteFixDetected
					receipt.RegressionTestsPassed = !diffRep.RegressionDetected
					lastRepairFeedback = fmt.Sprintf(
						"DIFFERENTIAL_FUZZ_COUNTEREXAMPLE:\nIncompleteFix=%v Regression=%v DivergenceCount=%d IncompleteSeeds=%v RegressionSeeds=%v",
						diffRep.IncompleteFixDetected, diffRep.RegressionDetected, diffRep.DivergenceCount,
						diffRep.IncompleteFixSeeds, diffRep.RegressionSeeds,
					)
					_ = e.sandboxMgr.DestroySandbox(sbx.ID())
					_ = e.TxManager().RollbackTransaction(tx.ID)
					if iter == maxIterations {
						receipt.DualVerified = false
						return receipt, nil
					}
					continue
				}
			}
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

		if !receipt.PoVNeutralized {
			lastRepairFeedback = "POV_STILL_EXPLOITABLE_ROLLBACK:\n" + receipt.PoVOutput
		} else if !receipt.RegressionTestsPassed {
			lastRepairFeedback = "REGRESSION_FAILED_ROLLBACK:\n" + receipt.TestOutput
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

// resolveProjectBuildRoot walks upward from sourceFile's directory (up to 4 levels,
// without escaping /tmp or root) to find the enclosing build root so multi-directory
// projects materialize headers, Makefiles, and modules into the shadow sandbox.
func resolveProjectBuildRoot(sourceFile string) string {
	dir := filepath.Dir(sourceFile)
	if dir == "" || dir == "." {
		dir, _ = os.Getwd()
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	markers := []string{
		"Makefile", "CMakeLists.txt", "meson.build", "go.mod",
		"Cargo.toml", "pom.xml", "build.gradle", "package.json", "pyproject.toml",
	}
	tmpRoot := filepath.Clean(os.TempDir())
	cur := absDir
	for step := 0; step < 5; step++ {
		cleanCur := filepath.Clean(cur)
		if cleanCur == "/" || cleanCur == tmpRoot || cleanCur == filepath.Dir(cleanCur) {
			break
		}
		for _, m := range markers {
			if _, statErr := os.Stat(filepath.Join(cleanCur, m)); statErr == nil {
				return cleanCur
			}
		}
		cur = filepath.Dir(cleanCur)
	}
	return absDir
}

// normalizeDiffPathForRoot aligns basename diff headers (from single-file patchers)
// with the file's path relative to the enclosing multi-directory VFS root.
func normalizeDiffPathForRoot(diffText, projDir, sourceFile string) string {
	absRoot, err1 := filepath.Abs(projDir)
	absSrc, err2 := filepath.Abs(sourceFile)
	if err1 != nil || err2 != nil {
		return diffText
	}
	rel, err := filepath.Rel(absRoot, absSrc)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return diffText
	}
	slashRel := filepath.ToSlash(rel)
	base := filepath.Base(absSrc)
	if slashRel == base {
		return diffText
	}
	lines := strings.Split(diffText, "\n")
	for i, line := range lines {
		switch {
		case line == "--- a/"+base || line == "--- "+base:
			lines[i] = "--- a/" + slashRel
		case line == "+++ b/"+base || line == "+++ "+base:
			lines[i] = "+++ b/" + slashRel
		}
	}
	return strings.Join(lines, "\n")
}
