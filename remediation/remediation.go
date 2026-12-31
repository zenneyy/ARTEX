package remediation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

// PatchRequest specifies parameters for autonomous remediation and dual-criteria verification.
type PatchRequest struct {
	SourceFile            string   `json:"source_file"`             // Path to target source code file to patch
	TargetBinary          string   `json:"target_binary"`           // Path to compiled binary executable
	BuildCommand          string   `json:"build_command"`           // Command to recompile target after patching
	TestCommand           string   `json:"test_command"`            // Benign regression test suite command (Criterion 2)
	PoVScript             string   `json:"pov_script"`              // Verified PoV script that triggers the vulnerability (Criterion 1)
	VulnClass             string   `json:"vuln_class"`              // Bug class e.g. "heap-buffer-overflow", "use-after-free"
	CrashTrace            string   `json:"crash_trace,omitempty"`   // Raw AddressSanitizer/debugger crash trace
	FaultLine             int      `json:"fault_line,omitempty"`    // Exact line number where defect manifests
	CPGContext            string   `json:"cpg_context,omitempty"`   // Optional CPG root-cause slice / call-chain context
	RelatedFiles          []string `json:"related_files,omitempty"` // Optional related caller/callee/header file paths
	PrimitiveID           string   `json:"primitive_id"`            // Associated Primitive ID to update
	MaxRepairIterations   int      `json:"max_repair_iterations"`   // Max self-repair attempts (default 3)
	Unlimited             bool     `json:"unlimited,omitempty"`     // Convergence-driven unlimited iterations with stall cutoff
	StallCutoff           int      `json:"stall_cutoff,omitempty"`
	ApplyToDisk           bool     `json:"apply_to_disk"`        // Whether to apply dual-verified patch to host workspace
	OutDir                string   `json:"out_dir,omitempty"`    // Directory for output patch files
	CorpusDir             string   `json:"corpus_dir,omitempty"` // Optional corpus dir to drive post-PoV differential fuzz feedback
	PoVSeed               string   `json:"pov_seed,omitempty"`
	DiffMode              string   `json:"diff_mode,omitempty"`
	DiffCLIArgsTemplate   string   `json:"diff_cli_args_template,omitempty"`
	EnableDiffFuzz        bool     `json:"enable_diff_fuzz,omitempty"`
	DiffMaxInputs         int      `json:"diff_max_inputs,omitempty"`
	EnableBenchmarkGate   bool     `json:"enable_benchmark_gate,omitempty"`
	BenchmarkInputFile    string   `json:"benchmark_input_file,omitempty"`
	BenchmarkArgs         string   `json:"benchmark_args,omitempty"`
	BenchmarkIterations   int      `json:"benchmark_iterations,omitempty"`
	BenchmarkCPUThreshold float64  `json:"benchmark_cpu_threshold_pct,omitempty"`
	BenchmarkRSSThreshold float64  `json:"benchmark_rss_threshold_pct,omitempty"`
}

// PatchReceipt represents cryptographic and technical verification of a synthesized patch.
type PatchReceipt struct {
	ReceiptID             string            `json:"receipt_id"`
	TransactionID         string            `json:"transaction_id,omitempty"`
	FilesTouched          []string          `json:"files_touched,omitempty"`
	DualVerified          bool              `json:"dual_verified"`           // True only if ALL verification criteria pass
	PoVNeutralized        bool              `json:"pov_neutralized"`         // Criterion 1: PoV now fails / exploit defeated
	RegressionTestsPassed bool              `json:"regression_tests_passed"` // Criterion 2: Benign test suite passes cleanly
	BenchmarkPassed       bool              `json:"benchmark_passed"`        // Criterion 3: Performance/RSS overhead gate passes cleanly
	PatchDiff             string            `json:"patch_diff"`              // Unified diff format (remediation.patch)
	PatchFilePath         string            `json:"patch_file_path"`         // Absolute path to patch file
	OriginalSourceHash    string            `json:"original_source_hash"`    // SHA-256 of original source
	PatchedSourceHash     string            `json:"patched_source_hash"`     // SHA-256 of patched source
	IterationsUsed        int               `json:"iterations_used"`
	CompilationOutput     string            `json:"compilation_output,omitempty"`
	TestOutput            string            `json:"test_output,omitempty"`
	PoVOutput             string            `json:"pov_output,omitempty"`
	BenchmarkOutput       string              `json:"benchmark_output,omitempty"`
	Benchmark             *BenchmarkReceipt   `json:"benchmark,omitempty"`
	DiffFuzz              *DifferentialReport `json:"diff_fuzz,omitempty"`
	VerifiedAt            string              `json:"verified_at"`
}

// LLMRepairRequest provides AST/crash/compiler/CPG/diff context for LLM-guided patch synthesis fallback.
type LLMRepairRequest struct {
	SourceFile   string            `json:"source_file"`
	Language     string            `json:"language,omitempty"`
	ProjectDir   string            `json:"project_dir,omitempty"`
	VulnClass    string            `json:"vuln_class"`
	FaultLine    int               `json:"fault_line"`
	OriginalCode string            `json:"original_code"`
	Diagnostics  string            `json:"diagnostics"`
	CPGContext   string            `json:"cpg_context,omitempty"`
	RelatedFiles map[string]string `json:"related_files,omitempty"`
	Attempt      int               `json:"attempt"`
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

// resolveSkillScript locates a script path from ARTEX_SKILL_DIR / config.SkillDir(),
// current directory, parent directory, ARTEX_SKILLS_PATH, or /app container path.
func resolveSkillScript(parts ...string) string {
	var candidates []string
	if envDir := strings.TrimSpace(os.Getenv("ARTEX_SKILL_DIR")); envDir != "" {
		if len(parts) > 1 && parts[0] == "skills" {
			candidates = append(candidates, filepath.Join(append([]string{envDir}, parts[1:]...)...))
		} else {
			candidates = append(candidates, filepath.Join(append([]string{envDir}, parts...)...))
		}
	}
	if skillDir := strings.TrimSpace(config.SkillDir()); skillDir != "" {
		if len(parts) > 1 && parts[0] == "skills" {
			candidates = append(candidates, filepath.Join(append([]string{skillDir}, parts[1:]...)...))
		} else {
			candidates = append(candidates, filepath.Join(append([]string{skillDir}, parts...)...))
		}
	}
	candidates = append(candidates,
		filepath.Join(parts...),
		filepath.Join(append([]string{".."}, parts...)...),
	)
	if envPath := strings.TrimSpace(os.Getenv("ARTEX_SKILLS_PATH")); envPath != "" {
		if len(parts) > 1 && parts[0] == "skills" {
			candidates = append(candidates, filepath.Join(append([]string{envPath}, parts[1:]...)...))
		}
	}
	candidates = append(candidates, filepath.Join(append([]string{"/app"}, parts...)...))

	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			if abs, aerr := filepath.Abs(cand); aerr == nil {
				return abs
			}
			return cand
		}
	}
	return filepath.Join(parts...)
}

func defaultRemediationOutDir() string {
	snap := config.Snapshot()
	if v := strings.TrimSpace(snap.Config.Runner.FuzzWorkspaceDir); v != "" {
		return v
	}
	if v := strings.TrimSpace(snap.Config.Runner.TempDir); v != "" {
		return filepath.Join(v, "fuzz_workspace")
	}
	return filepath.Join(os.TempDir(), "artex_work", "fuzz_workspace")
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
		outDir = defaultRemediationOutDir()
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
	snap := config.Snapshot()
	unlimited := req.Unlimited && req.MaxRepairIterations == 0
	maxIterations := req.MaxRepairIterations
	if !unlimited && maxIterations <= 0 {
		maxIterations = 3
	}
	if unlimited {
		if backstopSec := snap.Config.Agent.MaxUnlimitedPlannerBackstopSec; backstopSec > 0 {
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Duration(backstopSec)*time.Second)
				defer cancel()
			}
		}
	}

	sandboxTimeout := 45 * time.Second
	if snap.Config.Sandbox.RunTimeoutSec > 0 {
		sandboxTimeout = time.Duration(snap.Config.Sandbox.RunTimeoutSec) * time.Second
	}
	povTimeoutSec := 10
	if snap.Config.Agent.PythonExecTimeoutSec > 0 {
		povTimeoutSec = snap.Config.Agent.PythonExecTimeoutSec
	}

	outDir := req.OutDir
	if outDir == "" {
		outDir = defaultRemediationOutDir()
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
	chosenBackend := selectRemediationBackend(ctx, e.sandboxMgr, req)

	var lastRepairFeedback string
	prevDiagDiffHash := ""
	dupDiagDiffStreak := 0
	stallLimit := req.StallCutoff
	if stallLimit <= 0 {
		stallLimit = 4
	}
	shouldAbortUnlimitedStall := func(feedback, diff string) bool {
		if !unlimited {
			return false
		}
		normFB := feedback
		if idx := strings.Index(normFB, "(iter "); idx >= 0 {
			if end := strings.Index(normFB[idx:], ")"); end > 0 {
				normFB = normFB[:idx] + "(iter _)" + normFB[idx+end+1:]
			}
		}
		if idx := strings.Index(normFB, "diff_iter_"); idx >= 0 {
			end := idx + len("diff_iter_")
			for end < len(normFB) && normFB[end] >= '0' && normFB[end] <= '9' {
				end++
			}
			normFB = normFB[:idx] + "diff_iter__" + normFB[end:]
		}
		h := sha256.Sum256([]byte(normFB + "\x00" + diff))
		sig := hex.EncodeToString(h[:])
		if sig == prevDiagDiffHash {
			dupDiagDiffStreak++
		} else {
			prevDiagDiffHash = sig
			dupDiagDiffStreak = 0
		}
		return dupDiagDiffStreak >= stallLimit-1
	}
	shouldStopOnFailure := func(iter int, feedback, diff string) bool {
		return (!unlimited && iter >= maxIterations) || shouldAbortUnlimitedStall(feedback, diff)
	}
	for iter := 1; unlimited || iter <= maxIterations; iter++ {
		if err := ctx.Err(); err != nil {
			receipt.DualVerified = false
			return receipt, err
		}
		receipt.IterationsUsed = iter
		receipt.PoVNeutralized = false
		receipt.DualVerified = false

		iterTraceFile := traceFile
		var iterFeedbackTemp string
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
				iterFeedbackTemp = fbTmp.Name()
				iterTraceFile = iterFeedbackTemp
			}
		}

		// 1. Synthesize candidate patch (skipping redundant Python AST pass on iter > 1 when LLMRepairHook is active)
		var patchRes map[string]any
		var err error
		useLLMOnly := iter > 1 && e.llmRepairHook != nil && lastRepairFeedback != ""
		if !useLLMOnly {
			patchRes, err = e.SynthesizePatch(ctx, req.SourceFile, req.FaultLine, req.VulnClass, iterTraceFile, outDir, false)
		}
		if iterFeedbackTemp != "" {
			_ = os.Remove(iterFeedbackTemp)
		}
		if err != nil && e.llmRepairHook == nil {
			return nil, fmt.Errorf("patch synthesis iteration %d failed: %w", iter, err)
		}

		patchDiff, _ := patchRes["unified_diff"].(string)
		patchFile, _ := patchRes["patch_file"].(string)
		patchedHash, _ := patchRes["patched_hash"].(string)
		if (useLLMOnly || err != nil || strings.TrimSpace(patchDiff) == "") && e.llmRepairHook != nil {
			llmDiff, lerr := e.llmRepairHook(ctx, LLMRepairRequest{
				SourceFile:   req.SourceFile,
				Language:     inferRepairLanguage(req.SourceFile),
				ProjectDir:   projDir,
				VulnClass:    req.VulnClass,
				FaultLine:    req.FaultLine,
				OriginalCode: string(origSourceBytes),
				Diagnostics:  lastRepairFeedback,
				CPGContext:   req.CPGContext,
				RelatedFiles: collectRelatedRepairFiles(projDir, req.SourceFile, req.RelatedFiles),
				Attempt:      iter,
			})
			if lerr == nil && strings.Contains(llmDiff, "@@") {
				patchDiff = llmDiff
				if patchFile == "" {
					patchFile = filepath.Join(outDir, "remediation_"+filepath.Base(req.SourceFile)+".llm.patch")
					_ = os.MkdirAll(outDir, 0o755)
				}
				_ = os.WriteFile(patchFile, []byte(patchDiff), 0o644)
			} else if lerr != nil && strings.TrimSpace(patchDiff) == "" {
				lastRepairFeedback = fmt.Sprintf("LLM_REPAIR_ERROR (iter %d): %v", iter, lerr)
				if shouldStopOnFailure(iter, lastRepairFeedback, "") {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
		}
		patchDiff = normalizeDiffPathForRoot(patchDiff, projDir, req.SourceFile)
		if strings.TrimSpace(patchDiff) == "" {
			lastRepairFeedback = fmt.Sprintf("EMPTY_PATCH_DIFF (iter %d): patch synthesizer produced an empty/no-op unified diff. Generate a non-empty unified diff fixing the root cause.", iter)
			if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
				receipt.DualVerified = false
				return receipt, nil
			}
			continue
		}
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
		if err != nil || stageRes == nil || (stageRes.HunksApplied == 0 && len(stageRes.FilesTouched) == 0) {
			_ = e.TxManager().RollbackTransaction(tx.ID)
			lastRepairFeedback = fmt.Sprintf("PATCH_STAGE_FAILURE (iter %d):\n%v\nEnsure unified diff headers match exact existing file paths and modify target code.", iter, err)
			if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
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
			Backend: chosenBackend,
			Timeout: sandboxTimeout,
		})
		if err != nil {
			_ = e.TxManager().RollbackTransaction(tx.ID)
			return nil, fmt.Errorf("failed to provision sandbox: %w", err)
		}

		// Materialize full project directory + staged VFS overlay into the sandbox so
		// headers, Makefiles, sibling source files, and relative paths all resolve intact.
		if matErr := tx.VFS.MaterializeToDir(sbx.WorkDir()); matErr != nil {
			_ = e.sandboxMgr.DestroySandbox(sbx.ID())
			_ = e.TxManager().RollbackTransaction(tx.ID)
			return nil, fmt.Errorf("failed to materialize VFS into sandbox: %w", matErr)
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
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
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
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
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
		if req.PoVScript != "" || req.EnableDiffFuzz || req.CorpusDir != "" || req.EnableBenchmarkGate || req.TargetBinary != "" {
			patchedTarget = resolvePatchedTargetBinary(projDir, sbx.WorkDir(), req.TargetBinary, buildStartedAt, strings.TrimSpace(req.BuildCommand) != "")
		}
		if req.PoVScript != "" {
			verifier := sandbox.NewPoVVerifier(e.sandboxMgr)
			povReq := sandbox.VerificationRequest{
				TargetBinary:      patchedTarget,
				PoVScript:         req.PoVScript,
				ExpectedVulnClass: req.VulnClass,
				TimeoutSec:        povTimeoutSec,
				Backend:           string(chosenBackend),
			}
			povReceipt, err := verifier.Verify(ctx, povReq)
			if err != nil {
				receipt.PoVNeutralized = false
				receipt.PoVOutput = err.Error()
				lastRepairFeedback = "POV_VERIFY_ERROR:\n" + receipt.PoVOutput
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			receipt.PoVOutput = fmt.Sprintf("PoV ExitCode: %d, Status: %s, Verified: %v", povReceipt.ExitCode, povReceipt.OracleStatus, povReceipt.Verified)
			if !povReceipt.Verified && povReceipt.OracleStatus == "EXPLOIT_FAILED" {
				receipt.PoVNeutralized = true
			} else {
				receipt.PoVNeutralized = false
				lastRepairFeedback = fmt.Sprintf("POV_STILL_EXPLOITABLE_OR_UNVERIFIED (%s):\n%s", povReceipt.OracleStatus, receipt.PoVOutput)
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
		} else {
			receipt.PoVNeutralized = true
		}

		// Optional Criterion 3: Differential Fuzz Counterexample Loop (unpatched vs patched)
		if req.EnableDiffFuzz || req.CorpusDir != "" {
			if req.TargetBinary != "" && patchedTarget == "" {
				lastRepairFeedback = "DIFFERENTIAL_FUZZ_ERROR: rebuild produced no patched target artifact in sandbox"
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			if req.TargetBinary != "" && patchedTarget != "" {
				maxIn := req.DiffMaxInputs
				if maxIn < 0 {
					maxIn = 0
				} else if maxIn == 0 {
					if req.CorpusDir != "" {
						maxIn = 750
					} else {
						maxIn = 500
					}
				}
				diffRep, derr := e.RunDifferentialFuzz(ctx, DifferentialFuzzRequest{
					UnpatchedBinary: req.TargetBinary,
					PatchedBinary:   patchedTarget,
					Mode:            req.DiffMode,
					CLIArgsTemplate: req.DiffCLIArgsTemplate,
					CorpusDir:       req.CorpusDir,
					PoVSeed:         req.PoVSeed,
					MaxInputs:       maxIn,
					OutDir:          filepath.Join(outDir, fmt.Sprintf("diff_iter_%d", iter)),
				})
				if diffRep != nil {
					receipt.DiffFuzz = diffRep
				}
				if derr != nil || diffRep == nil {
					lastRepairFeedback = fmt.Sprintf("DIFFERENTIAL_FUZZ_EXEC_ERROR: %v", derr)
					_ = e.sandboxMgr.DestroySandbox(sbx.ID())
					_ = e.TxManager().RollbackTransaction(tx.ID)
					if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
						receipt.DualVerified = false
						return receipt, nil
					}
					continue
				}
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
					if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
						receipt.DualVerified = false
						return receipt, nil
					}
					continue
				}
			}
		}

		// Criterion 3: Performance & Memory Overhead Benchmark Gate (when compiled binaries are rebuilt or explicitly enabled)
		runBench := req.EnableBenchmarkGate || (req.TargetBinary != "" && patchedTarget != "" &&
			isCompiledExecutableArtifact(req.TargetBinary) && isCompiledExecutableArtifact(patchedTarget))
		if runBench {
			if req.TargetBinary == "" || patchedTarget == "" {
				receipt.BenchmarkPassed = false
				receipt.BenchmarkOutput = "benchmark gate skipped error: missing unpatched or patched executable artifact"
				lastRepairFeedback = "BENCHMARK_GATE_ERROR: rebuild produced no patched executable artifact in sandbox"
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			iters := req.BenchmarkIterations
			if iters <= 0 {
				iters = DefaultBenchmarkIterations
			}
			cpuThr := req.BenchmarkCPUThreshold
			if cpuThr <= 0 {
				cpuThr = DefaultBenchmarkCPUPct
			}
			rssThr := req.BenchmarkRSSThreshold
			if rssThr <= 0 {
				rssThr = DefaultBenchmarkRSSPct
			}
			benchReceipt, berr := e.RunPatchBenchmark(ctx, BenchmarkRequest{
				UnpatchedBinary: req.TargetBinary,
				PatchedBinary:   patchedTarget,
				InputFile:       req.BenchmarkInputFile,
				Args:            req.BenchmarkArgs,
				Iterations:      iters,
				CPUThresholdPct: cpuThr,
				RSSThresholdPct: rssThr,
			})
			receipt.Benchmark = benchReceipt
			if berr != nil || benchReceipt == nil {
				receipt.BenchmarkPassed = false
				if berr != nil {
					receipt.BenchmarkOutput = berr.Error()
				}
				lastRepairFeedback = fmt.Sprintf("BENCHMARK_EXEC_ERROR: %v", berr)
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			receipt.BenchmarkOutput = fmt.Sprintf(
				"Status: %s, Passed: %v, TimeDelta: %.2f%% (thr %.2f%%), RSSDelta: %.2f%% (thr %.2f%%)",
				benchReceipt.Evaluation, benchReceipt.Passed, benchReceipt.TimeDeltaPct, benchReceipt.ThresholdCPUPct,
				benchReceipt.RSSDeltaPct, benchReceipt.ThresholdRSSPct,
			)
			if !benchReceipt.Passed {
				receipt.BenchmarkPassed = false
				lastRepairFeedback = "BENCHMARK_OVERHEAD_FAILURE:\n" + receipt.BenchmarkOutput
				_ = e.sandboxMgr.DestroySandbox(sbx.ID())
				_ = e.TxManager().RollbackTransaction(tx.ID)
				if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
					receipt.DualVerified = false
					return receipt, nil
				}
				continue
			}
			receipt.BenchmarkPassed = true
		} else {
			receipt.BenchmarkPassed = true
		}

		_ = e.sandboxMgr.DestroySandbox(sbx.ID())

		// If Criteria 1, 2, and 3 hold:
		if receipt.RegressionTestsPassed && receipt.PoVNeutralized && receipt.BenchmarkPassed {
			receipt.DualVerified = true

			// Generate Receipt ID
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s", receipt.OriginalSourceHash, receipt.PatchedSourceHash, time.Now().String())))
			receipt.ReceiptID = "patch_rcpt_" + hex.EncodeToString(sum[:12])

			// Apply to host workspace if requested via atomic transaction commit
			if req.ApplyToDisk {
				if _, cerr := e.TxManager().CommitTransaction(tx.ID, true); cerr != nil {
					_ = e.TxManager().RollbackTransaction(tx.ID)
					receipt.DualVerified = false
					return receipt, fmt.Errorf("atomic commit failed for verified patch: %w", cerr)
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
		} else if !receipt.BenchmarkPassed {
			lastRepairFeedback = "BENCHMARK_FAILED_ROLLBACK:\n" + receipt.BenchmarkOutput
		}
		_ = e.TxManager().RollbackTransaction(tx.ID)
		if shouldStopOnFailure(iter, lastRepairFeedback, patchDiff) {
			receipt.DualVerified = false
			return receipt, nil
		}
	}

	receipt.DualVerified = false
	return receipt, nil
}

// isCompiledExecutableArtifact verifies that path points to a regular compiled
// binary (ELF, PE, or Mach-O magic bytes + executable bit on Unix) so text
// sentinel files are not benchmarked as binaries unless EnableBenchmarkGate is set.
func isCompiledExecutableArtifact(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() < 4 {
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode()&0o111 == 0 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	// ELF (\x7fELF)
	if hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		return true
	}
	// PE (MZ)
	if hdr[0] == 'M' && hdr[1] == 'Z' && fi.Size() >= 64 {
		return true
	}
	// Mach-O (32/64 LE/BE or universal fat binary)
	switch {
	case hdr[0] == 0xfe && hdr[1] == 0xed && hdr[2] == 0xfa && (hdr[3] == 0xce || hdr[3] == 0xcf):
		return true
	case (hdr[0] == 0xce || hdr[0] == 0xcf) && hdr[1] == 0xfa && hdr[2] == 0xed && hdr[3] == 0xfe:
		return true
	case hdr[0] == 0xca && hdr[1] == 0xfe && hdr[2] == 0xba && hdr[3] == 0xbe:
		return true
	}
	return false
}

// resolvePatchedTargetBinary locates the newly compiled binary produced inside sbxDir
// so Criterion 1 verifies the patched artifact rather than the unpatched host binary.
func resolvePatchedTargetBinary(projDir, sbxDir, targetBinary string, since time.Time, mustRebuild bool) string {
	if sbxDir == "" {
		if mustRebuild {
			return ""
		}
		return targetBinary
	}
	// Prefer exact target path inside sandbox when present/rebuilt, then basename match, then newest compiled artifact.
	if targetBinary != "" {
		absProj, err1 := filepath.Abs(projDir)
		absTarget, err2 := filepath.Abs(targetBinary)
		if err1 == nil && err2 == nil {
			if rel, err := filepath.Rel(absProj, absTarget); err == nil && !strings.HasPrefix(rel, "..") {
				cand := filepath.Join(sbxDir, rel)
				if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && (!mustRebuild || !fi.ModTime().Before(since.Add(-1*time.Second))) {
					return cand
				}
			}
		}
		baseCand := filepath.Join(sbxDir, filepath.Base(targetBinary))
		if fi, err := os.Stat(baseCand); err == nil && !fi.IsDir() && (!mustRebuild || !fi.ModTime().Before(since.Add(-1*time.Second))) {
			return baseCand
		}
	}
	targetBase := filepath.Base(targetBinary)
	var baseMatchPath, newestPath string
	var baseMatchTime, newestTime time.Time
	isIgnoredExt := func(name string) bool {
		switch strings.ToLower(filepath.Ext(name)) {
		case ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".go", ".py", ".sh", ".ps1", ".bat", ".txt", ".md", ".json", ".yaml", ".yml", ".o", ".a", ".obj", ".log":
			return true
		}
		return false
	}
	_ = filepath.Walk(sbxDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || isIgnoredExt(info.Name()) {
			return nil
		}
		if info.ModTime().Before(since.Add(-1 * time.Second)) {
			return nil
		}
		isExec := info.Mode()&0o111 != 0 || strings.HasSuffix(strings.ToLower(info.Name()), ".exe")
		if targetBase != "" && info.Name() == targetBase && info.ModTime().After(baseMatchTime) {
			baseMatchPath = path
			baseMatchTime = info.ModTime()
		}
		if isExec && info.ModTime().After(newestTime) {
			newestPath = path
			newestTime = info.ModTime()
		}
		return nil
	})
	if baseMatchPath != "" {
		return baseMatchPath
	}
	if newestPath != "" {
		return newestPath
	}
	if mustRebuild {
		return ""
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
	absSlash := filepath.ToSlash(absSrc)
	rawSlash := filepath.ToSlash(filepath.Clean(sourceFile))
	lines := strings.Split(diffText, "\n")
	for i, line := range lines {
		switch {
		case line == "--- a/"+base || line == "--- "+base || line == "--- a/"+absSlash || line == "--- "+absSlash || line == "--- a/"+rawSlash || line == "--- "+rawSlash:
			lines[i] = "--- a/" + slashRel
		case line == "+++ b/"+base || line == "+++ "+base || line == "+++ b/"+absSlash || line == "+++ "+absSlash || line == "+++ b/"+rawSlash || line == "+++ "+rawSlash:
			lines[i] = "+++ b/" + slashRel
		}
	}
	return strings.Join(lines, "\n")
}

var (
	dockerToolProbeMu    sync.Mutex
	dockerToolProbeCache = map[string]bool{}
)

// selectRemediationBackend avoids picking a bare Docker image (such as ubuntu:24.04)
// when the build/test/PoV pipeline requires host runtimes (python3, gcc, etc.) absent
// from the container image, falling back to process_jail when available.
func selectRemediationBackend(ctx context.Context, mgr *sandbox.SandboxManager, req PatchRequest) sandbox.BackendType {
	if mgr == nil {
		return ""
	}
	for _, raw := range []string{
		os.Getenv("ARTEX_SANDBOX_BACKEND"),
		config.Snapshot().Config.Sandbox.PreferredBackend,
	} {
		if strings.TrimSpace(raw) != "" {
			return mgr.DefaultBackend()
		}
	}
	def := mgr.DefaultBackend()
	if def != sandbox.BackendDocker {
		return def
	}
	hasProcessJail := false
	for _, b := range mgr.AvailableBackends() {
		if b == sandbox.BackendProcessJail {
			hasProcessJail = true
			break
		}
	}
	if !hasProcessJail {
		return def
	}

	needed := make([]string, 0, 3)
	for _, cmdStr := range []string{req.BuildCommand, req.TestCommand} {
		args := splitCommandArgs(cmdStr)
		if len(args) == 0 {
			continue
		}
		prog := strings.TrimSpace(args[0])
		if prog == "" || strings.HasPrefix(prog, ".") || strings.ContainsAny(prog, `/\`) {
			continue
		}
		needed = append(needed, prog)
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(req.PoVScript)), ".py") {
		needed = append(needed, "python3")
	}

	for _, tool := range needed {
		if !dockerImageHasTool(ctx, mgr, tool) {
			return sandbox.BackendProcessJail
		}
	}
	return def
}

func dockerImageHasTool(ctx context.Context, mgr *sandbox.SandboxManager, tool string) bool {
	dockerToolProbeMu.Lock()
	if ok, cached := dockerToolProbeCache[tool]; cached {
		dockerToolProbeMu.Unlock()
		return ok
	}
	dockerToolProbeMu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	has := false
	if sbx, err := mgr.CreateSandbox(sandbox.SandboxConfig{
		Backend: sandbox.BackendDocker,
		Timeout: 4 * time.Second,
	}); err == nil {
		res, execErr := sbx.Execute(probeCtx, []string{"sh", "-c", "command -v -- \"$1\" >/dev/null 2>&1", "sh", tool}, nil, nil)
		has = execErr == nil && res != nil && res.ExitCode == 0
		_ = mgr.DestroySandbox(sbx.ID())
	}

	dockerToolProbeMu.Lock()
	dockerToolProbeCache[tool] = has
	dockerToolProbeMu.Unlock()
	return has
}

func inferRepairLanguage(path string) string {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".c", ".h":
		return "c"
	case ".cpp", ".cc", ".cxx", ".hpp":
		return "cpp"
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".java":
		return "java"
	case ".kt":
		return "kotlin"
	case ".rs":
		return "rust"
	case ".php":
		return "php"
	case ".rb":
		return "ruby"
	case ".cs":
		return "csharp"
	case ".swift":
		return "swift"
	case ".sh":
		return "bash"
	default:
		return "text"
	}
}

func collectRelatedRepairFiles(projDir, sourceFile string, related []string) map[string]string {
	if len(related) == 0 {
		return nil
	}
	absRoot, rErr := filepath.Abs(projDir)
	absSrc, _ := filepath.Abs(sourceFile)
	out := make(map[string]string)
	for _, rawPath := range related {
		if len(out) >= 6 {
			break
		}
		p := strings.TrimSpace(rawPath)
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) && rErr == nil {
			p = filepath.Join(absRoot, p)
		}
		absP, pErr := filepath.Abs(p)
		if pErr != nil || absP == absSrc {
			continue
		}
		if rErr == nil && !isWithinBase(absRoot, absP) {
			continue
		}
		if info, lerr := os.Lstat(absP); lerr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 1<<20 {
			continue
		}
		data, err := os.ReadFile(absP)
		if err != nil {
			continue
		}
		rel := filepath.Base(absP)
		if rErr == nil {
			if r, relErr := filepath.Rel(absRoot, absP); relErr == nil && !strings.HasPrefix(r, "..") {
				rel = filepath.ToSlash(r)
			}
		}
		const maxSnippet = 8000
		if len(data) > maxSnippet {
			data = data[:maxSnippet]
		}
		out[rel] = string(data)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
