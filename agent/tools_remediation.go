package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/remediation"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	appliedPatchTxMu     sync.Mutex
	appliedPatchTxByFile = map[string]string{}
)

// remediationSynthesizePatch generates a minimal surgical unified diff patch for a defect.
func (t *ToolSet) remediationSynthesizePatch() actool.CoreTool {
	return writeTool(
		"remediation_synthesize_patch",
		"Autonomously analyze a vulnerable source code file, pinpoint the defect from AddressSanitizer stack frames or CPG taint sinks, and synthesize a minimal, semantically sound surgical unified diff patch (bounds check, pointer nulling, format string hardening).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"source_file": map[string]any{
					"type":        "string",
					"description": "Path to the target source code file to patch.",
				},
				"line": map[string]any{
					"type":        "integer",
					"description": "Fault line number where the defect manifests (1-indexed).",
				},
				"vuln_class": map[string]any{
					"type":        "string",
					"description": "Vulnerability class (e.g. heap-buffer-overflow, use-after-free, out-of-bounds, format-string).",
				},
				"trace_text": map[string]any{
					"type":        "string",
					"description": "Optional AddressSanitizer or debugger crash trace to extract exact fault line.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Directory to save generated patch file.",
				},
				"apply": map[string]any{
					"type":        "boolean",
					"description": "Whether to immediately apply the patch to the source file on disk.",
				},
			},
			"required": []any{"source_file", "vuln_class"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				SourceFile string `json:"source_file"`
				Line       int    `json:"line"`
				VulnClass  string `json:"vuln_class"`
				TraceText  string `json:"trace_text"`
				OutDir     string `json:"out_dir"`
				Apply      bool   `json:"apply"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.SourceFile, pErr = t.resolveConfinedBinToolPath(ctx, in.SourceFile, "", in.Apply); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutDir != "" {
				if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			var traceFile string
			if in.TraceText != "" {
				tmpTrace, err := os.CreateTemp("", "trace_*.txt")
				if err == nil {
					_, _ = tmpTrace.WriteString(in.TraceText)
					_ = tmpTrace.Close()
					traceFile = tmpTrace.Name()
					defer os.Remove(traceFile)
				}
			}

			eng := t.RemediationEng()
			res, err := eng.SynthesizePatch(ctx, in.SourceFile, in.Line, in.VulnClass, traceFile, in.OutDir, in.Apply)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			return jsonResult(res)
		},
	)
}

// remediationVerifyDualCriteria executes the DARPA AIxCC Dual-Criteria Verification Gate.
func (t *ToolSet) remediationVerifyDualCriteria() actool.CoreTool {
	return writeTool(
		"remediation_verify_dual_criteria",
		"Subject a candidate patch to the DARPA AIxCC Dual-Criteria Verification Gate inside an isolated sandbox: (1) Criterion 1: Does the patch neutralize the PoV (PoV now fails without sanitizer crash)? (2) Criterion 2: Does the target's benign regression test suite pass with 100% success? Promotes the Primitive's status to 'remediated' in PostgreSQL upon dual success.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"source_file": map[string]any{
					"type":        "string",
					"description": "Path to original source file being patched.",
				},
				"target_binary": map[string]any{
					"type":        "string",
					"description": "Path to compiled binary executable.",
				},
				"build_command": map[string]any{
					"type":        "string",
					"description": "Build command to recompile target with patch applied (e.g. 'clang -O1 -g ...').",
				},
				"test_command": map[string]any{
					"type":        "string",
					"description": "Benign regression test suite command (Criterion 2). Must pass with Exit 0.",
				},
				"pov_script": map[string]any{
					"type":        "string",
					"description": "Verified PoV script that triggers the vulnerability (Criterion 1). Must fail after patch.",
				},
				"vuln_class": map[string]any{
					"type":        "string",
					"description": "Vulnerability class of the defect.",
				},
				"crash_trace": map[string]any{
					"type":        "string",
					"description": "Optional AddressSanitizer or debugger crash trace for fault-line localization.",
				},
				"fault_line": map[string]any{
					"type":        "integer",
					"description": "Line number where defect manifests.",
				},
				"primitive_id": map[string]any{
					"type":        "string",
					"description": "Associated Primitive ID to promote to 'remediated' upon successful dual verification.",
				},
				"max_repair_iterations": map[string]any{
					"type":        "integer",
					"description": "Max self-repair loop iterations on test or PoV failure (default 3).",
				},
				"apply_to_disk": map[string]any{
					"type":        "boolean",
					"description": "Whether to permanently apply the verified patch to host source upon success.",
				},
				"enable_diff_fuzz": map[string]any{
					"type":        "boolean",
					"description": "Enable differential fuzzing counterexample loop (unpatched vs patched) after PoV neutralization.",
				},
				"corpus_dir": map[string]any{
					"type":        "string",
					"description": "Optional benign corpus directory used by differential fuzzing.",
				},
				"pov_seed": map[string]any{
					"type":        "string",
					"description": "Optional PoV seed file path mutated by differential fuzzing.",
				},
				"diff_mode": map[string]any{
					"type":        "string",
					"description": "Differential fuzzing execution mode: stdin (default) | cli_arg | file.",
				},
				"diff_cli_args_template": map[string]any{
					"type":        "string",
					"description": "Optional CLI argument template using {input} or {file} for differential fuzzing.",
				},
				"diff_max_inputs": map[string]any{
					"type":        "integer",
					"description": "Maximum mutated inputs for differential fuzzing.",
				},
				"enable_benchmark_gate": map[string]any{
					"type":        "boolean",
					"description": "Explicitly enforce Criterion 3 micro-benchmark CPU/RSS overhead gate (auto-enabled whenever compiled executables are rebuilt).",
				},
				"benchmark_input_file": map[string]any{
					"type":        "string",
					"description": "Optional benign workload input file fed on stdin during Criterion 3 benchmark verification.",
				},
				"benchmark_args": map[string]any{
					"type":        "string",
					"description": "Optional benign CLI arguments passed during Criterion 3 benchmark verification.",
				},
				"benchmark_iterations": map[string]any{
					"type":        "integer",
					"description": "Number of Criterion 3 micro-benchmark iterations (default 10).",
				},
				"benchmark_cpu_threshold_pct": map[string]any{
					"type":        "number",
					"description": "Maximum allowed CPU time overhead percentage for Criterion 3 benchmark gate (default 5.0%).",
				},
				"benchmark_rss_threshold_pct": map[string]any{
					"type":        "number",
					"description": "Maximum allowed peak RSS memory overhead percentage for Criterion 3 benchmark gate (default 10.0%).",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Directory to save generated patch receipt and unified diff.",
				},
				"cpg_context": map[string]any{
					"type":        "string",
					"description": "Optional CPG root-cause slice or caller/callee taint context for multi-file LLM repair.",
				},
				"related_files": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional related source/header file paths for multi-file LLM repair.",
				},
			},
			"required": []any{"source_file", "pov_script", "vuln_class"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in remediation.PatchRequest
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.SourceFile, pErr = t.resolveConfinedBinToolPath(ctx, in.SourceFile, "", in.ApplyToDisk); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			for i, rf := range in.RelatedFiles {
				if strings.TrimSpace(rf) == "" {
					continue
				}
				if resolvedRF, rErr := t.resolveConfinedBinToolPath(ctx, rf, "", false); rErr != nil {
					return jsonResult(map[string]any{"error": rErr.Error()})
				} else {
					in.RelatedFiles[i] = resolvedRF
				}
			}
			if in.TargetBinary != "" {
				if in.TargetBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.TargetBinary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.PoVScript, pErr = t.resolveConfinedBinToolPath(ctx, in.PoVScript, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.CorpusDir != "" {
				if in.CorpusDir, pErr = t.resolveConfinedBinToolPath(ctx, in.CorpusDir, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.PoVSeed != "" {
				if in.PoVSeed, pErr = t.resolveConfinedBinToolPath(ctx, in.PoVSeed, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.BenchmarkInputFile != "" {
				if in.BenchmarkInputFile, pErr = t.resolveConfinedBinToolPath(ctx, in.BenchmarkInputFile, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.OutDir != "" {
				if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			capProf := EffectiveCapabilityProfile(t.taskID)
			if in.MaxRepairIterations <= 0 {
				if capProf.IsKnobUnlimited(capProf.RemediationRepairIters) {
					in.MaxRepairIterations = 0
					in.Unlimited = true
				} else if capProf.RemediationRepairIters > 0 {
					in.MaxRepairIterations = capProf.RemediationRepairIters
				}
			}
			if in.StallCutoff <= 0 && capProf.Protection.UnlimitedStallCutoff > 0 {
				in.StallCutoff = capProf.Protection.UnlimitedStallCutoff
			}
			eng := t.RemediationEng()
			receipt, err := eng.VerifyDualCriteria(ctx, in)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("dual-criteria verification failed: %v", err)})
			}

			// If dual verification succeeded, promote the primitive's in-memory status to "remediated"
			// and persist valid SQL state='mitigated' in PostgreSQL.
			promoted := false
			if receipt.DualVerified && in.PrimitiveID != "" {
				pg := t.PrimitiveGraph()
				if pg != nil {
					promoted = pg.UpdateConfidence(in.PrimitiveID, "remediated")
				}

				// Fallback SQL sync only when pg does not already own the DB store.
				if (pg == nil || !pg.HasStore()) && t.ps != nil && t.taskID > 0 {
					if intID, ok := parseDBPrimitiveID(in.PrimitiveID); ok {
						_ = t.ps.UpdateState(ctx, intID, "mitigated")
					}
				}
			}

			return jsonResult(map[string]any{
				"status":             "completed",
				"dual_verified":      receipt.DualVerified,
				"pov_neutralized":    receipt.PoVNeutralized,
				"tests_passed":       receipt.RegressionTestsPassed,
				"receipt":            receipt,
				"primitive_promoted": promoted,
			})
		},
	)
}

// remediationApplyPatch applies or rolls back a patch on disk via TransactionManager.
func (t *ToolSet) remediationApplyPatch() actool.CoreTool {
	return writeTool(
		"remediation_apply_patch",
		"Apply or rollback a validated unified diff patch directly on the target codebase workspace via TransactionManager with atomic backup-restore and PathPolicy confinement.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"source_file": map[string]any{
					"type":        "string",
					"description": "Path to original source file.",
				},
				"vuln_class": map[string]any{
					"type":        "string",
					"description": "Vulnerability class (when applying fresh patch).",
				},
				"line": map[string]any{
					"type":        "integer",
					"description": "Fault line number.",
				},
				"diff_text": map[string]any{
					"type":        "string",
					"description": "Optional explicit unified diff to stage and commit transactionally instead of synthesizing.",
				},
				"transaction_id": map[string]any{
					"type":        "string",
					"description": "Optional TransactionManager transaction ID to roll back.",
				},
				"rollback": map[string]any{
					"type":        "boolean",
					"description": "If true, reverts the patch atomically via TransactionManager (or .orig backup fallback).",
				},
			},
			"required": []any{"source_file"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				SourceFile    string `json:"source_file"`
				VulnClass     string `json:"vuln_class"`
				Line          int    `json:"line"`
				DiffText      string `json:"diff_text"`
				TransactionID string `json:"transaction_id"`
				Rollback      bool   `json:"rollback"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.SourceFile, pErr = t.resolveConfinedBinToolPath(ctx, in.SourceFile, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			eng := t.RemediationEng()
			txMgr := eng.TxManager()
			fileKey := filepath.Clean(in.SourceFile)

			if in.Rollback {
				txID := strings.TrimSpace(in.TransactionID)
				if txID == "" {
					appliedPatchTxMu.Lock()
					txID = appliedPatchTxByFile[fileKey]
					appliedPatchTxMu.Unlock()
				}
				if txID != "" {
					if rerr := txMgr.RollbackTransaction(txID); rerr != nil {
						return jsonResult(map[string]any{"error": fmt.Sprintf("transaction rollback failed: %v", rerr)})
					}
					appliedPatchTxMu.Lock()
					if appliedPatchTxByFile[fileKey] == txID {
						delete(appliedPatchTxByFile, fileKey)
					}
					appliedPatchTxMu.Unlock()
					return jsonResult(map[string]any{
						"status":         "success",
						"action":         "rollback",
						"file":           in.SourceFile,
						"transaction_id": txID,
						"message":        "source file reverted to original unpatched state via TransactionManager",
					})
				}

				// Fallback when rolling back an external/pre-existing .orig backup without an in-memory transaction.
				orig, oErr := t.resolveConfinedBinToolPath(ctx, in.SourceFile+".orig", "", false)
				if oErr != nil {
					return jsonResult(map[string]any{"error": oErr.Error()})
				}
				if lfi, lerr := os.Lstat(orig); lerr != nil {
					return jsonResult(map[string]any{"error": "no .orig backup file found for rollback"})
				} else if lfi.Mode()&os.ModeSymlink != 0 {
					return jsonResult(map[string]any{"error": "refusing rollback from symlinked .orig backup"})
				}
				if sfi, serr := os.Lstat(in.SourceFile); serr == nil && sfi.Mode()&os.ModeSymlink != 0 {
					return jsonResult(map[string]any{"error": "refusing rollback over symlinked target file"})
				}
				origInfo, err := os.Stat(orig)
				if err != nil {
					return jsonResult(map[string]any{"error": "no .orig backup file found for rollback"})
				}
				perm := origInfo.Mode().Perm()
				if curInfo, cerr := os.Stat(in.SourceFile); cerr == nil && curInfo.Mode().Perm() != 0 {
					perm = curInfo.Mode().Perm()
				}
				if perm == 0 {
					perm = 0o644
				}
				data, err := os.ReadFile(orig)
				if err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
				if err := os.WriteFile(in.SourceFile, data, perm); err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
				_ = os.Remove(orig)
				return jsonResult(map[string]any{
					"status":  "success",
					"action":  "rollback",
					"file":    in.SourceFile,
					"message": "source file reverted to original unpatched state",
				})
			}

			if in.VulnClass == "" {
				in.VulnClass = "heap-buffer-overflow"
			}
			var res map[string]any
			diffText := strings.TrimSpace(in.DiffText)
			if diffText == "" {
				var err error
				res, err = eng.SynthesizePatch(ctx, in.SourceFile, in.Line, in.VulnClass, "", t.defaultWorkPath("fuzz_workspace"), false)
				if err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
				diffText, _ = res["unified_diff"].(string)
			} else {
				res = map[string]any{
					"status":       "success",
					"source_file":  in.SourceFile,
					"vuln_class":   in.VulnClass,
					"unified_diff": diffText,
				}
			}
			if strings.TrimSpace(diffText) == "" {
				return jsonResult(map[string]any{"error": "synthesized patch diff is empty"})
			}

			projDir := filepath.Dir(in.SourceFile)
			tx, err := txMgr.BeginTransaction(projDir)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to begin VFS transaction: %v", err)})
			}
			normalizedDiff := normalizeApplyDiffHeader(diffText, projDir, in.SourceFile)
			stageRes, err := txMgr.StageDiff(tx.ID, normalizedDiff)
			if err != nil || stageRes == nil || !stageRes.Success {
				_ = txMgr.RollbackTransaction(tx.ID)
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to stage patch in VFS transaction: %v", err)})
			}
			commitRes, err := txMgr.CommitTransaction(tx.ID, true)
			if err != nil || commitRes == nil || !commitRes.Success {
				_ = txMgr.RollbackTransaction(tx.ID)
				return jsonResult(map[string]any{"error": fmt.Sprintf("atomic transaction commit failed: %v", err)})
			}

			appliedPatchTxMu.Lock()
			appliedPatchTxByFile[fileKey] = tx.ID
			appliedPatchTxMu.Unlock()

			res["transaction_id"] = tx.ID
			res["applied"] = true
			res["files_committed"] = commitRes.FilesCommitted
			res["backups_created"] = commitRes.BackupsCreated
			return jsonResult(res)
		},
	)
}

func normalizeApplyDiffHeader(diffText, projDir, sourceFile string) string {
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

// vfsBeginTransaction starts an in-memory transactional workspace overlay on a target directory.
func (t *ToolSet) vfsBeginTransaction() actool.CoreTool {
	return writeTool(
		"vfs_begin_transaction",
		"Initialize an isolated, in-memory copy-on-write (COW) Virtual File System transaction on a codebase directory (Theori RoboDuck standard). Reads fall through to physical disk; all writes are held in memory without touching disk.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Base directory of the target project/repository.",
				},
			},
			"required": []any{"project_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string `json:"project_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			tx, err := remediation.DefaultTxManager.BeginTransaction(in.ProjectDir)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			return jsonResult(map[string]any{
				"status":         "active",
				"transaction_id": tx.ID,
				"project_dir":    tx.ProjectDir,
				"created_at":     tx.CreatedAt,
			})
		},
	)
}

// vfsStagePatch applies a multi-file, multi-hunk unified diff into the transaction's in-memory COW overlay.
func (t *ToolSet) vfsStagePatch() actool.CoreTool {
	return writeTool(
		"vfs_stage_patch",
		"Parse and apply a multi-file, multi-hunk unified diff into an active VFS transaction with fuzzy context tolerance. Modifies only in-memory buffers; physical disk is 100% untouched.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"transaction_id": map[string]any{
					"type":        "string",
					"description": "ID of active transaction (from vfs_begin_transaction).",
				},
				"diff_text": map[string]any{
					"type":        "string",
					"description": "Raw unified diff text (--- a/... +++ b/... @@ -l,s +l,s @@).",
				},
			},
			"required": []any{"transaction_id", "diff_text"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TransactionID string `json:"transaction_id"`
				DiffText      string `json:"diff_text"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			res, err := remediation.DefaultTxManager.StageDiff(in.TransactionID, in.DiffText)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error(), "partial_result": res})
			}

			return jsonResult(map[string]any{
				"status":        "staged",
				"tx_id":         res.TxID,
				"files_touched": res.FilesTouched,
				"total_hunks":   res.TotalHunks,
				"hunks_applied": res.HunksApplied,
				"success":       res.Success,
				"reports":       res.Reports,
			})
		},
	)
}

// vfsInspectStaged inspects staged modifications held in the in-memory transaction.
func (t *ToolSet) vfsInspectStaged() actool.CoreTool {
	return readTool(
		"vfs_inspect_staged",
		"Inspect all staged files, hunks, additions, deletions, and diff previews held in an active VFS transaction without modifying disk.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"transaction_id": map[string]any{
					"type":        "string",
					"description": "ID of the transaction to inspect.",
				},
			},
			"required": []any{"transaction_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TransactionID string `json:"transaction_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			insp, err := remediation.DefaultTxManager.InspectTransaction(in.TransactionID)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			return jsonResult(insp)
		},
	)
}

// vfsCommitTransaction atomically flushes all staged files in the transaction to physical disk.
func (t *ToolSet) vfsCommitTransaction() actool.CoreTool {
	return writeTool(
		"vfs_commit_transaction",
		"Atomically commit all staged files in a dual-verified VFS transaction to physical disk, creating .orig backup files.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"transaction_id": map[string]any{
					"type":        "string",
					"description": "ID of the transaction to commit.",
				},
				"create_backups": map[string]any{
					"type":        "boolean",
					"description": "Whether to generate .orig backup files for modified sources.",
				},
			},
			"required": []any{"transaction_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TransactionID string `json:"transaction_id"`
				CreateBackups bool   `json:"create_backups"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			res, err := remediation.DefaultTxManager.CommitTransaction(in.TransactionID, in.CreateBackups)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			return jsonResult(res)
		},
	)
}

// vfsRollbackTransaction discards in-memory modifications or restores original disk state from backup.
func (t *ToolSet) vfsRollbackTransaction() actool.CoreTool {
	return writeTool(
		"vfs_rollback_transaction",
		"Roll back a VFS transaction. If uncommitted, in-memory buffers are cleanly discarded in O(1) time (disk never touched). If committed, restores original sources from the cryptographic backup manifest.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"transaction_id": map[string]any{
					"type":        "string",
					"description": "ID of the transaction to roll back.",
				},
			},
			"required": []any{"transaction_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TransactionID string `json:"transaction_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			err := remediation.DefaultTxManager.RollbackTransaction(in.TransactionID)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			return jsonResult(map[string]any{
				"status":         "rolled_back",
				"transaction_id": in.TransactionID,
				"message":        "transaction rolled back cleanly",
			})
		},
	)
}

// remediationDifferentialFuzz executes cross-binary differential patch fuzzing against unpatched vs patched binaries.
func (t *ToolSet) remediationDifferentialFuzz() actool.CoreTool {
	return writeTool(
		"remediation_differential_fuzz",
		"Execute cross-target differential patch fuzzing (Trail of Bits Buttercup benchmark): simultaneously tests unpatched vs patched targets (stdin binary, CLI args, file input, or scoped HTTP endpoints) using shared seed mutations to detect regression crashes, incomplete fixes, or behavioral divergences.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mode": map[string]any{
					"type":        "string",
					"description": "Execution mode: stdin (default) | cli_arg | file | http.",
				},
				"unpatched_binary": map[string]any{
					"type":        "string",
					"description": "Path to the unpatched target binary (required for stdin/cli_arg/file).",
				},
				"patched_binary": map[string]any{
					"type":        "string",
					"description": "Path to the patched target binary (required for stdin/cli_arg/file).",
				},
				"unpatched_url": map[string]any{
					"type":        "string",
					"description": "Base URL for unpatched HTTP target (required when mode=http).",
				},
				"patched_url": map[string]any{
					"type":        "string",
					"description": "Base URL for patched HTTP target (required when mode=http).",
				},
				"method": map[string]any{
					"type":        "string",
					"description": "HTTP method when mode=http (default POST).",
				},
				"headers": map[string]any{
					"type":        "object",
					"description": "Optional HTTP headers when mode=http.",
				},
				"cli_args_template": map[string]any{
					"type":        "string",
					"description": "Argument template using {input} or {file} for mode=cli_arg|file.",
				},
				"corpus_dir": map[string]any{
					"type":        "string",
					"description": "Directory containing initial benign seeds.",
				},
				"pov_seed": map[string]any{
					"type":        "string",
					"description": "Path to initial PoV seed to mutate.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Directory to write regression and incomplete-fix divergence seeds.",
				},
				"max_inputs": map[string]any{
					"type":        "integer",
					"description": "Maximum number of inputs to test (default 50).",
				},
				"timeout_sec": map[string]any{
					"type":        "number",
					"description": "Per-execution timeout in seconds (default 2.0).",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in remediation.DifferentialFuzzRequest
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.UnpatchedBinary != "" {
				if in.UnpatchedBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.UnpatchedBinary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.PatchedBinary != "" {
				if in.PatchedBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.PatchedBinary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.OutDir != "" {
				if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if strings.EqualFold(strings.TrimSpace(in.Mode), "http") {
				if ok, reason := t.authorizeWebTargets(ctx, []string{in.UnpatchedURL, in.PatchedURL}); !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
				m := strings.ToUpper(strings.TrimSpace(in.Method))
				for _, u := range []string{in.UnpatchedURL, in.PatchedURL} {
					if strings.TrimSpace(u) == "" {
						continue
					}
					rel, pErr := t.preflightProgramHTTP(ctx, m, u)
					if pErr != nil {
						return toolError("【Program Profile 拦截】" + pErr.Error()), nil
					}
					rel()
				}
				if len(in.Env) == 0 {
					in.Env = t.pythonExecEnv()
				}
			}

			report, err := remediation.RunDifferentialFuzz(ctx, in)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(report)
		},
	)
}

// remediationBenchmarkPatch profiles CPU and memory overhead before and after applying a candidate patch.
func (t *ToolSet) remediationBenchmarkPatch() actool.CoreTool {
	return writeTool(
		"remediation_benchmark_patch",
		"Measure performance overhead of a candidate patch on benign workloads: profiles CPU duration delta (<= 5% limit) and peak RSS memory delta (<= 10% limit) across multiple calibration iterations (Trail of Bits Buttercup standard).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"unpatched_binary": map[string]any{
					"type":        "string",
					"description": "Path to the unpatched target binary.",
				},
				"patched_binary": map[string]any{
					"type":        "string",
					"description": "Path to the patched target binary.",
				},
				"input_file": map[string]any{
					"type":        "string",
					"description": "Optional calibration workload input file.",
				},
				"args": map[string]any{
					"type":        "string",
					"description": "Optional command-line arguments string.",
				},
				"iterations": map[string]any{
					"type":        "integer",
					"description": "Number of benchmark iterations (default 10).",
				},
				"cpu_threshold_pct": map[string]any{
					"type":        "number",
					"description": "Max allowed CPU time overhead percentage (default 5.0%).",
				},
				"rss_threshold_pct": map[string]any{
					"type":        "number",
					"description": "Max allowed peak RSS memory overhead percentage (default 10.0%).",
				},
			},
			"required": []any{"unpatched_binary", "patched_binary"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in remediation.BenchmarkRequest
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.UnpatchedBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.UnpatchedBinary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.PatchedBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.PatchedBinary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.InputFile != "" {
				if in.InputFile, pErr = t.resolveConfinedBinToolPath(ctx, in.InputFile, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			receipt, err := remediation.RunPatchBenchmark(ctx, in)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(receipt)
		},
	)
}
