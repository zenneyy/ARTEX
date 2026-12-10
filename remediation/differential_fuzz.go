package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// DifferentialFuzzRequest specifies inputs for cross-binary differential patch fuzzing.
type DifferentialFuzzRequest struct {
	UnpatchedBinary string  `json:"unpatched_binary"`
	PatchedBinary   string  `json:"patched_binary"`
	CorpusDir       string  `json:"corpus_dir,omitempty"`
	PoVSeed         string  `json:"pov_seed,omitempty"`
	MaxInputs       int     `json:"max_inputs,omitempty"`
	TimeoutSec      float64 `json:"timeout_sec,omitempty"`
	OutDir          string  `json:"out_dir,omitempty"`
}

// DifferentialReport contains results from cross-binary differential patch fuzzing.
type DifferentialReport struct {
	Status                string   `json:"status"`
	TotalInputsTested     int      `json:"total_inputs_tested"`
	RegressionDetected    bool     `json:"regression_detected"`
	IncompleteFixDetected bool     `json:"incomplete_fix_detected"`
	DivergenceCount       int      `json:"divergence_count"`
	RegressionSeeds       []string `json:"regression_seeds,omitempty"`
	IncompleteFixSeeds    []string `json:"incomplete_fix_seeds,omitempty"`
	ExecutionTimeSec      float64  `json:"execution_time_sec"`
}

// RunDifferentialFuzz executes the Python cross-binary differential patch fuzzer.
func RunDifferentialFuzz(ctx context.Context, req DifferentialFuzzRequest) (*DifferentialReport, error) {
	if strings.TrimSpace(req.UnpatchedBinary) == "" || strings.TrimSpace(req.PatchedBinary) == "" {
		return nil, fmt.Errorf("unpatched_binary and patched_binary are required")
	}
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "differential_fuzzer.py")

	args := []string{
		scriptPath,
		"--unpatched", req.UnpatchedBinary,
		"--patched", req.PatchedBinary,
	}

	if req.CorpusDir != "" {
		args = append(args, "--corpus-dir", req.CorpusDir)
	}
	if req.PoVSeed != "" {
		args = append(args, "--pov-seed", req.PoVSeed)
	}
	if req.MaxInputs > 0 {
		args = append(args, "--max-inputs", strconv.Itoa(req.MaxInputs))
	} else {
		args = append(args, "--max-inputs", "500")
	}
	if req.TimeoutSec > 0 {
		args = append(args, "--timeout", fmt.Sprintf("%.2f", req.TimeoutSec))
	}
	if req.OutDir != "" {
		args = append(args, "--out-dir", req.OutDir)
	}

	execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
		Program: sandbox.ResolvePythonBin(),
		Args:    args,
		Timeout: 5 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("differential fuzzer failed: %w", err)
	}
	if execRes.ExitCode != 0 || execRes.Error != "" {
		return nil, fmt.Errorf("differential fuzzer failed (exit %d): %s, out: %s", execRes.ExitCode, execRes.Error, execRes.Output)
	}

	var report DifferentialReport
	if err := json.Unmarshal([]byte(execRes.Output), &report); err != nil {
		return nil, fmt.Errorf("invalid differential fuzzer json output: %w, raw: %s", err, execRes.Output)
	}

	return &report, nil
}

// RunDifferentialFuzz is also exposed directly on RemediationEngine.
func (e *RemediationEngine) RunDifferentialFuzz(ctx context.Context, req DifferentialFuzzRequest) (*DifferentialReport, error) {
	return RunDifferentialFuzz(ctx, req)
}
