package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// BenchmarkRequest specifies inputs for micro-benchmark overhead profiling.
type BenchmarkRequest struct {
	UnpatchedBinary string  `json:"unpatched_binary"`
	PatchedBinary   string  `json:"patched_binary"`
	InputFile       string  `json:"input_file,omitempty"`
	Args            string  `json:"args,omitempty"`
	Iterations      int     `json:"iterations,omitempty"`
	CPUThresholdPct float64 `json:"cpu_threshold_pct,omitempty"`
	RSSThresholdPct float64 `json:"rss_threshold_pct,omitempty"`
}

// BenchmarkReceipt represents the measured performance overhead of a candidate patch.
type BenchmarkReceipt struct {
	Status          string  `json:"status"`
	Passed          bool    `json:"passed"`
	Evaluation      string  `json:"evaluation"`
	UnpatchedTimeMs float64 `json:"unpatched_time_ms"`
	PatchedTimeMs   float64 `json:"patched_time_ms"`
	TimeDeltaPct    float64 `json:"time_delta_pct"`
	UnpatchedRSSKB  int64   `json:"unpatched_rss_kb"`
	PatchedRSSKB    int64   `json:"patched_rss_kb"`
	RSSDeltaPct     float64 `json:"rss_delta_pct"`
	ThresholdCPUPct float64 `json:"threshold_cpu_pct"`
	ThresholdRSSPct float64 `json:"threshold_rss_pct"`
	Iterations      int     `json:"iterations"`
}

// RunPatchBenchmark profiles execution duration and peak memory overhead.
func RunPatchBenchmark(ctx context.Context, req BenchmarkRequest) (*BenchmarkReceipt, error) {
	scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "patch_benchmark_gate.py")

	args := []string{
		scriptPath,
		"--unpatched", req.UnpatchedBinary,
		"--patched", req.PatchedBinary,
	}

	if req.InputFile != "" {
		args = append(args, "--input-file", req.InputFile)
	}
	if req.Args != "" {
		args = append(args, "--args", req.Args)
	}
	if req.Iterations > 0 {
		args = append(args, "--iterations", strconv.Itoa(req.Iterations))
	} else {
		args = append(args, "--iterations", "10")
	}
	if req.CPUThresholdPct > 0 {
		args = append(args, "--cpu-threshold", fmt.Sprintf("%.2f", req.CPUThresholdPct))
	}
	if req.RSSThresholdPct > 0 {
		args = append(args, "--rss-threshold", fmt.Sprintf("%.2f", req.RSSThresholdPct))
	}

	execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
		Program: sandbox.ResolvePythonBin(),
		Args:    args,
		Timeout: 5 * time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("patch benchmark gate failed: %w", err)
	}
	if execRes.ExitCode != 0 || execRes.Error != "" {
		return nil, fmt.Errorf("patch benchmark gate failed (exit %d): %s, out: %s", execRes.ExitCode, execRes.Error, execRes.Output)
	}

	var receipt BenchmarkReceipt
	if err := json.Unmarshal([]byte(execRes.Output), &receipt); err != nil {
		return nil, fmt.Errorf("invalid benchmark receipt json: %w, raw: %s", err, execRes.Output)
	}

	return &receipt, nil
}

// RunPatchBenchmark is also exposed directly on RemediationEngine.
func (e *RemediationEngine) RunPatchBenchmark(ctx context.Context, req BenchmarkRequest) (*BenchmarkReceipt, error) {
	return RunPatchBenchmark(ctx, req)
}
