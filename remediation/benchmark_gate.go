package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

// DefaultBenchmarkIterations, DefaultBenchmarkCPUPct, and DefaultBenchmarkRSSPct
// are the shared fallback thresholds across BenchmarkRequest and VerifyDualCriteria.
const (
	DefaultBenchmarkIterations = 10
	DefaultBenchmarkCPUPct     = 5.0
	DefaultBenchmarkRSSPct     = 10.0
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
	TimeoutSec      float64 `json:"timeout_sec,omitempty"`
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
	RSSMeasured     bool    `json:"rss_measured"`
	ThresholdCPUPct float64 `json:"threshold_cpu_pct"`
	ThresholdRSSPct float64 `json:"threshold_rss_pct"`
	Iterations      int     `json:"iterations"`
}

func buildBenchmarkArgs(scriptPath string, req BenchmarkRequest) []string {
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
	iters := req.Iterations
	if iters <= 0 {
		iters = DefaultBenchmarkIterations
	}
	args = append(args, "--iterations", strconv.Itoa(iters))
	cpuThr := req.CPUThresholdPct
	if cpuThr <= 0 {
		cpuThr = DefaultBenchmarkCPUPct
	}
	args = append(args, "--cpu-threshold", fmt.Sprintf("%.2f", cpuThr))
	rssThr := req.RSSThresholdPct
	if rssThr <= 0 {
		rssThr = DefaultBenchmarkRSSPct
	}
	args = append(args, "--rss-threshold", fmt.Sprintf("%.2f", rssThr))
	return args
}

// RunPatchBenchmark profiles execution duration and peak memory overhead.
func RunPatchBenchmark(ctx context.Context, req BenchmarkRequest) (*BenchmarkReceipt, error) {
	scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "patch_benchmark_gate.py")
	args := buildBenchmarkArgs(scriptPath, req)

	timeout := 5 * time.Minute
	if cfgSec := config.Snapshot().Config.Sandbox.RunTimeoutSec; cfgSec > 0 && time.Duration(cfgSec)*time.Second > timeout {
		timeout = time.Duration(cfgSec) * time.Second
	}
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec * float64(time.Second))
	}

	execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args:    args,
		Timeout: timeout,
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
