package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

// DifferentialFuzzRequest specifies inputs for cross-target differential patch fuzzing.
type DifferentialFuzzRequest struct {
	UnpatchedBinary string            `json:"unpatched_binary"`
	PatchedBinary   string            `json:"patched_binary"`
	Mode            string            `json:"mode,omitempty"`              // stdin (default) | cli_arg | file | http
	UnpatchedURL    string            `json:"unpatched_url,omitempty"`     // Mode=http
	PatchedURL      string            `json:"patched_url,omitempty"`       // Mode=http
	Method          string            `json:"method,omitempty"`            // Mode=http (default GET/POST)
	Headers         map[string]string `json:"headers,omitempty"`           // Mode=http
	CLIArgsTemplate string            `json:"cli_args_template,omitempty"` // Mode=cli_arg/file (uses {input}/{file})
	Env             []string          `json:"-"`                           // Optional scoped runtime env (ARTEX_PROGRAM_*, capability)
	CorpusDir       string            `json:"corpus_dir,omitempty"`
	PoVSeed         string            `json:"pov_seed,omitempty"`
	MaxInputs       int               `json:"max_inputs,omitempty"`
	TimeoutSec      float64           `json:"timeout_sec,omitempty"`
	OutDir          string            `json:"out_dir,omitempty"`
}

// DifferentialReport contains results from cross-binary differential patch fuzzing.
type DifferentialReport struct {
	Status                string   `json:"status"`
	Mode                  string   `json:"mode,omitempty"`
	TotalInputsTested     int      `json:"total_inputs_tested"`
	RegressionDetected    bool     `json:"regression_detected"`
	IncompleteFixDetected bool     `json:"incomplete_fix_detected"`
	DivergenceCount       int      `json:"divergence_count"`
	RegressionSeeds       []string `json:"regression_seeds,omitempty"`
	IncompleteFixSeeds    []string `json:"incomplete_fix_seeds,omitempty"`
	DivergenceDetails     []string `json:"divergence_details,omitempty"`
	ExecutionTimeSec      float64  `json:"execution_time_sec"`
}

// RunDifferentialFuzz executes the Python cross-target differential patch fuzzer.
func RunDifferentialFuzz(ctx context.Context, req DifferentialFuzzRequest) (*DifferentialReport, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "stdin"
	}
	scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "differential_fuzzer.py")

	var args []string
	if mode == "http" {
		if strings.TrimSpace(req.UnpatchedURL) == "" || strings.TrimSpace(req.PatchedURL) == "" {
			return nil, fmt.Errorf("unpatched_url and patched_url are required when mode=http")
		}
		args = []string{
			scriptPath,
			"--mode", "http",
			"--unpatched-url", req.UnpatchedURL,
			"--patched-url", req.PatchedURL,
		}
		if req.Method != "" {
			args = append(args, "--method", strings.ToUpper(strings.TrimSpace(req.Method)))
		}
		if len(req.Headers) > 0 {
			if hb, err := json.Marshal(req.Headers); err == nil {
				args = append(args, "--headers-json", string(hb))
			}
		}
	} else {
		if strings.TrimSpace(req.UnpatchedBinary) == "" || strings.TrimSpace(req.PatchedBinary) == "" {
			return nil, fmt.Errorf("unpatched_binary and patched_binary are required")
		}
		args = []string{
			scriptPath,
			"--mode", mode,
			"--unpatched", req.UnpatchedBinary,
			"--patched", req.PatchedBinary,
		}
		if req.CLIArgsTemplate != "" {
			args = append(args, "--cli-args-template", req.CLIArgsTemplate)
		}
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

	execTimeout := 5 * time.Minute
	if cfgSec := config.Snapshot().Config.Sandbox.RunTimeoutSec; cfgSec > 0 && time.Duration(cfgSec)*time.Second > execTimeout {
		execTimeout = time.Duration(cfgSec) * time.Second
	}
	if req.MaxInputs > 0 && req.TimeoutSec > 0 {
		est := time.Duration(float64(req.MaxInputs)*req.TimeoutSec*2.0*float64(time.Second)) + 30*time.Second
		if est > execTimeout {
			execTimeout = est
		}
	}

	execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args:    args,
		Env:     req.Env,
		Timeout: execTimeout,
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
