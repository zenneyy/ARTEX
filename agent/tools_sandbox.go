package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	dockerPythonProbeMu    sync.Mutex
	dockerPythonProbeCache = map[string]bool{}
)

func hasSandboxBackend(backends []sandbox.BackendType, target sandbox.BackendType) bool {
	for _, b := range backends {
		if b == target {
			return true
		}
	}
	return false
}

func (t *ToolSet) selectVerificationBackend(ctx context.Context, mgr *sandbox.SandboxManager, requested, povScript, targetBinary string) (string, string) {
	req := strings.TrimSpace(requested)
	if req != "" {
		return req, ""
	}
	if mgr == nil {
		return "", ""
	}
	def := mgr.DefaultBackend()
	if def != sandbox.BackendDocker {
		return string(def), ""
	}
	avail := mgr.AvailableBackends()
	if !hasSandboxBackend(avail, sandbox.BackendProcessJail) {
		return string(def), ""
	}
	if targetBinary != "" && runtime.GOOS == "windows" && !isELFBinary(targetBinary) {
		return string(sandbox.BackendProcessJail), "target binary is non-ELF on Windows host; using process_jail"
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(povScript)), ".py") {
		dockerPythonProbeMu.Lock()
		hasPy, cached := dockerPythonProbeCache["default"]
		dockerPythonProbeMu.Unlock()
		if !cached {
			probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			sbx, err := mgr.CreateSandbox(sandbox.SandboxConfig{
				Backend: sandbox.BackendDocker,
				Timeout: 4 * time.Second,
			})
			if err == nil {
				res, execErr := sbx.Execute(probeCtx, []string{"python3", "--version"}, nil, nil)
				hasPy = execErr == nil && res != nil && res.ExitCode == 0
				_ = mgr.DestroySandbox(sbx.ID())
			}
			cancel()
			dockerPythonProbeMu.Lock()
			dockerPythonProbeCache["default"] = hasPy
			dockerPythonProbeMu.Unlock()
		}
		if !hasPy {
			return string(sandbox.BackendProcessJail), "default docker image lacks python3 runtime; using process_jail"
		}
	}
	return string(def), ""
}

// sandboxVerifyPoV provides automated, isolated verification of candidate exploits.
func (t *ToolSet) sandboxVerifyPoV() actool.CoreTool {
	return writeTool(
		"sandbox_verify_pov",
		"Execute a candidate Proof-of-Vulnerability (PoV) script or payload against a target binary/service inside an isolated, ephemeral sandbox under the DARPA AIxCC Oracle Contract (Exit 0 on breach assertion, or AddressSanitizer crash). Validates anti-flakiness baseline, generates a cryptographic VerificationReceipt, and promotes the finding's confidence to 'verified' in the Exploit Knowledge Graph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"pov_script": map[string]any{
					"type":        "string",
					"description": "Path to the standalone PoV Python script or test binary to execute.",
				},
				"target_binary": map[string]any{
					"type":        "string",
					"description": "Path to the target binary under test.",
				},
				"port": map[string]any{
					"type":        "integer",
					"description": "Target network port (0 for local binary).",
				},
				"verify_url": map[string]any{
					"type":        "string",
					"description": "Optional HTTP/HTTPS URL enabling networked PoV verification inside sandbox even when port is 0.",
				},
				"benign_input": map[string]any{
					"type":        "string",
					"description": "Optional benign baseline input to prove target handles normal traffic without crashing (anti-flakiness control).",
				},
				"timeout_sec": map[string]any{
					"type":        "integer",
					"description": "Watchdog timeout in seconds (default 15).",
				},
				"expected_vuln_class": map[string]any{
					"type":        "string",
					"description": "Expected vulnerability class (e.g. CODE_EXECUTION, MEMORY_CORRUPTION, AUTH_BYPASS).",
				},
				"primitive_id": map[string]any{
					"type":        "string",
					"description": "ID of the registered Primitive to promote to 'verified' upon successful confirmation.",
				},
				"backend": map[string]any{
					"type":        "string",
					"enum":        []any{"docker", "wsl", "process_jail"},
					"description": "Isolation backend engine. Default: auto-detect best available.",
				},
				"trials": map[string]any{
					"type":        "integer",
					"description": "Number of statistical trials (default 1, e.g. 5-10 for deterministic flakiness elimination).",
				},
				"required_success_rate": map[string]any{
					"type":        "number",
					"description": "Minimum empirical success rate required to certify PoV (default 0.90 / 90%).",
				},
			},
			"required": []any{"pov_script"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				PoVScript           string  `json:"pov_script"`
				TargetBinary        string  `json:"target_binary"`
				Port                int     `json:"port"`
				VerifyURL           string  `json:"verify_url"`
				BenignInput         string  `json:"benign_input"`
				TimeoutSec          int     `json:"timeout_sec"`
				ExpectedVulnClass   string  `json:"expected_vuln_class"`
				PrimitiveID         string  `json:"primitive_id"`
				Backend             string  `json:"backend"`
				Trials              int     `json:"trials"`
				RequiredSuccessRate float64 `json:"required_success_rate"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.PoVScript, pErr = t.resolveConfinedBinToolPath(ctx, in.PoVScript, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.TargetBinary != "" {
				if in.TargetBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.TargetBinary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			if in.TimeoutSec <= 0 {
				in.TimeoutSec = 15
			}
			mgr := t.SandboxMgr()
			backend, backendNote := t.selectVerificationBackend(ctx, mgr, in.Backend, in.PoVScript, in.TargetBinary)

			verifier := sandbox.NewPoVVerifier(mgr)
			req := sandbox.VerificationRequest{
				TargetBinary:        in.TargetBinary,
				PoVScript:           in.PoVScript,
				BenignInput:         []byte(in.BenignInput),
				Port:                in.Port,
				VerifyURL:           in.VerifyURL,
				TimeoutSec:          in.TimeoutSec,
				MaxOutputBytes:      RuntimeConfigSnapshot().EffectiveMaxFieldBytes(),
				ExpectedVulnClass:   in.ExpectedVulnClass,
				PrimitiveID:         in.PrimitiveID,
				Backend:             backend,
				Trials:              in.Trials,
				RequiredSuccessRate: in.RequiredSuccessRate,
			}

			receipt, err := verifier.Verify(ctx, req)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("sandbox verification failed: %v", err)})
			}

			// If verification succeeded, promote the primitive's confidence to "verified"
			promoted := false
			if receipt.Verified && in.PrimitiveID != "" {
				pg := t.PrimitiveGraph()
				if pg != nil {
					promoted = pg.UpdateConfidence(in.PrimitiveID, "verified")
				}

				// Fallback SQL sync only when pg does not already own the DB store.
				if (pg == nil || !pg.HasStore()) && t.ps != nil && t.taskID > 0 {
					if intID, ok := parseDBPrimitiveID(in.PrimitiveID); ok {
						_ = t.ps.UpdateConfidence(ctx, intID, "verified")
					}
				}
			}

			out := map[string]any{
				"status":             "completed",
				"verified":           receipt.Verified,
				"oracle_status":      receipt.OracleStatus,
				"receipt":            receipt,
				"primitive_promoted": promoted,
			}
			if backendNote != "" {
				out["backend_note"] = backendNote
			}
			if !receipt.Verified && strings.TrimSpace(receipt.StderrExcerpt) != "" {
				out["diagnostic"] = receipt.StderrExcerpt
			}
			return jsonResult(out)
		},
	)
}

// sandboxVerifyDeterministicPoV certifies a PoV through statistical multi-trial evaluation (Trail of Bits Buttercup benchmark).
func (t *ToolSet) sandboxVerifyDeterministicPoV() actool.CoreTool {
	return writeTool(
		"sandbox_verify_deterministic_pov",
		"Certify a candidate PoV exploit through statistical multi-trial oracle evaluation (N=10 runs with randomized heap/ASLR jitter). Eliminates flaky PoVs, guarantees >= 95% trigger reliability, and generates an official AIxCC verification receipt.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"pov_script": map[string]any{
					"type":        "string",
					"description": "Path to the standalone PoV Python script or test binary.",
				},
				"target_binary": map[string]any{
					"type":        "string",
					"description": "Path to the target binary under test.",
				},
				"trials": map[string]any{
					"type":        "integer",
					"description": "Number of statistical trials (default 10).",
				},
				"benign_input": map[string]any{
					"type":        "string",
					"description": "Optional benign baseline input verified on each jittered trial (gates BENIGN_FAILED_FLAKY).",
				},
				"verify_url": map[string]any{
					"type":        "string",
					"description": "Optional HTTP/HTTPS URL enabling networked PoV execution across trials.",
				},
				"required_success_rate": map[string]any{
					"type":        "number",
					"description": "Minimum required empirical success rate (default 0.95 / 95%).",
				},
				"timeout_sec": map[string]any{
					"type":        "integer",
					"description": "Per-trial execution timeout in seconds (default 15).",
				},
				"expected_vuln_class": map[string]any{
					"type":        "string",
					"description": "Expected vulnerability class.",
				},
				"primitive_id": map[string]any{
					"type":        "string",
					"description": "Primitive ID to promote upon deterministic certification.",
				},
				"backend": map[string]any{
					"type":        "string",
					"enum":        []any{"docker", "wsl", "process_jail"},
					"description": "Isolation backend engine. Default: auto-detect best available.",
				},
			},
			"required": []any{"pov_script", "target_binary"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				PoVScript           string  `json:"pov_script"`
				TargetBinary        string  `json:"target_binary"`
				Trials              int     `json:"trials"`
				BenignInput         string  `json:"benign_input"`
				VerifyURL           string  `json:"verify_url"`
				RequiredSuccessRate float64 `json:"required_success_rate"`
				TimeoutSec          int     `json:"timeout_sec"`
				ExpectedVulnClass   string  `json:"expected_vuln_class"`
				PrimitiveID         string  `json:"primitive_id"`
				Backend             string  `json:"backend"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.PoVScript, pErr = t.resolveConfinedBinToolPath(ctx, in.PoVScript, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.TargetBinary, pErr = t.resolveConfinedBinToolPath(ctx, in.TargetBinary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			if in.Trials <= 0 {
				in.Trials = 10
			}
			if in.RequiredSuccessRate <= 0 {
				in.RequiredSuccessRate = 0.95
			}
			if in.TimeoutSec <= 0 {
				in.TimeoutSec = 15
			}
			mgr := t.SandboxMgr()
			backend, backendNote := t.selectVerificationBackend(ctx, mgr, in.Backend, in.PoVScript, in.TargetBinary)

			verifier := sandbox.NewPoVVerifier(mgr)
			req := sandbox.VerificationRequest{
				TargetBinary:        in.TargetBinary,
				PoVScript:           in.PoVScript,
				BenignInput:         []byte(in.BenignInput),
				VerifyURL:           in.VerifyURL,
				TimeoutSec:          in.TimeoutSec,
				MaxOutputBytes:      RuntimeConfigSnapshot().EffectiveMaxFieldBytes(),
				ExpectedVulnClass:   in.ExpectedVulnClass,
				PrimitiveID:         in.PrimitiveID,
				Backend:             backend,
				Trials:              in.Trials,
				RequiredSuccessRate: in.RequiredSuccessRate,
			}

			receipt, err := verifier.Verify(ctx, req)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("deterministic verification failed: %v", err)})
			}

			promoted := false
			if receipt.Verified && in.PrimitiveID != "" {
				pg := t.PrimitiveGraph()
				if pg != nil {
					promoted = pg.UpdateConfidence(in.PrimitiveID, "verified")
				}
				if (pg == nil || !pg.HasStore()) && t.ps != nil && t.taskID > 0 {
					if intID, ok := parseDBPrimitiveID(in.PrimitiveID); ok {
						_ = t.ps.UpdateConfidence(ctx, intID, "verified")
					}
				}
			}

			outPayload := map[string]any{
				"status":             "completed",
				"verified":           receipt.Verified,
				"is_deterministic":   receipt.IsDeterministic,
				"success_rate":       receipt.SuccessRate,
				"success_count":      receipt.SuccessCount,
				"trials":             receipt.Trials,
				"oracle_status":      receipt.OracleStatus,
				"receipt":            receipt,
				"primitive_promoted": promoted,
			}
			if backendNote != "" {
				outPayload["backend_note"] = backendNote
			}
			if !receipt.Verified && strings.TrimSpace(receipt.StderrExcerpt) != "" {
				outPayload["diagnostic"] = receipt.StderrExcerpt
			}
			if receipt.Verified {
				marker := MintValidationMarker(t.taskID, "povverify")
				outPayload["validation_marker"] = marker
				outPayload["evidence_note"] = "在 report_finding 的 evidence 中原样保留验证标记 " + marker + " 以自动触发同类变体检索与 Playbook 沉淀"
			}
			return jsonResult(outPayload)
		},
	)
}

// sandboxExecuteCommand executes an arbitrary command in an ephemeral isolated sandbox.
func (t *ToolSet) sandboxExecuteCommand() actool.CoreTool {
	return writeTool(
		"sandbox_execute_command",
		"Execute a command inside a disposable, ephemeral sandbox directory with clean environment scrubbing, process tree isolation, and execution timeout limits.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Command and arguments to execute (e.g. ['python', 'script.py']).",
				},
				"timeout_sec": map[string]any{
					"type":        "integer",
					"description": "Timeout in seconds (default 10).",
				},
				"backend": map[string]any{
					"type":        "string",
					"enum":        []any{"docker", "wsl", "process_jail"},
					"description": "Isolation backend engine. Default: auto-detect best available.",
				},
			},
			"required": []any{"command"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Command    []string `json:"command"`
				TimeoutSec int      `json:"timeout_sec"`
				Backend    string   `json:"backend"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if len(in.Command) == 0 {
				return jsonResult(map[string]any{"error": "command array cannot be empty"})
			}
			if in.TimeoutSec <= 0 {
				in.TimeoutSec = 10
			}

			timeout := time.Duration(in.TimeoutSec) * time.Second
			cfg := sandbox.SandboxConfig{
				Backend: sandbox.BackendType(in.Backend),
				Timeout: timeout,
			}

			sbx, err := t.SandboxMgr().CreateSandbox(cfg)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to provision sandbox: %v", err)})
			}
			defer func() {
				_ = t.SandboxMgr().DestroySandbox(sbx.ID())
			}()

			res, err := sbx.Execute(ctx, in.Command, nil, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":        err.Error(),
					"backend_used": string(sbx.Backend()),
				})
			}

			return jsonResult(map[string]any{
				"exit_code":    res.ExitCode,
				"stdout":       string(res.Stdout),
				"stderr":       string(res.Stderr),
				"duration_ms":  res.Duration.Milliseconds(),
				"timed_out":    res.TimedOut,
				"backend_used": string(sbx.Backend()),
			})
		},
	)
}

// sandboxListBackends reports available execution backends and cluster allocation.
func (t *ToolSet) sandboxListBackends() actool.CoreTool {
	return readTool(
		"sandbox_list_backends",
		"Inspect the available virtualization and process isolation backends on the host (Docker, WSL2 Linux namespace, Process Jail) and check current cluster allocation.",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			mgr := t.SandboxMgr()
			available := mgr.AvailableBackends()
			active := mgr.ActiveCount()
			defaultBackend := mgr.DefaultBackend()

			return jsonResult(map[string]any{
				"available_backends": available,
				"default_backend":    defaultBackend,
				"active_sandboxes":   active,
			})
		},
	)
}
