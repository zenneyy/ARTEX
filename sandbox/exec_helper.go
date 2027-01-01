package sandbox

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// RunnerPythonBin returns the Python binary to invoke on the active execution plane.
// Remote Linux runner containers prefer ARTEX_RUNNER_PYTHON, non-Windows config PythonBin,
// or "python3", avoiding host-specific control-plane paths.
func RunnerPythonBin() string {
	if ActiveRunner().IsRemote() {
		if v := strings.TrimSpace(os.Getenv("ARTEX_RUNNER_PYTHON")); v != "" {
			return v
		}
		if cfgPy := strings.TrimSpace(config.Snapshot().Config.Sandbox.PythonBin); cfgPy != "" && !strings.Contains(cfgPy, `\`) && !strings.Contains(cfgPy, ":") {
			return cfgPy
		}
		return "python3"
	}
	return ResolvePythonBin()
}

func runExecWithRunner(ctx context.Context, runner Runner, req ExecRequest) ([]byte, error) {
	if runner == nil {
		return nil, fmt.Errorf("nil runner")
	}
	res, err := runner.Exec(ctx, req)
	if err != nil {
		return nil, err
	}
	out := []byte(res.Output)
	if len(res.OutputBytes) > 0 {
		out = res.OutputBytes
	}
	if res.TimedOut {
		return out, fmt.Errorf("command timed out after %dms: %w", res.DurationMs, context.DeadlineExceeded)
	}
	if res.Error != "" {
		return out, fmt.Errorf("%s", res.Error)
	}
	if res.ExitCode != 0 {
		return out, fmt.Errorf("exit status %d", res.ExitCode)
	}
	return out, nil
}

// RunToolExec dispatches a synchronous command/script invocation through the active
// Runner (remote artex-runner sidecar when configured, or confined LocalRunner),
// returning combined stdout+stderr and exit/timeout errors matching CombinedOutput().
func RunToolExec(ctx context.Context, req ExecRequest) ([]byte, error) {
	return runExecWithRunner(ctx, ActiveRunner(), req)
}

// RunLocalToolExec executes req directly via an in-process confined LocalRunner on the
// control plane rather than routing through RemoteRunner (artex-runner). Intended only
// for fixed control-plane maintenance commands (such as syncing corpora under ./data
// that are read-write on the control plane and mounted :ro inside artex-runner).
func RunLocalToolExec(ctx context.Context, req ExecRequest, allowedRoots ...string) ([]byte, error) {
	return runExecWithRunner(ctx, NewLocalRunner(allowedRoots...), req)
}
