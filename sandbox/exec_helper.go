package sandbox

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// RunnerPythonBin returns the Python binary to invoke on the active execution plane.
// Remote Linux runner containers always use ARTEX_RUNNER_PYTHON or "python3", avoiding
// host-specific paths resolved on the control plane (e.g. Windows paths).
func RunnerPythonBin() string {
	if ActiveRunner().IsRemote() {
		if v := strings.TrimSpace(os.Getenv("ARTEX_RUNNER_PYTHON")); v != "" {
			return v
		}
		return "python3"
	}
	return ResolvePythonBin()
}

// RunToolExec dispatches a synchronous command/script invocation through the active
// Runner (remote artex-runner sidecar when configured, or confined LocalRunner),
// returning combined stdout+stderr and exit/timeout errors matching CombinedOutput().
func RunToolExec(ctx context.Context, req ExecRequest) ([]byte, error) {
	res, err := ActiveRunner().Exec(ctx, req)
	if err != nil {
		return nil, err
	}
	out := []byte(res.Output)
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
