package sandbox

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var (
	cachedPythonOnce sync.Once
	cachedPythonBin  string
)

func isWorkingPython(bin string) bool {
	if bin == "" {
		return false
	}
	// Avoid Microsoft Store / AppExecutionAlias stubs under WindowsApps which hang
	// or fail when sandbox environment scrubbing strips AppData/LocalAppData.
	if strings.Contains(strings.ToLower(bin), `\windowsapps\`) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, bin, "-c", "import sys").Run() == nil
}

// ResolvePythonBin finds a working Python interpreter across Linux, macOS,
// Windows, and container environments (preferring ARTEX_PYTHON / python3 / python,
// skipping WindowsApps AppExecutionAlias stubs).
func ResolvePythonBin() string {
	if custom := strings.TrimSpace(os.Getenv("ARTEX_PYTHON")); custom != "" {
		return custom
	}
	cachedPythonOnce.Do(func() {
		candidates := []string{}
		for _, name := range []string{"python3", "python"} {
			if bin, err := exec.LookPath(name); err == nil {
				candidates = append(candidates, bin)
			}
		}
		candidates = append(candidates,
			"/usr/bin/python3",
			"/usr/local/bin/python3",
			"/usr/bin/python",
		)
		for _, cand := range candidates {
			if isWorkingPython(cand) {
				cachedPythonBin = cand
				return
			}
		}
		for _, name := range []string{"python", "python3"} {
			if bin, err := exec.LookPath(name); err == nil {
				cachedPythonBin = bin
				return
			}
		}
		cachedPythonBin = "python3"
	})
	return cachedPythonBin
}

// BackendType represents the virtualization or process isolation engine.
type BackendType string

const (
	BackendProcessJail BackendType = "process_jail" // Ephemeral directory jail with scrubbed environment
	BackendWSL         BackendType = "wsl"          // Linux execution under WSL2 distribution
	BackendDocker      BackendType = "docker"       // Ephemeral isolated Docker container
)

// ExecutionResult captures the outcome of a command executed inside a sandbox.
type ExecutionResult struct {
	ExitCode        int           `json:"exit_code"`
	Stdout          []byte        `json:"stdout"`
	Stderr          []byte        `json:"stderr"`
	Duration        time.Duration `json:"duration"`
	TimedOut        bool          `json:"timed_out"`
	PeakMemoryBytes int64         `json:"peak_memory_bytes,omitempty"`
}

// SandboxConfig specifies the runtime constraints for an ephemeral sandbox.
type SandboxConfig struct {
	ID               string
	Backend          BackendType
	BaseDir          string
	Timeout          time.Duration
	MemoryLimitBytes int64
	AllowNetwork     bool
	Environment      []string
	WSLDistro        string // e.g. "Ubuntu"
	DockerImage      string // e.g. "ubuntu:24.04"
}

// Sandbox defines the contract for an isolated, ephemeral execution environment.
type Sandbox interface {
	ID() string
	Backend() BackendType
	WorkDir() string
	Execute(ctx context.Context, cmd []string, env []string, stdin []byte) (*ExecutionResult, error)
	WriteFile(relPath string, data []byte, perm os.FileMode) error
	ReadFile(relPath string) ([]byte, error)
	Cleanup() error
}
