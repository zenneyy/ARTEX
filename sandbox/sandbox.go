package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

var (
	cachedPythonMu  sync.RWMutex
	cachedPythonKey string
	cachedPythonBin string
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

func validatePythonCandidate(cand string) (string, bool) {
	cand = strings.TrimSpace(cand)
	if cand == "" {
		return "", false
	}
	if filepath.IsAbs(cand) || strings.ContainsAny(cand, `/\`) {
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() {
			return "", false
		}
		if isWorkingPython(cand) {
			return cand, true
		}
		return "", false
	}
	resolved, err := exec.LookPath(cand)
	if err != nil {
		return "", false
	}
	if isWorkingPython(resolved) {
		return resolved, true
	}
	return "", false
}

// InvalidatePythonCache clears the cached Python interpreter path so subsequent
// ResolvePythonBin calls re-probe the environment and config snapshot.
func InvalidatePythonCache() {
	cachedPythonMu.Lock()
	cachedPythonKey = ""
	cachedPythonBin = ""
	cachedPythonMu.Unlock()
}

// ResolvePythonBin finds a working Python interpreter across Linux, macOS,
// Windows, and container environments (preferring validated ARTEX_PYTHON /
// config Sandbox.PythonBin / python3 / python, skipping WindowsApps stubs).
func ResolvePythonBin() string {
	envCustom := strings.TrimSpace(os.Getenv("ARTEX_PYTHON"))
	cfgPy := strings.TrimSpace(config.Snapshot().Config.Sandbox.PythonBin)
	cacheKey := envCustom + "\x00" + cfgPy + "\x00" + os.Getenv("PATH")

	cachedPythonMu.RLock()
	if cachedPythonBin != "" && cachedPythonKey == cacheKey {
		bin := cachedPythonBin
		cachedPythonMu.RUnlock()
		return bin
	}
	cachedPythonMu.RUnlock()

	var resolved string
	if resolved == "" && envCustom != "" {
		if okBin, ok := validatePythonCandidate(envCustom); ok {
			resolved = okBin
		}
	}
	if resolved == "" && cfgPy != "" {
		if okBin, ok := validatePythonCandidate(cfgPy); ok {
			resolved = okBin
		}
	}
	if resolved == "" {
		candidates := make([]string, 0, 5)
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
				resolved = cand
				break
			}
		}
	}
	if resolved == "" {
		for _, name := range []string{"python", "python3"} {
			if bin, err := exec.LookPath(name); err == nil {
				if !strings.Contains(strings.ToLower(bin), `\windowsapps\`) {
					resolved = bin
					break
				}
			}
		}
	}
	if resolved == "" {
		resolved = "python3"
	}

	cachedPythonMu.Lock()
	cachedPythonKey = cacheKey
	cachedPythonBin = resolved
	cachedPythonMu.Unlock()
	return resolved
}

// FuzzingEnvProfile returns sanitizer and allocator environment settings
// tuned for deterministic PoC compilation and crash triage loops.
func FuzzingEnvProfile() []string {
	return []string{
		"ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1:halt_on_error=1",
		"UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1",
		"LSAN_OPTIONS=detect_leaks=0",
		"MSAN_OPTIONS=halt_on_error=1",
	}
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
	AllowNetRaw      bool   // Opt-in NET_RAW + NET_ADMIN capabilities inside isolated Docker containers
	CPUs             string // Optional Docker --cpus override (default "2")
	PIDsLimit        int    // Optional Docker --pids-limit override (default 128)
	MaxOutputBytes   int    // Optional stdout/stderr cap per stream (default from config or 16 MiB)
	DockerUser       string // Optional Docker --user override (default auto-matched to host UID or config)
	ReadOnlyRoot     *bool  // Optional Docker --read-only toggle (nil defaults to true)
	FuzzProfile      bool   // Inject FuzzingEnvProfile() sanitizer options automatically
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
