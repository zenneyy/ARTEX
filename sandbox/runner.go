package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ExecRequest describes a command or shell execution routed through the unified Runner.
// Either ShellCommand OR Program (+ Args) must be specified.
type ExecRequest struct {
	ShellCommand string        `json:"shell_command,omitempty"`
	Program      string        `json:"program,omitempty"`
	Args         []string      `json:"args,omitempty"`
	WorkingDir   string        `json:"working_dir,omitempty"`
	Env          []string      `json:"env,omitempty"`
	Stdin        []byte        `json:"stdin,omitempty"`
	Timeout      time.Duration `json:"timeout,omitempty"`
}

// ExecResult contains combined process output and exit telemetry.
type ExecResult struct {
	ExitCode   int           `json:"exit_code"`
	Output     string        `json:"output"`
	DurationMs int64         `json:"duration_ms"`
	TimedOut   bool          `json:"timed_out"`
	Error      string        `json:"error,omitempty"`
}

// BackgroundJobStatus reports live or finished status for a runner-managed background job.
type BackgroundJobStatus struct {
	JobID     string `json:"job_id"`
	Command   string `json:"command"`
	LogFile   string `json:"log_file"`
	PID       int    `json:"pid"`
	Done      bool   `json:"done"`
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output,omitempty"`
	StartedAt int64  `json:"started_at"`
}

// RunnerTelemetry reports live process, job, and isolation metrics from either the
// isolated remote artex-runner container or the in-process LocalRunner.
type RunnerTelemetry struct {
	Role           string   `json:"role"`
	Hostname       string   `json:"hostname"`
	OS             string   `json:"os"`
	Arch           string   `json:"arch"`
	UID            int      `json:"uid"`
	GID            int      `json:"gid"`
	PID            int      `json:"pid"`
	UptimeSeconds  int64    `json:"uptime_seconds"`
	MemoryRSSBytes int64    `json:"memory_rss_bytes"`
	Goroutines     int      `json:"goroutines"`
	ActiveBGJobs   int      `json:"active_bg_jobs"`
	TotalBGJobs    int      `json:"total_bg_jobs"`
	BwrapAvailable bool     `json:"bwrap_available"`
	AllowedRoots   []string `json:"allowed_roots,omitempty"`
	Endpoint       string   `json:"endpoint,omitempty"`
	Reachable      bool     `json:"reachable"`
	PingMs         int64    `json:"ping_ms"`
	Error          string   `json:"error,omitempty"`
}

// Runner executes untrusted target builds, fuzzers, shells, and scripts behind a unified boundary.
type Runner interface {
	Exec(ctx context.Context, req ExecRequest) (*ExecResult, error)
	StartBackground(ctx context.Context, jobID string, req ExecRequest) (*BackgroundJobStatus, error)
	StatusBackground(ctx context.Context, jobID string, tailBytes int) (*BackgroundJobStatus, error)
	StopBackground(ctx context.Context, jobID string) error
	Telemetry(ctx context.Context) (*RunnerTelemetry, error)
	IsRemote() bool
}

var runnerProcessStart = time.Now()

var (
	activeRunnerMu sync.RWMutex
	activeRunner   Runner
)

// InitRunnerFromEnv reads ARTEX_RUNNER_ADDR / ARTEX_RUNNER_TOKEN into Go memory
// before startup secret scrubbing removes ARTEX_RUNNER_TOKEN from os.Environ(),
// returning a RemoteRunner when configured or LocalRunner otherwise.
func InitRunnerFromEnv() Runner {
	addr := strings.TrimSpace(os.Getenv("ARTEX_RUNNER_ADDR"))
	token := strings.TrimSpace(os.Getenv("ARTEX_RUNNER_TOKEN"))
	var r Runner
	if addr != "" {
		r = NewRemoteRunner(addr, token)
	} else {
		r = NewLocalRunner("")
	}
	SetActiveRunner(r)
	return r
}

// SetActiveRunner installs the global command execution broker.
func SetActiveRunner(r Runner) {
	activeRunnerMu.Lock()
	activeRunner = r
	activeRunnerMu.Unlock()
}

// ActiveRunner returns the configured Runner (defaulting lazily to LocalRunner).
func ActiveRunner() Runner {
	activeRunnerMu.RLock()
	r := activeRunner
	activeRunnerMu.RUnlock()
	if r != nil {
		return r
	}
	r = NewLocalRunner("")
	SetActiveRunner(r)
	return r
}

type localBGJob struct {
	mu        sync.Mutex
	id        string
	command   string
	logFile   string
	cmd       *exec.Cmd
	startedAt int64
	done      bool
	exitCode  int
}

// LocalRunner executes commands in-host with strict ScrubEnvironment, Git hardening,
// and optional allowed-roots confinement.
type LocalRunner struct {
	allowedRoots []string
	bgMu         sync.Mutex
	bgJobs       map[string]*localBGJob
}

// NewLocalRunner creates a LocalRunner restricted to allowedRoots (when non-empty).
func NewLocalRunner(allowedRoots ...string) *LocalRunner {
	var roots []string
	for _, r := range allowedRoots {
		if t := strings.TrimSpace(r); t != "" {
			roots = append(roots, filepath.Clean(t))
		}
	}
	return &LocalRunner{
		allowedRoots: roots,
		bgJobs:       make(map[string]*localBGJob),
	}
}

func (l *LocalRunner) IsRemote() bool { return false }

// Telemetry gathers live runtime, memory, background job, and bwrap metrics for LocalRunner.
func (l *LocalRunner) Telemetry(_ context.Context) (*RunnerTelemetry, error) {
	host, _ := os.Hostname()
	l.bgMu.Lock()
	totalJobs := len(l.bgJobs)
	activeJobs := 0
	for _, j := range l.bgJobs {
		j.mu.Lock()
		if !j.done {
			activeJobs++
		}
		j.mu.Unlock()
	}
	l.bgMu.Unlock()

	roots := append([]string(nil), l.allowedRoots...)
	return &RunnerTelemetry{
		Role:           "local-runner",
		Hostname:       host,
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		UID:            os.Getuid(),
		GID:            os.Getgid(),
		PID:            os.Getpid(),
		UptimeSeconds:  int64(time.Since(runnerProcessStart).Seconds()),
		MemoryRSSBytes: ReadProcessRSSBytes(),
		Goroutines:     runtime.NumGoroutine(),
		ActiveBGJobs:   activeJobs,
		TotalBGJobs:    totalJobs,
		BwrapAvailable: ProbeBwrap(),
		AllowedRoots:   roots,
		Reachable:      true,
		PingMs:         0,
	}, nil
}

func (l *LocalRunner) validateWorkingDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		if len(l.allowedRoots) > 0 {
			return l.allowedRoots[0], nil
		}
		return "", nil
	}
	if len(l.allowedRoots) == 0 {
		return dir, nil
	}
	for _, root := range l.allowedRoots {
		if resolved, err := ResolveConfinedPath(root, dir, false); err == nil {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("working directory %q outside runner allowed roots", dir)
}

func buildExecCmd(ctx context.Context, req ExecRequest, dir string) (*exec.Cmd, string, error) {
	var prog string
	var progArgs []string
	var label string
	if strings.TrimSpace(req.ShellCommand) != "" {
		label = req.ShellCommand
		if runtime.GOOS == "windows" {
			prog = "cmd"
			progArgs = []string{"/c", req.ShellCommand}
		} else {
			prog = "sh"
			progArgs = []string{"-c", req.ShellCommand}
		}
	} else if strings.TrimSpace(req.Program) != "" {
		prog = strings.TrimSpace(req.Program)
		progArgs = append([]string(nil), req.Args...)
		label = prog
		if len(req.Args) > 0 {
			label += " " + strings.Join(req.Args, " ")
		}
	} else {
		return nil, "", fmt.Errorf("empty execution request")
	}

	if dir != "" {
		prog, progArgs, _ = WrapCommandWithBwrap(dir, prog, progArgs)
	}
	cmd := exec.CommandContext(ctx, prog, progArgs...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = ScrubEnvironment(req.Env)
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	return cmd, label, nil
}

func (l *LocalRunner) Exec(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	dir, err := l.validateWorkingDir(req.WorkingDir)
	if err != nil {
		return nil, err
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd, _, err := buildExecCmd(cctx, req, dir)
	if err != nil {
		return nil, err
	}

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	start := time.Now()
	runErr := cmd.Run()
	dur := time.Since(start)
	timedOut := cctx.Err() == context.DeadlineExceeded

	exitCode := 0
	var errMsg string
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else if timedOut {
			exitCode = -1
		} else {
			exitCode = -1
			errMsg = runErr.Error()
		}
	}

	return &ExecResult{
		ExitCode:   exitCode,
		Output:     outBuf.String(),
		DurationMs: dur.Milliseconds(),
		TimedOut:   timedOut,
		Error:      errMsg,
	}, nil
}

func (l *LocalRunner) StartBackground(_ context.Context, jobID string, req ExecRequest) (*BackgroundJobStatus, error) {
	dir, err := l.validateWorkingDir(req.WorkingDir)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(jobID) == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		jobID = fmt.Sprintf("job_%d_%s", time.Now().Unix(), hex.EncodeToString(b[:]))
	}

	logDir := dir
	if logDir == "" {
		logDir = os.TempDir()
	}
	_ = os.MkdirAll(logDir, 0o755)
	logFile := filepath.Join(logDir, filepath.Base(jobID)+".log")
	f, err := os.Create(logFile)
	if err != nil {
		return nil, fmt.Errorf("create background log: %w", err)
	}

	cmd, label, err := buildExecCmd(context.Background(), req, dir)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	cmd.Stdout = f
	cmd.Stderr = f

	if err := cmd.Start(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("start background process: %w", err)
	}

	job := &localBGJob{
		id:        jobID,
		command:   label,
		logFile:   logFile,
		cmd:       cmd,
		startedAt: time.Now().Unix(),
	}
	l.bgMu.Lock()
	l.bgJobs[jobID] = job
	l.bgMu.Unlock()

	go func() {
		werr := cmd.Wait()
		_ = f.Close()
		job.mu.Lock()
		job.done = true
		if werr != nil {
			var ee *exec.ExitError
			if errors.As(werr, &ee) {
				job.exitCode = ee.ExitCode()
			} else {
				job.exitCode = -1
			}
		}
		job.mu.Unlock()
	}()

	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	return &BackgroundJobStatus{
		JobID:     jobID,
		Command:   label,
		LogFile:   logFile,
		PID:       pid,
		Done:      false,
		StartedAt: job.startedAt,
	}, nil
}

func (l *LocalRunner) StatusBackground(_ context.Context, jobID string, tailBytes int) (*BackgroundJobStatus, error) {
	l.bgMu.Lock()
	job, ok := l.bgJobs[jobID]
	l.bgMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("background job %q not found", jobID)
	}
	job.mu.Lock()
	status := &BackgroundJobStatus{
		JobID:     job.id,
		Command:   job.command,
		LogFile:   job.logFile,
		Done:      job.done,
		ExitCode:  job.exitCode,
		StartedAt: job.startedAt,
	}
	if job.cmd != nil && job.cmd.Process != nil {
		status.PID = job.cmd.Process.Pid
	}
	job.mu.Unlock()

	if tailBytes <= 0 {
		tailBytes = 16384
	}
	if data, err := readTailFile(status.LogFile, tailBytes); err == nil {
		status.Output = data
	}
	return status, nil
}

func (l *LocalRunner) StopBackground(_ context.Context, jobID string) error {
	l.bgMu.Lock()
	job, ok := l.bgJobs[jobID]
	l.bgMu.Unlock()
	if !ok {
		return fmt.Errorf("background job %q not found", jobID)
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	if !job.done && job.cmd != nil && job.cmd.Process != nil {
		return job.cmd.Process.Kill()
	}
	return nil
}

func readTailFile(path string, maxBytes int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := fi.Size()
	if size > int64(maxBytes) {
		_, _ = f.Seek(size-int64(maxBytes), io.SeekStart)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
