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

	"github.com/Autumn-27/artex/config"
)

const (
	defaultMaxBGJobs = 256
	bgJobEvictMaxAge = 1 * time.Hour
)

// ExecRequest describes a command or shell execution routed through the unified Runner.
// Either ShellCommand OR Program (+ Args) must be specified.
type ExecRequest struct {
	ShellCommand   string        `json:"shell_command,omitempty"`
	Program        string        `json:"program,omitempty"`
	Args           []string      `json:"args,omitempty"`
	WorkingDir     string        `json:"working_dir,omitempty"`
	Env            []string      `json:"env,omitempty"`
	Stdin          []byte        `json:"stdin,omitempty"`
	Timeout        time.Duration `json:"timeout,omitempty"`
	MaxOutputBytes int           `json:"max_output_bytes,omitempty"`
	DenyNetwork    bool          `json:"deny_network,omitempty"`
	// BinaryOutput keeps stdout separate from stderr and populates ExecResult.OutputBytes
	// so raw binary payloads (such as PNG screencaps) cross JSON RPC without UTF-8 replacement.
	BinaryOutput bool `json:"binary_output,omitempty"`
}

// ExecResult contains combined process output and exit telemetry.
type ExecResult struct {
	ExitCode    int    `json:"exit_code"`
	Output      string `json:"output"`
	OutputBytes []byte `json:"output_bytes,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
	TimedOut    bool   `json:"timed_out"`
	Error       string `json:"error,omitempty"`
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

// StreamHandle represents a bidirectional live stdin/stdout stream to a runner-managed child process.
type StreamHandle interface {
	ID() string
	PID() int
	StdinWrite(data []byte) error
	StdoutReader() io.ReadCloser
	Close() error
}

// Runner executes untrusted target builds, fuzzers, shells, and scripts behind a unified boundary.
type Runner interface {
	Exec(ctx context.Context, req ExecRequest) (*ExecResult, error)
	StartBackground(ctx context.Context, jobID string, req ExecRequest) (*BackgroundJobStatus, error)
	StatusBackground(ctx context.Context, jobID string, tailBytes int) (*BackgroundJobStatus, error)
	StopBackground(ctx context.Context, jobID string) error
	StartStream(ctx context.Context, req ExecRequest) (StreamHandle, error)
	Telemetry(ctx context.Context) (*RunnerTelemetry, error)
	IsRemote() bool
}

var runnerProcessStart = time.Now()

var (
	activeRunnerMu sync.RWMutex
	activeRunner   Runner
)

// RunnerTempDir returns the configured temporary workspace directory for runner jobs.
func RunnerTempDir() string {
	if d := strings.TrimSpace(config.Snapshot().Config.Runner.TempDir); d != "" {
		return filepath.Clean(d)
	}
	return os.TempDir()
}

// RunnerBuildDir returns the configured build directory for PoC compilation.
func RunnerBuildDir() string {
	if d := strings.TrimSpace(config.Snapshot().Config.Runner.BuildDir); d != "" {
		return filepath.Clean(d)
	}
	return filepath.Join(RunnerTempDir(), "artex_build")
}

// RunnerFuzzWorkspaceDir returns the configured fuzzing workspace directory.
func RunnerFuzzWorkspaceDir() string {
	if d := strings.TrimSpace(config.Snapshot().Config.Runner.FuzzWorkspaceDir); d != "" {
		return filepath.Clean(d)
	}
	return filepath.Join(RunnerTempDir(), "artex_fuzz")
}

func defaultLocalRunnerRoots() []string {
	cwd, _ := os.Getwd()
	seen := make(map[string]bool, 4)
	var roots []string
	for _, r := range []string{cwd, RunnerTempDir(), os.TempDir(), RunnerBuildDir(), RunnerFuzzWorkspaceDir()} {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		clean := filepath.Clean(r)
		if !seen[clean] {
			seen[clean] = true
			roots = append(roots, clean)
		}
	}
	return roots
}

// InitRunnerFromEnv reads ARTEX_RUNNER_ADDR / ARTEX_RUNNER_TOKEN (falling back to
// config.Snapshot().Config.Runner.SocketPath) before startup secret scrubbing removes
// ARTEX_RUNNER_TOKEN from os.Environ(), returning a RemoteRunner or LocalRunner.
func InitRunnerFromEnv() Runner {
	addr := strings.TrimSpace(os.Getenv("ARTEX_RUNNER_ADDR"))
	if addr == "" {
		if sock := strings.TrimSpace(config.Snapshot().Config.Runner.SocketPath); sock != "" {
			if strings.Contains(sock, "://") {
				addr = sock
			} else {
				addr = "unix://" + sock
			}
		}
	}
	token := strings.TrimSpace(os.Getenv("ARTEX_RUNNER_TOKEN"))
	var r Runner
	if addr != "" {
		r = NewRemoteRunner(addr, token)
	} else {
		r = NewLocalRunner(defaultLocalRunnerRoots()...)
	}
	SetActiveRunner(r)
	return r
}

// ReloadRunnerFromConfig rebuilds the active LocalRunner roots from config.Snapshot().Config.Runner
// when not using a remote runner.
func ReloadRunnerFromConfig() Runner {
	activeRunnerMu.RLock()
	cur := activeRunner
	activeRunnerMu.RUnlock()
	if cur != nil && cur.IsRemote() {
		return cur
	}
	r := NewLocalRunner(defaultLocalRunnerRoots()...)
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
	r = NewLocalRunner(defaultLocalRunnerRoots()...)
	SetActiveRunner(r)
	return r
}

type localBGJob struct {
	mu        sync.Mutex
	id        string
	command   string
	logFile   string
	cmd       *exec.Cmd
	cleanup   func()
	startedAt int64
	endedAt   int64
	done      bool
	exitCode  int
}

type localStreamJob struct {
	id      string
	pid     int
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	cleanup func()
	cancel  context.CancelFunc
	once    sync.Once
}

func (s *localStreamJob) ID() string { return s.id }
func (s *localStreamJob) PID() int   { return s.pid }
func (s *localStreamJob) StdinWrite(data []byte) error {
	_, err := s.stdin.Write(data)
	return err
}
func (s *localStreamJob) StdoutReader() io.ReadCloser { return s.stdout }
func (s *localStreamJob) Close() error {
	var err error
	s.once.Do(func() {
		if s.stdin != nil {
			_ = s.stdin.Close()
		}
		if s.cancel != nil {
			s.cancel()
		}
		if s.cleanup != nil {
			s.cleanup()
		}
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		if s.stdout != nil {
			err = s.stdout.Close()
		}
	})
	return err
}

// LocalRunner executes commands in-host with strict ScrubEnvironment, Git hardening,
// and optional allowed-roots confinement.
type LocalRunner struct {
	allowedRoots []string
	bgMu         sync.Mutex
	bgJobs       map[string]*localBGJob
	streamMu     sync.Mutex
	streams      map[string]*localStreamJob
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
		streams:      make(map[string]*localStreamJob),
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
		return RunnerTempDir(), nil
	}
	if len(l.allowedRoots) == 0 {
		return filepath.Clean(dir), nil
	}
	for _, root := range l.allowedRoots {
		if resolved, err := ResolveConfinedPath(root, dir, false); err == nil {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("working directory %q outside runner allowed roots", dir)
}

func (l *LocalRunner) StartStream(ctx context.Context, req ExecRequest) (StreamHandle, error) {
	dir, err := l.validateWorkingDir(req.WorkingDir)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithCancel(ctx)
	cmd, _, err := buildExecCmd(sctx, req, dir)
	if err != nil {
		cancel()
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	// Share a single OS pipe for stdout and stderr so stderr is preserved in-order
	// on StdoutReader() without extra copy goroutines or WaitDelay pipe hangs.
	pr, pw, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		return nil, err
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		_ = stdin.Close()
		cancel()
		return nil, err
	}
	_ = pw.Close()
	cleanupJob := attachProcessGroup(cmd)

	var rb [6]byte
	_, _ = rand.Read(rb[:])
	sid := fmt.Sprintf("strm_%d_%s", time.Now().Unix(), hex.EncodeToString(rb[:]))
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	st := &localStreamJob{
		id:      sid,
		pid:     pid,
		cmd:     cmd,
		stdin:   stdin,
		stdout:  pr,
		cleanup: cleanupJob,
		cancel:  cancel,
	}
	l.streamMu.Lock()
	if l.streams == nil {
		l.streams = make(map[string]*localStreamJob)
	}
	l.streams[sid] = st
	l.streamMu.Unlock()

	go func() {
		_ = cmd.Wait()
		cleanupJob()
		l.streamMu.Lock()
		delete(l.streams, sid)
		l.streamMu.Unlock()
	}()
	return st, nil
}

func (l *LocalRunner) getStream(id string) (*localStreamJob, bool) {
	l.streamMu.Lock()
	defer l.streamMu.Unlock()
	st, ok := l.streams[id]
	return st, ok
}

func buildExecCmd(ctx context.Context, req ExecRequest, dir string) (*exec.Cmd, string, error) {
	var prog string
	var progArgs []string
	var label string
	if strings.TrimSpace(req.ShellCommand) != "" {
		label = req.ShellCommand
		if runtime.GOOS == "windows" {
			prog = "cmd"
			progArgs = []string{"/d", "/c", req.ShellCommand}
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
		var werr error
		prog, progArgs, _, werr = WrapCommandWithBwrapWithNet(dir, prog, progArgs, !req.DenyNetwork)
		if werr != nil {
			return nil, "", werr
		}
	}
	cmd := exec.CommandContext(ctx, prog, progArgs...)
	configureProcessGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	if dir != "" {
		cmd.Dir = dir
	}
	env := ScrubEnvironment(req.Env)
	if req.DenyNetwork {
		env = filterOutProxyEnv(env)
	}
	cmd.Env = env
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
		if sec := config.Snapshot().Config.Sandbox.RunTimeoutSec; sec > 0 {
			timeout = time.Duration(sec) * time.Second
		} else {
			timeout = 120 * time.Second
		}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd, _, err := buildExecCmd(cctx, req, dir)
	if err != nil {
		return nil, err
	}

	outBuf := newCappedBuffer(req.MaxOutputBytes)
	var errBuf *cappedBuffer
	cmd.Stdout = outBuf
	if req.BinaryOutput {
		errBuf = newCappedBuffer(64 << 10)
		cmd.Stderr = errBuf
	} else {
		cmd.Stderr = outBuf
	}

	start := time.Now()
	var runErr error
	if err := cmd.Start(); err != nil {
		runErr = err
	} else {
		cleanupJob := attachProcessGroup(cmd)
		runErr = cmd.Wait()
		cleanupJob()
	}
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

	if req.BinaryOutput {
		rawOut := outBuf.Bytes()
		errStr := ""
		if errBuf != nil {
			errStr = errBuf.String()
		}
		if len(rawOut) == 0 && errStr != "" {
			errMsg = strings.TrimSpace(errStr)
		}
		return &ExecResult{
			ExitCode:    exitCode,
			Output:      errStr,
			OutputBytes: rawOut,
			DurationMs:  dur.Milliseconds(),
			TimedOut:    timedOut,
			Error:       errMsg,
		}, nil
	}

	return &ExecResult{
		ExitCode:   exitCode,
		Output:     outBuf.String(),
		DurationMs: dur.Milliseconds(),
		TimedOut:   timedOut,
		Error:      errMsg,
	}, nil
}

func (l *LocalRunner) evictCompletedBGJobsLocked(now time.Time) {
	cutoff := now.Add(-bgJobEvictMaxAge).Unix()
	for id, j := range l.bgJobs {
		j.mu.Lock()
		done := j.done
		ended := j.endedAt
		j.mu.Unlock()
		if done && ended > 0 && ended < cutoff {
			delete(l.bgJobs, id)
		}
	}
	if len(l.bgJobs) < defaultMaxBGJobs {
		return
	}
	for id, j := range l.bgJobs {
		if len(l.bgJobs) < defaultMaxBGJobs {
			break
		}
		j.mu.Lock()
		done := j.done
		j.mu.Unlock()
		if done {
			delete(l.bgJobs, id)
		}
	}
}

func (l *LocalRunner) StartBackground(_ context.Context, jobID string, req ExecRequest) (*BackgroundJobStatus, error) {
	dir, err := l.validateWorkingDir(req.WorkingDir)
	if err != nil {
		return nil, err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		jobID = fmt.Sprintf("job_%d_%s", time.Now().UnixNano(), hex.EncodeToString(b[:]))
	}

	l.bgMu.Lock()
	if l.bgJobs == nil {
		l.bgJobs = make(map[string]*localBGJob)
	}
	l.evictCompletedBGJobsLocked(time.Now())
	if existing, exists := l.bgJobs[jobID]; exists {
		existing.mu.Lock()
		stillRunning := !existing.done
		existing.mu.Unlock()
		if stillRunning {
			l.bgMu.Unlock()
			return nil, fmt.Errorf("background job %q already exists and is still running", jobID)
		}
		delete(l.bgJobs, jobID)
	}
	l.bgMu.Unlock()

	logDir := dir
	if logDir == "" {
		logDir = RunnerTempDir()
	}
	_ = os.MkdirAll(logDir, 0o755)
	logFile := filepath.Join(logDir, filepath.Base(jobID)+".log")
	f, err := os.Create(logFile)
	if err != nil {
		return nil, fmt.Errorf("create background log: %w", err)
	}

	bgCtx := context.Background()
	var bgCancel context.CancelFunc
	if req.Timeout > 0 {
		bgCtx, bgCancel = context.WithTimeout(bgCtx, req.Timeout)
	}
	cmd, label, err := buildExecCmd(bgCtx, req, dir)
	if err != nil {
		if bgCancel != nil {
			bgCancel()
		}
		_ = f.Close()
		return nil, err
	}
	cmd.Stdout = f
	cmd.Stderr = f

	if err := cmd.Start(); err != nil {
		if bgCancel != nil {
			bgCancel()
		}
		_ = f.Close()
		return nil, fmt.Errorf("start background process: %w", err)
	}
	cleanupJob := attachProcessGroup(cmd)

	job := &localBGJob{
		id:        jobID,
		command:   label,
		logFile:   logFile,
		cmd:       cmd,
		cleanup:   cleanupJob,
		startedAt: time.Now().Unix(),
	}
	l.bgMu.Lock()
	if existing, exists := l.bgJobs[jobID]; exists {
		existing.mu.Lock()
		stillRunning := !existing.done
		existing.mu.Unlock()
		if stillRunning {
			l.bgMu.Unlock()
			cleanupJob()
			_ = cmd.Process.Kill()
			if bgCancel != nil {
				bgCancel()
			}
			_ = f.Close()
			return nil, fmt.Errorf("background job %q already exists and is still running", jobID)
		}
	}
	l.bgJobs[jobID] = job
	l.bgMu.Unlock()

	go func() {
		werr := cmd.Wait()
		cleanupJob()
		if bgCancel != nil {
			bgCancel()
		}
		_ = f.Close()
		job.mu.Lock()
		job.done = true
		job.endedAt = time.Now().Unix()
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
		if job.cleanup != nil {
			job.cleanup()
		}
		return job.cmd.Process.Kill()
	}
	return nil
}

func readTailFile(path string, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		maxBytes = 16384
	}
	if maxBytes > 1<<20 {
		maxBytes = 1 << 20
	}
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
	b, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil {
		return "", err
	}
	return string(b), nil
}
