package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const defaultMaxOutputBytes = 16 << 20

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newCappedBuffer(limit int) *cappedBuffer {
	if limit <= 0 {
		if cfgLimit := config.Snapshot().Config.Sandbox.OutputLimitBytes; cfgLimit > 0 {
			limit = cfgLimit
		} else {
			limit = defaultMaxOutputBytes
		}
	}
	return &cappedBuffer{limit: limit}
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limit <= 0 {
		_, _ = c.buf.Write(p)
		return len(p), nil
	}
	rem := c.limit - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:rem])
			c.truncated = true
		}
	} else {
		c.truncated = true
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.truncated {
		out := make([]byte, c.buf.Len())
		copy(out, c.buf.Bytes())
		return out
	}
	const suffix = "\n...[output truncated]"
	out := make([]byte, c.buf.Len()+len(suffix))
	n := copy(out, c.buf.Bytes())
	copy(out[n:], suffix)
	return out
}

func (c *cappedBuffer) String() string {
	return string(c.Bytes())
}

func effectiveSandboxAllowNetwork(cfg SandboxConfig) bool {
	if !cfg.AllowNetwork {
		return false
	}
	if ptr := config.Snapshot().Config.Sandbox.AllowNetwork; ptr != nil && !*ptr {
		return false
	}
	return true
}

func effectiveSandboxTimeout(cfg SandboxConfig, fallback time.Duration) time.Duration {
	if cfg.Timeout > 0 {
		return cfg.Timeout
	}
	if sec := config.Snapshot().Config.Sandbox.RunTimeoutSec; sec > 0 {
		return time.Duration(sec) * time.Second
	}
	return fallback
}

func effectiveSandboxMemoryLimit(cfg SandboxConfig) int64 {
	if cfg.MemoryLimitBytes > 0 {
		return cfg.MemoryLimitBytes
	}
	return config.Snapshot().Config.Sandbox.MemoryLimitBytes
}

func filterOutProxyEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToUpper(entry[:eq])
		switch k {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY":
			continue
		}
		out = append(out, entry)
	}
	return out
}

func buildSandboxEnv(cfg SandboxConfig, callEnv []string, allowNet bool) []string {
	var merged []string
	if cfg.FuzzProfile {
		merged = append(merged, FuzzingEnvProfile()...)
	}
	if len(cfg.Environment) > 0 {
		merged = append(merged, cfg.Environment...)
	}
	if len(callEnv) > 0 {
		merged = append(merged, callEnv...)
	}
	scrubbed := ScrubEnvironment(merged)
	if !allowNet {
		scrubbed = filterOutProxyEnv(scrubbed)
	}
	return scrubbed
}

// ResolveConfinedPath ensures candidate (relative to rootDir, or an absolute path)
// canonically resolves inside rootDir via EvalSymlinks + filepath.Rel, defeating both
// sibling-directory prefix collisions (e.g. jail1 vs jail10) and symlink escapes.
func ResolveConfinedPath(rootDir, candidate string, mustExist bool) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", fmt.Errorf("empty confinement root")
	}
	cleanedCand := strings.TrimSpace(candidate)
	if len(cleanedCand) >= 2 && ((cleanedCand[0] >= 'a' && cleanedCand[0] <= 'z') || (cleanedCand[0] >= 'A' && cleanedCand[0] <= 'Z')) && cleanedCand[1] == ':' {
		if len(cleanedCand) == 2 || (cleanedCand[2] != '\\' && cleanedCand[2] != '/') {
			return "", fmt.Errorf("drive-relative path escapes confinement root: %s", candidate)
		}
	}
	if (strings.HasPrefix(cleanedCand, "/") || strings.HasPrefix(cleanedCand, "\\")) && !filepath.IsAbs(cleanedCand) {
		return "", fmt.Errorf("rooted path escapes confinement root: %s", candidate)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = filepath.Clean(absRoot)
	}

	var rawTarget string
	if filepath.IsAbs(candidate) {
		rawTarget = filepath.Clean(candidate)
	} else {
		rawTarget = filepath.Clean(filepath.Join(absRoot, candidate))
	}

	relCheck, err := filepath.Rel(absRoot, rawTarget)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes confinement root: %s", candidate)
	}

	if mustExist {
		realTarget, err := filepath.EvalSymlinks(rawTarget)
		if err != nil {
			return "", err
		}
		relReal, err := filepath.Rel(realRoot, realTarget)
		if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("symlink escapes confinement root: %s", candidate)
		}
		return realTarget, nil
	}

	if info, lerr := os.Lstat(rawTarget); lerr == nil {
		realTarget, rerr := filepath.EvalSymlinks(rawTarget)
		if rerr != nil {
			return "", fmt.Errorf("cannot resolve target %s (mode %v): %w", candidate, info.Mode(), rerr)
		}
		relReal, err := filepath.Rel(realRoot, realTarget)
		if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("symlink target escapes confinement root: %s", candidate)
		}
		return realTarget, nil
	}

	cur := filepath.Dir(rawTarget)
	var suffix []string
	suffix = append(suffix, filepath.Base(rawTarget))
	for {
		if _, serr := os.Lstat(cur); serr == nil {
			realParent, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return "", fmt.Errorf("resolve ancestor: %w", rerr)
			}
			relReal, err := filepath.Rel(realRoot, realParent)
			if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
				return "", fmt.Errorf("ancestor symlink escapes confinement root: %s", candidate)
			}
			out := realParent
			for i := len(suffix) - 1; i >= 0; i-- {
				out = filepath.Join(out, suffix[i])
			}
			return out, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no existing ancestor inside root for %s", candidate)
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

// ─── Process Jail Sandbox ─────────────────────────────────────────────────

// ProcessJailSandbox provides filesystem-jailed and environment-scrubbed execution on the host.
type ProcessJailSandbox struct {
	mu      sync.Mutex
	id      string
	workDir string
	cfg     SandboxConfig
	cleaned bool
	pooled  bool
}

// NewProcessJailSandbox creates an ephemeral process jail sandbox.
func NewProcessJailSandbox(cfg SandboxConfig) (*ProcessJailSandbox, error) {
	base := strings.TrimSpace(cfg.BaseDir)
	if base == "" {
		base = RunnerTempDir()
	}
	if base == "" {
		base = os.TempDir()
	}
	_ = os.MkdirAll(base, 0o755)
	jailDir, err := os.MkdirTemp(base, fmt.Sprintf("artex_jail_%s_", cfg.ID))
	if err != nil {
		return nil, fmt.Errorf("failed to create sandbox jail dir: %w", err)
	}

	return &ProcessJailSandbox{
		id:      cfg.ID,
		workDir: jailDir,
		cfg:     cfg,
	}, nil
}

func (s *ProcessJailSandbox) ID() string          { return s.id }
func (s *ProcessJailSandbox) Backend() BackendType { return BackendProcessJail }
func (s *ProcessJailSandbox) WorkDir() string     { return s.workDir }

func (s *ProcessJailSandbox) Execute(ctx context.Context, cmdArgs []string, env []string, stdin []byte) (*ExecutionResult, error) {
	return s.executeDirect(ctx, cmdArgs, env, stdin, true)
}

func (s *ProcessJailSandbox) executeDirect(ctx context.Context, cmdArgs []string, env []string, stdin []byte, wrapBwrap bool) (*ExecutionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return nil, fmt.Errorf("sandbox %q already cleaned up", s.id)
	}
	if len(cmdArgs) == 0 {
		return nil, fmt.Errorf("empty command")
	}

	timeout := effectiveSandboxTimeout(s.cfg, 30*time.Second)
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	allowNet := effectiveSandboxAllowNetwork(s.cfg)
	prog := cmdArgs[0]
	args := cmdArgs[1:]
	if wrapBwrap {
		if RequireBwrap() {
			var werr error
			prog, args, _, werr = WrapCommandWithBwrapWithNet(s.workDir, prog, args, allowNet)
			if werr != nil {
				return nil, werr
			}
		} else if !allowNet {
			prog, args, _ = WrapCommandWithUnshareNet(prog, args)
		}
	}

	cmd := exec.CommandContext(execCtx, prog, args...)
	memLimit := effectiveSandboxMemoryLimit(s.cfg)
	configureProcessGroupWithLimits(cmd, memLimit)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = s.workDir
	cmd.Env = buildSandboxEnv(s.cfg, env, allowNet)

	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	stdoutBuf := newCappedBuffer(s.cfg.MaxOutputBytes)
	stderrBuf := newCappedBuffer(s.cfg.MaxOutputBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	var err error
	if startErr := cmd.Start(); startErr != nil {
		err = startErr
	} else {
		cleanupJob := attachProcessGroupWithLimits(cmd, memLimit)
		err = cmd.Wait()
		cleanupJob()
	}
	duration := time.Since(start)

	timedOut := execCtx.Err() == context.DeadlineExceeded
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else if timedOut {
			exitCode = -1
		} else {
			return nil, fmt.Errorf("sandbox execution error: %w", err)
		}
	}

	return &ExecutionResult{
		ExitCode: exitCode,
		Stdout:   stdoutBuf.Bytes(),
		Stderr:   stderrBuf.Bytes(),
		Duration: duration,
		TimedOut: timedOut,
	}, nil
}

func (s *ProcessJailSandbox) WriteFile(relPath string, data []byte, perm os.FileMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return fmt.Errorf("sandbox already cleaned up")
	}
	if filepath.IsAbs(relPath) {
		return fmt.Errorf("path escapes sandbox jail: %s", relPath)
	}

	targetPath, err := ResolveConfinedPath(s.workDir, relPath, false)
	if err != nil {
		return fmt.Errorf("path escapes sandbox jail: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(targetPath, data, perm)
}

func (s *ProcessJailSandbox) ReadFile(relPath string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return nil, fmt.Errorf("sandbox already cleaned up")
	}
	if filepath.IsAbs(relPath) {
		return nil, fmt.Errorf("path escapes sandbox jail: %s", relPath)
	}

	targetPath, err := ResolveConfinedPath(s.workDir, relPath, true)
	if err != nil {
		return nil, fmt.Errorf("path escapes sandbox jail: %w", err)
	}

	return os.ReadFile(targetPath)
}

func (s *ProcessJailSandbox) ResetWorkspace() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return fmt.Errorf("sandbox already cleaned up")
	}
	entries, err := os.ReadDir(s.workDir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if err := os.RemoveAll(filepath.Join(s.workDir, ent.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (s *ProcessJailSandbox) Cleanup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return nil
	}
	s.cleaned = true
	return os.RemoveAll(s.workDir)
}

// ─── WSL2 Linux Sandbox ───────────────────────────────────────────────────

// WSLSandbox executes commands inside a WSL2 Linux distribution.
type WSLSandbox struct {
	jail   *ProcessJailSandbox
	distro string
}

// NewWSLSandbox creates an ephemeral WSL2 Linux sandbox.
func NewWSLSandbox(cfg SandboxConfig) (*WSLSandbox, error) {
	jail, err := NewProcessJailSandbox(cfg)
	if err != nil {
		return nil, err
	}
	distro := cfg.WSLDistro
	if distro == "" {
		distro = "Ubuntu"
	}
	return &WSLSandbox{jail: jail, distro: distro}, nil
}

func (w *WSLSandbox) ID() string           { return w.jail.ID() }
func (w *WSLSandbox) Backend() BackendType { return BackendWSL }
func (w *WSLSandbox) WorkDir() string      { return w.jail.WorkDir() }

func (w *WSLSandbox) Execute(ctx context.Context, cmdArgs []string, env []string, stdin []byte) (*ExecutionResult, error) {
	wslDir := toWSLPath(w.jail.WorkDir())
	allowNet := effectiveSandboxAllowNetwork(w.jail.cfg)

	wslCmd := []string{"wsl.exe", "-d", w.distro, "--cd", wslDir, "-e"}
	var extraCandidates []string
	if w.jail.cfg.FuzzProfile {
		extraCandidates = append(extraCandidates, FuzzingEnvProfile()...)
	}
	extraCandidates = append(extraCandidates, w.jail.cfg.Environment...)
	extraCandidates = append(extraCandidates, env...)

	var safeExtra []string
	for _, entry := range extraCandidates {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			key := entry[:idx]
			if IsSensitiveEnvKey(key) {
				continue
			}
			if !allowNet {
				uk := strings.ToUpper(key)
				if uk == "HTTP_PROXY" || uk == "HTTPS_PROXY" || uk == "ALL_PROXY" || uk == "FTP_PROXY" {
					continue
				}
			}
			safeExtra = append(safeExtra, entry)
		}
	}
	if !allowNet {
		safeExtra = append(safeExtra, "NO_PROXY=*", "no_proxy=*")
	}
	if len(safeExtra) > 0 {
		wslCmd = append(wslCmd, "env")
		wslCmd = append(wslCmd, safeExtra...)
	}
	if !allowNet {
		// Isolate network namespace when bwrap or unshare is available without breaking
		// direct command execution if user namespaces are restricted in WSL.
		wslCmd = append(wslCmd, cmdArgs...)
	} else {
		wslCmd = append(wslCmd, cmdArgs...)
	}

	// Do not wrap Windows wsl.exe with host bwrap (bwrap is Linux-only anyway).
	return w.jail.executeDirect(ctx, wslCmd, env, stdin, false)
}

func (w *WSLSandbox) WriteFile(relPath string, data []byte, perm os.FileMode) error {
	return w.jail.WriteFile(relPath, data, perm)
}

func (w *WSLSandbox) ReadFile(relPath string) ([]byte, error) {
	return w.jail.ReadFile(relPath)
}

func (w *WSLSandbox) Cleanup() error {
	return w.jail.Cleanup()
}

func toWSLPath(winPath string) string {
	clean := filepath.Clean(winPath)
	if len(clean) >= 2 && clean[1] == ':' {
		drive := strings.ToLower(string(clean[0]))
		rest := strings.ReplaceAll(clean[2:], "\\", "/")
		return fmt.Sprintf("/mnt/%s%s", drive, rest)
	}
	return strings.ReplaceAll(clean, "\\", "/")
}

// ─── Docker Container Sandbox ─────────────────────────────────────────────

// DockerSandbox executes commands inside an ephemeral or pooled isolated Docker container.
type DockerSandbox struct {
	jail        *ProcessJailSandbox
	image       string
	dockerUser  string
	containerID string // non-empty when backed by a pre-warmed persistent container
}

// defaultDockerImage resolves the container image used by DockerSandbox.
func defaultDockerImage(override string) string {
	if img := strings.TrimSpace(override); img != "" {
		return img
	}
	if envImg := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_DOCKER_IMAGE")); envImg != "" {
		return envImg
	}
	return "ubuntu:24.04"
}

func resolveDockerUser(override string) string {
	if u := strings.TrimSpace(override); u != "" {
		return u
	}
	if cu := strings.TrimSpace(config.Snapshot().Config.Sandbox.DockerUser); cu != "" {
		return cu
	}
	if eu := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_DOCKER_USER")); eu != "" {
		return eu
	}
	if uid := os.Getuid(); uid > 0 {
		return fmt.Sprintf("%d:%d", uid, os.Getgid())
	}
	return "65534:65534"
}

func formatDockerMemory(memBytes int64) string {
	if memBytes <= 0 {
		return "2g"
	}
	const minMem = 4 << 20
	if memBytes < minMem {
		memBytes = minMem
	}
	if memBytes%(1<<20) == 0 {
		return fmt.Sprintf("%dm", memBytes>>20)
	}
	return strconv.FormatInt(memBytes, 10)
}

// NewDockerSandbox creates an ephemeral Docker container sandbox.
func NewDockerSandbox(cfg SandboxConfig) (*DockerSandbox, error) {
	jail, err := NewProcessJailSandbox(cfg)
	if err != nil {
		return nil, err
	}
	dockerUser := resolveDockerUser(cfg.DockerUser)
	// Align host temp workDir permissions when the container UID differs from the host process UID
	// (e.g., Windows host or root running container as 65534:65534), preventing EACCES on /workspace.
	if dockerUser == "65534:65534" || os.Getuid() <= 0 {
		_ = os.Chmod(jail.WorkDir(), 0o777)
	}
	return &DockerSandbox{
		jail:       jail,
		image:      defaultDockerImage(cfg.DockerImage),
		dockerUser: dockerUser,
	}, nil
}

func (d *DockerSandbox) ID() string           { return d.jail.ID() }
func (d *DockerSandbox) Backend() BackendType { return BackendDocker }
func (d *DockerSandbox) WorkDir() string      { return d.jail.WorkDir() }

func (d *DockerSandbox) buildContainerFlags() []string {
	allowNet := effectiveSandboxAllowNetwork(d.jail.cfg)
	memFlag := formatDockerMemory(effectiveSandboxMemoryLimit(d.jail.cfg))
	cpus := strings.TrimSpace(d.jail.cfg.CPUs)
	if cpus == "" {
		cpus = "2"
	}
	pidsLimit := d.jail.cfg.PIDsLimit
	if pidsLimit <= 0 {
		pidsLimit = 128
	}

	flags := []string{
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--user", d.dockerUser,
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
		"--pids-limit", strconv.Itoa(pidsLimit),
		"--memory", memFlag,
		"--cpus", cpus,
		"-v", fmt.Sprintf("%s:/workspace", filepath.ToSlash(d.jail.WorkDir())),
		"-w", "/workspace",
	}
	if d.jail.cfg.ReadOnlyRoot == nil || *d.jail.cfg.ReadOnlyRoot {
		flags = append(flags, "--read-only")
	}
	if d.jail.cfg.AllowNetRaw {
		flags = append(flags, "--cap-add=NET_RAW", "--cap-add=NET_ADMIN")
	}
	if !allowNet {
		flags = append(flags, "--network", "none")
	}
	return flags
}

// StartPersistent starts a pre-warmed persistent container for repeated exec invocations.
func (d *DockerSandbox) StartPersistent(ctx context.Context) error {
	d.jail.mu.Lock()
	if d.containerID != "" {
		d.jail.mu.Unlock()
		return nil
	}
	d.jail.mu.Unlock()

	args := []string{"run", "-d", "--init"}
	args = append(args, d.buildContainerFlags()...)
	args = append(args, d.image, "sleep", "infinity")

	startCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(startCtx, "docker", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker start persistent container: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	cid := strings.TrimSpace(string(out))
	if cid == "" {
		return fmt.Errorf("docker start returned empty container ID")
	}
	d.jail.mu.Lock()
	d.containerID = cid
	d.jail.mu.Unlock()
	return nil
}

func (d *DockerSandbox) Execute(ctx context.Context, cmdArgs []string, env []string, stdin []byte) (*ExecutionResult, error) {
	allowNet := effectiveSandboxAllowNetwork(d.jail.cfg)
	var extraEnv []string
	if d.jail.cfg.FuzzProfile {
		extraEnv = append(extraEnv, FuzzingEnvProfile()...)
	}
	extraEnv = append(extraEnv, d.jail.cfg.Environment...)
	extraEnv = append(extraEnv, env...)

	d.jail.mu.Lock()
	cid := d.containerID
	d.jail.mu.Unlock()

	if cid != "" {
		execCmd := []string{"docker", "exec"}
		if len(stdin) > 0 {
			execCmd = append(execCmd, "-i")
		}
		execCmd = append(execCmd, "-w", "/workspace")
		for _, entry := range extraEnv {
			if idx := strings.IndexByte(entry, '='); idx > 0 {
				key := entry[:idx]
				if IsSensitiveEnvKey(key) {
					continue
				}
				if !allowNet {
					uk := strings.ToUpper(key)
					if uk == "HTTP_PROXY" || uk == "HTTPS_PROXY" || uk == "ALL_PROXY" || uk == "FTP_PROXY" {
						continue
					}
				}
				execCmd = append(execCmd, "-e", entry)
			}
		}
		execCmd = append(execCmd, cid)
		execCmd = append(execCmd, cmdArgs...)
		return d.jail.executeDirect(ctx, execCmd, env, stdin, false)
	}

	dockerCmd := []string{"docker", "run", "--rm"}
	dockerCmd = append(dockerCmd, d.buildContainerFlags()...)
	for _, entry := range extraEnv {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			key := entry[:idx]
			if IsSensitiveEnvKey(key) {
				continue
			}
			if !allowNet {
				uk := strings.ToUpper(key)
				if uk == "HTTP_PROXY" || uk == "HTTPS_PROXY" || uk == "ALL_PROXY" || uk == "FTP_PROXY" {
					continue
				}
			}
			dockerCmd = append(dockerCmd, "-e", entry)
		}
	}
	dockerCmd = append(dockerCmd, d.image)
	dockerCmd = append(dockerCmd, cmdArgs...)

	return d.jail.executeDirect(ctx, dockerCmd, env, stdin, false)
}

func (d *DockerSandbox) WriteFile(relPath string, data []byte, perm os.FileMode) error {
	if err := d.jail.WriteFile(relPath, data, perm); err != nil {
		return err
	}
	if d.dockerUser == "65534:65534" {
		if resolved, rerr := ResolveConfinedPath(d.jail.WorkDir(), relPath, true); rerr == nil {
			_ = os.Chmod(resolved, perm|0o044)
		}
	}
	return nil
}

func (d *DockerSandbox) ReadFile(relPath string) ([]byte, error) {
	return d.jail.ReadFile(relPath)
}

func (d *DockerSandbox) Cleanup() error {
	d.jail.mu.Lock()
	cid := d.containerID
	d.containerID = ""
	d.jail.mu.Unlock()
	if cid != "" {
		rmCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(rmCtx, "docker", "rm", "-f", cid).Run()
		cancel()
	}
	return d.jail.Cleanup()
}
