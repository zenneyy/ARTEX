package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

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

	// For non-existing write targets, verify the deepest existing ancestor is confined,
	// and if the leaf itself already exists as a symlink, resolve it too.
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
			parts := append([]string{realParent}, suffix...)
			// Reverse suffix order cleanly:
			out := realParent
			for i := len(suffix) - 1; i >= 0; i-- {
				out = filepath.Join(out, suffix[i])
			}
			_ = parts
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
}

// NewProcessJailSandbox creates an ephemeral process jail sandbox.
func NewProcessJailSandbox(cfg SandboxConfig) (*ProcessJailSandbox, error) {
	base := cfg.BaseDir
	if base == "" {
		base = os.TempDir()
	}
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

func (s *ProcessJailSandbox) ID() string             { return s.id }
func (s *ProcessJailSandbox) Backend() BackendType    { return BackendProcessJail }
func (s *ProcessJailSandbox) WorkDir() string        { return s.workDir }

func (s *ProcessJailSandbox) Execute(ctx context.Context, cmdArgs []string, env []string, stdin []byte) (*ExecutionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleaned {
		return nil, fmt.Errorf("sandbox %q already cleaned up", s.id)
	}
	if len(cmdArgs) == 0 {
		return nil, fmt.Errorf("empty command")
	}

	timeout := s.cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Dir = s.workDir
	cmd.Env = ScrubEnvironment(env)

	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	start := time.Now()
	err := cmd.Run()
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
	jail *ProcessJailSandbox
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

func (w *WSLSandbox) ID() string             { return w.jail.ID() }
func (w *WSLSandbox) Backend() BackendType    { return BackendWSL }
func (w *WSLSandbox) WorkDir() string        { return w.jail.WorkDir() }

func (w *WSLSandbox) Execute(ctx context.Context, cmdArgs []string, env []string, stdin []byte) (*ExecutionResult, error) {
	// Translate Windows workDir to WSL path
	wslDir := toWSLPath(w.jail.WorkDir())

	// Build wsl command: wsl.exe -d <distro> --cd <wslDir> -e [env K=V ...] <cmd> ...
	// Use -e instead of -- so WSL execs cmdArgs directly without shell word re-splitting,
	// and forward non-sensitive caller env via /usr/bin/env since wsl.exe strips host env without WSLENV.
	wslCmd := []string{"wsl.exe", "-d", w.distro, "--cd", wslDir, "-e"}
	var safeExtra []string
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			if !IsSensitiveEnvKey(entry[:idx]) {
				safeExtra = append(safeExtra, entry)
			}
		}
	}
	if len(safeExtra) > 0 {
		wslCmd = append(wslCmd, "env")
		wslCmd = append(wslCmd, safeExtra...)
	}
	wslCmd = append(wslCmd, cmdArgs...)

	return w.jail.Execute(ctx, wslCmd, env, stdin)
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

// DockerSandbox executes commands inside an ephemeral isolated Docker container.
type DockerSandbox struct {
	jail  *ProcessJailSandbox
	image string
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

// NewDockerSandbox creates an ephemeral Docker container sandbox.
func NewDockerSandbox(cfg SandboxConfig) (*DockerSandbox, error) {
	jail, err := NewProcessJailSandbox(cfg)
	if err != nil {
		return nil, err
	}
	return &DockerSandbox{jail: jail, image: defaultDockerImage(cfg.DockerImage)}, nil
}

func (d *DockerSandbox) ID() string             { return d.jail.ID() }
func (d *DockerSandbox) Backend() BackendType    { return BackendDocker }
func (d *DockerSandbox) WorkDir() string        { return d.jail.WorkDir() }

func (d *DockerSandbox) Execute(ctx context.Context, cmdArgs []string, env []string, stdin []byte) (*ExecutionResult, error) {
	// docker run --rm --cap-drop=ALL --security-opt=no-new-privileges --user 65534:65534
	// --read-only --tmpfs /tmp:rw,nosuid,nodev,size=512m --pids-limit 128 --memory 2g --cpus 2
	dockerCmd := []string{
		"docker", "run", "--rm",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--user", "65534:65534",
		"--read-only",
		"--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
		"--pids-limit", "128",
		"--memory", "2g",
		"--cpus", "2",
		"-v", fmt.Sprintf("%s:/workspace", filepath.ToSlash(d.jail.WorkDir())),
		"-w", "/workspace",
	}
	if !d.jail.cfg.AllowNetwork {
		dockerCmd = append(dockerCmd, "--network", "none")
	}
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			if !IsSensitiveEnvKey(entry[:idx]) {
				dockerCmd = append(dockerCmd, "-e", entry)
			}
		}
	}
	dockerCmd = append(dockerCmd, d.image)
	dockerCmd = append(dockerCmd, cmdArgs...)

	return d.jail.Execute(ctx, dockerCmd, env, stdin)
}

func (d *DockerSandbox) WriteFile(relPath string, data []byte, perm os.FileMode) error {
	return d.jail.WriteFile(relPath, data, perm)
}

func (d *DockerSandbox) ReadFile(relPath string) ([]byte, error) {
	return d.jail.ReadFile(relPath)
}

func (d *DockerSandbox) Cleanup() error {
	return d.jail.Cleanup()
}
