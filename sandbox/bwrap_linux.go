//go:build linux

package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	bwrapOnce sync.Once
	bwrapOK   bool
	bwrapPath string
)

// ProbeBwrap tests at runtime whether bubblewrap (`bwrap`) is installed AND allowed by
// the current kernel/AppArmor/seccomp policy to create unprivileged user+PID namespaces.
// Never claims namespace isolation if EPERM or missing binary occurs.
func ProbeBwrap() bool {
	bwrapOnce.Do(func() {
		p, err := exec.LookPath("bwrap")
		if err != nil {
			bwrapOK = false
			return
		}
		bwrapPath = p
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, p,
			"--ro-bind", "/", "/",
			"--dev", "/dev",
			"--proc", "/proc",
			"--unshare-pid",
			"--die-with-parent",
			"--",
			"true",
		)
		if err := cmd.Run(); err == nil {
			bwrapOK = true
		}
	})
	return bwrapOK
}

// WrapCommandWithBwrap wraps prog + args inside a read-only-root, PID/IPC-isolated bwrap jail
// granting writable bind access ONLY to workDir (+ /tmp) while masking any control-plane secret dir.
func WrapCommandWithBwrap(workDir string, prog string, args []string) (string, []string, bool) {
	if os.Getenv("ARTEX_DISABLE_BWRAP") == "1" || !ProbeBwrap() || strings.TrimSpace(workDir) == "" {
		return prog, args, false
	}
	absWork, err := filepath.Abs(workDir)
	if err != nil {
		return prog, args, false
	}

	bArgs := []string{
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
	}

	// Selectively bind-mount only explicit temp subdirectories/files referenced in args or workDir
	// so per-task/test temp scratch (e.g. /tmp/Test..., /tmp/asan_trace_*) stays accessible while
	// unrelated host /tmp entries remain isolated inside tmpfs.
	tmpRoot := filepath.Clean(os.TempDir())
	boundTmp := map[string]bool{}
	bindTmpTarget := func(candidate string) {
		c := strings.TrimSpace(candidate)
		if c == "" {
			return
		}
		if _, after, ok := strings.Cut(c, "="); ok && strings.HasPrefix(after, tmpRoot) {
			c = after
		}
		if !strings.HasPrefix(c, tmpRoot+string(os.PathSeparator)) && c != tmpRoot {
			return
		}
		clean := filepath.Clean(c)
		rel, rerr := filepath.Rel(tmpRoot, clean)
		if rerr != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return
		}
		// Never mount broad shared /tmp/tasks parent directory rw when workDir or args live inside a
		// nested per-task temp subdir; bind only the exact existing path (or deepest existing parent under clean).
		mountTarget := clean
		if _, stErr := os.Lstat(mountTarget); stErr != nil {
			firstSeg := strings.SplitN(rel, string(os.PathSeparator), 2)[0]
			if firstSeg == "tasks" || firstSeg == "artex" {
				return
			}
			mountTarget = filepath.Join(tmpRoot, firstSeg)
		}
		if boundTmp[mountTarget] {
			return
		}
		if _, stErr := os.Lstat(mountTarget); stErr == nil {
			boundTmp[mountTarget] = true
			bArgs = append(bArgs, "--bind-try", mountTarget, mountTarget)
		}
	}
	bindTmpTarget(absWork)
	for _, a := range args {
		bindTmpTarget(a)
	}
	bArgs = append(bArgs, "--bind", absWork, absWork)

	// Mask secret directory inside sandbox if it exists on the host filesystem.
	secDir := strings.TrimSpace(os.Getenv("ARTEX_SECRET_DIR"))
	if secDir == "" {
		secDir = "/var/lib/artex-secrets"
	}
	if fi, serr := os.Stat(secDir); serr == nil && fi.IsDir() {
		bArgs = append(bArgs, "--tmpfs", secDir)
	}

	bArgs = append(bArgs,
		"--chdir", absWork,
		"--unshare-pid",
		"--unshare-ipc",
		"--new-session",
		"--die-with-parent",
		"--",
		prog,
	)
	bArgs = append(bArgs, args...)
	return bwrapPath, bArgs, true
}
