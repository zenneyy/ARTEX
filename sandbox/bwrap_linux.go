//go:build linux

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
)

const bwrapNegativeTTL = 60 * time.Second

type bwrapProbeState struct {
	key       string
	ok        bool
	netOK     bool
	path      string
	expiresAt int64 // unix nanos; 0 = permanent until key change or InvalidateBwrapCache
}

type unshareProbeState struct {
	key       string
	ok        bool
	path      string
	expiresAt int64
}

var (
	bwrapProbeMu   sync.Mutex
	bwrapStatePtr  atomic.Pointer[bwrapProbeState]
	unshareProbeMu sync.Mutex
	unsharePtr     atomic.Pointer[unshareProbeState]
)

// InvalidateBwrapCache clears cached bubblewrap and unshare capability probes so
// runtime environment/PATH/tool updates take effect on the next check.
func InvalidateBwrapCache() {
	bwrapStatePtr.Store(nil)
	unsharePtr.Store(nil)
}

func currentBwrapProbeKey() string {
	return os.Getenv("PATH") + "\x00" + os.Getenv("ARTEX_DISABLE_BWRAP")
}

func getUnshareState() unshareProbeState {
	key := currentBwrapProbeKey()
	now := time.Now().UnixNano()
	if st := unsharePtr.Load(); st != nil && st.key == key && (st.expiresAt == 0 || now < st.expiresAt) {
		return *st
	}
	unshareProbeMu.Lock()
	defer unshareProbeMu.Unlock()
	if st := unsharePtr.Load(); st != nil && st.key == key && (st.expiresAt == 0 || now < st.expiresAt) {
		return *st
	}
	next := unshareProbeState{key: key}
	if p, err := exec.LookPath("unshare"); err == nil {
		next.path = p
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if exec.CommandContext(ctx, p, "-rn", "true").Run() == nil {
			next.ok = true
		}
		cancel()
	}
	if !next.ok {
		next.expiresAt = time.Now().Add(bwrapNegativeTTL).UnixNano()
	}
	unsharePtr.Store(&next)
	return next
}

// ProbeUnshareNet tests whether unprivileged `unshare -rn true` succeeds on this host.
func ProbeUnshareNet() bool {
	return getUnshareState().ok
}

// WrapCommandWithUnshareNet wraps prog + args inside an isolated network namespace
// when `unshare -rn` is supported by the host kernel.
func WrapCommandWithUnshareNet(prog string, args []string) (string, []string, bool) {
	if os.Getenv("ARTEX_DISABLE_BWRAP") == "1" {
		return prog, args, false
	}
	st := getUnshareState()
	if !st.ok {
		return prog, args, false
	}
	uArgs := make([]string, 0, len(args)+3)
	uArgs = append(uArgs, "-rn", "--", prog)
	uArgs = append(uArgs, args...)
	return st.path, uArgs, true
}

func getBwrapState() bwrapProbeState {
	key := currentBwrapProbeKey()
	now := time.Now().UnixNano()
	if st := bwrapStatePtr.Load(); st != nil && st.key == key && (st.expiresAt == 0 || now < st.expiresAt) {
		return *st
	}
	bwrapProbeMu.Lock()
	defer bwrapProbeMu.Unlock()
	if st := bwrapStatePtr.Load(); st != nil && st.key == key && (st.expiresAt == 0 || now < st.expiresAt) {
		return *st
	}
	next := bwrapProbeState{key: key}
	if p, err := exec.LookPath("bwrap"); err == nil {
		next.path = p
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cmd := exec.CommandContext(ctx, p,
			"--ro-bind", "/", "/",
			"--dev", "/dev",
			"--proc", "/proc",
			"--unshare-pid",
			"--die-with-parent",
			"--",
			"true",
		)
		if cmd.Run() == nil {
			next.ok = true
			netCtx, netCancel := context.WithTimeout(context.Background(), 2*time.Second)
			netCmd := exec.CommandContext(netCtx, p,
				"--ro-bind", "/", "/",
				"--dev", "/dev",
				"--proc", "/proc",
				"--unshare-pid",
				"--unshare-net",
				"--die-with-parent",
				"--",
				"true",
			)
			next.netOK = netCmd.Run() == nil
			netCancel()
		}
		cancel()
	}
	if !next.ok {
		next.expiresAt = time.Now().Add(bwrapNegativeTTL).UnixNano()
	}
	bwrapStatePtr.Store(&next)
	return next
}

// ProbeBwrap tests at runtime whether bubblewrap (`bwrap`) is installed AND allowed by
// the current kernel/AppArmor/seccomp policy to create unprivileged user+PID namespaces.
// Never claims namespace isolation if EPERM or missing binary occurs.
func ProbeBwrap() bool {
	return getBwrapState().ok
}

// RequireBwrap reports whether fail-closed bubblewrap enforcement is requested via ARTEX_REQUIRE_BWRAP=1.
func RequireBwrap() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_REQUIRE_BWRAP"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// WrapCommandWithBwrap wraps prog + args inside a read-only-root, PID/IPC-isolated bwrap jail
// granting writable bind access ONLY to workDir (+ /tmp) while masking any control-plane secret dir.
func WrapCommandWithBwrap(workDir string, prog string, args []string) (string, []string, bool) {
	p, a, ok, _ := wrapCommandWithBwrapInternal(workDir, prog, args, true)
	return p, a, ok
}

// WrapCommandWithBwrapWithNet wraps prog + args inside bwrap, adding --unshare-net when
// allowNetwork is false (if supported) and enforcing ARTEX_REQUIRE_BWRAP=1 when set.
func WrapCommandWithBwrapWithNet(workDir string, prog string, args []string, allowNetwork bool) (string, []string, bool, error) {
	return wrapCommandWithBwrapInternal(workDir, prog, args, allowNetwork)
}

func wrapCommandWithBwrapInternal(workDir string, prog string, args []string, allowNetwork bool) (string, []string, bool, error) {
	if os.Getenv("ARTEX_DISABLE_BWRAP") == "1" {
		if RequireBwrap() {
			return prog, args, false, fmt.Errorf("ARTEX_REQUIRE_BWRAP=1 conflicts with ARTEX_DISABLE_BWRAP=1")
		}
		return prog, args, false, nil
	}
	st := getBwrapState()
	if !st.ok || strings.TrimSpace(workDir) == "" {
		if RequireBwrap() {
			return prog, args, false, fmt.Errorf("ARTEX_REQUIRE_BWRAP=1 is set but bubblewrap isolation is unavailable")
		}
		return prog, args, false, nil
	}
	absWork, err := filepath.Abs(workDir)
	if err != nil {
		if RequireBwrap() {
			return prog, args, false, fmt.Errorf("ARTEX_REQUIRE_BWRAP=1 failed to resolve workDir %q: %w", workDir, err)
		}
		return prog, args, false, nil
	}

	bArgs := []string{
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
	}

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
	secDir := strings.TrimSpace(config.Snapshot().SecretDir)
	if secDir == "" {
		secDir = config.SecretDir()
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
	)
	if !allowNetwork && st.netOK {
		bArgs = append(bArgs, "--unshare-net")
	}
	bArgs = append(bArgs, "--", prog)
	bArgs = append(bArgs, args...)
	return st.path, bArgs, true, nil
}
