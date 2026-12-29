//go:build !windows

package sandbox

import (
	"os/exec"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/config"
)

func configureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	} else {
		attr := *cmd.SysProcAttr
		attr.Setpgid = true
		cmd.SysProcAttr = &attr
	}
}

func configureProcessGroupWithLimits(cmd *exec.Cmd, _ int64) {
	configureProcessGroup(cmd)
}

func attachProcessGroup(cmd *exec.Cmd) func() {
	return attachProcessGroupWithLimits(cmd, 0)
}

func attachProcessGroupWithLimits(cmd *exec.Cmd, memLimitBytes int64) func() {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return func() {}
	}
	pid := cmd.Process.Pid
	if memLimitBytes <= 0 {
		memLimitBytes = config.Snapshot().Config.Sandbox.MemoryLimitBytes
	}
	if memLimitBytes > 0 {
		useDataLimit := false
		for _, kv := range cmd.Env {
			if strings.HasPrefix(kv, "ASAN_OPTIONS=") || strings.HasPrefix(kv, "MSAN_OPTIONS=") || strings.HasPrefix(kv, "TSAN_OPTIONS=") {
				useDataLimit = true
				break
			}
		}
		applyProcessMemoryLimit(pid, uint64(memLimitBytes), useDataLimit)
	}
	return func() {
		// Kill entire process group so sub-children never linger or hold inherited pipes open.
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}
