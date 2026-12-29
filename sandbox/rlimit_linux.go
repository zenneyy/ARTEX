//go:build linux

package sandbox

import "golang.org/x/sys/unix"

func applyProcessMemoryLimit(pid int, limitBytes uint64, useDataLimit bool) {
	if pid <= 0 || limitBytes == 0 {
		return
	}
	res := unix.RLIMIT_AS
	if useDataLimit {
		res = unix.RLIMIT_DATA
	}
	rlim := unix.Rlimit{Cur: limitBytes, Max: limitBytes}
	_ = unix.Prlimit(pid, res, &rlim, nil)
}
