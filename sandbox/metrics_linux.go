//go:build linux

package sandbox

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// ReadProcessRSSBytes returns the current process's resident set size (VmRSS) from
// /proc/self/status on Linux, falling back to runtime.MemStats.Sys if unavailable.
func ReadProcessRSSBytes() int64 {
	if raw, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
				if len(fields) >= 1 {
					if kb, perr := strconv.ParseInt(fields[0], 10, 64); perr == nil && kb > 0 {
						return kb * 1024
					}
				}
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys)
}
