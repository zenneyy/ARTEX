//go:build !linux

package sandbox

import "runtime"

// ReadProcessRSSBytes returns runtime memory footprint on non-Linux hosts.
func ReadProcessRSSBytes() int64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys)
}
