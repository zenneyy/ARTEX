//go:build windows

package resource

import (
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetDiskFreeSpaceExW  = kernel32.NewProc("GetDiskFreeSpaceExW")
)

type memoryStatusEx struct {
	cbSize                  uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

// Detect queries Windows native APIs for physical RAM, disk capacity, and CPU cores.
// Calls GlobalMemoryStatusEx for memory and GetDiskFreeSpaceExW for disk space.
func Detect(dataDir string) Capacity {
	c := Capacity{
		CPUCores:   float64(runtime.NumCPU()),
		DetectedAt: time.Now(),
	}

	// 1. Query Physical Memory via GlobalMemoryStatusEx
	var mem memoryStatusEx
	mem.cbSize = uint32(unsafe.Sizeof(mem))
	r1, _, err := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&mem)))
	if r1 != 0 {
		c.MemTotal = mem.ullTotalPhys
		c.MemAvailable = mem.ullAvailPhys
		if mem.ullTotalPhys > mem.ullAvailPhys {
			c.MemCurrent = mem.ullTotalPhys - mem.ullAvailPhys
		}
	} else {
		c.Warnings = append(c.Warnings, "Windows 内存探测失败: "+err.Error())
	}

	// 2. Query Disk Capacity via GetDiskFreeSpaceExW
	targetPath := dataDir
	if targetPath == "" {
		targetPath = "."
	}
	absPath, err := filepath.Abs(targetPath)
	if err == nil {
		targetPath = absPath
	}

	if st, ok := statDiskNearestWindows(targetPath); ok {
		c.DiskTotal = st.Total
		c.DiskFree = st.Free
	} else {
		c.Warnings = append(c.Warnings, "Windows 磁盘空间探测失败（目录不可达: "+dataDir+"）")
	}

	return c
}

// statDiskNearestWindows climbs ancestor directories until finding an accessible path for GetDiskFreeSpaceExW.
func statDiskNearestWindows(path string) (struct{ Total, Free uint64 }, bool) {
	for i := 0; i < 8; i++ {
		if st, err := getDiskSpaceWindows(path); err == nil {
			return st, true
		}
		parent := filepath.Dir(path)
		if parent == path || parent == "" || parent == "." {
			break
		}
		path = parent
	}
	return struct{ Total, Free uint64 }{}, false
}

func getDiskSpaceWindows(path string) (struct{ Total, Free uint64 }, error) {
	var out struct{ Total, Free uint64 }
	var freeBytesAvailable, totalNumberOfBytes, totalNumberOfFreeBytes uint64

	pUTF16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return out, err
	}

	r1, _, callErr := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(pUTF16)),
		uintptr(unsafe.Pointer(&freeBytesAvailable)),
		uintptr(unsafe.Pointer(&totalNumberOfBytes)),
		uintptr(unsafe.Pointer(&totalNumberOfFreeBytes)),
	)
	if r1 == 0 {
		return out, callErr
	}

	out.Total = totalNumberOfBytes
	out.Free = freeBytesAvailable
	return out, nil
}
