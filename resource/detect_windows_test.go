//go:build windows

package resource_test

import (
	"testing"

	"github.com/Autumn-27/artex/resource"
)

func TestDetect_Windows_RealHardware(t *testing.T) {
	cap := resource.Detect(".")

	t.Logf("Windows Detected Capacity: CPU=%.1f, MemTotal=%d MB, MemAvail=%d MB, DiskTotal=%d MB, DiskFree=%d MB, Warnings=%v",
		cap.CPUCores,
		cap.MemTotal/(1024*1024),
		cap.MemAvailable/(1024*1024),
		cap.DiskTotal/(1024*1024),
		cap.DiskFree/(1024*1024),
		cap.Warnings,
	)

	// CPU check
	if cap.CPUCores < 1.0 {
		t.Errorf("Expected at least 1.0 CPU core, got %v", cap.CPUCores)
	}

	// Memory check (physical memory should be non-zero and > 512 MB)
	if cap.MemTotal < 512*(1024*1024) {
		t.Errorf("Expected MemTotal > 512MB, got %d", cap.MemTotal)
	}
	if cap.MemAvailable == 0 {
		t.Errorf("Expected non-zero MemAvailable")
	}

	// Disk check
	if cap.DiskTotal < 1024*(1024*1024) {
		t.Errorf("Expected DiskTotal > 1GB, got %d", cap.DiskTotal)
	}
	if cap.DiskFree == 0 {
		t.Errorf("Expected non-zero DiskFree")
	}

	// Warnings should be empty on healthy native Windows
	if len(cap.Warnings) > 0 {
		t.Errorf("Expected 0 warnings on native Windows, got: %v", cap.Warnings)
	}
}
