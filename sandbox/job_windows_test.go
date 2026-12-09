//go:build windows

package sandbox

import (
	"os/exec"
	"testing"
)

func TestAttachProcessGroupWindows(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/C", "exit", "0")
	if err := cmd.Start(); err != nil {
		t.Skipf("cmd.exe blocked in environment: %v", err)
	}
	cleanup := attachProcessGroup(cmd)
	_ = cmd.Wait()
	cleanup()
}
