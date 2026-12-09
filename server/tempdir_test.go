package server

import (
	"os"
	"slices"
	"testing"
	"time"
)

func containsString(list []string, s string) bool {
	return slices.Contains(list, s)
}

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "artex-test-")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	t.Cleanup(func() {
		var last error
		for i := 0; i < 120; i++ {
			if last = os.RemoveAll(dir); last == nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		if last != nil {
			t.Errorf("cleanup temp dir %s: %v", dir, last)
		}
	})
	return dir
}
