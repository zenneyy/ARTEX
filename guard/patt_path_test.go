package guard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultTaskPathPolicyAllowsPATTReadOnly(t *testing.T) {
	customPATT := t.TempDir()
	t.Setenv("ARTEX_PATT_DIR", customPATT)

	workDir := filepath.Join(t.TempDir(), "data")
	runDir := filepath.Join(workDir, "tasks", "t1")
	skillDir := filepath.Join(filepath.Dir(workDir), "skills")

	pp := DefaultTaskPathPolicy(workDir, runDir, skillDir, "/var/lib/artex-secrets", "/app/config.json")

	hasRoot := func(roots []string, target string) bool {
		cleanTarget := filepath.Clean(target)
		for _, r := range roots {
			if filepath.Clean(r) == cleanTarget {
				return true
			}
		}
		return false
	}

	if !hasRoot(pp.AllowedReadRoots, customPATT) {
		t.Fatalf("expected ARTEX_PATT_DIR %q in AllowedReadRoots (%v)", customPATT, pp.AllowedReadRoots)
	}
	if hasRoot(pp.AllowedWriteRoots, customPATT) {
		t.Fatalf("PATT corpus must NEVER be in AllowedWriteRoots (%v)", pp.AllowedWriteRoots)
	}
	if !hasRoot(pp.AllowedReadRoots, filepath.Join(workDir, "payloadsallthethings")) {
		t.Fatalf("expected <workDir>/payloadsallthethings in AllowedReadRoots")
	}
	if runtime.GOOS != "windows" && !hasRoot(pp.AllowedReadRoots, "/app/data/payloadsallthethings") {
		t.Fatalf("expected /app/data/payloadsallthethings in AllowedReadRoots")
	}
	_ = os.DevNull
	_ = strings.TrimSpace
}
