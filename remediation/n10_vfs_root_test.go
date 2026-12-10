package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestN10_ResolveProjectBuildRootAndNormalizeDiff(t *testing.T) {
	tmp := t.TempDir()
	projRoot := filepath.Join(tmp, "repo")
	subDir := filepath.Join(projRoot, "src", "pkg")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projRoot, "go.mod"), []byte("module example.com/test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(subDir, "vuln.go")
	if err := os.WriteFile(srcFile, []byte("package pkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gotRoot := resolveProjectBuildRoot(srcFile)
	if filepath.Clean(gotRoot) != filepath.Clean(projRoot) {
		t.Fatalf("resolveProjectBuildRoot = %q, want %q", gotRoot, projRoot)
	}

	diff := "--- a/vuln.go\n+++ b/vuln.go\n@@ -1 +1 @@\n-package pkg\n+package fixed\n"
	norm := normalizeDiffPathForRoot(diff, gotRoot, srcFile)
	if !strings.Contains(norm, "--- a/src/pkg/vuln.go") || !strings.Contains(norm, "+++ b/src/pkg/vuln.go") {
		t.Fatalf("expected relative path rewrite in diff, got:\n%s", norm)
	}
}
