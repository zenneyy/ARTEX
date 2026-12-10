package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMemoryVFS_RejectsOutOfBaseAndSymlinkEscapes(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	outsideDir := filepath.Join(base, "outside")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "main.c"), []byte("int main(){return 0;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	vfs := NewMemoryVFS(projDir)

	// 1. Writing an out-of-baseDir absolute path must fail instead of folding to filepath.Base
	if err := vfs.WriteFile(filepath.Join(outsideDir, "main.c"), []byte("pwned"), 0o644); err == nil {
		t.Fatalf("expected out-of-baseDir absolute WriteFile to be rejected")
	}
	if _, err := vfs.ReadFile("/etc/passwd"); err == nil {
		t.Fatalf("expected out-of-baseDir /etc/passwd ReadFile to be rejected")
	}

	// 2. Symlink pointing outside projDir must fail ReadFile and MaterializeToDir
	linkPath := filepath.Join(projDir, "leak_link")
	if err := os.Symlink(secretFile, linkPath); err == nil {
		if _, rerr := vfs.ReadFile("leak_link"); rerr == nil {
			t.Fatalf("expected VFS ReadFile through external symlink to fail")
		}
		shadowDir := filepath.Join(base, "shadow")
		if merr := vfs.MaterializeToDir(shadowDir); merr == nil || !strings.Contains(merr.Error(), "symlink") {
			t.Fatalf("expected MaterializeToDir to reject symlink, got err=%v", merr)
		}
	}
}
