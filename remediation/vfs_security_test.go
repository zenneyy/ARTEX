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

		// Exists, Stat, and Open must enforce the same symlink confinement as ReadFile.
		if vfs.Exists("leak_link") {
			t.Fatal("expected VFS Exists through external symlink to return false")
		}
		if _, serr := vfs.Stat("leak_link"); serr == nil {
			t.Fatal("expected VFS Stat through external symlink to fail")
		}
		if f, oerr := vfs.Open("leak_link"); oerr == nil {
			_ = f.Close()
			t.Fatal("expected VFS Open through external symlink to fail")
		}
	}

	// 3. Symlinked ancestor directory escaping baseDir must be rejected across ReadFile/Exists/Stat/Open.
	subLink := filepath.Join(projDir, "sub_link")
	if err := os.Symlink(outsideDir, subLink); err == nil {
		if vfs.Exists("sub_link/secret.txt") {
			t.Fatal("expected VFS Exists through symlinked parent dir to return false")
		}
		if _, serr := vfs.Stat("sub_link/secret.txt"); serr == nil {
			t.Fatal("expected VFS Stat through symlinked parent dir to fail")
		}
		if f, oerr := vfs.Open("sub_link/secret.txt"); oerr == nil {
			_ = f.Close()
			t.Fatal("expected VFS Open through symlinked parent dir to fail")
		}
		if _, rerr := vfs.ReadFile("sub_link/secret.txt"); rerr == nil {
			t.Fatal("expected VFS ReadFile through symlinked parent dir to fail")
		}
	}
}

func TestCommitTransaction_RejectsSymlinkEscape(t *testing.T) {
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
	if err := os.WriteFile(secretFile, []byte("ORIGINAL_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(projDir, "target.txt")
	if err := os.Symlink(secretFile, linkPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	tm := NewTransactionManager()
	tx, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.VFS.WriteFile("target.txt", []byte("OVERWRITTEN"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, cerr := tm.CommitTransaction(tx.ID, true); cerr == nil {
		t.Fatal("expected CommitTransaction to reject committing over symlink target")
	}
	got, _ := os.ReadFile(secretFile)
	if string(got) != "ORIGINAL_SECRET" {
		t.Fatalf("external symlink target was mutated: %q", string(got))
	}

	// Symlinked ancestor directory in CommitTransaction must also be rejected.
	subLink := filepath.Join(projDir, "sub_escape")
	if err := os.Symlink(outsideDir, subLink); err == nil {
		tx2, _ := tm.BeginTransaction(projDir)
		if err := tx2.VFS.WriteFile("sub_escape/secret.txt", []byte("OVERWRITTEN"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, cerr := tm.CommitTransaction(tx2.ID, false); cerr == nil {
			t.Fatal("expected CommitTransaction to reject symlinked ancestor dir")
		}
		got2, _ := os.ReadFile(secretFile)
		if string(got2) != "ORIGINAL_SECRET" {
			t.Fatalf("external file via symlinked parent mutated: %q", string(got2))
		}
	}

	// Dangling symlinked parent directory escaping projectDir must also be rejected in VFS and CommitTransaction.
	danglingTarget := filepath.Join(outsideDir, "nonexistent_subdir")
	danglingLink := filepath.Join(projDir, "dangling_escape")
	if err := os.Symlink(danglingTarget, danglingLink); err == nil {
		vfs := NewMemoryVFS(projDir)
		if _, serr := vfs.Stat("dangling_escape/sub/file.txt"); serr == nil {
			t.Fatal("expected VFS Stat through dangling escaping symlinked dir to fail")
		}
		if f, oerr := vfs.Open("dangling_escape/sub/file.txt"); oerr == nil {
			_ = f.Close()
			t.Fatal("expected VFS Open through dangling escaping symlinked dir to fail")
		}

		tx3, _ := tm.BeginTransaction(projDir)
		if err := tx3.VFS.WriteFile("dangling_escape/sub/file.txt", []byte("ESCAPE"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, cerr := tm.CommitTransaction(tx3.ID, false); cerr == nil {
			t.Fatal("expected CommitTransaction to reject dangling escaping symlinked parent")
		}
	}
}
