package remediation

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryVFSCopyOnWrite(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Create baseline physical files
	file1 := filepath.Join(tmpDir, "main.c")
	file2 := filepath.Join(tmpDir, "include", "config.h")
	if err := os.WriteFile(file1, []byte("int main() { return 0; }\n"), 0o644); err != nil {
		t.Fatalf("failed to write file1: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(file2), 0o755); err != nil {
		t.Fatalf("failed to create include dir: %v", err)
	}
	if err := os.WriteFile(file2, []byte("#define BUFFER_SIZE 64\n"), 0o644); err != nil {
		t.Fatalf("failed to write file2: %v", err)
	}

	// 2. Initialize VFS
	vfs := NewMemoryVFS(tmpDir)

	// 3. Verify Read fallthrough to physical disk
	data, err := vfs.ReadFile("main.c")
	if err != nil {
		t.Fatalf("expected ReadFile fallthrough, got error: %v", err)
	}
	if string(data) != "int main() { return 0; }\n" {
		t.Fatalf("unexpected content from physical disk: %s", string(data))
	}

	// 4. Staged Write in memory (disk MUST remain unchanged)
	newMain := []byte("int main() { printf(\"Patched!\"); return 0; }\n")
	if err := vfs.WriteFile("main.c", newMain, 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	// Verify VFS returns new content
	vfsData, err := vfs.ReadFile("main.c")
	if err != nil {
		t.Fatalf("ReadFile from VFS failed: %v", err)
	}
	if string(vfsData) != string(newMain) {
		t.Fatalf("expected staged content %q, got %q", string(newMain), string(vfsData))
	}

	// Verify physical disk still has original content
	diskData, err := os.ReadFile(file1)
	if err != nil {
		t.Fatalf("failed to read disk file: %v", err)
	}
	if string(diskData) != "int main() { return 0; }\n" {
		t.Fatalf("physical disk was mutated! Got: %s", string(diskData))
	}

	// 5. Create new virtual file
	newFileContent := []byte("void helper() {}\n")
	if err := vfs.WriteFile("src/helper.c", newFileContent, 0o644); err != nil {
		t.Fatalf("failed to write virtual file: %v", err)
	}
	if !vfs.Exists("src/helper.c") {
		t.Fatalf("expected virtual file to exist in VFS")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "src", "helper.c")); !os.IsNotExist(err) {
		t.Fatalf("virtual file should not exist on physical disk")
	}

	// 6. Delete file in VFS overlay
	if err := vfs.RemoveFile("include/config.h"); err != nil {
		t.Fatalf("RemoveFile failed: %v", err)
	}
	if vfs.Exists("include/config.h") {
		t.Fatalf("file should not exist in VFS after delete")
	}
	if _, err := vfs.ReadFile("include/config.h"); err == nil {
		t.Fatalf("expected os.ErrNotExist reading deleted file")
	}
	// Physical disk file must still exist
	if _, err := os.Stat(file2); err != nil {
		t.Fatalf("physical file was deleted on disk! %v", err)
	}

	// 7. Materialize shadow workspace
	shadowDir := filepath.Join(t.TempDir(), "shadow")
	if err := vfs.MaterializeToDir(shadowDir); err != nil {
		t.Fatalf("MaterializeToDir failed: %v", err)
	}

	// Verify shadow directory contains updated main.c
	shadowMain, err := os.ReadFile(filepath.Join(shadowDir, "main.c"))
	if err != nil {
		t.Fatalf("failed to read shadow main.c: %v", err)
	}
	if string(shadowMain) != string(newMain) {
		t.Fatalf("shadow main.c does not match staged data")
	}

	// Verify shadow directory contains new virtual file
	shadowHelper, err := os.ReadFile(filepath.Join(shadowDir, "src", "helper.c"))
	if err != nil {
		t.Fatalf("failed to read shadow helper.c: %v", err)
	}
	if string(shadowHelper) != string(newFileContent) {
		t.Fatalf("shadow helper.c does not match staged data")
	}

	// Verify deleted file is NOT in shadow dir
	if _, err := os.Stat(filepath.Join(shadowDir, "include", "config.h")); !os.IsNotExist(err) {
		t.Fatalf("deleted file should not exist in shadow dir")
	}
}
