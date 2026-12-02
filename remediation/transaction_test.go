package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransactionLifecycleRollback(t *testing.T) {
	projDir := t.TempDir()
	srcFile := filepath.Join(projDir, "vuln.c")
	origCode := `void process(int size) {
    char buf[64];
    memcpy(buf, input, size);
}
`
	if err := os.WriteFile(srcFile, []byte(origCode), 0o644); err != nil {
		t.Fatalf("failed to write srcFile: %v", err)
	}

	tm := NewTransactionManager()

	// 1. Begin transaction
	tx, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatalf("BeginTransaction failed: %v", err)
	}
	if tx.Status != TxActive {
		t.Fatalf("expected status TxActive, got %s", tx.Status)
	}

	// 2. Stage multi-hunk patch into in-memory VFS
	diff := `--- a/vuln.c
+++ b/vuln.c
@@ -2,2 +2,4 @@ void process(int size) {
+    if (size > 64) return;
     char buf[64];
     memcpy(buf, input, size);
`
	stageRes, err := tm.StageDiff(tx.ID, diff)
	if err != nil {
		t.Fatalf("StageDiff failed: %v", err)
	}
	if !stageRes.Success || stageRes.HunksApplied != 1 {
		t.Fatalf("expected 1 hunk applied, got %d", stageRes.HunksApplied)
	}

	// 3. Inspect staged transaction
	insp, err := tm.InspectTransaction(tx.ID)
	if err != nil {
		t.Fatalf("InspectTransaction failed: %v", err)
	}
	if len(insp.ModifiedFiles) != 1 || insp.ModifiedFiles[0] != "vuln.c" {
		t.Fatalf("expected modified file vuln.c, got %v", insp.ModifiedFiles)
	}

	// 4. Verify physical disk is 100% untouched
	diskData, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatalf("failed to read disk file: %v", err)
	}
	if string(diskData) != origCode {
		t.Fatalf("physical disk was mutated prior to commit!")
	}

	// 5. Rollback transaction
	if err := tm.RollbackTransaction(tx.ID); err != nil {
		t.Fatalf("RollbackTransaction failed: %v", err)
	}

	recheckTx, _ := tm.GetTransaction(tx.ID)
	if recheckTx.Status != TxRolledBack {
		t.Fatalf("expected status TxRolledBack, got %s", recheckTx.Status)
	}

	// Verify disk still untouched
	diskDataAfterRollback, _ := os.ReadFile(srcFile)
	if string(diskDataAfterRollback) != origCode {
		t.Fatalf("disk content changed after rollback")
	}
}

func TestTransactionLifecycleCommitAndRestore(t *testing.T) {
	projDir := t.TempDir()
	srcFile := filepath.Join(projDir, "lib.c")
	origCode := `int calc() { return 42; }`
	if err := os.WriteFile(srcFile, []byte(origCode), 0o644); err != nil {
		t.Fatalf("failed to write src: %v", err)
	}

	tm := NewTransactionManager()

	// 1. Begin transaction
	tx, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatalf("BeginTransaction failed: %v", err)
	}

	// 2. Stage patch
	diff := `--- a/lib.c
+++ b/lib.c
@@ -1,1 +1,1 @@
-int calc() { return 42; }
+int calc() { return 100; }`

	stageRes, err := tm.StageDiff(tx.ID, diff)
	if err != nil {
		t.Fatalf("StageDiff failed: %v", err)
	}
	if !stageRes.Success {
		t.Fatalf("StageDiff unsuccessful")
	}

	// 3. Commit transaction with backups
	commitRes, err := tm.CommitTransaction(tx.ID, true)
	if err != nil {
		t.Fatalf("CommitTransaction failed: %v", err)
	}
	if !commitRes.Success || len(commitRes.FilesCommitted) != 1 {
		t.Fatalf("expected 1 file committed, got %v", commitRes.FilesCommitted)
	}

	// Verify physical disk now has committed changes
	diskData, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatalf("failed to read disk file: %v", err)
	}
	if !strings.Contains(string(diskData), "return 100;") {
		t.Fatalf("disk file was not updated with committed patch: %s", string(diskData))
	}

	// Verify .orig backup was created on disk
	backupData, err := os.ReadFile(srcFile + ".orig")
	if err != nil {
		t.Fatalf("expected .orig backup on disk: %v", err)
	}
	if string(backupData) != origCode {
		t.Fatalf("backup data mismatch: expected %q, got %q", origCode, string(backupData))
	}

	// 4. Rollback after commit -> restores from BackupManifest and deletes .orig
	if err := tm.RollbackTransaction(tx.ID); err != nil {
		t.Fatalf("post-commit rollback failed: %v", err)
	}

	restoredData, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatalf("failed to read restored file: %v", err)
	}
	if string(restoredData) != origCode {
		t.Fatalf("restore failed: expected original %q, got %q", origCode, string(restoredData))
	}

	// Verify .orig backup was removed
	if _, err := os.Stat(srcFile + ".orig"); !os.IsNotExist(err) {
		t.Fatalf(".orig backup file was not cleaned up after rollback")
	}
}
