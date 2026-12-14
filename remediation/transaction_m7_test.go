package remediation

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTransactionBackupCanonicalRelPathCommitAndRollback(t *testing.T) {
	projDir := t.TempDir()
	subDir := filepath.Join(projDir, "src")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	origPath := filepath.Join(subDir, "handler.c")
	origContent := "int f(char *s) {\n    return s[0];\n}\n"
	if err := os.WriteFile(origPath, []byte(origContent), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	tm := NewTransactionManager()
	tx, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatalf("BeginTransaction: %v", err)
	}

	// Stage patch referencing ./src/handler.c (non-canonical leading ./)
	diff := `--- a/./src/handler.c
+++ b/./src/handler.c
@@ -1,3 +1,4 @@
 int f(char *s) {
+    if (!s) return -1;
     return s[0];
 }
`
	if res, serr := tm.StageDiff(tx.ID, diff); serr != nil || !res.Success {
		t.Fatalf("StageDiff failed: err=%v res=%+v", serr, res)
	}

	commitRes, cerr := tm.CommitTransaction(tx.ID, true)
	if cerr != nil || !commitRes.Success {
		t.Fatalf("CommitTransaction failed: err=%v res=%+v", cerr, commitRes)
	}
	if len(commitRes.BackupsCreated) == 0 {
		t.Fatalf("expected .orig backup file to be created using canonical BackupManifest lookup")
	}
	if _, err := os.Stat(origPath + ".orig"); err != nil {
		t.Fatalf("expected .orig backup at %s.orig: %v", origPath, err)
	}

	if err := tm.RollbackTransaction(tx.ID); err != nil {
		t.Fatalf("RollbackTransaction failed: %v", err)
	}
	after, err := os.ReadFile(origPath)
	if err != nil {
		t.Fatalf("read after rollback: %v", err)
	}
	if string(after) != origContent {
		t.Fatalf("rollback mismatch:\ngot:\n%s\nwant:\n%s", string(after), origContent)
	}
}
