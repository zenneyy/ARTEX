package remediation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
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

func TestStageDiff_ExtendedLineDriftPythonFallback(t *testing.T) {
	projDir := t.TempDir()
	srcFile := filepath.Join(projDir, "drift.c")
	var origLines []string
	origLines = append(origLines, "/* top comment */")
	for i := 1; i <= 6; i++ {
		origLines = append(origLines, "int pad"+string(rune('0'+i))+"() { return 0; }")
	}
	origLines = append(origLines,
		"int target_func(int n) {",
		"    if (n < 0) return -1;",
		"    return n + 1;",
		"}",
	)
	origCode := strings.Join(origLines, "\n") + "\n"
	if err := os.WriteFile(srcFile, []byte(origCode), 0o644); err != nil {
		t.Fatalf("write drift.c: %v", err)
	}

	tm := NewTransactionManager()
	tx, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatalf("BeginTransaction: %v", err)
	}

	// Claim hunk starts at line 2 when target_func is at line 8 (> maxDrift=3 for pure-Go ApplyPatch).
	diff := `--- a/drift.c
+++ b/drift.c
@@ -2,4 +2,4 @@
 int target_func(int n) {
-    if (n < 0) return -1;
+    if (n <= 0) return -1;
     return n + 1;
 }
`
	stageRes, err := tm.StageDiff(tx.ID, diff)
	if err != nil {
		t.Fatalf("StageDiff failed on drifted patch: %v", err)
	}
	if !stageRes.Success || stageRes.HunksApplied < 1 {
		t.Fatalf("expected Python VFS fallback to stage drifted diff, got %+v", stageRes)
	}
	insp, err := tm.InspectTransaction(tx.ID)
	if err != nil {
		t.Fatalf("InspectTransaction: %v", err)
	}
	if len(insp.ModifiedFiles) != 1 || insp.ModifiedFiles[0] != "drift.c" {
		t.Fatalf("expected drift.c modified, got %v", insp.ModifiedFiles)
	}
	stagedBytes, err := tx.VFS.ReadFile("drift.c")
	if err != nil {
		t.Fatalf("tx.VFS.ReadFile: %v", err)
	}
	staged := string(stagedBytes)
	if !strings.Contains(staged, "if (n <= 0) return -1;") {
		t.Fatalf("expected patched condition in VFS, got:\n%s", staged)
	}
}

func TestStageDiff_AtomicRollbackOnSecondFileFailure(t *testing.T) {
	projDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projDir, "a.c"), []byte("int a = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "b.c"), []byte("int b = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tm := NewTransactionManager()
	tx, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatal(err)
	}
	diff := `--- a/a.c
+++ b/a.c
@@ -1,1 +1,1 @@
-int a = 1;
+int a = 2;
--- a/b.c
+++ b/b.c
@@ -1,1 +1,1 @@
-int nonexistent_context_line = 999;
+int b = 2;
`
	if _, serr := tm.StageDiff(tx.ID, diff); serr == nil {
		t.Fatal("expected StageDiff to fail on mismatched second file")
	}
	if mod := tx.VFS.ModifiedList(); len(mod) != 0 {
		t.Fatalf("expected partial staging rollback on failure, still got modified=%v", mod)
	}
}

type recordingRunner struct {
	called bool
	req    sandbox.ExecRequest
	inner  sandbox.Runner
}

func (r *recordingRunner) Exec(ctx context.Context, req sandbox.ExecRequest) (*sandbox.ExecResult, error) {
	r.called = true
	r.req = req
	return r.inner.Exec(ctx, req)
}
func (r *recordingRunner) StartBackground(ctx context.Context, jobID string, req sandbox.ExecRequest) (*sandbox.BackgroundJobStatus, error) {
	return r.inner.StartBackground(ctx, jobID, req)
}
func (r *recordingRunner) StatusBackground(ctx context.Context, jobID string, tailBytes int) (*sandbox.BackgroundJobStatus, error) {
	return r.inner.StatusBackground(ctx, jobID, tailBytes)
}
func (r *recordingRunner) StopBackground(ctx context.Context, jobID string) error {
	return r.inner.StopBackground(ctx, jobID)
}
func (r *recordingRunner) StartStream(ctx context.Context, req sandbox.ExecRequest) (sandbox.StreamHandle, error) {
	return r.inner.StartStream(ctx, req)
}
func (r *recordingRunner) Telemetry(ctx context.Context) (*sandbox.RunnerTelemetry, error) {
	return r.inner.Telemetry(ctx)
}
func (r *recordingRunner) IsRemote() bool { return r.inner.IsRemote() }

func TestTryPythonVFSPatchDrift_UsesActiveRunner(t *testing.T) {
	origRunner := sandbox.ActiveRunner()
	rec := &recordingRunner{inner: origRunner}
	sandbox.SetActiveRunner(rec)
	t.Cleanup(func() { sandbox.SetActiveRunner(origRunner) })

	var origLines []string
	origLines = append(origLines, "/* top */")
	for i := 1; i <= 6; i++ {
		origLines = append(origLines, "int pad"+string(rune('0'+i))+"() { return 0; }")
	}
	origLines = append(origLines, "int f() {", "    return 1;", "}")
	orig := []byte(strings.Join(origLines, "\n") + "\n")
	diff := "--- a/f.c\n+++ b/f.c\n@@ -2,3 +2,3 @@\n int f() {\n-    return 1;\n+    return 2;\n }\n"

	out, err := tryPythonVFSPatchDrift(orig, "f.c", diff, 8)
	if err != nil {
		t.Fatalf("tryPythonVFSPatchDrift failed: %v", err)
	}
	if !rec.called {
		t.Fatal("expected tryPythonVFSPatchDrift to route execution through sandbox.ActiveRunner().Exec")
	}
	if !strings.Contains(string(out), "return 2;") {
		t.Fatalf("unexpected patched bytes: %s", string(out))
	}
}

func TestTransactionManager_TTLEvictionAndBoundedCache(t *testing.T) {
	projDir := t.TempDir()
	tm := NewTransactionManager()
	tm.SetRetention(20*time.Millisecond, 2)

	txActive, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatal(err)
	}
	txDone1, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.RollbackTransaction(txDone1.ID); err != nil {
		t.Fatal(err)
	}
	txDone2, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.RollbackTransaction(txDone2.ID); err != nil {
		t.Fatal(err)
	}

	// Capacity bound (maxEntries=2) should evict the oldest finished transaction (txDone1),
	// while keeping the active transaction (txActive).
	tx3, err := tm.BeginTransaction(projDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.GetTransaction(txDone1.ID); err == nil {
		t.Fatal("expected oldest finished transaction txDone1 to be evicted when over maxEntries")
	}
	if _, err := tm.GetTransaction(txActive.ID); err != nil {
		t.Fatalf("expected active transaction txActive to remain retained, got %v", err)
	}
	if err := tm.RollbackTransaction(tx3.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(35 * time.Millisecond)
	if evicted := tm.Prune(); evicted < 2 {
		t.Fatalf("expected TTL prune to evict finished expired transactions, evicted=%d", evicted)
	}
	if _, err := tm.GetTransaction(txActive.ID); err != nil {
		t.Fatalf("expected active transaction to survive TTL prune, got %v", err)
	}
}
