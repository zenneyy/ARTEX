package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentVFSToolsetLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	sourcePath := filepath.Join(tmpDir, "target.c")
	origCode := `int compute() {
    return 10;
}
`
	if err := os.WriteFile(sourcePath, []byte(origCode), 0o644); err != nil {
		t.Fatalf("failed to create target file: %v", err)
	}

	ts := NewToolSet(nil, "worker-remediation")
	ctx := context.Background()

	// 1. Test vfs_begin_transaction
	beginTool := ts.vfsBeginTransaction()
	beginInput, _ := json.Marshal(map[string]any{
		"project_dir": tmpDir,
	})
	res, err := beginTool.Call(ctx, beginInput, nil)
	if err != nil {
		t.Fatalf("vfs_begin_transaction failed: %v", err)
	}

	var beginOut struct {
		Status        string `json:"status"`
		TransactionID string `json:"transaction_id"`
		ProjectDir    string `json:"project_dir"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &beginOut); err != nil {
		t.Fatalf("invalid begin json output: %v; raw=%s", err, res.Flatten())
	}
	if beginOut.Status != "active" || beginOut.TransactionID == "" {
		t.Fatalf("unexpected begin result: %+v", beginOut)
	}
	txID := beginOut.TransactionID

	// 2. Test vfs_stage_patch
	patchDiff := `--- a/target.c
+++ b/target.c
@@ -1,3 +1,3 @@
 int compute() {
-    return 10;
+    return 999;
 }
`
	stageTool := ts.vfsStagePatch()
	stageInput, _ := json.Marshal(map[string]any{
		"transaction_id": txID,
		"diff_text":      patchDiff,
	})
	res, err = stageTool.Call(ctx, stageInput, nil)
	if err != nil {
		t.Fatalf("vfs_stage_patch failed: %v", err)
	}

	var stageOut struct {
		Status       string   `json:"status"`
		FilesTouched []string `json:"files_touched"`
		HunksApplied int      `json:"hunks_applied"`
		Success      bool     `json:"success"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &stageOut); err != nil {
		t.Fatalf("invalid stage json output: %v; raw=%s", err, res.Flatten())
	}
	if !stageOut.Success || stageOut.HunksApplied != 1 {
		t.Fatalf("unexpected stage output: %+v", stageOut)
	}

	// Verify disk still untouched!
	diskBeforeCommit, _ := os.ReadFile(sourcePath)
	if string(diskBeforeCommit) != origCode {
		t.Fatalf("disk was modified prior to commit! %s", string(diskBeforeCommit))
	}

	// 3. Test vfs_inspect_staged
	inspectTool := ts.vfsInspectStaged()
	inspectInput, _ := json.Marshal(map[string]any{
		"transaction_id": txID,
	})
	res, err = inspectTool.Call(ctx, inspectInput, nil)
	if err != nil {
		t.Fatalf("vfs_inspect_staged failed: %v", err)
	}

	var inspectOut struct {
		TxID          string   `json:"tx_id"`
		Status        string   `json:"status"`
		ModifiedFiles []string `json:"modified_files"`
		HunkCount     int      `json:"hunk_count"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &inspectOut); err != nil {
		t.Fatalf("invalid inspect json output: %v; raw=%s", err, res.Flatten())
	}
	if inspectOut.Status != "active" || len(inspectOut.ModifiedFiles) != 1 {
		t.Fatalf("unexpected inspect output: %+v", inspectOut)
	}

	// 4. Test vfs_commit_transaction
	commitTool := ts.vfsCommitTransaction()
	commitInput, _ := json.Marshal(map[string]any{
		"transaction_id": txID,
		"create_backups": true,
	})
	res, err = commitTool.Call(ctx, commitInput, nil)
	if err != nil {
		t.Fatalf("vfs_commit_transaction failed: %v", err)
	}

	// Verify disk now has committed changes and .orig
	diskAfterCommit, _ := os.ReadFile(sourcePath)
	if !strings.Contains(string(diskAfterCommit), "return 999;") {
		t.Fatalf("disk file was not updated after commit: %s", string(diskAfterCommit))
	}

	// 5. Test vfs_rollback_transaction (rolls back committed changes)
	rollbackTool := ts.vfsRollbackTransaction()
	rollbackInput, _ := json.Marshal(map[string]any{
		"transaction_id": txID,
	})
	res, err = rollbackTool.Call(ctx, rollbackInput, nil)
	if err != nil {
		t.Fatalf("vfs_rollback_transaction failed: %v", err)
	}

	diskAfterRollback, _ := os.ReadFile(sourcePath)
	if string(diskAfterRollback) != origCode {
		t.Fatalf("disk file not restored after rollback: %s", string(diskAfterRollback))
	}
}
