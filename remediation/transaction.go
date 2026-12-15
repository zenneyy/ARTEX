package remediation

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// TransactionStatus indicates the lifecycle state of a remediation transaction.
type TransactionStatus string

const (
	TxActive     TransactionStatus = "active"
	TxCommitted  TransactionStatus = "committed"
	TxRolledBack TransactionStatus = "rolled_back"
)

// FileBackup preserves the original file contents and cryptographic hash before staging.
type FileBackup struct {
	Path         string `json:"path"`
	OriginalHash string `json:"original_hash"`
	Data         []byte `json:"-"`
}

// Transaction encapsulates an isolated, in-memory patch workspace.
type Transaction struct {
	ID             string                `json:"id"`
	ProjectDir     string                `json:"project_dir"`
	VFS            *MemoryVFS            `json:"-"`
	StagedPatches  []*FilePatch          `json:"staged_patches"`
	BackupManifest map[string]FileBackup `json:"backup_manifest"`
	Status         TransactionStatus     `json:"status"`
	CreatedAt      time.Time             `json:"created_at"`
	UpdatedAt      time.Time             `json:"updated_at"`
	mu             sync.RWMutex
}

// StageResult summarizes the results of staging a diff into the transaction.
type StageResult struct {
	TxID         string             `json:"tx_id"`
	FilesTouched []string           `json:"files_touched"`
	TotalHunks   int                `json:"total_hunks"`
	HunksApplied int                `json:"hunks_applied"`
	Reports      []PatchApplyResult `json:"reports"`
	Success      bool               `json:"success"`
}

// CommitResult details physical disk writes upon successful verification.
type CommitResult struct {
	TxID           string   `json:"tx_id"`
	FilesCommitted []string `json:"files_committed"`
	BackupsCreated []string `json:"backups_created"`
	CommittedAt    string   `json:"committed_at"`
	Success        bool     `json:"success"`
}

// TxInspection provides a full view of uncommitted staged modifications.
type TxInspection struct {
	TxID          string            `json:"tx_id"`
	ProjectDir    string            `json:"project_dir"`
	Status        TransactionStatus `json:"status"`
	ModifiedFiles []string          `json:"modified_files"`
	DeletedFiles  []string          `json:"deleted_files"`
	HunkCount     int               `json:"hunk_count"`
	DiffPreview   string            `json:"diff_preview"`
	CreatedAt     string            `json:"created_at"`
	UpdatedAt     string            `json:"updated_at"`
}

// TransactionManager coordinates multiple concurrent or sequential remediation transactions.
type TransactionManager struct {
	transactions map[string]*Transaction
	mu           sync.RWMutex
}

// NewTransactionManager initializes a new TransactionManager.
func NewTransactionManager() *TransactionManager {
	return &TransactionManager{
		transactions: make(map[string]*Transaction),
	}
}

// DefaultTxManager is the global transaction manager instance.
var DefaultTxManager = NewTransactionManager()

// BeginTransaction initializes a new transaction on projectDir with a dedicated MemoryVFS.
func (tm *TransactionManager) BeginTransaction(projectDir string) (*Transaction, error) {
	absDir, err := filepath.Abs(projectDir)
	if err != nil {
		absDir = projectDir
	}

	randBytes := make([]byte, 4)
	_, _ = rand.Read(randBytes)
	txID := fmt.Sprintf("tx_%s_%s", time.Now().UTC().Format("20060102_150405"), hex.EncodeToString(randBytes))

	tx := &Transaction{
		ID:             txID,
		ProjectDir:     absDir,
		VFS:            NewMemoryVFS(absDir),
		StagedPatches:  make([]*FilePatch, 0),
		BackupManifest: make(map[string]FileBackup),
		Status:         TxActive,
		CreatedAt:      time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}

	tm.mu.Lock()
	tm.transactions[txID] = tx
	tm.mu.Unlock()

	return tx, nil
}

// GetTransaction retrieves an existing transaction by ID.
func (tm *TransactionManager) GetTransaction(txID string) (*Transaction, error) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	tx, exists := tm.transactions[txID]
	if !exists {
		return nil, fmt.Errorf("transaction %s not found", txID)
	}
	return tx, nil
}

func canonicalBackupPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimLeft(s, "/")
	if s == "" || s == "." {
		return ""
	}
	return filepath.ToSlash(filepath.Clean(s))
}

// StageDiff parses and applies a multi-file, multi-hunk unified diff into the transaction's in-memory VFS.
// Physical disk is completely untouched.
func (tm *TransactionManager) StageDiff(txID string, diffText string) (*StageResult, error) {
	tx, err := tm.GetTransaction(txID)
	if err != nil {
		return nil, err
	}

	tx.mu.Lock()
	defer tx.mu.Unlock()

	if tx.Status != TxActive {
		return nil, fmt.Errorf("cannot stage into transaction with status %s", tx.Status)
	}

	ud, err := ParseUnifiedDiff(diffText)
	if err != nil {
		return nil, fmt.Errorf("diff parse failed: %w", err)
	}
	if len(ud.Patches) == 0 {
		return nil, fmt.Errorf("unified diff contains no patches (empty or no-op diff rejected)")
	}

	res := &StageResult{
		TxID:    txID,
		Success: true,
	}

	for _, patch := range ud.Patches {
		targetPath := patch.NewPath
		if targetPath == "" {
			targetPath = patch.OldPath
		}
		if targetPath == "" {
			continue
		}

		res.TotalHunks += len(patch.Hunks)

		// 1. Read existing content (from VFS COW overlay or physical disk)
		var origBytes []byte
		var fileExisted bool
		if tx.VFS.Exists(targetPath) {
			origBytes, err = tx.VFS.ReadFile(targetPath)
			if err != nil {
				origBytes = []byte{}
			} else {
				fileExisted = true
			}
		} else {
			origBytes = []byte{}
		}

		backupKey := canonicalBackupPath(targetPath)
		if backupKey == "" {
			backupKey = targetPath
		}
		// Save original in BackupManifest if not already recorded
		if _, backedUp := tx.BackupManifest[backupKey]; !backedUp && fileExisted {
			h := sha256.Sum256(origBytes)
			tx.BackupManifest[backupKey] = FileBackup{
				Path:         backupKey,
				OriginalHash: hex.EncodeToString(h[:]),
				Data:         origBytes,
			}
		}

		// 2. Handle deletion
		if patch.IsDelete {
			if err := tx.VFS.RemoveFile(targetPath); err != nil {
				return nil, fmt.Errorf("failed to stage deletion of %s: %w", targetPath, err)
			}
			res.FilesTouched = append(res.FilesTouched, targetPath)
			continue
		}

		// 3. Apply hunks (pure-Go primary; fallback to Python vfs_patch_engine extended-drift locator when needed)
		applyRes, err := ApplyPatch(origBytes, patch, 3)
		if err != nil {
			if driftedBytes, derr := tryPythonVFSPatchDrift(origBytes, targetPath, FormatUnifiedDiff(&UnifiedDiff{Patches: []*FilePatch{patch}}), 8); derr == nil && len(driftedBytes) > 0 {
				applyRes = &PatchApplyResult{
					FilePath:     targetPath,
					TotalHunks:   len(patch.Hunks),
					HunksApplied: len(patch.Hunks),
					PatchedBytes: driftedBytes,
				}
				err = nil
			}
		}
		if err != nil {
			res.Success = false
			res.Reports = append(res.Reports, *applyRes)
			return res, fmt.Errorf("failed to apply patch to %s: %w", targetPath, err)
		}

		res.HunksApplied += applyRes.HunksApplied
		res.Reports = append(res.Reports, *applyRes)

		// 4. Stage patched bytes into in-memory VFS
		if err := tx.VFS.WriteFile(targetPath, applyRes.PatchedBytes, 0o644); err != nil {
			return nil, fmt.Errorf("failed to stage patched bytes for %s: %w", targetPath, err)
		}

		tx.StagedPatches = append(tx.StagedPatches, patch)
		res.FilesTouched = append(res.FilesTouched, targetPath)
	}

	if res.HunksApplied == 0 && len(res.FilesTouched) == 0 {
		return nil, fmt.Errorf("unified diff applied 0 hunks and touched 0 files")
	}
	tx.UpdatedAt = time.Now().UTC()
	return res, nil
}

// tryPythonVFSPatchDrift invokes skills/remediation/scripts/vfs_patch_engine.py inside an
// isolated temporary workspace when Go ApplyPatch hits line-drift beyond ±3 lines.
func tryPythonVFSPatchDrift(origBytes []byte, relPath, singleFileDiff string, maxFuzz int) ([]byte, error) {
	if strings.TrimSpace(relPath) == "" || strings.TrimSpace(singleFileDiff) == "" {
		return nil, fmt.Errorf("empty patch drift input")
	}
	scriptPath := resolveSkillScript("skills", "remediation", "scripts", "vfs_patch_engine.py")
	if _, err := os.Stat(scriptPath); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "artex_vfs_drift_*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	cleanRel := filepath.Clean(filepath.FromSlash(relPath))
	if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
		return nil, fmt.Errorf("unsafe relative path %q", relPath)
	}
	stagedTarget := filepath.Join(tmpDir, cleanRel)
	if err := os.MkdirAll(filepath.Dir(stagedTarget), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(stagedTarget, origBytes, 0o600); err != nil {
		return nil, err
	}
	diffPath := filepath.Join(tmpDir, "__patch.diff")
	if err := os.WriteFile(diffPath, []byte(singleFileDiff), 0o600); err != nil {
		return nil, err
	}
	pyBin := "python3"
	if _, err := exec.LookPath(pyBin); err != nil {
		if _, err2 := exec.LookPath("python"); err2 == nil {
			pyBin = "python"
		}
	}
	cmd := exec.Command(pyBin, scriptPath, "--diff-file", diffPath, "--target-dir", tmpDir, "--apply", "--fuzz", fmt.Sprintf("%d", maxFuzz))
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("vfs_patch_engine.py: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return os.ReadFile(stagedTarget)
}

// InspectTransaction returns a detailed overview of the staged modifications in the transaction.
func (tm *TransactionManager) InspectTransaction(txID string) (*TxInspection, error) {
	tx, err := tm.GetTransaction(txID)
	if err != nil {
		return nil, err
	}

	tx.mu.RLock()
	defer tx.mu.RUnlock()

	modified := tx.VFS.ModifiedList()
	deleted := tx.VFS.DeletedFiles()

	hunkCount := 0
	for _, p := range tx.StagedPatches {
		hunkCount += len(p.Hunks)
	}

	preview := FormatUnifiedDiff(&UnifiedDiff{Patches: tx.StagedPatches})

	return &TxInspection{
		TxID:          tx.ID,
		ProjectDir:    tx.ProjectDir,
		Status:        tx.Status,
		ModifiedFiles: modified,
		DeletedFiles:  deleted,
		HunkCount:     hunkCount,
		DiffPreview:   preview,
		CreatedAt:     tx.CreatedAt.Format(time.RFC3339),
		UpdatedAt:     tx.UpdatedAt.Format(time.RFC3339),
	}, nil
}

// MaterializeToShadow clones the base project and overlays all in-memory changes into destDir.
// Allows compilation and testing against a shadow tree without touching projectDir.
func (tm *TransactionManager) MaterializeToShadow(txID string, destDir string) error {
	tx, err := tm.GetTransaction(txID)
	if err != nil {
		return err
	}

	tx.mu.RLock()
	defer tx.mu.RUnlock()

	return tx.VFS.MaterializeToDir(destDir)
}

// CommitTransaction atomically flushes all staged in-memory modifications to physical disk.
// If createBackups is true, saves .orig backup copies of all modified files.
func (tm *TransactionManager) CommitTransaction(txID string, createBackups bool) (*CommitResult, error) {
	tx, err := tm.GetTransaction(txID)
	if err != nil {
		return nil, err
	}

	tx.mu.Lock()
	defer tx.mu.Unlock()

	if tx.Status != TxActive {
		return nil, fmt.Errorf("cannot commit transaction with status %s", tx.Status)
	}

	res := &CommitResult{
		TxID:        txID,
		CommittedAt: time.Now().UTC().Format(time.RFC3339),
	}

	modified := tx.VFS.ModifiedFiles()
	deleted := tx.VFS.DeletedFiles()

	// 1. Commit modifications
	for relPath, data := range modified {
		physPath := filepath.Join(tx.ProjectDir, filepath.FromSlash(relPath))

		// Create backup file if requested
		if createBackups {
			backupKey := canonicalBackupPath(relPath)
			origData, exists := tx.BackupManifest[backupKey]
			if !exists {
				origData, exists = tx.BackupManifest[relPath]
			}
			if exists {
				origPath := physPath + ".orig"
				_ = os.WriteFile(origPath, origData.Data, 0o644)
				res.BackupsCreated = append(res.BackupsCreated, origPath)
			}
		}

		if err := os.MkdirAll(filepath.Dir(physPath), 0o755); err != nil {
			return nil, fmt.Errorf("failed to create directory for %s: %w", physPath, err)
		}

		if err := os.WriteFile(physPath, data, 0o644); err != nil {
			return nil, fmt.Errorf("failed to write %s to disk: %w", physPath, err)
		}

		res.FilesCommitted = append(res.FilesCommitted, relPath)
	}

	// 2. Commit deletions
	for _, relPath := range deleted {
		physPath := filepath.Join(tx.ProjectDir, filepath.FromSlash(relPath))
		_ = os.Remove(physPath)
		res.FilesCommitted = append(res.FilesCommitted, relPath+" (deleted)")
	}

	tx.Status = TxCommitted
	tx.UpdatedAt = time.Now().UTC()
	res.Success = true
	return res, nil
}

// RollbackTransaction rolls back the transaction.
// If active (never committed to disk), cleanly drops in-memory VFS structures with zero disk impact.
// If committed, restores all modified files from BackupManifest and deletes .orig backups.
func (tm *TransactionManager) RollbackTransaction(txID string) error {
	tx, err := tm.GetTransaction(txID)
	if err != nil {
		return err
	}

	tx.mu.Lock()
	defer tx.mu.Unlock()

	if tx.Status == TxRolledBack {
		return nil
	}

	// If transaction was already committed to disk, restore physical files from BackupManifest
	if tx.Status == TxCommitted {
		for relPath, backup := range tx.BackupManifest {
			canon := canonicalBackupPath(relPath)
			if canon == "" {
				canon = relPath
			}
			physPath := filepath.Join(tx.ProjectDir, filepath.FromSlash(canon))
			if len(backup.Data) > 0 {
				_ = os.WriteFile(physPath, backup.Data, 0o644)
			} else {
				_ = os.Remove(physPath)
			}
			_ = os.Remove(physPath + ".orig")
		}
	}

	// Reset in-memory VFS overlay
	tx.VFS.Reset()
	tx.StagedPatches = nil
	tx.Status = TxRolledBack
	tx.UpdatedAt = time.Now().UTC()
	return nil
}

// ListTransactions returns inspection summaries of all known transactions.
func (tm *TransactionManager) ListTransactions() []*TxInspection {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	var list []*TxInspection
	for _, tx := range tm.transactions {
		tx.mu.RLock()
		mod := tx.VFS.ModifiedList()
		del := tx.VFS.DeletedFiles()
		hunks := 0
		for _, p := range tx.StagedPatches {
			hunks += len(p.Hunks)
		}
		list = append(list, &TxInspection{
			TxID:          tx.ID,
			ProjectDir:    tx.ProjectDir,
			Status:        tx.Status,
			ModifiedFiles: mod,
			DeletedFiles:  del,
			HunkCount:     hunks,
			CreatedAt:     tx.CreatedAt.Format(time.RFC3339),
			UpdatedAt:     tx.UpdatedAt.Format(time.RFC3339),
		})
		tx.mu.RUnlock()
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt > list[j].CreatedAt
	})
	return list
}
