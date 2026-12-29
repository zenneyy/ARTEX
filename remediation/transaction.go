package remediation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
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

const (
	defaultTxTTL        = 30 * time.Minute
	defaultTxMaxEntries = 256
)

// TransactionManager coordinates multiple concurrent or sequential remediation transactions.
type TransactionManager struct {
	transactions map[string]*Transaction
	ttl          time.Duration
	maxEntries   int
	mu           sync.RWMutex
}

// NewTransactionManager initializes a new TransactionManager with bounded TTL retention.
func NewTransactionManager() *TransactionManager {
	return &TransactionManager{
		transactions: make(map[string]*Transaction),
		ttl:          defaultTxTTL,
		maxEntries:   defaultTxMaxEntries,
	}
}

// SetRetention configures TTL eviction and maximum retained transactions (0 disables the respective bound).
func (tm *TransactionManager) SetRetention(ttl time.Duration, maxEntries int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.ttl = ttl
	tm.maxEntries = maxEntries
	tm.pruneLocked(time.Now().UTC())
}

// Prune evicts expired completed/rolled-back transactions and enforces maxEntries capacity.
func (tm *TransactionManager) Prune() int {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.pruneLocked(time.Now().UTC())
}

func (tm *TransactionManager) pruneLocked(now time.Time) int {
	evicted := 0
	if tm.ttl > 0 {
		for id, tx := range tm.transactions {
			tx.mu.RLock()
			done := tx.Status != TxActive
			updated := tx.UpdatedAt
			tx.mu.RUnlock()
			if done && now.Sub(updated) > tm.ttl {
				delete(tm.transactions, id)
				evicted++
			}
		}
	}
	if tm.maxEntries > 0 && len(tm.transactions) > tm.maxEntries {
		type candidate struct {
			id      string
			active  bool
			updated time.Time
		}
		cands := make([]candidate, 0, len(tm.transactions))
		for id, tx := range tm.transactions {
			tx.mu.RLock()
			cands = append(cands, candidate{
				id:      id,
				active:  tx.Status == TxActive,
				updated: tx.UpdatedAt,
			})
			tx.mu.RUnlock()
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].active != cands[j].active {
				return !cands[i].active
			}
			return cands[i].updated.Before(cands[j].updated)
		})
		excess := len(tm.transactions) - tm.maxEntries
		for i := 0; i < excess && i < len(cands); i++ {
			if cands[i].active {
				break
			}
			delete(tm.transactions, cands[i].id)
			evicted++
		}
	}
	return evicted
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
	tm.pruneLocked(time.Now().UTC())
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

	// Snapshot staging state so a partial failure across multi-file patches rolls back cleanly.
	prevStagedCount := len(tx.StagedPatches)
	prevBackups := make(map[string]FileBackup, len(tx.BackupManifest))
	for k, v := range tx.BackupManifest {
		prevBackups[k] = v
	}
	tx.VFS.mu.RLock()
	prevVFSFiles := make(map[string]*VFSFile, len(tx.VFS.stagedFiles))
	for k, v := range tx.VFS.stagedFiles {
		prevVFSFiles[k] = v
	}
	tx.VFS.mu.RUnlock()
	restoreStaging := func() {
		tx.VFS.mu.Lock()
		tx.VFS.stagedFiles = prevVFSFiles
		tx.VFS.mu.Unlock()
		tx.BackupManifest = prevBackups
		tx.StagedPatches = tx.StagedPatches[:prevStagedCount]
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
				restoreStaging()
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
			if applyRes != nil {
				res.Reports = append(res.Reports, *applyRes)
			}
			restoreStaging()
			return res, fmt.Errorf("failed to apply patch to %s: %w", targetPath, err)
		}

		res.HunksApplied += applyRes.HunksApplied
		res.Reports = append(res.Reports, *applyRes)

		// 4. Stage patched bytes into in-memory VFS
		if err := tx.VFS.WriteFile(targetPath, applyRes.PatchedBytes, 0o644); err != nil {
			restoreStaging()
			return nil, fmt.Errorf("failed to stage patched bytes for %s: %w", targetPath, err)
		}

		tx.StagedPatches = append(tx.StagedPatches, patch)
		res.FilesTouched = append(res.FilesTouched, targetPath)
	}

	if res.HunksApplied == 0 && len(res.FilesTouched) == 0 {
		restoreStaging()
		return nil, fmt.Errorf("unified diff applied 0 hunks and touched 0 files")
	}
	tx.UpdatedAt = time.Now().UTC()
	return res, nil
}

// tryPythonVFSPatchDrift invokes skills/remediation/scripts/vfs_patch_engine.py inside an
// isolated temporary workspace via sandbox.ActiveRunner().Exec when Go ApplyPatch hits line-drift beyond ±3 lines.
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

	runner := sandbox.ActiveRunner()
	if runner == nil {
		return nil, fmt.Errorf("no active sandbox runner")
	}
	timeout := 30 * time.Second
	if sec := config.Snapshot().Config.Agent.PythonExecTimeoutSec; sec > 0 {
		timeout = time.Duration(sec) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	res, err := runner.Exec(ctx, sandbox.ExecRequest{
		Program: sandbox.RunnerPythonBin(),
		Args: []string{
			scriptPath,
			"--diff-file", diffPath,
			"--target-dir", tmpDir,
			"--apply",
			"--fuzz", strconv.Itoa(maxFuzz),
		},
		WorkingDir: tmpDir,
		Env:        []string{"PYTHONDONTWRITEBYTECODE=1"},
		Timeout:    timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("vfs_patch_engine.py: %w", err)
	}
	if res.TimedOut {
		return nil, fmt.Errorf("vfs_patch_engine.py: timed out after %dms", res.DurationMs)
	}
	if res.ExitCode != 0 || res.Error != "" {
		return nil, fmt.Errorf("vfs_patch_engine.py (exit %d): %s (%s)", res.ExitCode, res.Error, strings.TrimSpace(res.Output))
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

func resolveConfinedCommitPath(projectDir, relPath string) (string, error) {
	canon := canonicalBackupPath(relPath)
	if canon == "" || canon == ".." || strings.HasPrefix(canon, "../") {
		return "", fmt.Errorf("unsafe commit path: %q", relPath)
	}
	physPath := filepath.Join(projectDir, filepath.FromSlash(canon))
	realBase, berr := filepath.EvalSymlinks(projectDir)
	if berr != nil {
		absBase, aerr := filepath.Abs(projectDir)
		absTarget, terr := filepath.Abs(physPath)
		if aerr != nil || terr != nil || !isWithinBase(absBase, absTarget) {
			return "", fmt.Errorf("commit path escapes project directory: %s", relPath)
		}
		return physPath, nil
	}

	// Walk every existing component under projectDir to reject symlinks (including dangling directory symlinks).
	cur := projectDir
	for _, part := range strings.Split(canon, "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				break
			}
			return "", fmt.Errorf("failed to inspect commit path %s: %w", relPath, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to mutate through symlink during commit: %s", relPath)
		}
	}

	curDir := filepath.Dir(physPath)
	for {
		if realParent, perr := filepath.EvalSymlinks(curDir); perr == nil {
			if !isWithinBase(realBase, realParent) {
				return "", fmt.Errorf("symlink ancestor escapes project directory: %s", relPath)
			}
			break
		}
		parent := filepath.Dir(curDir)
		if parent == curDir {
			break
		}
		curDir = parent
	}
	return physPath, nil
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

	modKeys := make([]string, 0, len(modified))
	for relPath := range modified {
		modKeys = append(modKeys, relPath)
	}
	sort.Strings(modKeys)

	// Preflight symlink/containment validation across all modified and deleted targets before touching disk.
	modTargets := make(map[string]string, len(modKeys))
	for _, relPath := range modKeys {
		physPath, perr := resolveConfinedCommitPath(tx.ProjectDir, relPath)
		if perr != nil {
			return nil, perr
		}
		modTargets[relPath] = physPath
	}
	delTargets := make(map[string]string, len(deleted))
	for _, relPath := range deleted {
		physPath, perr := resolveConfinedCommitPath(tx.ProjectDir, relPath)
		if perr != nil {
			return nil, perr
		}
		delTargets[relPath] = physPath
	}

	var written []string
	var backups []string
	rollbackPartial := func() {
		for i := len(written) - 1; i >= 0; i-- {
			relPath := written[i]
			physPath := modTargets[relPath]
			backupKey := canonicalBackupPath(relPath)
			origData, exists := tx.BackupManifest[backupKey]
			if !exists {
				origData, exists = tx.BackupManifest[relPath]
			}
			if exists {
				_ = os.WriteFile(physPath, origData.Data, 0o644)
			} else {
				_ = os.Remove(physPath)
			}
		}
		for _, origPath := range backups {
			_ = os.Remove(origPath)
		}
	}

	// 1. Commit modifications
	for _, relPath := range modKeys {
		data := modified[relPath]
		physPath := modTargets[relPath]

		if err := os.MkdirAll(filepath.Dir(physPath), 0o755); err != nil {
			rollbackPartial()
			return nil, fmt.Errorf("failed to create directory for %s: %w", physPath, err)
		}
		// Re-verify containment after directory creation in case of race/symlinked parent.
		if _, perr := resolveConfinedCommitPath(tx.ProjectDir, relPath); perr != nil {
			rollbackPartial()
			return nil, perr
		}

		// Create backup file if requested
		if createBackups {
			backupKey := canonicalBackupPath(relPath)
			origData, exists := tx.BackupManifest[backupKey]
			if !exists {
				origData, exists = tx.BackupManifest[relPath]
			}
			if exists {
				origPath := physPath + ".orig"
				if berr := os.WriteFile(origPath, origData.Data, 0o644); berr != nil {
					rollbackPartial()
					return nil, fmt.Errorf("failed to write backup %s: %w", origPath, berr)
				}
				backups = append(backups, origPath)
				res.BackupsCreated = append(res.BackupsCreated, origPath)
			}
		}

		if err := os.WriteFile(physPath, data, 0o644); err != nil {
			rollbackPartial()
			return nil, fmt.Errorf("failed to write %s to disk: %w", physPath, err)
		}

		written = append(written, relPath)
		res.FilesCommitted = append(res.FilesCommitted, relPath)
	}

	// 2. Commit deletions
	for _, relPath := range deleted {
		physPath := delTargets[relPath]
		if err := os.Remove(physPath); err != nil && !os.IsNotExist(err) {
			rollbackPartial()
			return nil, fmt.Errorf("failed to delete %s on commit: %w", physPath, err)
		}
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
			physPath, perr := resolveConfinedCommitPath(tx.ProjectDir, canon)
			if perr != nil {
				continue
			}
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
