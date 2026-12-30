package remediation

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// VFSFile represents an in-memory file stored in the VFS copy-on-write overlay.
type VFSFile struct {
	Name    string
	Data    []byte
	Mode    os.FileMode
	ModTime time.Time
	Deleted bool
}

// MemoryVFS implements an in-memory copy-on-write overlay on top of a physical base directory.
// Reads transparently fall through to physical disk unless staged in memory.
// Writes, updates, and deletes are held strictly in memory without mutating disk.
type MemoryVFS struct {
	baseDir     string
	stagedFiles map[string]*VFSFile // normalized relative slash-delimited paths
	mu          sync.RWMutex
}

// NewMemoryVFS initializes a MemoryVFS rooted at the provided base directory.
func NewMemoryVFS(baseDir string) *MemoryVFS {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		absBase = baseDir
	}
	return &MemoryVFS{
		baseDir:     absBase,
		stagedFiles: make(map[string]*VFSFile),
	}
}

// BaseDir returns the root physical directory underlying the VFS.
func (v *MemoryVFS) BaseDir() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.baseDir
}

// normalizePath converts any path (absolute or relative) into a clean, relative slash-separated path
// strictly confined inside v.baseDir.
func (v *MemoryVFS) normalizePath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("empty path")
	}
	cleanPath := filepath.Clean(path)
	if filepath.IsAbs(cleanPath) {
		rel, err := filepath.Rel(v.baseDir, cleanPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("path escapes base directory: %s", path)
		}
		cleanPath = rel
	}
	cleanPath = filepath.ToSlash(cleanPath)
	cleanPath = strings.TrimPrefix(cleanPath, "./")
	cleanPath = strings.TrimPrefix(cleanPath, "/")
	if cleanPath == "" || cleanPath == "." {
		return ".", nil
	}
	if cleanPath == ".." || strings.HasPrefix(cleanPath, "../") {
		return "", fmt.Errorf("path escapes base directory: %s", path)
	}
	return cleanPath, nil
}

// ReadFile reads a file from the VFS. If the file has been modified in memory,
// the staged in-memory copy is returned. If deleted, os.ErrNotExist is returned.
// Otherwise, it falls through to the physical disk (rejecting symlinks outside baseDir).
func (v *MemoryVFS) ReadFile(path string) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	rel, err := v.normalizePath(path)
	if err != nil {
		return nil, err
	}

	if vf, exists := v.stagedFiles[rel]; exists {
		if vf.Deleted {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		}
		dst := make([]byte, len(vf.Data))
		copy(dst, vf.Data)
		return dst, nil
	}

	// Fall through to physical disk with symlink containment verification.
	diskPath, err := v.resolveConfinedDiskPath(rel, path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(diskPath)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// WriteFile stages a file modification or creation entirely in memory. Disk is NOT touched.
func (v *MemoryVFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	rel, err := v.normalizePath(path)
	if err != nil {
		return err
	}

	buf := make([]byte, len(data))
	copy(buf, data)

	if perm == 0 {
		perm = 0o644
	}

	v.stagedFiles[rel] = &VFSFile{
		Name:    filepath.Base(rel),
		Data:    buf,
		Mode:    perm,
		ModTime: time.Now().UTC(),
		Deleted: false,
	}
	return nil
}

// RemoveFile marks a file as deleted in the in-memory overlay.
// Subsequent reads will return os.ErrNotExist, while disk remains untouched.
func (v *MemoryVFS) RemoveFile(path string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	rel, err := v.normalizePath(path)
	if err != nil {
		return err
	}

	v.stagedFiles[rel] = &VFSFile{
		Name:    filepath.Base(rel),
		Data:    nil,
		Mode:    0,
		ModTime: time.Now().UTC(),
		Deleted: true,
	}
	return nil
}

// resolveConfinedDiskPath verifies that rel inside v.baseDir does not escape
// through symlinks on the target file or any intermediate/ancestor directory.
func (v *MemoryVFS) resolveConfinedDiskPath(rel, displayPath string) (string, error) {
	diskPath := filepath.Join(v.baseDir, filepath.FromSlash(rel))
	realBase, berr := filepath.EvalSymlinks(v.baseDir)
	if berr != nil {
		absBase, aerr := filepath.Abs(v.baseDir)
		absTarget, terr := filepath.Abs(diskPath)
		if aerr != nil || terr != nil || !isWithinBase(absBase, absTarget) {
			return "", fmt.Errorf("path escapes base directory: %s", displayPath)
		}
		return diskPath, nil
	}

	if err := checkNoEscapingSymlinkComponents(v.baseDir, realBase, rel, displayPath); err != nil {
		return "", err
	}

	if realTarget, terr := filepath.EvalSymlinks(diskPath); terr == nil {
		if !isWithinBase(realBase, realTarget) {
			return "", fmt.Errorf("symlink escapes base directory: %s", displayPath)
		}
		return diskPath, nil
	}

	// Verify deepest existing ancestor directory does not symlink outside baseDir.
	cur := filepath.Dir(diskPath)
	for {
		if realParent, perr := filepath.EvalSymlinks(cur); perr == nil {
			if !isWithinBase(realBase, realParent) {
				return "", fmt.Errorf("symlink ancestor escapes base directory: %s", displayPath)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return diskPath, nil
}

func checkNoEscapingSymlinkComponents(baseDir, realBase, rel, displayPath string) error {
	if rel == "." || rel == "" {
		return nil
	}
	cur := baseDir
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				break
			}
			return fmt.Errorf("failed to inspect path %s: %w", displayPath, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if resolved, rerr := filepath.EvalSymlinks(cur); rerr == nil {
				if !isWithinBase(realBase, resolved) {
					return fmt.Errorf("symlink escapes base directory: %s", displayPath)
				}
				continue
			}
			linkDest, rerr := os.Readlink(cur)
			if rerr != nil {
				return fmt.Errorf("unreadable symlink %s: %w", displayPath, rerr)
			}
			if !filepath.IsAbs(linkDest) {
				linkDest = filepath.Join(filepath.Dir(cur), linkDest)
			}
			if !isWithinBase(realBase, filepath.Clean(linkDest)) {
				return fmt.Errorf("symlink escapes base directory: %s", displayPath)
			}
		}
	}
	return nil
}

func isWithinBase(base, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Exists checks if a file exists in the VFS (in staged overlay or physical disk, not deleted).
func (v *MemoryVFS) Exists(path string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	rel, err := v.normalizePath(path)
	if err != nil {
		return false
	}

	if vf, exists := v.stagedFiles[rel]; exists {
		return !vf.Deleted
	}

	diskPath, err := v.resolveConfinedDiskPath(rel, path)
	if err != nil {
		return false
	}
	_, err = os.Stat(diskPath)
	return err == nil
}

// Stat returns FileInfo for a given path, consulting overlay first then physical disk.
func (v *MemoryVFS) Stat(path string) (os.FileInfo, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	rel, err := v.normalizePath(path)
	if err != nil {
		return nil, err
	}

	if vf, exists := v.stagedFiles[rel]; exists {
		if vf.Deleted {
			return nil, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
		}
		return &vfsFileInfo{
			name:    vf.Name,
			size:    int64(len(vf.Data)),
			mode:    vf.Mode,
			modTime: vf.ModTime,
			isDir:   false,
		}, nil
	}

	diskPath, err := v.resolveConfinedDiskPath(rel, path)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	return os.Stat(diskPath)
}

// Open implements fs.FS interface.
func (v *MemoryVFS) Open(name string) (fs.File, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	rel, err := v.normalizePath(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}

	if vf, exists := v.stagedFiles[rel]; exists {
		if vf.Deleted {
			return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
		}
		return &vfsFileHandle{
			info: &vfsFileInfo{
				name:    vf.Name,
				size:    int64(len(vf.Data)),
				mode:    vf.Mode,
				modTime: vf.ModTime,
				isDir:   false,
			},
			reader: bytes.NewReader(vf.Data),
		}, nil
	}

	diskPath, err := v.resolveConfinedDiskPath(rel, name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	f, err := os.Open(diskPath)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// ModifiedFiles returns a copy map of all staged files (relPath -> file bytes).
// Files marked as deleted are omitted from this map.
func (v *MemoryVFS) ModifiedFiles() map[string][]byte {
	v.mu.RLock()
	defer v.mu.RUnlock()

	result := make(map[string][]byte)
	for rel, vf := range v.stagedFiles {
		if !vf.Deleted {
			dst := make([]byte, len(vf.Data))
			copy(dst, vf.Data)
			result[rel] = dst
		}
	}
	return result
}

// DeletedFiles returns a list of relative paths marked deleted in the overlay.
func (v *MemoryVFS) DeletedFiles() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	var deleted []string
	for rel, vf := range v.stagedFiles {
		if vf.Deleted {
			deleted = append(deleted, rel)
		}
	}
	sort.Strings(deleted)
	return deleted
}

// ModifiedList returns a sorted list of all active modified relative file paths.
func (v *MemoryVFS) ModifiedList() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	var list []string
	for rel, vf := range v.stagedFiles {
		if !vf.Deleted {
			list = append(list, rel)
		}
	}
	sort.Strings(list)
	return list
}

// Reset clears all in-memory modifications, restoring the VFS view to pure physical disk state.
func (v *MemoryVFS) Reset() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.stagedFiles = make(map[string]*VFSFile)
}

// MaterializeToDir populates destDir with the project tree and overlays
// all in-memory staged files and deletions.
// Unmodified regular files are hardlinked via os.Link with byte-copy fallback
// on cross-device or permission errors, keeping large workspaces O(modified files).
func (v *MemoryVFS) MaterializeToDir(destDir string) error {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("failed to create destination directory: %w", err)
	}
	cleanDest := filepath.Clean(destDir)

	// 1. Clone base disk directory to destDir using hardlinks for unmodified files
	if _, err := os.Stat(v.baseDir); err == nil {
		realBase, berr := filepath.EvalSymlinks(v.baseDir)
		if berr == nil {
			if lfi, lerr := os.Lstat(v.baseDir); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink base directory not permitted during VFS materialization: %s", v.baseDir)
			}
		}
		err := filepath.Walk(v.baseDir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(v.baseDir, path)
			if err != nil {
				return err
			}
			if rel == "." {
				return nil
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink not permitted during VFS materialization: %s", rel)
			}
			if berr == nil {
				if realPath, rerr := filepath.EvalSymlinks(path); rerr != nil || !isWithinBase(realBase, realPath) {
					return fmt.Errorf("path escapes base directory during VFS materialization: %s", rel)
				}
			}

			targetPath := filepath.Join(cleanDest, rel)
			if !isWithinBase(cleanDest, targetPath) {
				return fmt.Errorf("materialized path escapes destination directory: %s", rel)
			}
			if info.IsDir() {
				return os.MkdirAll(targetPath, info.Mode()|0o700)
			}
			if !info.Mode().IsRegular() {
				return nil
			}

			// Never hardlink a file that is modified or deleted in the in-memory overlay,
			// so subsequent writes in step 2 cannot mutate the original inode on disk.
			relSlash := filepath.ToSlash(rel)
			if _, staged := v.stagedFiles[relSlash]; staged {
				return nil
			}

			return linkOrCopyFile(path, targetPath, info.Mode())
		})
		if err != nil {
			return fmt.Errorf("failed to clone base directory to shadow dir: %w", err)
		}
	}

	// 2. Apply in-memory modifications
	for rel, vf := range v.stagedFiles {
		targetPath := filepath.Join(cleanDest, filepath.FromSlash(rel))
		if !isWithinBase(cleanDest, targetPath) {
			return fmt.Errorf("staged path escapes destination directory: %s", rel)
		}
		if vf.Deleted {
			_ = os.Remove(targetPath)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return fmt.Errorf("failed to create target dir for %s: %w", rel, err)
		}
		// Unlink before writing so an existing file/link at targetPath is never mutated in place.
		_ = os.Remove(targetPath)
		if err := os.WriteFile(targetPath, vf.Data, vf.Mode); err != nil {
			return fmt.Errorf("failed to stage file %s in shadow dir: %w", rel, err)
		}
	}

	return nil
}

func linkOrCopyFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	return copyFile(src, dst, mode)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

// vfsFileInfo implements os.FileInfo for in-memory files.
type vfsFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
}

func (fi *vfsFileInfo) Name() string       { return fi.name }
func (fi *vfsFileInfo) Size() int64        { return fi.size }
func (fi *vfsFileInfo) Mode() os.FileMode  { return fi.mode }
func (fi *vfsFileInfo) ModTime() time.Time { return fi.modTime }
func (fi *vfsFileInfo) IsDir() bool        { return fi.isDir }
func (fi *vfsFileInfo) Sys() any           { return nil }

// vfsFileHandle implements fs.File for in-memory files.
type vfsFileHandle struct {
	info   *vfsFileInfo
	reader *bytes.Reader
}

func (h *vfsFileHandle) Stat() (fs.FileInfo, error) { return h.info, nil }
func (h *vfsFileHandle) Read(p []byte) (int, error) { return h.reader.Read(p) }
func (h *vfsFileHandle) Close() error               { return nil }
