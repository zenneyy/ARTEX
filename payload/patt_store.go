package payload

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	// DefaultPATTRepoURL is the upstream Swissky PayloadsAllTheThings repository (MIT license).
	DefaultPATTRepoURL = "https://github.com/swisskyrepo/PayloadsAllTheThings.git"
)

// PATTStatus reports the local PayloadsAllTheThings git corpus state.
type PATTStatus struct {
	Available     bool   `json:"available"`
	Dir           string `json:"dir"`
	RepoURL       string `json:"repo_url"`
	FullHistory   bool   `json:"full_history"`
	CommitSHA     string `json:"commit_sha,omitempty"`
	Branch        string `json:"branch,omitempty"`
	CommitCount   int    `json:"commit_count,omitempty"`
	CategoryCount int    `json:"category_count"`
	WordlistCount int    `json:"wordlist_count"`
	FileCount     int    `json:"file_count"`
	LastSyncedAt  string `json:"last_synced_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

var (
	pattSyncMu    sync.Mutex
	pattStatusMu  sync.RWMutex
	pattLastSync  = map[string]string{}
	pattLastError = map[string]string{}
)

// DefaultPATTDir resolves the local PayloadsAllTheThings repository path.
// Respects ARTEX_PATT_DIR if set; otherwise defaults to <dataDir>/payloadsallthethings.
func DefaultPATTDir(dataDir string) string {
	if env := strings.TrimSpace(os.Getenv("ARTEX_PATT_DIR")); env != "" {
		return filepath.Clean(env)
	}
	if strings.TrimSpace(dataDir) != "" {
		return filepath.Join(filepath.Clean(dataDir), "payloadsallthethings")
	}
	return ""
}

// PATTRepoURL returns the configured upstream clone URL (ARTEX_PATT_REPO_URL override allowed).
func PATTRepoURL() string {
	if env := strings.TrimSpace(os.Getenv("ARTEX_PATT_REPO_URL")); env != "" {
		return env
	}
	return DefaultPATTRepoURL
}

func runPATTGitExec(ctx context.Context, repoDir string, args []string, envPairs []string) ([]byte, error) {
	// Run git locally on the control plane against the parent directory rather than via
	// ActiveRunner(), because artex-runner mounts /app/data/payloadsallthethings as :ro
	// while the control-plane container mounts ./data read-write.
	workDir := filepath.Dir(filepath.Clean(strings.TrimSpace(repoDir)))
	if abs, err := filepath.Abs(workDir); err == nil && strings.TrimSpace(abs) != "" {
		workDir = abs
	}
	if workDir == "" || workDir == "." {
		workDir = os.TempDir()
	}
	return sandbox.RunLocalToolExec(ctx, sandbox.ExecRequest{
		Program:    "git",
		Args:       args,
		WorkingDir: workDir,
		Env:        envPairs,
		Timeout:    30 * time.Minute,
	}, workDir)
}

func normalizePATTProxy(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if !strings.Contains(p, "://") {
		p = "http://" + p
	}
	u, err := url.Parse(p)
	if err != nil {
		return "", fmt.Errorf("invalid proxy URL %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5":
	default:
		return "", fmt.Errorf("unsupported proxy scheme %q (want http/https/socks5)", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("proxy URL %q missing host", raw)
	}
	return p, nil
}

func pattGitEnv(proxy string) ([]string, error) {
	env := append([]string{}, honeyguard.GitSafeEnv(false)...)
	env = append(env,
		"GIT_HTTP_LOW_SPEED_LIMIT=1000",
		"GIT_HTTP_LOW_SPEED_TIME=60",
	)
	norm, err := normalizePATTProxy(proxy)
	if err != nil {
		return nil, err
	}
	if norm != "" {
		env = append(env,
			"http_proxy="+norm, "https_proxy="+norm,
			"HTTP_PROXY="+norm, "HTTPS_PROXY="+norm,
			"ALL_PROXY="+norm, "all_proxy="+norm,
		)
	}
	return env, nil
}

func pattGitConfigFlags(dir string) []string {
	cfg := append([]string{}, honeyguard.GitSafeConfigFlags()...)
	cfg = append(cfg, "-c", "core.fileMode=false")
	if strings.TrimSpace(dir) != "" {
		clean := filepath.Clean(dir)
		cfg = append(cfg, "-c", "safe.directory="+filepath.ToSlash(clean))
	}
	return cfg
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".artex-write-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func cleanDirContents(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func cleanDirContentsOrRemove(dir string) {
	info, err := os.Stat(dir)
	if err != nil {
		return
	}
	if !info.IsDir() {
		_ = os.RemoveAll(dir)
		return
	}
	cleanDirContents(dir)
	// Preserve an empty writable mountpoint inode so sibling read-only bind mounts in
	// artex-runner do not become unlinked/stale across retries; remove only if non-writable.
	if !isDirWritable(dir) {
		_ = os.Remove(dir)
	}
}

func prepareEmptyCloneDir(cleanDir string) error {
	info, err := os.Stat(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return os.Remove(cleanDir)
	}
	cleanDirContents(cleanDir)
	if isDirWritable(cleanDir) {
		return nil
	}
	// Docker auto-creates missing bind-mount directories as root:root; try replacing an
	// empty non-writable directory when the parent directory (/app/data) is writable.
	if rmErr := os.Remove(cleanDir); rmErr != nil {
		return fmt.Errorf("PayloadsAllTheThings directory %s is not writable (run: sudo chown -R 1000:1002 %s): %w", cleanDir, cleanDir, rmErr)
	}
	return nil
}

func recordPATTError(dir string, err error) {
	pattStatusMu.Lock()
	defer pattStatusMu.Unlock()
	if err != nil {
		pattLastError[filepath.Clean(dir)] = err.Error()
	} else {
		delete(pattLastError, filepath.Clean(dir))
	}
}

// EnsurePATTRepo clones or hard-syncs the full-depth PayloadsAllTheThings git repository.
// It deliberately performs a FULL clone (never --depth 1) for complete history/corpus depth,
// and unshallows existing shallow clones during update.
func EnsurePATTRepo(ctx context.Context, dir, proxy string) (*PATTStatus, error) {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	if cleanDir == "" || cleanDir == "." {
		return nil, fmt.Errorf("PayloadsAllTheThings directory path is empty")
	}

	pattSyncMu.Lock()
	defer pattSyncMu.Unlock()

	env, err := pattGitEnv(proxy)
	if err != nil {
		recordPATTError(cleanDir, err)
		return nil, err
	}
	cfg := pattGitConfigFlags(cleanDir)
	repoURL := PATTRepoURL()

	gitMarker := filepath.Join(cleanDir, ".git")
	if _, statErr := os.Stat(gitMarker); statErr == nil {
		fetchArgs := append([]string{}, cfg...)
		fetchArgs = append(fetchArgs, "-C", cleanDir, "fetch", "--all", "--prune", "--quiet")
		if _, shErr := os.Stat(filepath.Join(gitMarker, "shallow")); shErr == nil {
			// Upgrade any prior shallow clone to full git history.
			fetchArgs = append(fetchArgs, "--unshallow")
		}
		if out, fErr := runPATTGitExec(ctx, cleanDir, fetchArgs, env); fErr != nil {
			// If the working tree has zero categories, treat repo as corrupted and clean for re-clone.
			if idx, _ := LoadPATTIndex(cleanDir); idx == nil || len(idx.Categories) == 0 {
				cleanDirContentsOrRemove(cleanDir)
			}
			wrapped := fmt.Errorf("PayloadsAllTheThings fetch failed: %v: %s", fErr, strings.TrimSpace(string(out)))
			recordPATTError(cleanDir, wrapped)
			return nil, wrapped
		}

		targetRef := resolvePATTRemoteRef(ctx, cleanDir, cfg, env)
		resetArgs := append([]string{}, cfg...)
		resetArgs = append(resetArgs, "-C", cleanDir, "reset", "--hard", targetRef)
		if out, rErr := runPATTGitExec(ctx, cleanDir, resetArgs, env); rErr != nil {
			wrapped := fmt.Errorf("PayloadsAllTheThings reset --hard %s failed: %v: %s", targetRef, rErr, strings.TrimSpace(string(out)))
			recordPATTError(cleanDir, wrapped)
			return nil, wrapped
		}
		cleanArgs := append([]string{}, cfg...)
		cleanArgs = append(cleanArgs, "-C", cleanDir, "clean", "-fd")
		_, _ = runPATTGitExec(ctx, cleanDir, cleanArgs, env)
	} else {
		if mkErr := os.MkdirAll(filepath.Dir(cleanDir), 0o755); mkErr != nil {
			recordPATTError(cleanDir, mkErr)
			return nil, mkErr
		}
		if prepErr := prepareEmptyCloneDir(cleanDir); prepErr != nil {
			recordPATTError(cleanDir, prepErr)
			return nil, prepErr
		}
		cloneArgs := append([]string{}, cfg...)
		cloneArgs = append(cloneArgs, "clone", "--quiet", "--", repoURL, cleanDir)
		if out, cErr := runPATTGitExec(ctx, cleanDir, cloneArgs, env); cErr != nil {
			cleanDirContentsOrRemove(cleanDir)
			wrapped := fmt.Errorf("PayloadsAllTheThings full clone failed (leftovers cleaned): %v: %s", cErr, strings.TrimSpace(string(out)))
			recordPATTError(cleanDir, wrapped)
			return nil, wrapped
		}
	}

	InvalidatePATTIndex(cleanDir)
	idx, err := LoadPATTIndex(cleanDir)
	if err != nil || idx == nil || len(idx.Categories) == 0 {
		cleanDirContentsOrRemove(cleanDir)
		verErr := fmt.Errorf("PayloadsAllTheThings verification failed: repository has no indexed categories (%v)", err)
		recordPATTError(cleanDir, verErr)
		return nil, verErr
	}

	pattStatusMu.Lock()
	pattLastSync[cleanDir] = time.Now().UTC().Format(time.RFC3339)
	delete(pattLastError, cleanDir)
	pattStatusMu.Unlock()

	st := InspectPATT(ctx, cleanDir)
	return &st, nil
}

func resolvePATTRemoteRef(ctx context.Context, dir string, cfg, env []string) string {
	symArgs := append([]string{}, cfg...)
	symArgs = append(symArgs, "-C", dir, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
	if out, err := runPATTGitExec(ctx, dir, symArgs, env); err == nil {
		if ref := strings.TrimSpace(string(out)); ref != "" {
			return ref
		}
	}
	for _, cand := range []string{"origin/master", "origin/main", "HEAD"} {
		chk := append([]string{}, cfg...)
		chk = append(chk, "-C", dir, "rev-parse", "--verify", "--quiet", cand)
		if _, err := runPATTGitExec(ctx, dir, chk, env); err == nil {
			return cand
		}
	}
	return "origin/HEAD"
}

// InspectPATT returns lightweight corpus health, git revision, and category/wordlist counts.
func InspectPATT(ctx context.Context, dir string) PATTStatus {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	st := PATTStatus{
		Dir:     cleanDir,
		RepoURL: PATTRepoURL(),
	}
	pattStatusMu.RLock()
	st.LastSyncedAt = pattLastSync[cleanDir]
	st.LastError = pattLastError[cleanDir]
	pattStatusMu.RUnlock()

	if cleanDir == "" || cleanDir == "." {
		return st
	}
	if _, err := os.Stat(cleanDir); err != nil {
		return st
	}

	if _, err := os.Stat(filepath.Join(cleanDir, ".git")); err == nil {
		if _, shErr := os.Stat(filepath.Join(cleanDir, ".git", "shallow")); shErr != nil {
			st.FullHistory = true
		}
		if ctx == nil {
			ctx = context.Background()
		}
		qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		cfg := pattGitConfigFlags(cleanDir)
		env := honeyguard.GitSafeEnv(false)

		shaArgs := append(append([]string{}, cfg...), "-C", cleanDir, "rev-parse", "--short", "HEAD")
		if out, gErr := runPATTGitExec(qCtx, cleanDir, shaArgs, env); gErr == nil {
			st.CommitSHA = strings.TrimSpace(string(out))
		}
		brArgs := append(append([]string{}, cfg...), "-C", cleanDir, "rev-parse", "--abbrev-ref", "HEAD")
		if out, gErr := runPATTGitExec(qCtx, cleanDir, brArgs, env); gErr == nil {
			st.Branch = strings.TrimSpace(string(out))
		}
	}

	idx, err := LoadPATTIndex(cleanDir)
	if err == nil && idx != nil && (len(idx.Categories) > 0 || idx.TotalFiles > 0) {
		st.Available = true
		st.CategoryCount = len(idx.Categories)
		st.WordlistCount = idx.TotalWordlists
		st.FileCount = idx.TotalFiles
	}
	return st
}
