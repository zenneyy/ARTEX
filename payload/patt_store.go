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

	"github.com/Autumn-27/artex/config"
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
// Respects ARTEX_PATT_DIR, then config.Snapshot().Config.Payload.PATTDir,
// otherwise defaults to <dataDir>/payloadsallthethings.
func DefaultPATTDir(dataDir string) string {
	if env := strings.TrimSpace(os.Getenv("ARTEX_PATT_DIR")); env != "" {
		return filepath.Clean(env)
	}
	if cfgDir := strings.TrimSpace(config.Snapshot().Config.Payload.PATTDir); cfgDir != "" {
		return filepath.Clean(cfgDir)
	}
	if strings.TrimSpace(dataDir) != "" {
		return filepath.Join(filepath.Clean(dataDir), "payloadsallthethings")
	}
	return ""
}

// PATTMirrors returns the configured PayloadsAllTheThings repository mirrors in priority order
// (ARTEX_PATT_REPO_URL override, then config.Snapshot().Config.Payload.PATTMirrors, then DefaultPATTRepoURL).
func PATTMirrors() []string {
	if env := strings.TrimSpace(os.Getenv("ARTEX_PATT_REPO_URL")); env != "" {
		return []string{env}
	}
	cfgMirrors := config.Snapshot().Config.Payload.PATTMirrors
	var out []string
	seen := map[string]bool{}
	for _, raw := range cfgMirrors {
		u := strings.TrimSpace(raw)
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	if len(out) > 0 {
		return out
	}
	return []string{DefaultPATTRepoURL}
}

// PATTRepoURL returns the primary configured upstream clone URL (ARTEX_PATT_REPO_URL override allowed).
func PATTRepoURL() string {
	return PATTMirrors()[0]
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
	case "http", "https", "socks5", "socks5h":
	default:
		return "", fmt.Errorf("unsupported proxy scheme %q (want http/https/socks5/socks5h)", u.Scheme)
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
		"GIT_HTTP_LOW_SPEED_TIME=180",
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
	cfg = append(cfg,
		"-c", "core.fileMode=false",
		"-c", "core.sharedRepository=group",
		"-c", "http.version=HTTP/1.1",
		"-c", "http.postBuffer=524288000",
		"-c", "http.lowSpeedLimit=1000",
		"-c", "http.lowSpeedTime=180",
	)
	if strings.TrimSpace(dir) != "" {
		clean := filepath.Clean(dir)
		cfg = append(cfg, "-c", "safe.directory="+filepath.ToSlash(clean))
	}
	cfg = append(cfg, "-c", "safe.directory=*")
	return cfg
}

func ensureGroupReadableTree(root string) {
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		mode := info.Mode().Perm()
		if d.IsDir() {
			want := mode | 0o750
			if want != mode {
				_ = os.Chmod(p, want)
			}
		} else {
			want := mode | 0o640
			if mode&0o100 != 0 {
				want |= 0o050
			}
			if want != mode {
				_ = os.Chmod(p, want)
			}
		}
		return nil
	})
}

func isHexOID(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func detectPATTRemoteObjectFormat(ctx context.Context, cleanDir, repoURL string, cfg, env []string) string {
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := append(append([]string{}, cfg...), "ls-remote", "--", repoURL)
	out, err := runPATTGitExec(probeCtx, cleanDir, args, env)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if isHexOID(fields[0], 64) {
			return "sha256"
		}
		if isHexOID(fields[0], 40) {
			return "sha1"
		}
	}
	return ""
}

func gitSupportsShallowError(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "dumb http transport does not support shallow") ||
		strings.Contains(low, "does not support shallow")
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
	// Never remove an existing writable mountpoint directory (such as a Docker named volume
	// or sibling bind mount shared with artex-runner); only remove non-mount unreadable leftovers.
	if !isDirWritable(dir) {
		_ = os.Remove(dir)
	}
}

func prepareEmptyCloneDir(cleanDir string) error {
	info, err := os.Stat(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return os.MkdirAll(cleanDir, 0o775)
		}
		return err
	}
	if !info.IsDir() {
		if rmErr := os.Remove(cleanDir); rmErr != nil {
			return rmErr
		}
		return os.MkdirAll(cleanDir, 0o775)
	}
	cleanDirContents(cleanDir)
	if isDirWritable(cleanDir) {
		return nil
	}
	// Docker auto-creates missing bind-mount directories as root:root; try replacing an
	// empty non-writable directory when the parent directory (/app/data) is writable.
	if rmErr := os.Remove(cleanDir); rmErr != nil {
		return fmt.Errorf("PayloadsAllTheThings directory %s is not writable (ensure named volume patt_corpus or run: sudo chown -R 1000:1002 %s): %w", cleanDir, cleanDir, rmErr)
	}
	return os.MkdirAll(cleanDir, 0o775)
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

// EnsurePATTRepo clones or updates swisskyrepo/PayloadsAllTheThings into dir using fast
// shallow sync (--depth 1 by default), preserving Docker volume mountpoint inodes safely.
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
	mirrors := PATTMirrors()

	syncFromMirror := func(repoURL string) error {
		fetchShallowOrFallback := func(extraFetchArgs ...string) ([]byte, error) {
			shallowArgs := append(append([]string{}, cfg...), "-C", cleanDir, "fetch", "--depth", "1", "--no-tags")
			shallowArgs = append(shallowArgs, extraFetchArgs...)
			out, fErr := runPATTGitExec(ctx, cleanDir, shallowArgs, env)
			if fErr != nil && gitSupportsShallowError(string(out)) {
				fullArgs := append(append([]string{}, cfg...), "-C", cleanDir, "fetch", "--no-tags")
				fullArgs = append(fullArgs, extraFetchArgs...)
				return runPATTGitExec(ctx, cleanDir, fullArgs, env)
			}
			return out, fErr
		}

		gitMarker := filepath.Join(cleanDir, ".git")
		if _, statErr := os.Stat(gitMarker); statErr == nil && isDirWritable(cleanDir) {
			setURLArgs := append(append([]string{}, cfg...), "-C", cleanDir, "remote", "set-url", "origin", repoURL)
			if _, sErr := runPATTGitExec(ctx, cleanDir, setURLArgs, env); sErr != nil {
				addArgs := append(append([]string{}, cfg...), "-C", cleanDir, "remote", "add", "origin", repoURL)
				_, _ = runPATTGitExec(ctx, cleanDir, addArgs, env)
			}
			if out, fErr := fetchShallowOrFallback("--prune", "--quiet", "origin"); fErr != nil {
				return fmt.Errorf("PayloadsAllTheThings fetch failed: %v: %s", fErr, strings.TrimSpace(string(out)))
			}

			targetRef := resolvePATTRemoteRef(ctx, cleanDir, cfg, env)
			resetArgs := append([]string{}, cfg...)
			resetArgs = append(resetArgs, "-C", cleanDir, "reset", "--hard", targetRef)
			if out, rErr := runPATTGitExec(ctx, cleanDir, resetArgs, env); rErr != nil {
				return fmt.Errorf("PayloadsAllTheThings reset --hard %s failed: %v: %s", targetRef, rErr, strings.TrimSpace(string(out)))
			}
			cleanArgs := append([]string{}, cfg...)
			cleanArgs = append(cleanArgs, "-C", cleanDir, "clean", "-fd")
			_, _ = runPATTGitExec(ctx, cleanDir, cleanArgs, env)
			return nil
		}

		if mkErr := os.MkdirAll(filepath.Dir(cleanDir), 0o755); mkErr != nil {
			return mkErr
		}
		if prepErr := prepareEmptyCloneDir(cleanDir); prepErr != nil {
			return prepErr
		}
		// Mountpoint-safe shallow init + fetch + checkout so an active Docker volume mountpoint is never unlinked.
		// Match upstream object-format (SHA-1 vs SHA-256) so sanitized sandbox env works regardless of GIT_DEFAULT_HASH.
		initArgs := append(append([]string{}, cfg...), "init", "-q")
		if detectPATTRemoteObjectFormat(ctx, cleanDir, repoURL, cfg, env) == "sha256" {
			initArgs = append(initArgs, "--object-format=sha256")
		}
		initArgs = append(initArgs, cleanDir)
		if out, iErr := runPATTGitExec(ctx, cleanDir, initArgs, env); iErr != nil {
			cleanDirContentsOrRemove(cleanDir)
			return fmt.Errorf("PayloadsAllTheThings init failed: %v: %s", iErr, strings.TrimSpace(string(out)))
		}
		addArgs := append(append([]string{}, cfg...), "-C", cleanDir, "remote", "add", "origin", repoURL)
		if out, aErr := runPATTGitExec(ctx, cleanDir, addArgs, env); aErr != nil {
			cleanDirContentsOrRemove(cleanDir)
			return fmt.Errorf("PayloadsAllTheThings remote add failed: %v: %s", aErr, strings.TrimSpace(string(out)))
		}
		if out, fErr := fetchShallowOrFallback("--quiet", "origin"); fErr != nil {
			cleanDirContentsOrRemove(cleanDir)
			return fmt.Errorf("PayloadsAllTheThings shallow sync failed (leftovers cleaned): %v: %s", fErr, strings.TrimSpace(string(out)))
		}
		setHeadArgs := append(append([]string{}, cfg...), "-C", cleanDir, "remote", "set-head", "origin", "-a")
		_, _ = runPATTGitExec(ctx, cleanDir, setHeadArgs, env)

		targetRef := resolvePATTRemoteRef(ctx, cleanDir, cfg, env)
		branch := strings.TrimPrefix(targetRef, "origin/")
		if branch == "" || branch == "HEAD" || strings.Contains(branch, "/") {
			branch = "master"
		}
		checkoutArgs := append(append([]string{}, cfg...), "-C", cleanDir, "checkout", "-f", "-B", branch, targetRef)
		if out, coErr := runPATTGitExec(ctx, cleanDir, checkoutArgs, env); coErr != nil {
			cleanDirContentsOrRemove(cleanDir)
			return fmt.Errorf("PayloadsAllTheThings checkout %s failed: %v: %s", targetRef, coErr, strings.TrimSpace(string(out)))
		}
		return nil
	}

	var lastSyncErr error
	for _, mirrorURL := range mirrors {
		if ctx.Err() != nil {
			lastSyncErr = ctx.Err()
			break
		}
		if sErr := syncFromMirror(mirrorURL); sErr == nil {
			lastSyncErr = nil
			break
		} else {
			lastSyncErr = sErr
		}
	}
	if lastSyncErr != nil {
		if idx, _ := LoadPATTIndex(cleanDir); idx == nil || len(idx.Categories) == 0 {
			cleanDirContentsOrRemove(cleanDir)
		}
		recordPATTError(cleanDir, lastSyncErr)
		return nil, lastSyncErr
	}

	ensureGroupReadableTree(cleanDir)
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
		cntArgs := append(append([]string{}, cfg...), "-C", cleanDir, "rev-list", "--count", "HEAD")
		if out, gErr := runPATTGitExec(qCtx, cleanDir, cntArgs, env); gErr == nil {
			var cnt int
			if _, serr := fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &cnt); serr == nil && cnt > 0 {
				st.CommitCount = cnt
			}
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
