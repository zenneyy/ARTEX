package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	settingPatchWatchGitHubToken    = "patch_watch_github_token"
	settingPatchWatchUseVulnIntelGH = "patch_watch_use_vulnintel_github_fallback"
)

type patchWatchLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	reScriptChunkSrc   = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']`)
	reGitHexSHA        = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	patchWatchPollMu   sync.Mutex
	patchWatchLocks    = map[int64]*patchWatchLockEntry{}
	patchWatchInflight = map[int64]bool{}

	pwTransportMu    sync.Mutex
	pwTransportCache = map[string]*http.Transport{}
)

func lockPatchWatch(watchID int64) func() {
	patchWatchPollMu.Lock()
	entry, ok := patchWatchLocks[watchID]
	if !ok {
		if len(patchWatchLocks) >= 1024 {
			for k, e := range patchWatchLocks {
				if e.refs == 0 {
					delete(patchWatchLocks, k)
				}
			}
		}
		entry = &patchWatchLockEntry{}
		patchWatchLocks[watchID] = entry
	}
	entry.refs++
	patchWatchPollMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		patchWatchPollMu.Lock()
		entry.refs--
		if entry.refs <= 0 {
			delete(patchWatchLocks, watchID)
		}
		patchWatchPollMu.Unlock()
	}
}

func tryClaimPatchWatchPoll(watchID int64) bool {
	if watchID <= 0 {
		return true
	}
	patchWatchPollMu.Lock()
	defer patchWatchPollMu.Unlock()
	if patchWatchInflight[watchID] {
		return false
	}
	patchWatchInflight[watchID] = true
	return true
}

func releasePatchWatchPoll(watchID int64) {
	if watchID <= 0 {
		return
	}
	patchWatchPollMu.Lock()
	delete(patchWatchInflight, watchID)
	patchWatchPollMu.Unlock()
}

func pooledPatchWatchTransport(proxyAddr, caFile string, blockPrivate bool, controlPorts []int) *http.Transport {
	ports := append([]int(nil), controlPorts...)
	sort.Ints(ports)
	var pb strings.Builder
	for i, p := range ports {
		if i > 0 {
			pb.WriteByte(',')
		}
		pb.WriteString(strconv.Itoa(p))
	}
	key := fmt.Sprintf("%s|%s|%t|%s", strings.TrimSpace(proxyAddr), strings.TrimSpace(caFile), blockPrivate, pb.String())
	pwTransportMu.Lock()
	defer pwTransportMu.Unlock()
	if tr, ok := pwTransportCache[key]; ok {
		return tr
	}
	if len(pwTransportCache) >= 32 {
		for k, old := range pwTransportCache {
			old.CloseIdleConnections()
			delete(pwTransportCache, k)
		}
	}
	tr := proxyTransport(proxyAddr, caFile)
	tr.DialContext = sandbox.SSRFProtectedDialContext(blockPrivate, ports...)
	tr.MaxIdleConns = 16
	tr.MaxIdleConnsPerHost = 4
	tr.IdleConnTimeout = 60 * time.Second
	pwTransportCache[key] = tr
	return tr
}

func isAllowlistedGitHubHTTPS(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "github.com",
		"api.github.com",
		"raw.githubusercontent.com",
		"codeload.github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"gist.github.com",
		"gist.githubusercontent.com":
		return true
	default:
		return false
	}
}

func locatorBool(loc map[string]any, key string) bool {
	if len(loc) == 0 {
		return false
	}
	v, ok := loc[key]
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true") || strings.TrimSpace(x) == "1"
	case float64:
		return x != 0
	}
	return false
}

func (s *Server) patchWatchPathPolicy(taskID int64) guard.PathPolicy {
	var workDir string
	if s != nil && s.m != nil {
		workDir = s.m.dir
	}
	runDir := ""
	if s != nil && s.dataDir != "" {
		if taskID > 0 {
			runDir = filepath.Join(s.dataDir, "tasks", strconv.FormatInt(taskID, 10))
		} else {
			runDir = filepath.Join(s.dataDir, "patch_watch_runs")
		}
	}
	skillDir := ""
	if s != nil {
		skillDir = s.skillDir
	}
	return guard.DefaultTaskPathPolicy(workDir, runDir, skillDir, config.SecretDir(), config.Path())
}

func (s *Server) withPatchPathPolicy(ctx context.Context, taskID int64) context.Context {
	return guard.WithPathPolicy(ctx, s.patchWatchPathPolicy(taskID))
}

func (s *Server) resolvePatchWatchGitHubFallbackToken(src *db.PatchWatchSource) string {
	if s == nil || s.m == nil || s.m.pg == nil || src == nil {
		return ""
	}
	if !isAllowlistedGitHubHTTPS(src.TargetURLOrRef) {
		return ""
	}
	if tok := strings.TrimSpace(settingString(s.m.pg, settingPatchWatchGitHubToken)); tok != "" {
		config.RegisterSecret(tok)
		return tok
	}
	if locatorBool(src.Locator, "disable_vulnintel_token_fallback") {
		return ""
	}
	if !s.m.pg.GetBool(settingPatchWatchUseVulnIntelGH, true) {
		return ""
	}
	if tok := strings.TrimSpace(settingString(s.m.pg, settingVulnIntelGitHubToken)); tok != "" {
		config.RegisterSecret(tok)
		return tok
	}
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		config.RegisterSecret(tok)
		return tok
	}
	return ""
}

func (s *Server) patchWatchStore() *db.PatchWatchStore {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	return db.NewPatchWatchStore(s.m.pg)
}

func (s *Server) buildPatchToolSet(taskID int64) *agent.ToolSet {
	var expStore *db.ExplorationStore
	if s.m != nil && taskID > 0 {
		if task, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && task != nil {
			expStore = task.Store
		}
	}
	ts := agent.NewToolSet(expStore, "patch-watch")
	ts.SetTaskID(taskID)
	if s.m != nil {
		if paddr := s.m.ProxyAddr(); paddr != "" {
			ts.SetEgressProxy(paddr, s.m.ProxyCACert())
		} else if gp := s.m.GlobalProxy(); gp != "" {
			ts.SetEgressProxy(gp, "")
		}
		if s.m.pg != nil {
			ts.SetAssetStore(s.m.Assets(), s.m.pg.Companies())
			ts.SetFindingAuditor(s.m.pg)
			if taskID > 0 {
				if prof, found, err := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(taskID, 10)); err == nil && found && prof != nil {
					ts.SetProgramProfile(prof)
				}
			}
		} else {
			ts.SetAssetStore(s.m.Assets(), nil)
		}
		ts.SetFindingRecorder(s.evidenceStore())
		if ps := s.m.PrimitiveStore(); ps != nil {
			ts.SetPrimitiveStore(ps)
		}
		if taskID > 0 {
			s.hydrateTaskCRSSettings(taskID)
			ts.AttachCRSRuntime(agent.GetTaskCRSRuntime(taskID, s.m.PrimitiveStore()))
		}
	}
	ts.SetTaskCredentialResolver(s)
	if s.dataDir != "" {
		if taskID > 0 {
			ts.SetRunDir(filepath.Join(s.dataDir, "tasks", strconv.FormatInt(taskID, 10)))
		} else {
			ts.SetRunDir(filepath.Join(s.dataDir, "patch_watch_runs"))
		}
	}
	return ts
}

// startPatchWatchScheduler starts the opt-in background continuous watch loop in Server.New.
// Only polls sources explicitly flagged enabled=true; zero overhead when no sources are active.
func (s *Server) startPatchWatchScheduler() {
	if s == nil || s.m == nil || s.m.pg == nil || s.ctx == nil {
		return
	}
	store := db.NewPatchWatchStore(s.m.pg)
	agent.SetPatchWatchHooks(store, s.pollSinglePatchWatch)

	s.goBackground(func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.tickPatchWatchSources(store)
			}
		}
	})
}

func (s *Server) tickPatchWatchSources(store *db.PatchWatchStore) {
	if store == nil {
		return
	}
	list, err := store.ListWatchSources(s.ctx, 0, true)
	if err != nil || len(list) == 0 {
		return
	}
	sem := make(chan struct{}, 3)
	for _, src := range list {
		if src.LastPolledAt != nil && time.Since(*src.LastPolledAt) < time.Duration(src.PollIntervalSec)*time.Second {
			continue
		}
		if !tryClaimPatchWatchPoll(src.ID) {
			continue
		}
		select {
		case <-s.ctx.Done():
			releasePatchWatchPoll(src.ID)
			return
		case sem <- struct{}{}:
		}
		sourceCopy := src
		s.goBackground(func() {
			defer func() {
				<-sem
				releasePatchWatchPoll(sourceCopy.ID)
			}()
			cCtx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
			defer cancel()
			if _, perr := s.pollSinglePatchWatch(cCtx, sourceCopy.ID); perr != nil {
				log.Printf("[patch-watch] source #%d (%s) poll error: %v", sourceCopy.ID, sourceCopy.Name, perr)
			}
		})
	}
}

func (s *Server) resolveWatchCredentialHeader(ctx context.Context, credID, taskID int64) (string, string, error) {
	if credID <= 0 || s.vault == nil {
		return "", "", nil
	}
	it, err := s.vault.Reveal(ctx, credID, taskID, "patch-watch")
	if err != nil || it == nil || strings.TrimSpace(it.Secret) == "" {
		return "", "", err
	}
	config.RegisterSecret(it.Secret)
	return strings.TrimSpace(it.Username), it.Secret, nil
}

// pollSinglePatchWatch checks a single watch source for v_{n-1} -> v_n changes and emits immutable snapshots + semantic diff events.
func (s *Server) pollSinglePatchWatch(ctx context.Context, watchID int64) (map[string]any, error) {
	if watchID > 0 {
		unlock := lockPatchWatch(watchID)
		defer unlock()
	}
	ctx = s.withPatchPathPolicy(ctx, 0)
	store := s.patchWatchStore()
	if store == nil {
		return nil, fmt.Errorf("patch_watch store unavailable")
	}
	src, err := store.GetWatchSource(ctx, watchID)
	if err != nil {
		return nil, err
	}
	ctx = s.withPatchPathPolicy(ctx, src.TaskID)

	user, secret, credErr := s.resolveWatchCredentialHeader(ctx, src.AuthCredID, src.TaskID)
	if credErr != nil {
		store.RecordWatchPollError(ctx, src.ID, credErr.Error())
		return nil, credErr
	}
	if secret == "" {
		secret = s.resolvePatchWatchGitHubFallbackToken(src)
	}

	var versionLabel, digest string
	var manifest map[string]any
	var diffText string

	watchProxy := ""
	var watchCACert string
	if s.m != nil {
		watchProxy = strings.TrimSpace(s.m.ProxyAddr())
		if watchProxy == "" {
			watchProxy = strings.TrimSpace(s.m.GlobalProxy())
		}
		watchCACert = s.m.ProxyCACert()
	}

	target := strings.TrimSpace(src.TargetURLOrRef)
	srcTypeLower := strings.ToLower(strings.TrimSpace(src.SourceType))
	blockPrivate := !config.AllowInternalTargets()
	dialBlockPrivate := blockPrivate && watchProxy == ""
	switch srcTypeLower {
	case "npm", "pypi", "wp_plugin", "composer", "maven", "gomod", "cargo":
		tr := pooledPatchWatchTransport(watchProxy, watchCACert, dialBlockPrivate, s.activeControlPorts())
		regCli := &http.Client{
			Timeout:   20 * time.Second,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 6 {
					return fmt.Errorf("too many redirects")
				}
				if blockPrivate && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("non-https upstream redirect blocked")
				}
				return sandbox.ValidateExternalURL(req.Context(), req.URL.String(), false, blockPrivate, s.activeControlPorts()...)
			},
		}
		var rErr error
		versionLabel, digest, diffText, manifest, rErr = agent.FetchRegistryWatchSnapshot(ctx, regCli, srcTypeLower, target, src.CurrentVersion)
		if rErr != nil {
			errMsg := config.RedactSecrets(rErr.Error())
			store.RecordWatchPollError(ctx, src.ID, errMsg)
			return nil, fmt.Errorf("%s", errMsg)
		}
	default:
		if srcTypeLower == "git" || src.DomainKind == "git_repo" {
			if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
				store.RecordWatchPollError(ctx, src.ID, "git watch target must be http(s) URL")
				return nil, fmt.Errorf("git watch target must be http(s) URL")
			}
			if vErr := sandbox.ValidateExternalURL(ctx, target, false, blockPrivate, s.activeControlPorts()...); vErr != nil {
				store.RecordWatchPollError(ctx, src.ID, vErr.Error())
				return nil, vErr
			}
			env := append(sandbox.SafeGitEnv(), honeyguard.GitSafeEnv(false)...)
			if watchProxy != "" {
				env = append(env, "HTTPS_PROXY="+watchProxy, "HTTP_PROXY="+watchProxy)
			}
			if secret != "" {
				if uParsed, pErr := url.Parse(target); pErr == nil && uParsed.Host != "" {
					originPrefix := fmt.Sprintf("http.%s://%s/.extraheader", strings.ToLower(uParsed.Scheme), uParsed.Host)
					hdrVal := "Authorization: Bearer " + secret
					if user != "" {
						hdrVal = "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret))
					}
					// SafeGitEnv sets GIT_CONFIG_COUNT=6 with keys 0..5 (key 5 is protocol.ext.allow=never).
					env = append(env,
						"GIT_CONFIG_COUNT=7",
						"GIT_CONFIG_KEY_6="+originPrefix,
						"GIT_CONFIG_VALUE_6="+hdrVal,
					)
				} else if askFile, aErr := writeEphemeralGitAskpass(user, secret); aErr == nil {
					defer os.Remove(askFile)
					env = append(env, "GIT_ASKPASS="+askFile)
				}
			}
			headArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "ls-remote", "--symref", "--", target, "HEAD")
			headOut, hErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
				Program: "git",
				Args:    headArgs,
				Env:     env,
				Timeout: 30 * time.Second,
			})
			headSHA := ""
			if hErr == nil {
				for _, ln := range strings.Split(string(headOut), "\n") {
					fields := strings.Fields(ln)
					if len(fields) >= 2 && fields[1] == "HEAD" && reGitHexSHA.MatchString(fields[0]) {
						headSHA = fields[0]
						break
					}
				}
			}
			args := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "ls-remote", "--heads", "--tags", "--", target)
			rawOut, gErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
				Program: "git",
				Args:    args,
				Env:     env,
				Timeout: 30 * time.Second,
			})
			if gErr != nil && headSHA == "" {
				errMsg := config.RedactSecrets(gErr.Error())
				store.RecordWatchPollError(ctx, src.ID, errMsg)
				return nil, fmt.Errorf("%s", errMsg)
			}
			lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
			if headSHA == "" && len(lines) > 0 {
				for _, refPref := range []string{"refs/heads/main", "refs/heads/master"} {
					for _, ln := range lines {
						fields := strings.Fields(ln)
						if len(fields) >= 2 && fields[1] == refPref && reGitHexSHA.MatchString(fields[0]) {
							headSHA = fields[0]
							break
						}
					}
					if headSHA != "" {
						break
					}
				}
				if headSHA == "" {
					fields := strings.Fields(lines[0])
					if len(fields) > 0 {
						headSHA = fields[0]
					}
				}
			}
			sum := sha256.Sum256(append(append([]byte(nil), headOut...), rawOut...))
			digest = "git:" + hex.EncodeToString(sum[:])
			if headSHA != "" {
				versionLabel = headSHA[:minIntPW(len(headSHA), 12)]
			} else {
				versionLabel = digest[:16]
			}
			prevSHA := ""
			if src.LastSnapshotID > 0 {
				if ps, pErr := store.GetSnapshot(ctx, src.LastSnapshotID); pErr == nil && ps != nil {
					prevSHA, _ = ps.SurfaceManifest["head_sha"].(string)
				}
			}
			if prevSHA == "" && reGitHexSHA.MatchString(strings.TrimSpace(src.CurrentVersion)) {
				prevSHA = strings.TrimSpace(src.CurrentVersion)
			}
			if prevSHA != "" && headSHA != "" && prevSHA != headSHA && reGitHexSHA.MatchString(prevSHA) && reGitHexSHA.MatchString(headSHA) {
				if tmpRepo, tErr := os.MkdirTemp("", "artex-pw-git-*"); tErr == nil {
					defer os.RemoveAll(tmpRepo)
					initArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "init", "--bare", "--quiet")
					if _, iErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: initArgs, Env: env, Timeout: 10 * time.Second}); iErr == nil {
						addArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "remote", "add", "origin", "--", target)
						_, _ = sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: addArgs, Env: env, Timeout: 10 * time.Second})
						fetchArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "fetch", "--depth=5", "--no-tags", "--quiet", "origin", prevSHA, headSHA)
						if _, fErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: fetchArgs, Env: env, Timeout: 45 * time.Second}); fErr != nil {
							fallbackFetch := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "fetch", "--depth=20", "--no-tags", "--quiet", "origin")
							_, _ = sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: fallbackFetch, Env: env, Timeout: 45 * time.Second})
						}
						diffArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "diff", "--no-ext-diff", "--no-textconv", "--unified=3", "--", prevSHA+".."+headSHA)
						dOut, dErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: diffArgs, Env: env, Timeout: 20 * time.Second})
						if dErr != nil {
							deepenArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "fetch", "--depth=100", "--no-tags", "--quiet", "origin", prevSHA, headSHA)
							if _, dFetchErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: deepenArgs, Env: env, Timeout: 45 * time.Second}); dFetchErr != nil {
								unshallowArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "-C", tmpRepo, "fetch", "--unshallow", "--no-tags", "--quiet", "origin")
								_, _ = sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: unshallowArgs, Env: env, Timeout: 60 * time.Second})
							}
							dOut, dErr = sandbox.RunToolExec(ctx, sandbox.ExecRequest{Program: "git", Args: diffArgs, Env: env, Timeout: 20 * time.Second})
						}
						if dErr != nil {
							errMsg := config.RedactSecrets(fmt.Sprintf("git diff failed (%s..%s): %v", prevSHA, headSHA, dErr))
							store.RecordWatchPollError(ctx, src.ID, errMsg)
							return nil, fmt.Errorf("%s", errMsg)
						}
						if len(dOut) > 0 {
							const maxDiffBytes = 512 * 1024
							diffText = truncateUTF8BytesPW(string(dOut), maxDiffBytes)
						}
					}
				}
			}
			manifest = map[string]any{
				"refs_count": len(lines),
				"head_sha":   headSHA,
				"diff_bytes": len(diffText),
				"preview":    truncateUTF8BytesPW(diffText, 262144),
			}
		} else {
			if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
				store.RecordWatchPollError(ctx, src.ID, "HTTP watch URL required")
				return nil, fmt.Errorf("watch target must be http(s) URL")
			}
			if vErr := sandbox.ValidateExternalURL(ctx, target, false, blockPrivate, s.activeControlPorts()...); vErr != nil {
				store.RecordWatchPollError(ctx, src.ID, vErr.Error())
				return nil, vErr
			}
			initURL, _ := url.Parse(target)
			tr := pooledPatchWatchTransport(watchProxy, watchCACert, dialBlockPrivate, s.activeControlPorts())
			client := &http.Client{
				Timeout:   15 * time.Second,
				Transport: tr,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 8 {
						return fmt.Errorf("too many redirects")
					}
					if rErr := sandbox.ValidateExternalURL(req.Context(), req.URL.String(), false, blockPrivate, s.activeControlPorts()...); rErr != nil {
						return rErr
					}
					if initURL != nil && !strings.EqualFold(req.URL.Hostname(), initURL.Hostname()) {
						req.Header.Del("Authorization")
						req.Header.Del("Cookie")
						req.Header.Del("Proxy-Authorization")
					}
					return nil
				},
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if secret != "" {
				if strings.HasPrefix(strings.ToLower(secret), "bearer ") {
					req.Header.Set("Authorization", secret)
				} else {
					req.Header.Set("Authorization", "Bearer "+secret)
				}
			}
			req.Header.Set("User-Agent", opsec.DefaultUserAgent)
			resp, rErr := client.Do(req)
			if rErr != nil {
				errMsg := config.RedactSecrets(rErr.Error())
				store.RecordWatchPollError(ctx, src.ID, errMsg)
				return nil, fmt.Errorf("%s", errMsg)
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			_ = resp.Body.Close()
			if resp.StatusCode >= 400 {
				preview := config.RedactSecrets(strings.TrimSpace(string(body[:minIntPW(len(body), 240)])))
				errMsg := fmt.Sprintf("HTTP %d from watch target: %s", resp.StatusCode, preview)
				store.RecordWatchPollError(ctx, src.ID, errMsg)
				return nil, fmt.Errorf("%s", errMsg)
			}

			h := sha256.Sum256(body)
			digest = "sha256:" + hex.EncodeToString(h[:])
			versionLabel = strings.TrimSpace(resp.Header.Get("ETag"))
			if versionLabel == "" {
				versionLabel = digest[:16]
			}
			chunks := reScriptChunkSrc.FindAllStringSubmatch(string(body), 30)
			chunkURLs := make([]string, 0, len(chunks))
			for _, m := range chunks {
				if len(m) >= 2 {
					chunkURLs = append(chunkURLs, m[1])
				}
			}
			manifest = map[string]any{
				"status":      resp.StatusCode,
				"bytes":       len(body),
				"etag":        resp.Header.Get("ETag"),
				"chunks":      chunkURLs,
				"content_b64": "", // Keep lightweight; normalized manifest captured
				"preview":     truncateUTF8BytesPW(string(body), 262144),
			}
		}
	} // end switch srcTypeLower default

	prevSnapID := src.LastSnapshotID
	snap, createdNew, diffEv, recErr := store.RecordSnapshotIfChanged(ctx, src.ID, versionLabel, digest, "", manifest, manifest)
	if recErr != nil {
		store.RecordWatchPollError(ctx, src.ID, recErr.Error())
		return nil, recErr
	}
	if diffEv != nil {
		s.WakeupScheduler()
	}

	if diffEv != nil && src.AutoDraft {
		ts := s.buildPatchToolSet(src.TaskID)
		var prevText, currText string
		if prevSnapID > 0 {
			if ps, err := store.GetSnapshot(ctx, prevSnapID); err == nil && ps != nil {
				prevText, _ = ps.NormalizedAST["preview"].(string)
			}
		}
		currText, _ = snap.NormalizedAST["preview"].(string)
		reqMap := map[string]any{
			"domain":        src.DomainKind,
			"diff_event_id": diffEv.ID,
			"diff_text":     diffText,
		}
		if src.DomainKind == "api_schema" {
			reqMap["old_schema"] = prevText
			reqMap["new_schema"] = currText
		} else if src.DomainKind == "cloud_iac" || src.DomainKind == "k8s" {
			reqMap["old_iac"] = prevText
			reqMap["new_iac"] = currText
		} else if src.DomainKind == "android_apk" || src.DomainKind == "browser_extension" {
			reqMap["old_manifest"] = prevText
			reqMap["new_manifest"] = currText
		} else if prevText != "" && currText != "" && diffText == "" {
			reqMap["diff_text"] = buildUnifiedLineDiff(src.Name, prevText, currText)
		}
		if rawReq, mErr := json.Marshal(reqMap); mErr == nil {
			_, _, _ = ts.CallPatchTool(ctx, "patch_semantic_diff", rawReq)
		}
		draftReq, _ := json.Marshal(map[string]any{"diff_event_id": diffEv.ID, "target_base_url": src.TargetURLOrRef})
		_, _, _ = ts.CallPatchTool(ctx, "patch_draft_exploits", draftReq)
		diffEv, _ = store.GetDiffEvent(ctx, diffEv.ID)
	}
	if diffEv != nil && src.AutoExecute {
		diffEv = s.dispatchAutoExecutePatchDiff(ctx, store, src, diffEv)
	}

	return map[string]any{
		"watch_id":   src.ID,
		"changed":    createdNew,
		"snapshot":   snap,
		"diff_event": diffEv,
	}, nil
}

func (s *Server) dispatchAutoExecutePatchDiff(ctx context.Context, store *db.PatchWatchStore, src *db.PatchWatchSource, diffEv *db.PatchDiffEvent) *db.PatchDiffEvent {
	if s == nil || store == nil || src == nil || diffEv == nil {
		return diffEv
	}
	claimed, err := store.ClaimDiffEventExecution(ctx, diffEv.ID, 0)
	if err != nil || !claimed {
		return diffEv
	}
	detail := fmt.Sprintf("watch #%d (%s) diff_event #%d domain=%s high_signal=%d regressions=%d target=%s",
		src.ID, src.Name, diffEv.ID, src.DomainKind, diffEv.HighSignalCount, diffEv.RegressionCount, src.TargetURLOrRef)

	// Hybrid Option #2 routing: reuse active open-goal parent task when running/admissible;
	// otherwise spawn a full inherited child task for autonomous execution.
	if src.TaskID > 0 && s.m != nil {
		pt, ok := s.m.Task(strconv.FormatInt(src.TaskID, 10))
		if ok && pt != nil && pt.Store != nil {
			life := pt.lifecycleSnapshot()
			resolved := s.resolvedTaskStatus(pt)
			settling := s.engine != nil && s.engine.isSettling(pt.ID)
			deleting := s.engine != nil && s.engine.IsDeleting(pt.ID)
			if !life.Paused && !isTerminalStatus(life.Status) && !isTerminalStatus(resolved) && !settling && !deleting {
				goals, _ := pt.Store.ListByKind(db.KindGoal, 100)
				hasOpenGoal := false
				for _, g := range goals {
					st := strings.ToLower(strings.TrimSpace(g.State))
					if st != "done" && st != "met" && st != "closed" && st != "abandoned" {
						hasOpenGoal = true
						break
					}
				}
				if hasOpenGoal {
					_, _ = pt.Store.AddNode(db.KindFact, map[string]any{
						"summary":          fmt.Sprintf("Stage 1 补丁变更检测：%s (%s) diff_event #%d", src.Name, src.DomainKind, diffEv.ID),
						"source":           "patch_watch",
						"watch_id":         src.ID,
						"diff_event_id":    diffEv.ID,
						"domain_kind":      src.DomainKind,
						"target_url_ref":   src.TargetURLOrRef,
						"high_signal":      diffEv.HighSignalCount,
						"regression_count": diffEv.RegressionCount,
					}, 0, "confirmed", "patch_watch", nil)
					pt.NotifyCRSEvent("patch_diff", detail)
					_ = store.UpdateDiffExecutionState(ctx, diffEv.ID, "", "dispatched_parent")
					if refreshed, gErr := store.GetDiffEvent(ctx, diffEv.ID); gErr == nil && refreshed != nil {
						return refreshed
					}
					return diffEv
				}
			}
		}
	}

	child, spErr := s.spawnInheritedTask(src.TaskID, inheritedTaskOpts{
		Description:     fmt.Sprintf("Patch Watch 验证 #%d: %s (%s)", diffEv.ID, src.Name, src.DomainKind),
		Goal:            fmt.Sprintf("针对 diff_event #%d (%s) 执行 Stage 3 版本探测 (target_version_recon) 并闭环验证 Draft A 与 Draft B (patch_execute_loop)，确认未修补 N-day 或新引入回归漏洞并输出 PoV 证据。", diffEv.ID, src.TargetURLOrRef),
		CompanyID:       src.CompanyID,
		SeedText:        src.TargetURLOrRef,
		SeedFirstIntent: true,
	})
	if spErr != nil || child == nil {
		_ = store.ReleaseDiffEventClaim(ctx, diffEv.ID)
		return diffEv
	}
	if child.Store != nil {
		_, _ = child.Store.AddNode(db.KindFact, map[string]any{
			"summary":          fmt.Sprintf("由 Patch Watch 差分事件 #%d 自动派生验证任务", diffEv.ID),
			"source":           "patch_watch_auto_execute",
			"watch_id":         src.ID,
			"diff_event_id":    diffEv.ID,
			"domain_kind":      src.DomainKind,
			"target_url_ref":   src.TargetURLOrRef,
			"high_signal":      diffEv.HighSignalCount,
			"regression_count": diffEv.RegressionCount,
		}, 0, "confirmed", "patch_watch", nil)
	}
	child.NotifyCRSEvent("patch_diff", detail)
	if childID, pErr := strconv.ParseInt(child.ID, 10, 64); pErr == nil && childID > 0 {
		_ = store.SetDiffEventChildTask(ctx, diffEv.ID, childID)
	}
	_ = store.UpdateDiffExecutionState(ctx, diffEv.ID, "", "spawned_child")
	if refreshed, gErr := store.GetDiffEvent(ctx, diffEv.ID); gErr == nil && refreshed != nil {
		return refreshed
	}
	return diffEv
}

func truncateUTF8BytesPW(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func posixSingleQuote(s string) string {
	clean := strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
	return "'" + strings.ReplaceAll(clean, "'", "'\"'\"'") + "'"
}

func writeEphemeralGitAskpass(username, secret string) (string, error) {
	if username == "" {
		username = "x-access-token"
	}
	if runtime.GOOS == "windows" {
		f, err := os.CreateTemp("", "artex-askpass-*.cmd")
		if err != nil {
			return "", err
		}
		p := f.Name()
		cleanUser := strings.NewReplacer("\r", "", "\n", "", "\x00", "", "%", "%%", "&", "^&", "|", "^|", "<", "^<", ">", "^>", "\"", "").Replace(username)
		cleanSec := strings.NewReplacer("\r", "", "\n", "", "\x00", "", "%", "%%", "&", "^&", "|", "^|", "<", "^<", ">", "^>", "\"", "").Replace(secret)
		script := fmt.Sprintf("@echo off\r\necho %%~1 | findstr /I \"Username\" >nul && (echo %s) || (echo %s)\r\n", cleanUser, cleanSec)
		_, wErr := f.WriteString(script)
		_ = f.Close()
		if wErr != nil {
			_ = os.Remove(p)
			return "", wErr
		}
		return p, nil
	}
	f, err := os.CreateTemp("", "artex-askpass-*.sh")
	if err != nil {
		return "", err
	}
	p := f.Name()
	script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n*Username*) printf '%%s\\n' %s ;;\n*) printf '%%s\\n' %s ;;\nesac\n",
		posixSingleQuote(username), posixSingleQuote(secret))
	_, wErr := f.WriteString(script)
	_ = f.Close()
	if wErr != nil {
		_ = os.Remove(p)
		return "", wErr
	}
	_ = os.Chmod(p, 0o700)
	return p, nil
}

type unifiedDiffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

// buildUnifiedLineDiff computes a minimal context-preserving unified diff (3-line context)
// between prevText and currText so downstream semantic analyzers only see real changed hunks.
func buildUnifiedLineDiff(name, prevText, currText string) string {
	prevText = strings.ReplaceAll(prevText, "\r\n", "\n")
	currText = strings.ReplaceAll(currText, "\r\n", "\n")
	if prevText == currText {
		return ""
	}
	prevLines := strings.Split(prevText, "\n")
	currLines := strings.Split(currText, "\n")
	if len(prevLines) > 0 && prevLines[len(prevLines)-1] == "" {
		prevLines = prevLines[:len(prevLines)-1]
	}
	if len(currLines) > 0 && currLines[len(currLines)-1] == "" {
		currLines = currLines[:len(currLines)-1]
	}

	// Trim identical prefix and suffix in O(N) before running LCS on the changed middle span.
	prefix := 0
	for prefix < len(prevLines) && prefix < len(currLines) && prevLines[prefix] == currLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(prevLines)-prefix && suffix < len(currLines)-prefix &&
		prevLines[len(prevLines)-1-suffix] == currLines[len(currLines)-1-suffix] {
		suffix++
	}

	midPrev := prevLines[prefix : len(prevLines)-suffix]
	midCurr := currLines[prefix : len(currLines)-suffix]

	ops := make([]unifiedDiffOp, 0, len(prevLines)+len(currLines))
	for i := 0; i < prefix; i++ {
		ops = append(ops, unifiedDiffOp{kind: ' ', line: prevLines[i]})
	}
	ops = append(ops, diffMiddleLines(midPrev, midCurr)...)
	for i := len(prevLines) - suffix; i < len(prevLines); i++ {
		ops = append(ops, unifiedDiffOp{kind: ' ', line: prevLines[i]})
	}

	const ctxLines = 3
	type hunkRange struct{ start, end int }
	var hunks []hunkRange
	for i := 0; i < len(ops); {
		if ops[i].kind == ' ' {
			i++
			continue
		}
		hStart := i - ctxLines
		if hStart < 0 {
			hStart = 0
		}
		j := i
		lastChange := i
		for j < len(ops) {
			if ops[j].kind != ' ' {
				lastChange = j
				j++
				continue
			}
			if j-lastChange > ctxLines*2 {
				break
			}
			j++
		}
		hEnd := lastChange + 1 + ctxLines
		if hEnd > len(ops) {
			hEnd = len(ops)
		}
		if len(hunks) > 0 && hStart <= hunks[len(hunks)-1].end {
			if hEnd > hunks[len(hunks)-1].end {
				hunks[len(hunks)-1].end = hEnd
			}
		} else {
			hunks = append(hunks, hunkRange{start: hStart, end: hEnd})
		}
		i = hEnd
	}
	if len(hunks) == 0 {
		return ""
	}

	// Precompute 1-based line coordinates before each op index.
	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	oLine, nLine := 1, 1
	for idx, op := range ops {
		oldPos[idx] = oLine
		newPos[idx] = nLine
		if op.kind == ' ' || op.kind == '-' {
			oLine++
		}
		if op.kind == ' ' || op.kind == '+' {
			nLine++
		}
	}
	oldPos[len(ops)] = oLine
	newPos[len(ops)] = nLine

	var b strings.Builder
	b.WriteString(fmt.Sprintf("--- a/%s\n+++ b/%s\n", name, name))
	for _, h := range hunks {
		oldCount, newCount := 0, 0
		for k := h.start; k < h.end; k++ {
			if ops[k].kind == ' ' || ops[k].kind == '-' {
				oldCount++
			}
			if ops[k].kind == ' ' || ops[k].kind == '+' {
				newCount++
			}
		}
		oldStart := oldPos[h.start]
		newStart := newPos[h.start]
		if oldCount == 0 && oldStart > 0 {
			oldStart--
		}
		if newCount == 0 && newStart > 0 {
			newStart--
		}
		b.WriteString(fmt.Sprintf("@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount))
		for k := h.start; k < h.end; k++ {
			b.WriteByte(ops[k].kind)
			b.WriteString(ops[k].line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func diffMiddleLines(a, b []string) []unifiedDiffOp {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}
	if n == 0 {
		out := make([]unifiedDiffOp, 0, m)
		for _, l := range b {
			out = append(out, unifiedDiffOp{kind: '+', line: l})
		}
		return out
	}
	if m == 0 {
		out := make([]unifiedDiffOp, 0, n)
		for _, l := range a {
			out = append(out, unifiedDiffOp{kind: '-', line: l})
		}
		return out
	}
	// Exact LCS DP up to ~1.5M cells; linear patience-anchor fallback for huge minified/bundle diffs.
	if n*m > 1_500_000 {
		return diffLargeByUniqueAnchors(a, b)
	}
	cols := m + 1
	dp := make([]int32, (n+1)*cols)
	for i := n - 1; i >= 0; i-- {
		row := i * cols
		nextRow := (i + 1) * cols
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[row+j] = dp[nextRow+j+1] + 1
			} else if dp[nextRow+j] >= dp[row+j+1] {
				dp[row+j] = dp[nextRow+j]
			} else {
				dp[row+j] = dp[row+j+1]
			}
		}
	}
	out := make([]unifiedDiffOp, 0, n+m)
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			out = append(out, unifiedDiffOp{kind: ' ', line: a[i]})
			i++
			j++
		} else if dp[(i+1)*cols+j] >= dp[i*cols+j+1] {
			out = append(out, unifiedDiffOp{kind: '-', line: a[i]})
			i++
		} else {
			out = append(out, unifiedDiffOp{kind: '+', line: b[j]})
			j++
		}
	}
	for i < n {
		out = append(out, unifiedDiffOp{kind: '-', line: a[i]})
		i++
	}
	for j < m {
		out = append(out, unifiedDiffOp{kind: '+', line: b[j]})
		j++
	}
	return out
}

func diffLargeByUniqueAnchors(a, b []string) []unifiedDiffOp {
	aCounts := make(map[string]int, len(a))
	bCounts := make(map[string]int, len(b))
	for _, s := range a {
		aCounts[s]++
	}
	for _, s := range b {
		bCounts[s]++
	}
	bIdx := make(map[string]int, len(b))
	for j, s := range b {
		if aCounts[s] == 1 && bCounts[s] == 1 {
			bIdx[s] = j
		}
	}
	type pair struct{ ai, bi int }
	var anchors []pair
	lastB := -1
	for i, s := range a {
		if j, ok := bIdx[s]; ok && j > lastB {
			anchors = append(anchors, pair{ai: i, bi: j})
			lastB = j
		}
	}
	if len(anchors) == 0 {
		out := make([]unifiedDiffOp, 0, len(a)+len(b))
		for _, l := range a {
			out = append(out, unifiedDiffOp{kind: '-', line: l})
		}
		for _, l := range b {
			out = append(out, unifiedDiffOp{kind: '+', line: l})
		}
		return out
	}
	out := make([]unifiedDiffOp, 0, len(a)+len(b))
	ai, bi := 0, 0
	for _, anc := range anchors {
		subA := a[ai:anc.ai]
		subB := b[bi:anc.bi]
		if len(subA)*len(subB) <= 250_000 {
			out = append(out, diffMiddleLines(subA, subB)...)
		} else {
			for _, l := range subA {
				out = append(out, unifiedDiffOp{kind: '-', line: l})
			}
			for _, l := range subB {
				out = append(out, unifiedDiffOp{kind: '+', line: l})
			}
		}
		out = append(out, unifiedDiffOp{kind: ' ', line: a[anc.ai]})
		ai = anc.ai + 1
		bi = anc.bi + 1
	}
	subA := a[ai:]
	subB := b[bi:]
	if len(subA)*len(subB) <= 250_000 {
		out = append(out, diffMiddleLines(subA, subB)...)
	} else {
		for _, l := range subA {
			out = append(out, unifiedDiffOp{kind: '-', line: l})
		}
		for _, l := range subB {
			out = append(out, unifiedDiffOp{kind: '+', line: l})
		}
	}
	return out
}

func minIntPW(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------- REST Handlers ----------

func (s *Server) listOrCreatePatchWatchSources(w http.ResponseWriter, r *http.Request) {
	store := s.patchWatchStore()
	if store == nil {
		writeErr(w, 503, "patch_watch store unavailable")
		return
	}
	if r.Method == http.MethodGet {
		taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
		list, err := store.ListWatchSources(r.Context(), taskID, false)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if list == nil {
			list = []db.PatchWatchSource{}
		}
		writeJSON(w, 200, map[string]any{"sources": list})
		return
	}
	var in db.PatchWatchSource
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.HasPrefix(in.TargetURLOrRef, "http://") || strings.HasPrefix(in.TargetURLOrRef, "https://") {
		if err := sandbox.ValidateExternalURL(r.Context(), in.TargetURLOrRef, false, !config.AllowInternalTargets(), s.activeControlPorts()...); err != nil {
			writeErr(w, 400, "invalid watch target URL: "+err.Error())
			return
		}
	}
	created, err := store.CreateWatchSource(r.Context(), in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, created)
}

func (s *Server) patchOrDeleteWatchSource(w http.ResponseWriter, r *http.Request) {
	store := s.patchWatchStore()
	if store == nil {
		writeErr(w, 503, "patch_watch store unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid watch source id")
		return
	}
	if r.Method == http.MethodDelete {
		if err := store.DeleteWatchSource(r.Context(), id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
		return
	}
	var body struct {
		Enabled         *bool `json:"enabled"`
		AutoDraft       *bool `json:"auto_draft"`
		AutoExecute     *bool `json:"auto_execute"`
		PollIntervalSec *int  `json:"poll_interval_sec"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	upd, err := store.UpdateWatchSourceFlags(r.Context(), id, body.Enabled, body.AutoDraft, body.AutoExecute, body.PollIntervalSec)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, upd)
}

func (s *Server) pollPatchWatchSource(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid watch source id")
		return
	}
	res, err := s.pollSinglePatchWatch(r.Context(), id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// handlePatchWatchWebhook handles POST /api/patch-watch/{id}/webhook as an immediate push trigger.
func (s *Server) handlePatchWatchWebhook(w http.ResponseWriter, r *http.Request) {
	store := s.patchWatchStore()
	if store == nil {
		writeErr(w, 503, "patch_watch store unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid watch source id")
		return
	}
	if _, err := store.GetWatchSource(r.Context(), id); err != nil {
		writeErr(w, 404, "watch source not found")
		return
	}
	var payload struct {
		Async bool   `json:"async"`
		Ref   string `json:"ref"`
		After string `json:"after"`
	}
	if r.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &payload)
		}
	}
	async := payload.Async || r.URL.Query().Get("async") == "1" || strings.EqualFold(r.URL.Query().Get("async"), "true")
	if async {
		if !tryClaimPatchWatchPoll(id) {
			writeJSON(w, 202, map[string]any{"accepted": true, "already_running": true, "watch_id": id})
			return
		}
		baseCtx := s.ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		run := func() {
			defer releasePatchWatchPoll(id)
			cCtx, cancel := context.WithTimeout(baseCtx, 90*time.Second)
			defer cancel()
			if _, perr := s.pollSinglePatchWatch(cCtx, id); perr != nil {
				log.Printf("[patch-watch] webhook #%d poll error: %v", id, perr)
			}
		}
		if s.ctx != nil {
			s.goBackground(run)
		} else {
			go run()
		}
		writeJSON(w, 202, map[string]any{"accepted": true, "watch_id": id})
		return
	}
	res, err := s.pollSinglePatchWatch(r.Context(), id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res["webhook"] = true
	if payload.Ref != "" {
		res["ref"] = payload.Ref
	}
	if payload.After != "" {
		res["after"] = payload.After
	}
	writeJSON(w, 200, res)
}

func (s *Server) listPatchDiffEvents(w http.ResponseWriter, r *http.Request) {
	store := s.patchWatchStore()
	if store == nil {
		writeErr(w, 503, "patch_watch store unavailable")
		return
	}
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	watchID, _ := strconv.ParseInt(r.URL.Query().Get("watch_id"), 10, 64)
	events, err := store.ListDiffEvents(r.Context(), taskID, watchID, 100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []db.PatchDiffEvent{}
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

func (s *Server) getPatchDiffEventDetail(w http.ResponseWriter, r *http.Request) {
	store := s.patchWatchStore()
	if store == nil {
		writeErr(w, 503, "patch_watch store unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid diff event id")
		return
	}
	ev, err := store.GetDiffEvent(r.Context(), id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	findings, _ := store.ListSemanticFindings(r.Context(), id)
	statuses, _ := store.ListTargetStatuses(r.Context(), 0, id)
	if findings == nil {
		findings = []db.PatchSemanticFinding{}
	}
	if statuses == nil {
		statuses = []db.PatchTargetStatus{}
	}
	writeJSON(w, 200, map[string]any{
		"event":           ev,
		"findings":        findings,
		"target_statuses": statuses,
	})
}

func (s *Server) analyzeAdhocPatchDiff(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ts := s.buildPatchToolSet(0)
	out, isErr, err := ts.CallPatchTool(s.withPatchPathPolicy(r.Context(), 0), "patch_semantic_diff", raw)
	if err != nil || isErr {
		writeErr(w, 400, out)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(out))
}

func (s *Server) draftPatchDiffEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid diff event id")
		return
	}
	var body struct {
		TargetBaseURL string `json:"target_base_url"`
	}
	_ = decode(r, &body)
	store := s.patchWatchStore()
	var taskID int64
	if store != nil {
		if ev, err := store.GetDiffEvent(r.Context(), id); err == nil && ev != nil {
			taskID = ev.TaskID
		}
	}
	ts := s.buildPatchToolSet(taskID)
	reqBytes, _ := json.Marshal(map[string]any{
		"diff_event_id":   id,
		"target_base_url": body.TargetBaseURL,
	})
	out, isErr, cerr := ts.CallPatchTool(s.withPatchPathPolicy(r.Context(), taskID), "patch_draft_exploits", reqBytes)
	if cerr != nil || isErr {
		writeErr(w, 400, out)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(out))
}

func (s *Server) executePatchDiffEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid diff event id")
		return
	}
	var body struct {
		TargetURL   string `json:"target_url"`
		PatchStatus string `json:"patch_status"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	store := s.patchWatchStore()
	var taskID int64
	if store != nil {
		if ev, err := store.GetDiffEvent(r.Context(), id); err == nil && ev != nil {
			taskID = ev.TaskID
		}
	}
	ts := s.buildPatchToolSet(taskID)
	reqBytes, _ := json.Marshal(map[string]any{
		"diff_event_id": id,
		"target_url":    body.TargetURL,
		"patch_status":  body.PatchStatus,
	})
	out, isErr, cerr := ts.CallPatchTool(s.withPatchPathPolicy(r.Context(), taskID), "patch_execute_loop", reqBytes)
	if cerr != nil || isErr {
		writeErr(w, 400, out)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(out))
}

func (s *Server) taskVersionRecon(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	store := s.patchWatchStore()
	if store == nil {
		writeErr(w, 503, "patch_watch store unavailable")
		return
	}
	if r.Method == http.MethodGet {
		sbom, err := store.ListTechSBOM(r.Context(), taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		statuses, _ := store.ListTargetStatuses(r.Context(), taskID, 0)
		if sbom == nil {
			sbom = []db.AssetTechSBOM{}
		}
		if statuses == nil {
			statuses = []db.PatchTargetStatus{}
		}
		writeJSON(w, 200, map[string]any{
			"sbom":            sbom,
			"target_statuses": statuses,
		})
		return
	}
	var raw json.RawMessage
	_ = decode(r, &raw)
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	ts := s.buildPatchToolSet(taskID)
	out, isErr, cerr := ts.CallPatchTool(s.withPatchPathPolicy(r.Context(), taskID), "target_version_recon", raw)
	if cerr != nil || isErr {
		writeErr(w, 400, out)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(out))
}

func (s *Server) resolveUpstreamPatchDiff(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var peek struct {
		TaskID int64 `json:"task_id"`
	}
	_ = json.Unmarshal(raw, &peek)
	ts := s.buildPatchToolSet(peek.TaskID)
	out, isErr, err := ts.CallPatchTool(s.withPatchPathPolicy(r.Context(), peek.TaskID), "patch_resolve_upstream_diff", raw)
	if err != nil || isErr {
		writeErr(w, 400, out)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(out))
}

func (s *Server) getPatchWatchSettings(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "settings store unavailable")
		return
	}
	pwTok := strings.TrimSpace(settingString(s.m.pg, settingPatchWatchGitHubToken))
	viTok := strings.TrimSpace(settingString(s.m.pg, settingVulnIntelGitHubToken))
	writeJSON(w, 200, map[string]any{
		"github_token_set":              pwTok != "",
		"use_vulnintel_github_fallback": s.m.pg.GetBool(settingPatchWatchUseVulnIntelGH, true),
		"vulnintel_github_token_set":    viTok != "",
	})
}

func (s *Server) putPatchWatchSettings(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "settings store unavailable")
		return
	}
	var req struct {
		GitHubToken                *string `json:"github_token"`
		UseVulnIntelGitHubFallback *bool   `json:"use_vulnintel_github_fallback"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.GitHubToken != nil {
		v := strings.TrimSpace(*req.GitHubToken)
		if v == "-" {
			if err := s.m.pg.SetSetting(settingPatchWatchGitHubToken, ""); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		} else if v != "" {
			config.RegisterSecret(v)
			sealed, err := db.SealSecret(v)
			if err != nil {
				writeErr(w, 500, fmt.Sprintf("seal patch_watch github token: %v", err))
				return
			}
			if err := s.m.pg.SetSetting(settingPatchWatchGitHubToken, sealed); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	if req.UseVulnIntelGitHubFallback != nil {
		if err := s.m.pg.SetBool(settingPatchWatchUseVulnIntelGH, *req.UseVulnIntelGitHubFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.getPatchWatchSettings(w, r)
}
