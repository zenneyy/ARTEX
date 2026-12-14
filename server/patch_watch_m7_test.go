package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPatchWatchAllowlistedGitHubAndSettingsMasking(t *testing.T) {
	if !isAllowlistedGitHubHTTPS("https://github.com/org/repo.git") {
		t.Fatalf("expected https://github.com to be allowlisted")
	}
	if !isAllowlistedGitHubHTTPS("https://api.github.com/repos/org/repo") {
		t.Fatalf("expected https://api.github.com to be allowlisted")
	}
	if isAllowlistedGitHubHTTPS("http://github.com/org/repo.git") {
		t.Fatalf("plain http://github.com must NOT receive fallback GitHub tokens")
	}
	if isAllowlistedGitHubHTTPS("https://evil-github.example.com/org/repo") {
		t.Fatalf("non-GitHub host must NOT receive fallback GitHub tokens")
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil || m.pg == nil {
		if m != nil {
			_ = m.Close()
		}
		t.Skipf("postgres manager unavailable (%v) - skipping DB settings test", err)
	}
	defer func() { _ = m.Close() }()
	s := &Server{m: m}
	srcAllowed := &db.PatchWatchSource{
		TargetURLOrRef: "https://github.com/org/repo.git",
	}
	srcOptOut := &db.PatchWatchSource{
		TargetURLOrRef: "https://github.com/org/repo.git",
		Locator:        map[string]any{"disable_vulnintel_token_fallback": true},
	}

	// Set a temporary vulnintel fallback token and clear patch_watch token via REST handler
	putClear := httptest.NewRecorder()
	s.putPatchWatchSettings(putClear, httptest.NewRequest(http.MethodPut, "/api/patch-watch/settings", strings.NewReader(`{"github_token":"-","use_vulnintel_github_fallback":true}`)))
	if putClear.Code != http.StatusOK {
		t.Fatalf("putPatchWatchSettings clear failed: %d %s", putClear.Code, putClear.Body.String())
	}

	_ = m.pg.SetSetting(settingVulnIntelGitHubToken, "ghp_vulnintel_test_secret_123")
	defer func() {
		_ = m.pg.SetSetting(settingVulnIntelGitHubToken, "")
		_ = m.pg.SetSetting(settingPatchWatchGitHubToken, "")
		_ = m.pg.SetBool(settingPatchWatchUseVulnIntelGH, true)
	}()

	if got := s.resolvePatchWatchGitHubFallbackToken(srcAllowed); got != "ghp_vulnintel_test_secret_123" {
		t.Fatalf("expected fallback token, got %q", got)
	}
	if got := s.resolvePatchWatchGitHubFallbackToken(srcOptOut); got != "" {
		t.Fatalf("expected per-source opt-out to suppress fallback token, got %q", got)
	}

	// Global opt-out disables fallback even when Locator allows it
	_ = m.pg.SetBool(settingPatchWatchUseVulnIntelGH, false)
	if got := s.resolvePatchWatchGitHubFallbackToken(srcAllowed); got != "" {
		t.Fatalf("expected global fallback=false to suppress fallback token, got %q", got)
	}

	// Dedicated patch_watch_github_token overrides and is masked on GET
	putDed := httptest.NewRecorder()
	s.putPatchWatchSettings(putDed, httptest.NewRequest(http.MethodPut, "/api/patch-watch/settings", strings.NewReader(`{"github_token":"ghp_dedicated_secret_999"}`)))
	if putDed.Code != http.StatusOK {
		t.Fatalf("putPatchWatchSettings dedicated failed: %d %s", putDed.Code, putDed.Body.String())
	}
	if strings.Contains(putDed.Body.String(), "ghp_dedicated_secret_999") {
		t.Fatalf("raw token leaked in GET/PUT response: %s", putDed.Body.String())
	}
	var stBody map[string]any
	_ = json.Unmarshal(putDed.Body.Bytes(), &stBody)
	if stBody["github_token_set"] != true {
		t.Fatalf("expected github_token_set=true, got %+v", stBody)
	}
	if got := s.resolvePatchWatchGitHubFallbackToken(srcAllowed); got != "ghp_dedicated_secret_999" {
		t.Fatalf("expected dedicated patch_watch token, got %q", got)
	}
}

func TestPatchWatchClaimCASAndInheritedChildTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil || m.pg == nil {
		if m != nil {
			_ = m.Close()
		}
		t.Skipf("postgres manager unavailable (%v) - skipping CAS/inheritance test", err)
	}
	defer func() { _ = m.Close() }()
	ctx := context.Background()
	store := db.NewPatchWatchStore(m.pg)

	src, err := store.CreateWatchSource(ctx, db.PatchWatchSource{
		DomainKind:     "git_repo",
		SourceType:     "git",
		Name:           "m7-cas-test",
		TargetURLOrRef: "https://example.com/repo.git",
		AutoExecute:    true,
	})
	if err != nil {
		t.Fatalf("CreateWatchSource: %v", err)
	}
	defer func() { _ = store.DeleteWatchSource(ctx, src.ID) }()

	_, _, _, err = store.RecordSnapshotIfChanged(ctx, src.ID, "v1", "digest-v1", "", map[string]any{"p": "1"}, nil)
	if err != nil {
		t.Fatalf("snap v1: %v", err)
	}
	_, _, diffEv, err := store.RecordSnapshotIfChanged(ctx, src.ID, "v2", "digest-v2", "", map[string]any{"p": "2"}, nil)
	if err != nil || diffEv == nil {
		t.Fatalf("snap v2: err=%v ev=%v", err, diffEv)
	}

	// Concurrent ClaimDiffEventExecution: strictly 1 winner allowed.
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, cerr := store.ClaimDiffEventExecution(ctx, diffEv.ID, 0); cerr == nil && ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected strictly 1 CAS claim winner, got %d", winners.Load())
	}

	if err := store.SetDiffEventChildTask(ctx, diffEv.ID, 4242); err != nil {
		t.Fatalf("SetDiffEventChildTask: %v", err)
	}
	refreshed, err := store.GetDiffEvent(ctx, diffEv.ID)
	if err != nil || refreshed.ChildTaskID != 4242 {
		t.Fatalf("expected child_task_id=4242, got err=%v ev=%+v", err, refreshed)
	}

	// Parent task inheritance preserves ProgramProfile, CapabilityLevel, StealthMode.
	parent, err := m.CreateTaskWithOptions("parent-m7", "audit example.com", db.TaskCreateOptions{
		CapabilityLevel: 18,
		StealthMode:     "strict",
		ProgramProfile: &db.ProgramProfile{
			RPS:           2.5,
			DryRun:        true,
			MaxConcurrent: 1,
		},
	})
	if err != nil {
		t.Fatalf("parent task: %v", err)
	}
	defer func() {
		_, _ = m.DeleteTask(parent.ID, DeleteTaskOptions{})
	}()
	s := &Server{m: m}
	parentID := mustInt64(parent.ID)
	child, err := s.spawnInheritedTask(parentID, inheritedTaskOpts{
		Description: "child-m7",
		Goal:        "verify patch diff",
	})
	if err != nil {
		t.Fatalf("spawnInheritedTask: %v", err)
	}
	defer func() {
		_, _ = m.DeleteTask(child.ID, DeleteTaskOptions{})
	}()
	if child.ParentRef != parent.ID {
		t.Fatalf("child ParentRef=%q want %q", child.ParentRef, parent.ID)
	}
	if child.CapabilityLevel != 18 || child.StealthMode != "strict" {
		t.Fatalf("expected cap=18 stealth=strict inherited, got cap=%d stealth=%q", child.CapabilityLevel, child.StealthMode)
	}
	if prof, found, perr := m.pg.GetTaskProgramProfile(child.ID); perr != nil || !found || prof == nil || !prof.DryRun || prof.RPS != 2.5 {
		t.Fatalf("expected ProgramProfile inherited (DryRun=true, RPS=2.5), got found=%v err=%v prof=%+v", found, perr, prof)
	}
}

func TestWriteEphemeralGitAskpassNeutralizesShellMetachars(t *testing.T) {
	p, err := writeEphemeralGitAskpass("user'name", "$(id);`uname -a`")
	if err != nil {
		t.Fatalf("writeEphemeralGitAskpass: %v", err)
	}
	defer os.Remove(p)
	raw, rerr := os.ReadFile(p)
	if rerr != nil {
		t.Fatalf("read askpass: %v", rerr)
	}
	if runtime.GOOS != "windows" && strings.Contains(string(raw), `printf '%s\n' "$(id)`) {
		t.Fatalf("expected POSIX single-quoted escaping instead of double-quoted shell interpolation:\n%s", string(raw))
	}
	_ = filepath.Base(p)
}

func mustInt64(s string) int64 {
	var n int64
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			n = n*10 + int64(ch-'0')
		}
	}
	return n
}
