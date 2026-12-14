package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/sandbox"
)

var reScriptChunkSrc = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']`)

func (s *Server) patchWatchStore() *db.PatchWatchStore {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	return db.NewPatchWatchStore(s.m.pg)
}

func (s *Server) buildPatchToolSet(taskID int64) *agent.ToolSet {
	ts := agent.NewToolSet(nil, "patch-watch")
	if s.m != nil {
		ts.SetAssetStore(s.m.Assets(), s.m.pg.Companies())
		if ps := s.m.PrimitiveStore(); ps != nil {
			ts.SetPrimitiveStore(ps)
		}
		if s.m.pg != nil && taskID > 0 {
			if prof, found, err := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(taskID, 10)); err == nil && found && prof != nil {
				ts.SetProgramProfile(prof)
			}
		}
	}
	ts.SetTaskID(taskID)
	if s.dataDir != "" {
		ts.SetRunDir(filepath.Join(s.dataDir, "patch_watch_runs"))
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
		select {
		case <-s.ctx.Done():
			return
		case sem <- struct{}{}:
		}
		sourceCopy := src
		s.goBackground(func() {
			defer func() { <-sem }()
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
	store := s.patchWatchStore()
	if store == nil {
		return nil, fmt.Errorf("patch_watch store unavailable")
	}
	src, err := store.GetWatchSource(ctx, watchID)
	if err != nil {
		return nil, err
	}

	user, secret, credErr := s.resolveWatchCredentialHeader(ctx, src.AuthCredID, src.TaskID)
	if credErr != nil {
		store.RecordWatchPollError(ctx, src.ID, credErr.Error())
		return nil, credErr
	}

	var versionLabel, digest string
	var manifest map[string]any
	var diffText string

	target := strings.TrimSpace(src.TargetURLOrRef)
	if src.SourceType == "git" || src.DomainKind == "git_repo" {
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			store.RecordWatchPollError(ctx, src.ID, "git watch target must be http(s) URL")
			return nil, fmt.Errorf("git watch target must be http(s) URL")
		}
		if vErr := sandbox.ValidateExternalURL(ctx, target, false, true, s.activeControlPorts()...); vErr != nil {
			store.RecordWatchPollError(ctx, src.ID, vErr.Error())
			return nil, vErr
		}
		env := append(sandbox.SafeGitEnv(), honeyguard.GitSafeEnv(false)...)
		if secret != "" {
			askFile, aErr := writeEphemeralGitAskpass(user, secret)
			if aErr == nil {
				defer os.Remove(askFile)
				env = append(env, "GIT_ASKPASS="+askFile)
			}
		}
		args := append(append([]string{}, honeyguard.GitSafeConfigFlags()...), "ls-remote", "--heads", "--tags", "--", target)
		rawOut, gErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
			Program: "git",
			Args:    args,
			Env:     env,
			Timeout: 30 * time.Second,
		})
		if gErr != nil {
			store.RecordWatchPollError(ctx, src.ID, gErr.Error())
			return nil, gErr
		}
		lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
		headSHA := ""
		if len(lines) > 0 {
			fields := strings.Fields(lines[0])
			if len(fields) > 0 {
				headSHA = fields[0]
			}
		}
		sum := sha256.Sum256(rawOut)
		digest = "git:" + hex.EncodeToString(sum[:])
		if headSHA != "" {
			versionLabel = headSHA[:minIntPW(len(headSHA), 12)]
		} else {
			versionLabel = digest[:16]
		}
		manifest = map[string]any{"refs_count": len(lines), "head_sha": headSHA}
	} else {
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			store.RecordWatchPollError(ctx, src.ID, "HTTP watch URL required")
			return nil, fmt.Errorf("watch target must be http(s) URL")
		}
		if vErr := sandbox.ValidateExternalURL(ctx, target, false, true, s.activeControlPorts()...); vErr != nil {
			store.RecordWatchPollError(ctx, src.ID, vErr.Error())
			return nil, vErr
		}
		client := &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				DialContext: sandbox.SSRFProtectedDialContext(false, s.activeControlPorts()...),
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
		req.Header.Set("User-Agent", "ARTEX-PatchWatch/1.0")
		resp, rErr := client.Do(req)
		if rErr != nil {
			store.RecordWatchPollError(ctx, src.ID, rErr.Error())
			return nil, rErr
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()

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
			"preview":     string(body[:minIntPW(len(body), 8192)]),
		}
	}

	prevSnapID := src.LastSnapshotID
	snap, createdNew, diffEv, recErr := store.RecordSnapshotIfChanged(ctx, src.ID, versionLabel, digest, "", manifest, manifest)
	if recErr != nil {
		store.RecordWatchPollError(ctx, src.ID, recErr.Error())
		return nil, recErr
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
		} else if src.DomainKind == "android_apk" {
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

	return map[string]any{
		"watch_id":    src.ID,
		"changed":     createdNew,
		"snapshot":    snap,
		"diff_event":  diffEv,
	}, nil
}

func writeEphemeralGitAskpass(username, secret string) (string, error) {
	if username == "" {
		username = "x-access-token"
	}
	f, err := os.CreateTemp("", "artex-askpass-*.sh")
	if err != nil {
		return "", err
	}
	p := f.Name()
	script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n*Username*) printf '%%s\\n' %q ;;\n*) printf '%%s\\n' %q ;;\nesac\n", username, secret)
	_, wErr := f.WriteString(script)
	_ = f.Close()
	if wErr != nil {
		_ = os.Remove(p)
		return "", wErr
	}
	_ = os.Chmod(p, 0o700)
	return p, nil
}

func buildUnifiedLineDiff(name, prevText, currText string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n", name, name))
	for _, l := range strings.Split(prevText, "\n") {
		b.WriteString("-" + l + "\n")
	}
	for _, l := range strings.Split(currText, "\n") {
		b.WriteString("+" + l + "\n")
	}
	return b.String()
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
		if err := sandbox.ValidateExternalURL(r.Context(), in.TargetURLOrRef, false, true, s.activeControlPorts()...); err != nil {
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
	out, isErr, err := ts.CallPatchTool(r.Context(), "patch_semantic_diff", raw)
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
	out, isErr, cerr := ts.CallPatchTool(r.Context(), "patch_draft_exploits", reqBytes)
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
	out, isErr, cerr := ts.CallPatchTool(r.Context(), "patch_execute_loop", reqBytes)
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
	out, isErr, cerr := ts.CallPatchTool(r.Context(), "target_version_recon", raw)
	if cerr != nil || isErr {
		writeErr(w, 400, out)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(out))
}
