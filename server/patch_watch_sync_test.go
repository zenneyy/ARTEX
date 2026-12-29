package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPatchWatchAPI_SourcesEventsAnalyzeAndVersionRecon(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	skillDir := filepath.Join("..", "skills")
	if st, statErr := os.Stat(skillDir); statErr != nil || !st.IsDir() {
		skillDir = tempDir(t)
	}
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, skillDir, td, td)

	mgrTask, err := s.m.CreateTask("PatchWatch API 测试", "goal", nil, 0, 0)
	if err != nil {
		t.Skipf("create task skipped (%v)", err)
	}
	taskID, err := strconv.ParseInt(mgrTask.ID, 10, 64)
	if err != nil {
		t.Fatalf("parse created task id %q: %v", mgrTask.ID, err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(taskID) })

	tok, err := signTestJWT(s)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path string, body any) (int, map[string]any, string) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out, rec.Body.String()
	}

	// 1. SSRF negative control: creating a watch source pointing at loopback must be rejected (400)
	code, _, raw := do(http.MethodPost, "/api/patch-watch/sources", map[string]any{
		"task_id":           taskID,
		"name":              "loopback-ssrf",
		"source_type":       "js_sourcemap",
		"domain_kind":       "js_bundle",
		"target_url_or_ref": "http://127.0.0.1:8080/internal.js",
		"enabled":           false,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on loopback patch-watch source URL, got %d body=%s", code, raw)
	}

	// 2. Create an opt-in disabled watch source pointing at an external URL
	code, created, raw := do(http.MethodPost, "/api/patch-watch/sources", map[string]any{
		"task_id":           taskID,
		"name":              "acme-bundle-js",
		"source_type":       "js_sourcemap",
		"domain_kind":       "js_bundle",
		"target_url_or_ref": "https://example.com/static/app.js",
		"enabled":           false,
		"auto_draft":        false,
		"poll_interval_sec": 300,
	})
	if code != http.StatusCreated {
		t.Fatalf("expected 201 creating patch-watch source, got %d body=%s", code, raw)
	}
	srcID := int64(created["id"].(float64))
	t.Cleanup(func() { _, _, _ = do(http.MethodDelete, fmt.Sprintf("/api/patch-watch/sources/%d", srcID), nil) })

	// 3. List sources filtered by task_id
	code, listed, raw := do(http.MethodGet, fmt.Sprintf("/api/patch-watch/sources?task_id=%d", taskID), nil)
	if code != http.StatusOK {
		t.Fatalf("list sources failed: %d %s", code, raw)
	}
	srcs, _ := listed["sources"].([]any)
	if len(srcs) != 1 {
		t.Fatalf("expected 1 task watch source, got %d (%v)", len(srcs), listed)
	}

	// 4. PATCH watch source flags
	autoDraft := true
	pollSec := 180
	code, patched, raw := do(http.MethodPatch, fmt.Sprintf("/api/patch-watch/sources/%d", srcID), map[string]any{
		"auto_draft":        autoDraft,
		"poll_interval_sec": pollSec,
	})
	if code != http.StatusOK || patched["auto_draft"] != true || int(patched["poll_interval_sec"].(float64)) != 180 {
		t.Fatalf("patch source failed: code=%d patched=%v raw=%s", code, patched, raw)
	}

	// 5. Ad-hoc semantic diff analysis endpoint (/api/patch-watch/analyze)
	code, analysis, raw := do(http.MethodPost, "/api/patch-watch/analyze", map[string]any{
		"domain": "web",
		"diff_text": `--- a/app.py
+++ b/app.py
@@ -10,5 +10,5 @@
-if not is_admin(user):
-    abort(403)
+import subprocess
+subprocess.run(cmd, shell=True)
`,
	})
	if code != http.StatusOK {
		t.Fatalf("analyze failed: code=%d body=%s", code, raw)
	}
	findingsRaw, _ := analysis["findings"].([]any)
	if len(findingsRaw) == 0 {
		t.Fatalf("expected semantic diff findings from analyze endpoint, got %v", analysis)
	}

	// 6. Seed two immutable snapshots to emit a real diff_event, then verify /events, /events/{id}, and /events/{id}/draft
	store := s.patchWatchStore()
	if store == nil {
		t.Fatal("expected non-nil patchWatchStore")
	}
	_, _, _, err = store.RecordSnapshotIfChanged(
		context.Background(), srcID, "v1.0.0", "sha256:aaa", "",
		map[string]any{"preview": "if (!isAdmin(u)) return 403;\nrunSafe();"},
		map[string]any{"preview": "if (!isAdmin(u)) return 403;\nrunSafe();"},
	)
	if err != nil {
		t.Fatalf("record snapshot 1: %v", err)
	}
	_, createdNew, diffEv, err := store.RecordSnapshotIfChanged(
		context.Background(), srcID, "v1.0.1", "sha256:bbb", "patch auth removal",
		map[string]any{"preview": "exec(req.query.cmd);"},
		map[string]any{"preview": "exec(req.query.cmd);"},
	)
	if err != nil || !createdNew || diffEv == nil {
		t.Fatalf("expected diff event on changed snapshot, got created=%v ev=%+v err=%v", createdNew, diffEv, err)
	}

	code, evList, raw := do(http.MethodGet, fmt.Sprintf("/api/patch-watch/events?watch_id=%d", srcID), nil)
	if code != http.StatusOK {
		t.Fatalf("list events failed: %d %s", code, raw)
	}
	eventsArr, _ := evList["events"].([]any)
	if len(eventsArr) == 0 {
		t.Fatalf("expected >=1 diff event, got %v", evList)
	}

	// Seed a semantic finding under diffEv so draftPatchDiffEvent drafts real probes
	fErr := store.SaveDiffAnalysis(context.Background(), diffEv.ID, "analyzed", "high", map[string]any{"note": "test"}, []db.PatchSemanticFinding{
		{
			FindingKind:       "new_sink_regression",
			DomainKind:        "web",
			Language:          "javascript",
			FilePath:          "routes/admin.js",
			SymbolName:        "exec",
			RouteOrEntrypoint: "/admin/run",
			SinkClass:         "rce",
			Confidence:        0.9,
			ASTDelta:          map[string]any{"added": "exec(req.query.cmd)"},
			DraftA:            map[string]any{"vuln_class": "rce", "param": "cmd"},
			DraftB:            map[string]any{"vuln_class": "rce", "param": "cmd"},
		},
	})
	if fErr != nil {
		t.Fatalf("save diff analysis: %v", fErr)
	}

	code, evDetail, raw := do(http.MethodGet, fmt.Sprintf("/api/patch-watch/events/%d", diffEv.ID), nil)
	if code != http.StatusOK {
		t.Fatalf("get event detail failed: %d %s", code, raw)
	}
	if evFindings, _ := evDetail["findings"].([]any); len(evFindings) != 1 {
		t.Fatalf("expected 1 finding on event detail, got %v", evDetail)
	}

	code, draftOut, raw := do(http.MethodPost, fmt.Sprintf("/api/patch-watch/events/%d/draft", diffEv.ID), map[string]any{
		"target_base_url": "https://example.com",
	})
	if code != http.StatusOK {
		t.Fatalf("draft event failed: %d %s", code, raw)
	}
	if drafts, _ := draftOut["drafts"].([]any); len(drafts) == 0 {
		t.Fatalf("expected drafted exploit probes from /draft, got %v", draftOut)
	}

	// 7. Task Version Recon GET + SSRF negative POST
	sErr := store.UpsertTechSBOM(context.Background(), db.AssetTechSBOM{
		TaskID:      taskID,
		Domain:      "web",
		Ecosystem:   "nginx",
		Vendor:      "f5",
		Product:     "nginx",
		Version:     "1.18.0",
		SourceProbe: "header",
		PatchStatus: "unknown",
		Evidence:    map[string]any{"header": "Server: nginx/1.18.0"},
	})
	if sErr != nil {
		t.Fatalf("upsert sbom: %v", sErr)
	}
	code, vrGet, raw := do(http.MethodGet, fmt.Sprintf("/api/tasks/%d/version-recon", taskID), nil)
	if code != http.StatusOK {
		t.Fatalf("version-recon GET failed: %d %s", code, raw)
	}
	if sbomRows, _ := vrGet["sbom"].([]any); len(sbomRows) != 1 {
		t.Fatalf("expected 1 sbom row from version-recon GET, got %v", vrGet)
	}
	code, _, raw = do(http.MethodPost, fmt.Sprintf("/api/tasks/%d/version-recon", taskID), map[string]any{
		"targets": []string{"http://127.0.0.1:8080/"},
	})
	if code == http.StatusInternalServerError {
		t.Fatalf("unexpected 500 on loopback version-recon target: %s", raw)
	}

	// 8. POST /api/patch-watch/resolve-upstream (Tier 3 OpenAPI text diff) + Task CRS Overview wiring
	code, upOut, raw := do(http.MethodPost, "/api/patch-watch/resolve-upstream", map[string]any{
		"task_id":          taskID,
		"product":          "demo-api",
		"ecosystem":        "api_schema",
		"observed_version": "1.0.0",
		"fixed_version":    "1.1.0",
		"old_text":         "openapi: 3.0.0\npaths:\n  /admin:\n    get:\n      responses:\n        '200': {description: ok}\n",
		"new_text":         "openapi: 3.0.0\npaths:\n  /admin:\n    get:\n      security: [{bearerAuth: []}]\n      responses:\n        '200': {description: ok}\n",
	})
	if code != http.StatusOK || upOut["status"] != "resolved" {
		t.Fatalf("resolve-upstream failed: code=%d raw=%s", code, raw)
	}

	code, crsOut, raw := do(http.MethodGet, fmt.Sprintf("/api/tasks/%d/crs", taskID), nil)
	if code != http.StatusOK {
		t.Fatalf("task CRS overview failed: %d %s", code, raw)
	}
	if mode, _ := crsOut["exploitation_mode"].(string); mode == "" {
		t.Fatalf("expected non-empty exploitation_mode on CRS overview, got %v", crsOut)
	}
	if _, ok := crsOut["recon_queues"].(map[string]any); !ok {
		t.Fatalf("expected recon_queues object on CRS overview, got %v", crsOut)
	}
	pwMap, ok := crsOut["patch_watch"].(map[string]any)
	if !ok {
		t.Fatalf("expected patch_watch summary on CRS overview, got %v", crsOut)
	}
	if sbomTotal, _ := pwMap["sbom_total"].(float64); sbomTotal < 1 {
		t.Fatalf("expected sbom_total >= 1 in CRS patch_watch summary, got %v", pwMap)
	}
}

func TestPatchWatchLockCleanupAndInflightDedup(t *testing.T) {
	unlock := lockPatchWatch(987654)
	patchWatchPollMu.Lock()
	_, exists := patchWatchLocks[987654]
	patchWatchPollMu.Unlock()
	if !exists {
		unlock()
		t.Fatal("expected lock entry present while held")
	}
	unlock()
	patchWatchPollMu.Lock()
	_, stillExists := patchWatchLocks[987654]
	patchWatchPollMu.Unlock()
	if stillExists {
		t.Fatal("expected refcounted lock entry deleted after final unlock")
	}

	if !tryClaimPatchWatchPoll(4321) {
		t.Fatal("expected first claim to succeed")
	}
	if tryClaimPatchWatchPoll(4321) {
		releasePatchWatchPoll(4321)
		t.Fatal("expected overlapping poll claim to be deduplicated")
	}
	releasePatchWatchPoll(4321)
	if !tryClaimPatchWatchPoll(4321) {
		t.Fatal("expected claim to succeed after release")
	}
	releasePatchWatchPoll(4321)
}

func TestPatchWatchWebhookValidation(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/patch-watch/bad/webhook", nil)
	req.SetPathValue("id", "bad")
	s.handlePatchWatchWebhook(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid id, got %d", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/patch-watch/99999999/webhook", nil)
	req2.SetPathValue("id", "99999999")
	s.handlePatchWatchWebhook(rec2, req2)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown watch source, got %d", rec2.Code)
	}
}
