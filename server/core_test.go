package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// TestCoreTaskLifecyclePG exercises the migrated core (tasks/exploration on PG)
// through the real HTTP mux: create → goal nodes seeded → list → delete cascade.
func TestCoreTaskLifecyclePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := newTestServer(t, context.Background(), m, td, td, td)
	defer s.Shutdown()
	h := s.Handler()
	tok, err := signTestJWT(s)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// doRetry retries on 5xx (transient DB conflicts from parallel test packages).
	doRetry := func(method, path string, body any) (int, map[string]any) {
		var code int
		var out map[string]any
		for i := 0; i < 5; i++ {
			code, out = do(method, path, body)
			if code < 500 {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		return code, out
	}

	// create a task → 201, returns PG task (string id + exploration_id)
	code, out := doRetry("POST", "/api/tasks", map[string]string{"description": "smoke", "goal": "测试 SQLi/XSS"})
	if code != 201 {
		t.Fatalf("create task: %d (%v)", code, out)
	}
	id, _ := out["id"].(string)
	expID := int64(out["exploration_id"].(float64))
	if id == "" || expID == 0 {
		t.Fatalf("bad task payload: %v", out)
	}

	// the exploration owns goal node(s) — goal seeding is async, poll briefly
	var goals []*db.Node
	for i := 0; i < 30; i++ {
		goals, err = m.pg.Exploration(expID).ListByKind("goal", 10)
		if err != nil || len(goals) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) < 1 {
		t.Fatalf("expected goal nodes seeded, got %d", len(goals))
	}

	// it shows in the task list
	code, out = doRetry("GET", "/api/tasks", nil)
	if code != 200 {
		t.Fatalf("list tasks: %d", code)
	}

	// The task detail header consumes the top-level engine mode while some clients
	// read the active-task snapshot. Keep both representations in sync.
	code, out = doRetry("GET", "/api/stats?task="+id, nil)
	if code != 200 {
		t.Fatalf("task stats: %d (%v)", code, out)
	}
	activeTask, ok := out["active_task"].(map[string]any)
	if !ok || activeTask["engine_mode"] != out["engine_mode"] {
		t.Fatalf("engine mode mismatch: top=%v active_task=%v", out["engine_mode"], activeTask)
	}

	// delete → cascade removes the exploration subgraph and selected related data
	taskDir := filepath.Join(m.dir, "tasks", id)
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "artifact.txt"), []byte("test"), 0o644); err != nil {
		t.Fatal(err)
	}
	transcriptBase := "exp" + strconv.FormatInt(expID, 10) + "-main"
	transcriptPath := filepath.Join(m.dir, "transcripts", transcriptBase+".jsonl")
	sidechainPath := filepath.Join(m.dir, "transcripts", transcriptBase)
	if err := os.MkdirAll(filepath.Join(sidechainPath, "subagents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcriptPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sidechainPath, "subagents", "child.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nid, _ := strconv.ParseInt(id, 10, 64)
	findingID, err := m.pg.AddFinding(nid, 0, "__core_task_delete__", "", db.SeverityHigh, "summary", "evidence", "tester", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.InsertLLMRecord(&db.LLMRecord{TaskID: id, SessionID: "delete-test", Status: "ok", RequestBody: "secret"}); err != nil {
		t.Fatal(err)
	}
	// A non-canonical path still resolves to the one canonical task key for the
	// barrier, workspace, in-memory registry and DB delete.
	code, out = doRetry("DELETE", "/api/tasks/000"+id, map[string]bool{
		"delete_files":       true,
		"delete_findings":    true,
		"delete_llm_records": true,
	})
	if code != 200 {
		t.Fatalf("delete task: %d", code)
	}
	if deleted, _ := out["files_deleted"].(bool); !deleted {
		t.Fatalf("expected files_deleted response, got %v", out)
	}
	if deleted, _ := out["findings_deleted"].(float64); deleted != 1 {
		t.Fatalf("expected one deleted finding, got %v", out)
	}
	if deleted, _ := out["llm_records_deleted"].(float64); deleted != 1 {
		t.Fatalf("expected one deleted LLM record, got %v", out)
	}
	if _, err := os.Stat(taskDir); !os.IsNotExist(err) {
		t.Fatalf("task directory should be deleted, stat err=%v", err)
	}
	for _, path := range []string{transcriptPath, sidechainPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("task transcript should be deleted (%s), stat err=%v", path, err)
		}
	}
	if got, _ := m.pg.GetTask(nid); got != nil {
		t.Fatalf("task should be deleted from PG")
	}
	if finding, err := m.pg.GetFinding(findingID); err != nil || finding != nil {
		t.Fatalf("finding should be deleted, got finding=%+v err=%v", finding, err)
	}
	var llmRecords int
	if err := m.pg.QueryRow(`SELECT count(*) FROM llm_records WHERE task_id=$1`, id).Scan(&llmRecords); err != nil || llmRecords != 0 {
		t.Fatalf("task LLM records should be deleted, count=%d err=%v", llmRecords, err)
	}
	var n int
	m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&n)
	if n != 0 {
		t.Fatalf("exploration nodes should be cascade-deleted, got %d", n)
	}
}

func TestWave3B_MetadataSchemasAndPresets(t *testing.T) {
	td := t.TempDir()
	s := &Server{m: &Manager{dir: td}, dataDir: td}

	check := func(name string, fn http.HandlerFunc) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		fn(w, httptest.NewRequest(http.MethodGet, "/"+name, nil))
		if w.Code != 200 {
			t.Fatalf("%s returned status %d: %s", name, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s decode error: %v", name, err)
		}
		return out
	}

	capOut := check("capability-schema", s.getCapabilitySchema)
	if tiers, ok := capOut["tiers"].([]any); !ok || len(tiers) != 6 {
		t.Fatalf("expected 6 capability tiers, got %v", capOut["tiers"])
	}
	if knobs, ok := capOut["knobs"].([]any); !ok || len(knobs) == 0 {
		t.Fatalf("expected non-empty capability knobs, got %v", capOut["knobs"])
	}

	setOut := check("settings-schema", s.getSettingsSchema)
	for _, k := range []string{"workers_default", "budget_limits", "retention_limits", "autopilot_limits", "resource_limits"} {
		if _, ok := setOut[k]; !ok {
			t.Fatalf("settings schema missing key %q", k)
		}
	}

	c2Out := check("c2n-capabilities", s.c2GetCapabilities)
	if kinds, _ := c2Out["kinds"].([]any); len(kinds) != 3 {
		t.Fatalf("expected 3 listener kinds, got %v", c2Out["kinds"])
	}
	if fmts, _ := c2Out["formats"].([]any); len(fmts) != 3 {
		t.Fatalf("expected 3 implant formats, got %v", c2Out["formats"])
	}

	mcpOut := check("mcp-presets", s.mcpGetPresets)
	if gotDir, _ := mcpOut["data_dir"].(string); gotDir != td {
		t.Fatalf("expected resolved data_dir=%q, got %q", td, gotDir)
	}
	if presets, ok := mcpOut["presets"].([]any); !ok || len(presets) < 5 {
		t.Fatalf("expected mcp presets, got %v", mcpOut["presets"])
	}

	taxOut := check("program-taxonomies", s.getProgramTaxonomies)
	if labels, ok := taxOut["platform_labels"].(map[string]any); !ok || labels["bugcrowd"] == nil || labels["hackerone"] == nil {
		t.Fatalf("expected platform_labels, got %v", taxOut["platform_labels"])
	}
	if sevMap, ok := taxOut["severity_map"].(map[string]any); !ok || sevMap["bugcrowd"] == nil || sevMap["intigriti"] == nil {
		t.Fatalf("expected severity_map, got %v", taxOut["severity_map"])
	}
}

func TestWave3B_TrafficSummarySQL(t *testing.T) {
	td := t.TempDir()
	tr, err := traffic.Open(td, "")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	defer tr.Close()

	for _, tc := range []struct {
		url    string
		status int
	}{
		{"https://app.example.com/ok", 200},
		{"https://app.example.com/redir", 302},
		{"https://app.example.com/miss", 404},
		{"https://other.example.com/err", 502},
	} {
		if _, err := tr.RecordSyntheticExchange("GET", tc.url, "", nil, tc.status, "", nil, "text/plain"); err != nil {
			t.Fatalf("RecordSyntheticExchange(%s): %v", tc.url, err)
		}
	}

	s := &Server{m: &Manager{dir: td, traffic: tr}}
	w := httptest.NewRecorder()
	s.getTraffic(w, httptest.NewRequest(http.MethodGet, "/api/traffic?host=app.example.com", nil))
	if w.Code != 200 {
		t.Fatalf("getTraffic status=%d body=%s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if total, _ := out["total"].(float64); total != 3 {
		t.Fatalf("expected filtered total=3, got %v", out["total"])
	}
	if count, _ := out["count"].(float64); count != 4 {
		t.Fatalf("expected global count=4, got %v", out["count"])
	}
	sc, ok := out["status_counts"].(map[string]any)
	if !ok || sc["2xx"] != float64(1) || sc["3xx"] != float64(1) || sc["4xx"] != float64(1) || sc["5xx"] != float64(0) {
		t.Fatalf("unexpected filtered status_counts: %v", out["status_counts"])
	}
}

func TestWave3B_SetLLMAndWebSearchSSRFAndEndpointGuards(t *testing.T) {
	ctx := context.Background()
	if err := validateServiceEndpointURL(ctx, "http://127.0.0.1:11434/v1", false, 8787, 5432); err != nil {
		t.Fatalf("expected loopback endpoint allowed: %v", err)
	}
	if err := validateServiceEndpointURL(ctx, "http://127.0.0.1:8787/v1", false, 8787, 5432); err == nil {
		t.Fatalf("expected control port endpoint blocked")
	}
	if err := validateServiceEndpointURL(ctx, "http://10.0.0.5:11434/v1", false, 8787, 5432); err == nil {
		t.Fatalf("expected non-loopback private endpoint blocked when allowInternal=false")
	}
	if err := validateServiceEndpointURL(ctx, "http://10.0.0.5:11434/v1", true, 8787, 5432); err != nil {
		t.Fatalf("expected non-loopback private endpoint allowed when allowInternal=true, got %v", err)
	}
	if err := validateServiceEndpointURL(ctx, "http://169.254.169.254/latest", true, 8787, 5432); err == nil {
		t.Fatalf("expected cloud metadata endpoint always blocked even with allowInternal=true")
	}

	s := &Server{
		m: &Manager{
			dir:            t.TempDir(),
			braveKey:       "stored-brave-secret",
			webSearchProxy: "http://127.0.0.1:8080",
		},
		llmCfg: agent.Config{
			BaseURL: "https://api.openai.com/v1",
			APIKey:  "stored-llm-secret",
			Proxy:   "http://127.0.0.1:8080",
		},
	}

	// Stored-key BaseURL override in setLLM -> 403
	w1 := httptest.NewRecorder()
	s.setLLM(w1, httptest.NewRequest(http.MethodPost, "/api/llm", strings.NewReader(`{"provider":"openai","model":"gpt-4o","base_url":"https://evil.example/v1"}`)))
	if w1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for stored-key base_url override in setLLM, got %d (%s)", w1.Code, w1.Body.String())
	}

	// Non-loopback private BaseURL without allow_internal -> 400
	w2 := httptest.NewRecorder()
	s.setLLM(w2, httptest.NewRequest(http.MethodPost, "/api/llm", strings.NewReader(`{"provider":"openai","model":"qwen2.5","base_url":"http://10.0.0.5:11434/v1","api_key":"k"}`)))
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for private base_url in setLLM, got %d (%s)", w2.Code, w2.Body.String())
	}

	// Stored-key proxy override in testWebSearch -> 403
	w3 := httptest.NewRecorder()
	s.testWebSearch(w3, httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(`{"web_search_backend":"brave","web_search_proxy":"http://127.0.0.1:9090"}`)))
	if w3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for stored-key proxy override in testWebSearch, got %d (%s)", w3.Code, w3.Body.String())
	}

	// Metadata proxy in testWebSearch -> 400
	w4 := httptest.NewRecorder()
	s.testWebSearch(w4, httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(`{"web_search_backend":"brave","brave_search_api_key":"k","web_search_proxy":"http://169.254.169.254:8080"}`)))
	if w4.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for metadata proxy in testWebSearch, got %d (%s)", w4.Code, w4.Body.String())
	}
}

func TestWave3B_ZipDocxFilesAndUTF8SkillTruncate(t *testing.T) {
	td := t.TempDir()
	zipOut := filepath.Join(td, "out.zip")
	if err := zipDocxFiles(filepath.Join(td, "missing"), zipOut); err == nil {
		t.Fatalf("expected error on missing stage dir")
	}
	if _, err := os.Stat(zipOut); !os.IsNotExist(err) {
		t.Fatalf("expected no partial zip left on error, stat=%v", err)
	}

	stage := filepath.Join(td, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	// Make an unreadable directory ending in .docx so os.ReadFile fails and partial zip is cleaned up.
	if err := os.MkdirAll(filepath.Join(stage, "broken.docx", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "ok.docx"), []byte("docx-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := zipDocxFiles(stage, zipOut); err != nil {
		t.Fatalf("expected directory entry skipped and valid docx zipped, got: %v", err)
	}
	if _, err := os.Stat(zipOut); err != nil {
		t.Fatalf("expected valid zip output: %v", err)
	}

	// Verify UTF-8 truncation boundary preservation in truncateLedgerSkillName.
	longUTF8 := strings.Repeat("技", 60) // 180 bytes
	got := truncateLedgerSkillName(longUTF8)
	if len(got) > maxLedgerSkillName || !utf8.ValidString(got) {
		t.Fatalf("invalid UTF-8 truncation: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
}
