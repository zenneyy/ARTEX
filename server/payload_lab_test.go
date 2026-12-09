package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPayloadLabBuildScanAndDownload(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	defer s.Shutdown()
	taskID := createC2TestTask(t, s)
	tok, _ := signTestJWT(s)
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

	code, tpl, _ := do("GET", "/api/payload-lab/templates", nil)
	if code != 200 {
		t.Fatalf("templates: %d", code)
	}
	if list, _ := tpl["templates"].([]any); len(list) == 0 {
		t.Fatal("no templates")
	}

	code, out, raw := do("POST", "/api/payload-lab/build", map[string]any{
		"task_id": taskID, "template": "php-eval", "params": map[string]string{"param": "c"},
	})
	if code != 200 {
		t.Fatalf("build: %d %s", code, raw)
	}
	result, _ := out["result"].(map[string]any)
	if sha, _ := result["sha256"].(string); len(sha) != 64 {
		t.Fatalf("sha: %v", result)
	}
	scan, _ := result["scan"].(map[string]any)
	if scan["clean"] != true {
		t.Fatalf("clean template flagged: %v", scan)
	}
	build, _ := out["build"].(map[string]any)
	id := int64(build["id"].(float64))

	code, _, body := do("GET", "/api/payload-lab/builds/"+c2Itoa(int(id))+"/download", nil)
	if code != 200 || !containsAll(body, "eval") {
		t.Fatalf("download: %d", code)
	}

	// 平台标识必须被自检闸门拦住，且不落盘。
	code, _, _ = do("POST", "/api/payload-lab/build", map[string]any{
		"task_id": taskID, "template": "py-exec", "params": map[string]string{"url": "https://pojun.example/x"},
	})
	if code != 400 {
		t.Fatalf("platform marker should be rejected, got %d", code)
	}

	code, _, _ = do("POST", "/api/payload-lab/scan", map[string]any{"source": "-----BEGIN PRIVATE KEY-----"})
	if code != 200 {
		t.Fatalf("scan: %d", code)
	}
}

// 自检闸门的落盘约束：产物只允许出现在 <data>/payloads/<day>/<sha>.<ext>，
// 下载路径防穿越（path 里带 .. 的记录必须被拒）。
func TestPayloadLabDownloadPathTraversalRejected(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	defer s.Shutdown()
	createC2TestTask(t, s)
	tok, _ := signTestJWT(s)

	// 直接种一条带穿越路径的构建记录（绕过 buildPayload 的写入路径）。
	if err := m.PG().CreatePayloadBuild(&db.PayloadBuild{Path: "../../outside/evil.php",
		Template: "evil", SHA256: "traversal"}); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := m.PG().QueryRow(`SELECT id FROM payload_builds WHERE path LIKE '%outside%' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/payload-lab/builds/"+c2Itoa(int(id))+"/download", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("traversal path must be rejected with 400, got %d", rec.Code)
	}
	// 目标文件确实不存在（没有写到 data 目录之外）。
	if _, err := os.Stat(filepath.Join(filepath.Dir(td), "outside")); !os.IsNotExist(err) {
		t.Fatal("payload write escaped the data dir")
	}
}
