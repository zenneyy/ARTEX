package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWorkerTools_IncludesWebHunter(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expected := map[string]bool{
		"web_crawl_spa":              false,
		"web_burp_proxy_history":     false,
		"web_burp_send_repeater":     false,
		"web_burp_active_scan":       false,
		"web_burp_poll_collaborator": false,
		"web_burp_get_issues":        false,
	}

	for _, tool := range tools {
		if _, ok := expected[tool.Name()]; ok {
			expected[tool.Name()] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("WorkerTools() missing expected web hunter tool: %s", name)
		}
	}
}

func TestSpecialistTools_WebHunterBinding(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")

	// 1. RoleRecon must include web crawl and burp tools
	reconTools := ts.SpecialistTools(RoleRecon)
	reconNames := make(map[string]bool)
	for _, tool := range reconTools {
		reconNames[tool.Name()] = true
	}

	for _, name := range []string{"web_crawl_spa", "web_burp_proxy_history", "web_burp_active_scan", "web_burp_poll_collaborator", "web_burp_get_issues"} {
		if !reconNames[name] {
			t.Errorf("RoleRecon missing expected tool: %s", name)
		}
	}

	// 2. RoleExploitArchitect must include repeater and collaborator tools
	archTools := ts.SpecialistTools(RoleExploitArchitect)
	archNames := make(map[string]bool)
	for _, tool := range archTools {
		archNames[tool.Name()] = true
	}

	for _, name := range []string{"web_burp_send_repeater", "web_burp_poll_collaborator", "web_burp_get_issues"} {
		if !archNames[name] {
			t.Errorf("RoleExploitArchitect missing expected tool: %s", name)
		}
	}
}

func TestWebBurpTools_Execution(t *testing.T) {
	ts := NewToolSet(nil, "burp-test")

	// Test web_burp_proxy_history
	histTool := ts.webBurpProxyHistory()
	res, err := histTool.Call(context.Background(), json.RawMessage(`{"limit": 5}`), nil)
	if err != nil {
		t.Fatalf("web_burp_proxy_history failed: %v", err)
	}
	flattened := res.Flatten()
	if len(flattened) == 0 {
		t.Fatalf("expected non-empty response from web_burp_proxy_history")
	}

	// Test web_burp_get_issues
	issTool := ts.webBurpGetIssues()
	resIss, err := issTool.Call(context.Background(), json.RawMessage(`{"url_prefix": "http://127.0.0.1"}`), nil)
	if err != nil {
		t.Fatalf("web_burp_get_issues failed: %v", err)
	}
	flattenedIss := resIss.Flatten()
	if len(flattenedIss) == 0 {
		t.Errorf("empty output from web_burp_get_issues")
	}
}

func TestWebCrawlSPA_Execution(t *testing.T) {
	// Spin up local HTTP server with dynamic HTML & tokens
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>WebHunter SPA Test</title></head>
<body>
    <a href="/subroute">Subroute</a>
    <form action="/login" method="POST">
        <input name="email" type="email" value="tester@artex.local">
        <button type="submit">Submit</button>
    </form>
    <script>
        localStorage.setItem("session", "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoidGVzdGVyIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    </script>
</body>
</html>`))
	})
	mux.HandleFunc("/subroute", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!DOCTYPE html><html><body><h1>Subroute</h1></body></html>`))
	})

	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	defer server.Close()

	time.Sleep(100 * time.Millisecond)

	tmpDir := t.TempDir()
	outJSON := filepath.Join(tmpDir, "test_crawl.json")

	ts := NewToolSet(nil, "crawl-test")
	crawlTool := ts.webCrawlSPA()

	input := fmt.Sprintf(`{
		"url": "http://127.0.0.1:%d/",
		"depth": 2,
		"max_pages": 3,
		"proxy": "",
		"out_json": %q
	}`, port, outJSON)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	res, err := crawlTool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("web_crawl_spa Call failed: %v", err)
	}

	flattened := res.Flatten()
	if len(flattened) == 0 {
		t.Fatalf("web_crawl_spa returned empty result")
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(flattened), &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v (raw: %s)", err, flattened)
	}

	if parsed["status"] != "success" {
		t.Errorf("expected status 'success', got %v", parsed["status"])
	}

	if _, err := os.Stat(outJSON); os.IsNotExist(err) {
		t.Errorf("manifest file %s was not generated", outJSON)
	}
}
