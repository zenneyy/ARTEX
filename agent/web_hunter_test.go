package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/port_oast"
)

func TestWorkerTools_IncludesWebHunter(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expected := map[string]bool{
		"web_crawl_spa":                  false,
		"web_burp_status":                false,
		"web_burp_proxy_history":         false,
		"web_burp_websocket_history":     false,
		"web_burp_send_repeater":         false,
		"web_burp_send_intruder":         false,
		"web_burp_active_scan":           false,
		"web_burp_scan_status":           false,
		"web_burp_generate_collaborator": false,
		"web_burp_poll_collaborator":     false,
		"web_burp_get_issues":            false,
		"web_burp_sync_scope":            false,
		"web_burp_decode_encode":         false,
		"web_burp_intruder_run":          false,
		"web_burp_organizer":             false,
		"web_burp_proxy_intercept":       false,
		"web_burp_compare":               false,
		"web_burp_analyze_tokens":        false,
		"web_burp_list_bchecks":          false,
		"web_burp_verify_issue":          false,
		"web_burp_extract_principals":    false,
		"web_burp_audit_jwt":             false,
		"web_burp_audit_graphql_ws":      false,
		"web_burp_coverage_sync":         false,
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

	for _, name := range []string{
		"web_crawl_spa", "web_burp_status", "web_burp_sync_scope",
		"web_burp_proxy_history", "web_burp_websocket_history",
		"web_burp_active_scan", "web_burp_scan_status",
		"web_burp_generate_collaborator", "web_burp_poll_collaborator", "web_burp_get_issues",
		"web_burp_decode_encode", "web_burp_organizer", "web_burp_proxy_intercept",
		"web_burp_compare", "web_burp_analyze_tokens", "web_burp_list_bchecks",
		"web_burp_verify_issue", "web_burp_extract_principals",
		"web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_burp_coverage_sync",
	} {
		if !reconNames[name] {
			t.Errorf("RoleRecon missing expected tool: %s", name)
		}
	}

	// 2. RoleExploitArchitect must include repeater, intruder, status and collaborator tools
	archTools := ts.SpecialistTools(RoleExploitArchitect)
	archNames := make(map[string]bool)
	for _, tool := range archTools {
		archNames[tool.Name()] = true
	}

	for _, name := range []string{
		"web_burp_status", "web_burp_send_repeater", "web_burp_send_intruder",
		"web_burp_scan_status", "web_burp_generate_collaborator",
		"web_burp_poll_collaborator", "web_burp_get_issues",
		"web_burp_decode_encode", "web_burp_intruder_run", "web_burp_organizer",
		"web_burp_proxy_intercept", "web_burp_compare", "web_burp_analyze_tokens", "web_burp_list_bchecks",
		"web_burp_verify_issue", "web_burp_extract_principals",
		"web_burp_audit_jwt", "web_burp_audit_graphql_ws", "web_burp_coverage_sync",
	} {
		if !archNames[name] {
			t.Errorf("RoleExploitArchitect missing expected tool: %s", name)
		}
	}
}

func TestWebBurpTools_Execution(t *testing.T) {
	t.Cleanup(func() { resetBurpCircuitForTask(0) })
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

func TestWebBurpTools_LiveRESTAndOfficialMCPEndToEnd(t *testing.T) {
	// Mock Burp Suite Pro REST API (:1337) & Official Burp MCP Streamable HTTP (:9876/mcp)
	var seenAuthHeader string
	restMux := http.NewServeMux()
	restMux.HandleFunc("/v0.1/knowledge_base/issue_definitions", func(w http.ResponseWriter, r *http.Request) {
		seenAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"issue_type_id":1,"name":"SQL injection"}]`))
	})
	restMux.HandleFunc("/v0.1/scan", func(w http.ResponseWriter, r *http.Request) {
		seenAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Location", "/v0.1/scan/scan-42")
		w.WriteHeader(http.StatusCreated)
	})
	restMux.HandleFunc("/v0.1/scan/scan-42", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"scan_status": "succeeded",
			"scan_metrics": {"crawl_requests_made": 12, "audit_requests_made": 88},
			"issue_events": [{
				"issue": {
					"name": "SQL injection",
					"origin": "https://api.example.com",
					"path": "/v1/users?id=1",
					"severity": "High",
					"confidence": "Certain",
					"description": "Blind SQL injection verified."
				}
			}]
		}`))
	})
	restSrv := &http.Server{Handler: restMux}
	restLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go restSrv.Serve(restLn)
	defer restSrv.Close()

	mcpMux := http.NewServeMux()
	mcpMux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var rpc struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rpc)
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch rpc.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{}}
		case "tools/list":
			result = map[string]any{"tools": []map[string]any{
				{"name": "get_proxy_http_history"},
				{"name": "send_http1_request"},
				{"name": "set_project_options"},
			}}
		case "tools/call":
			name, _ := rpc.Params["name"].(string)
			switch name {
			case "get_proxy_http_history", "get_proxy_http_history_regex":
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": `[{"url":"https://api.example.com/v1/users","method":"GET","status_code":200,"request":"GET /v1/users HTTP/1.1\r\nHost: api.example.com\r\n\r\n"}]`}}}
			case "send_http1_request":
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "HTTP/1.1 200 OK\r\n\r\nok"}}}
			case "set_project_options":
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "updated"}}}
			default:
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "[]"}}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
	})
	mcpSrv := &http.Server{Handler: mcpMux}
	mcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go mcpSrv.Serve(mcpLn)
	defer mcpSrv.Close()

	stateFile := filepath.Join(t.TempDir(), "burp_state.json")
	t.Setenv("BURP_REST_URL", fmt.Sprintf("http://%s", restLn.Addr().String()))
	t.Setenv("BURP_MCP_URL", fmt.Sprintf("http://%s/mcp", mcpLn.Addr().String()))
	t.Setenv("BURP_API_KEY", "test-secret-burp-key")
	// Inject deterministic public DNS resolution for example.com in offline/split-DNS test environments
	// while keeping production strict fail-closed DNS enforcement untouched.
	origLookup := proxyLookupIPFn
	proxyLookupIPFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if strings.EqualFold(host, "api.example.com") || strings.EqualFold(host, "example.com") {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		}
		return origLookup(ctx, host)
	}
	t.Cleanup(func() { proxyLookupIPFn = origLookup })
	_ = stateFile

	ts := NewToolSet(nil, "burp-e2e")
	ctx := context.Background()

	// 1. web_burp_status discovers both REST & Official MCP with Bearer API key passed safely via stdin
	stRes, err := ts.webBurpStatus().Call(ctx, json.RawMessage(`{"refresh_mcp_tools":true}`), nil)
	if err != nil {
		t.Fatalf("web_burp_status failed: %v", err)
	}
	var stMap map[string]any
	if err := json.Unmarshal([]byte(stRes.Flatten()), &stMap); err != nil || stMap["status"] != "ready" {
		t.Fatalf("unexpected web_burp_status result: %s (err=%v)", stRes.Flatten(), err)
	}
	if seenAuthHeader != "Bearer test-secret-burp-key" {
		t.Fatalf("expected BURP_API_KEY over stdin to send Bearer auth header cleanly, got %q", seenAuthHeader)
	}

	// 2. web_burp_active_scan -> web_burp_scan_status -> web_burp_get_issues reads stock REST issue_events!
	scanRes, err := ts.webBurpActiveScan().Call(ctx, json.RawMessage(`{"target_url":"https://api.example.com/v1/users","scan_config":"deep"}`), nil)
	if err != nil {
		t.Fatalf("web_burp_active_scan failed: %v", err)
	}
	var scanMap map[string]any
	if err := json.Unmarshal([]byte(scanRes.Flatten()), &scanMap); err != nil || scanMap["task_id"] != "scan-42" {
		t.Fatalf("unexpected scan response: %s", scanRes.Flatten())
	}

	pollRes, err := ts.webBurpScanStatus().Call(ctx, json.RawMessage(`{"task_id":"scan-42"}`), nil)
	if err != nil {
		t.Fatalf("web_burp_scan_status failed: %v", err)
	}
	if !bytes.Contains([]byte(pollRes.Flatten()), []byte(`"succeeded"`)) {
		t.Fatalf("expected scan_status succeeded in %s", pollRes.Flatten())
	}

	issRes, err := ts.webBurpGetIssues().Call(ctx, json.RawMessage(`{"task_id":"scan-42"}`), nil)
	if err != nil {
		t.Fatalf("web_burp_get_issues failed: %v", err)
	}
	var issMap map[string]any
	if err := json.Unmarshal([]byte(issRes.Flatten()), &issMap); err != nil || int(issMap["total_issues"].(float64)) != 1 {
		t.Fatalf("expected 1 issue harvested from REST scan_task issue_events, got %s", issRes.Flatten())
	}

	// 3. web_burp_sync_scope pushes wildcard regex to Official MCP set_project_options
	syncRes, err := ts.webBurpSyncScope().Call(ctx, json.RawMessage(`{"in_scope_domains":["*.example.com","example.com"]}`), nil)
	if err != nil {
		t.Fatalf("web_burp_sync_scope failed: %v", err)
	}
	var syncMap map[string]any
	if err := json.Unmarshal([]byte(syncRes.Flatten()), &syncMap); err != nil || syncMap["applied_live"] != true {
		t.Fatalf("expected live Burp scope sync via MCP, got %s", syncRes.Flatten())
	}
}

func TestWebHunter_ScopeEnforcementAndPhaseBTools(t *testing.T) {
	ts := NewToolSet(nil, "scope-test")
	ts.taskID = 99001
	t.Cleanup(func() { CleanupTaskBountyGovernor(99001) })
	gov := getOrInitTaskBountyGovernor(ts.taskID)

	if err := gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "StrictScopeTest",
		InScopeDomains:     []string{"*.target.com"},
		OutOfScopeDomains:  []string{"blocked.target.com"},
		DisallowPrivateIPs: true,
		EnforceRateLimit:   false,
	}); err != nil {
		t.Fatalf("SetPolicy failed: %v", err)
	}

	tmpDir := t.TempDir()
	epPath := filepath.Join(tmpDir, "endpoints.json")
	if err := os.WriteFile(epPath, []byte(`{"endpoints":[{"url":"https://blocked.target.com/admin"}]}`), 0644); err != nil {
		t.Fatalf("write endpoints.json: %v", err)
	}

	ctx := context.Background()

	cases := []struct {
		name string
		call func() (string, error)
	}{
		{"web_crawl_spa", func() (string, error) {
			r, err := ts.webCrawlSPA().Call(ctx, json.RawMessage(`{"url":"https://blocked.target.com/app"}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_send_repeater", func() (string, error) {
			r, err := ts.webBurpSendRepeater().Call(ctx, json.RawMessage(`{"raw_request":"GET / HTTP/1.1\r\nHost: blocked.target.com\r\n\r\n","target_host":"blocked.target.com","use_https":true}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_send_intruder", func() (string, error) {
			r, err := ts.webBurpSendIntruder().Call(ctx, json.RawMessage(`{"raw_request":"GET / HTTP/1.1\r\nHost: evil.org\r\n\r\n","target_host":"evil.org"}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_active_scan", func() (string, error) {
			r, err := ts.webBurpActiveScan().Call(ctx, json.RawMessage(`{"target_url":"https://api.target.com/v1","urls":["https://blocked.target.com/v1"]}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_intruder_run", func() (string, error) {
			r, err := ts.webBurpIntruderRun().Call(ctx, json.RawMessage(`{"raw_request":"GET /§1§ HTTP/1.1\r\nHost: evil.org\r\n\r\n","target_host":"evil.org","payload_sets":[["a"]]}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_compare", func() (string, error) {
			r, err := ts.webBurpCompare().Call(ctx, json.RawMessage(`{"request_a":{"raw_request":"GET / HTTP/1.1\r\nHost: evil.org\r\n\r\n","target_host":"evil.org"}}`), nil)
			return r.Flatten(), err
		}},
		{"web_crawl_state_graph", func() (string, error) {
			r, err := ts.webCrawlStateGraph().Call(ctx, json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`), nil)
			return r.Flatten(), err
		}},
		{"web_pivot_cloud_ssrf", func() (string, error) {
			r, err := ts.webPivotCloudSSRF().Call(ctx, json.RawMessage(`{"url":"https://blocked.target.com/fetch"}`), nil)
			return r.Flatten(), err
		}},
		{"web_test_auth_matrix", func() (string, error) {
			b, _ := json.Marshal(map[string]any{"endpoints_json": epPath, "roles_config": "{}"})
			r, err := ts.webTestAuthMatrix().Call(ctx, json.RawMessage(b), nil)
			return r.Flatten(), err
		}},
		{"web_test_race_condition", func() (string, error) {
			r, err := ts.webTestRaceCondition().Call(ctx, json.RawMessage(`{"url":"https://blocked.target.com/redeem"}`), nil)
			return r.Flatten(), err
		}},
		{"web_audit_endpoint_access", func() (string, error) {
			r, err := ts.webAuditEndpointAccess().Call(ctx, json.RawMessage(`{"url":"https://blocked.target.com/me","owner_headers":{"Cookie":"a=1"}}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_verify_issue", func() (string, error) {
			r, err := ts.webBurpVerifyIssue().Call(ctx, json.RawMessage(`{"issue_type":"cors","url":"https://blocked.target.com/me"}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_audit_jwt", func() (string, error) {
			r, err := ts.webBurpAuditJWT().Call(ctx, json.RawMessage(`{"token":"a.b.c","replay_url":"https://blocked.target.com/me"}`), nil)
			return r.Flatten(), err
		}},
		{"web_burp_audit_graphql_ws", func() (string, error) {
			r, err := ts.webBurpAuditGraphQLWS().Call(ctx, json.RawMessage(`{"mode":"websocket","url":"wss://blocked.target.com/ws"}`), nil)
			return r.Flatten(), err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := tc.call()
			if err != nil {
				t.Fatalf("%s returned error: %v", tc.name, err)
			}
			if !strings.Contains(out, "Bounty RoE") && !strings.Contains(out, "拦截") {
				t.Fatalf("%s did not return scope block error, got: %s", tc.name, out)
			}
		})
	}

	// Verify local Phase B Go wrappers execute cleanly
	decRes, err := ts.webBurpDecodeEncode().Call(ctx, json.RawMessage(`{"action":"mutate_base64_json","data":"/eval/x/eyJyb2xlIjoidXNlciJ9","mutations":{"role":"admin"}}`), nil)
	if err != nil || decRes.IsError || (!strings.Contains(decRes.Flatten(), `"role":"admin"`) && !strings.Contains(decRes.Flatten(), `"role": "admin"`)) {
		t.Fatalf("web_burp_decode_encode unexpected: %s (err=%v isErr=%v)", decRes.Flatten(), err, decRes.IsError)
	}

	bcheckRes, err := ts.webBurpListBChecks().Call(ctx, json.RawMessage(`{"include_source":false}`), nil)
	if err != nil || bcheckRes.IsError || !strings.Contains(bcheckRes.Flatten(), "base64_path_json_probe.bcheck") {
		t.Fatalf("web_burp_list_bchecks unexpected: %s (err=%v isErr=%v)", bcheckRes.Flatten(), err, bcheckRes.IsError)
	}
}

type stubSyntheticRecorder struct {
	recorded int
}

func (s *stubSyntheticRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return &db.RecordedFinding{}, nil
}

func (s *stubSyntheticRecorder) RecordSyntheticExchange(method, rawURL, reqHead string, reqBody []byte, status int, respHead string, respBody []byte, contentType string) (string, error) {
	s.recorded++
	return fmt.Sprintf("syn-%d", s.recorded), nil
}

func TestWebHunter_PhaseCChainsOODAAndSyntheticEvidence(t *testing.T) {
	// 1. Verify OODA stagnation cycles through pivot_to_burp_manual_repeater_and_oob -> RoleExploitArchitect
	tb := NewTaskBlackboard(99002)
	for i := 0; i < 4; i++ {
		tb.RecordRound(0, 0)
	}
	stag := tb.StagnationInfo()
	if !stag.IsPlateaued || stag.SuggestedPivot != "pivot_to_burp_manual_repeater_and_oob" {
		t.Fatalf("expected pivot_to_burp_manual_repeater_and_oob, got %+v", stag)
	}
	decision := NewOODALoopEngine().Evaluate(BlackboardSnapshot{Stagnation: stag}, 0, 0)
	if decision.TargetSpecialist != RoleExploitArchitect {
		t.Fatalf("expected RoleExploitArchitect decision, got %s", decision.TargetSpecialist)
	}

	// 2. Verify live web_burp_verify_issue promotes Primitive confidence + archives synthetic traffic_refs
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"email":"admin@target.local"}`))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "verify-e2e")
	ts.taskID = 99003
	if _, serr := SetTaskBountyPolicy(99003, guard.BountyScopePolicy{
		ProgramName:     "web-hunter-e2e-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	t.Cleanup(func() { CleanupTaskBountyGovernor(99003) })
	rec := &stubSyntheticRecorder{}
	ts.SetFindingRecorder(rec)

	pg := ts.PrimitiveGraph()
	prim := pg.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "Candidate CORS reflection",
		Confidence: "tentative",
	})

	t.Setenv("BURP_PROXY_URL", "http://127.0.0.1:9")
	args, _ := json.Marshal(map[string]any{
		"issue_type":   "cors",
		"url":          srv.URL + "/me",
		"headers":      map[string]any{"Cookie": "sess=abc"},
		"primitive_id": prim.ID,
	})
	res, err := ts.webBurpVerifyIssue().Call(context.Background(), json.RawMessage(args), nil)
	if err != nil || res.IsError {
		t.Fatalf("web_burp_verify_issue failed: err=%v isErr=%v out=%s", err, res.IsError, res.Flatten())
	}
	var outMap map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &outMap); err != nil {
		t.Fatalf("invalid verify json: %v (%s)", err, res.Flatten())
	}
	if outMap["verdict"] != "verified" || outMap["primitive_updated"] != "verified" {
		t.Fatalf("expected verified + promoted primitive, got %s", res.Flatten())
	}
	updated, ok := pg.Get(prim.ID)
	if !ok || updated.Confidence != "verified" || updated.State != "active" {
		t.Fatalf("expected primitive confidence=verified state=active, got %+v", updated)
	}
	if rec.recorded < 2 {
		t.Fatalf("expected baseline + proof transcripts recorded into SyntheticTrafficRecorder, got %d", rec.recorded)
	}
}

func TestWebHunter_PerTaskBurpCircuitBreakerIsolation(t *testing.T) {
	resetBurpCircuitForTask(0)
	tsA := NewToolSet(nil, "circuit-a")
	tsA.taskID = 99101
	tsB := NewToolSet(nil, "circuit-b")
	tsB.taskID = 99102
	t.Cleanup(func() {
		resetBurpCircuitForTask(99101)
		resetBurpCircuitForTask(99102)
	})

	tripBurpCircuit(tsA, "burp_status", "connection refused")
	if !tsA.isBurpCircuitOpen() {
		t.Fatalf("expected task A circuit to be open")
	}
	if tsB.isBurpCircuitOpen() {
		t.Fatalf("task A tripping Burp circuit must not open task B circuit")
	}
	if isBurpCircuitOpen() {
		t.Fatalf("task-scoped Burp circuit trip must not trip global circuit")
	}

	resetBurpCircuitForTask(99101)
	if tsA.isBurpCircuitOpen() {
		t.Fatalf("expected task A circuit to reset cleanly")
	}
}

func TestWebHunter_ClassifyBurpIssueForGraph_Classes(t *testing.T) {
	cases := []struct {
		name string
		want PrimitiveClass
	}{
		{"Cross-site scripting (reflected)", ClassXSS},
		{"Stored XSS via comment", ClassXSS},
		{"Web Cache Poisoning via X-Forwarded-Host", ClassCachePoisoning},
		{"HTTP Request Smuggling CL.TE", ClassSmugglingDesync},
		{"CRLF Response Splitting", ClassSmugglingDesync},
		{"Coupon Race Condition", ClassRaceCondition},
	}
	for _, tc := range cases {
		got, _, _ := classifyBurpIssueForGraph(tc.name, "https://example.com/app")
		if got != tc.want {
			t.Fatalf("classifyBurpIssueForGraph(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWebHunter_TryUnifiedBurpFailover_SitemapWireAndTLSOptIn(t *testing.T) {
	ts := NewToolSet(nil, "failover-test")
	ts.taskID = 99103
	rt := NewCRSRuntime(99103, nil)
	ts.AttachCRSRuntime(rt)
	t.Cleanup(func() {
		rt.Close()
		CleanupTaskBountyGovernor(99103)
	})
	_ = getOrInitTaskBountyGovernor(99103).SetPolicy(guard.BountyScopePolicy{
		ProgramName:     "failover-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	})

	rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: "http://127.0.0.1:8080/api/v1/users"})
	rt.QueueEndpoint(CRSSeedEndpoint{Method: "POST", URL: "http://127.0.0.1:8080/api/v1/orders"})
	rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: "http://127.0.0.1:8080/admin/health"})

	smRes, ok := ts.tryUnifiedBurpFailover(context.Background(), "burp_get_sitemap", map[string]any{
		"url_prefix": "http://127.0.0.1:8080/api/v1",
		"limit":      float64(1),
	})
	if !ok {
		t.Fatalf("expected burp_get_sitemap failover to succeed")
	}
	var smMap map[string]any
	if err := json.Unmarshal([]byte(smRes.Flatten()), &smMap); err != nil {
		t.Fatalf("invalid sitemap json: %v", err)
	}
	eps, _ := smMap["endpoints"].([]any)
	if len(eps) != 1 || !strings.Contains(fmt.Sprint(eps[0]), "/api/v1/") {
		t.Fatalf("expected url_prefix + limit=1 honored, got %+v", eps)
	}

	// Verify burp_send_repeater failover preserves raw_bytes_b64 + http_version
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotWire := make(chan string, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		gotWire <- string(buf[:n])
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	tcpPort := ln.Addr().(*net.TCPAddr).Port
	b64 := base64.StdEncoding.EncodeToString([]byte("POST /wire HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wire: kept\r\n\r\n"))
	repRes, okRep := ts.tryUnifiedBurpFailover(context.Background(), "burp_send_repeater", map[string]any{
		"target_host":   "127.0.0.1",
		"target_port":   float64(tcpPort),
		"use_https":     false,
		"raw_bytes_b64": b64,
		"http_version":  "1.1",
	})
	if !okRep {
		t.Fatalf("expected burp_send_repeater raw_bytes_b64 failover to run")
	}
	if !strings.Contains(repRes.Flatten(), "artex_native_raw_wire_failover") {
		t.Fatalf("expected raw wire engine, got %s", repRes.Flatten())
	}
	if !strings.Contains(<-gotWire, "X-Wire: kept") {
		t.Fatalf("expected raw wire payload preserved")
	}

	// Verify TLS verification is strict by default and succeeds only with opt-in
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer tlsSrv.Close()
	tu, _ := url.Parse(tlsSrv.URL)
	thost, tportStr, _ := net.SplitHostPort(tu.Host)
	tport := 0
	for _, ch := range tportStr {
		tport = tport*10 + int(ch-'0')
	}

	strictRes, _ := ts.executeNativeRepeaterFailoverWithWire(context.Background(), "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "", thost, tport, true, "1.1")
	if !strings.Contains(strictRes.Flatten(), `"error"`) {
		t.Fatalf("expected self-signed TLS to fail without insecure opt-in, got %s", strictRes.Flatten())
	}
	optInRes, _ := ts.executeNativeRepeaterFailoverWithWire(withRepeaterInsecureTLS(context.Background(), true), "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "", thost, tport, true, "1.1")
	if !strings.Contains(optInRes.Flatten(), `"status_code":200`) {
		t.Fatalf("expected self-signed TLS to succeed with insecure opt-in, got %s", optInRes.Flatten())
	}
}

func TestWebHunter_ActiveScanFailover_DrainsCRSOver8AndCustomParams(t *testing.T) {
	var mu sync.Mutex
	hitPaths := map[string]bool{}
	hitCustomParam := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hitPaths[r.Method+" "+r.URL.Path] = true
		if r.URL.Path == "/ep10" && r.URL.Query().Get("custom_filter") != "" {
			hitCustomParam = true
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "activescan-drain")
	ts.taskID = 99104
	rt := NewCRSRuntime(99104, nil)
	ts.AttachCRSRuntime(rt)
	t.Cleanup(func() {
		rt.Close()
		CleanupTaskBountyGovernor(99104)
	})
	_ = getOrInitTaskBountyGovernor(99104).SetPolicy(guard.BountyScopePolicy{
		ProgramName:     "drain-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	})

	for i := 1; i <= 10; i++ {
		params := []string{"p"}
		method := "GET"
		if i == 10 {
			params = []string{"custom_filter"}
			method = "POST"
		}
		rt.QueueEndpoint(CRSSeedEndpoint{
			Method: method,
			URL:    fmt.Sprintf("%s/ep%d", srv.URL, i),
			Params: params,
		})
	}

	res, err := ts.executeNativeActiveScanFailover(context.Background(), srv.URL+"/primary", nil)
	if err != nil {
		t.Fatalf("executeNativeActiveScanFailover failed: %v", err)
	}
	var outMap map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &outMap); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, res.Flatten())
	}
	audited, _ := outMap["audited"].(float64)
	if int(audited) < 11 {
		t.Fatalf("expected >= 11 audited endpoints (1 primary + 10 CRS drained, no 8-URL cap), got %v (%s)", audited, res.Flatten())
	}
	mu.Lock()
	defer mu.Unlock()
	if !hitPaths["POST /ep10"] {
		t.Fatalf("expected 10th CRS endpoint with POST method to be audited, hits=%v", hitPaths)
	}
	if !hitCustomParam {
		t.Fatalf("expected custom_filter parameter on /ep10 to be probed instead of static q/id")
	}
	if len(rt.SnapshotEndpoints()) != 0 {
		t.Fatalf("expected CRSRuntime endpoints to be drained, remaining=%d", len(rt.SnapshotEndpoints()))
	}
}

func TestWebHunter_PlaywrightSlotReleasedBeforeCrawl(t *testing.T) {
	ts := NewToolSet(nil, "pw-slot")
	ts.taskID = 99105
	ts.programMaxConcurrent = 1
	t.Cleanup(func() { CleanupTaskBountyGovernor(99105) })
	_ = getOrInitTaskBountyGovernor(99105).SetPolicy(guard.BountyScopePolicy{
		ProgramName:     "pw-slot-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	})

	rel, err := ts.preflightProgramHTTP(context.Background(), "GET", "http://127.0.0.1:8080/app")
	if err != nil {
		t.Fatalf("preflightProgramHTTP failed: %v", err)
	}
	rel()

	// After release, another caller with maxConcurrent=1 must immediately acquire the slot without blocking.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	rel2, err2 := ts.preflightProgramHTTP(ctx, "GET", "http://127.0.0.1:8080/app2")
	if err2 != nil {
		t.Fatalf("expected slot released and re-acquirable immediately: %v", err2)
	}
	rel2()
}

func TestWebHunter_DiagnosticNoCircuitTripAndOASTFallbackAndDryRunPreflight(t *testing.T) {
	// 1. "diagnostic" status must NOT trip the Burp circuit breaker, and burp_generate_collaborator
	// diagnostic fallback must mint an ARTEX port_oast canary.
	o, err := port_oast.Open(&memOASTStore{}, port_oast.Config{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("port_oast.Open: %v", err)
	}
	defer o.Close()
	prevOAST := getOAST()
	SetOAST(o)
	t.Cleanup(func() { SetOAST(prevOAST) })

	ts := NewToolSet(nil, "diag-oast-test")
	ts.taskID = 99106
	resetBurpCircuitForTask(ts.taskID)
	t.Cleanup(func() {
		resetBurpCircuitForTask(ts.taskID)
		CleanupTaskBountyGovernor(ts.taskID)
	})
	t.Setenv("BURP_REST_URL", "http://127.0.0.1:9")
	t.Setenv("BURP_MCP_URL", "http://127.0.0.1:9")

	if isBurpConnectivityFailure("diagnostic", map[string]any{"status": "diagnostic"}) {
		t.Fatal("diagnostic status must never be classified as a Burp connectivity failure")
	}

	collabRes, err := ts.webBurpGenerateCollaborator().Call(context.Background(), json.RawMessage(`{"custom_label":"diag-test"}`), nil)
	if err != nil {
		t.Fatalf("web_burp_generate_collaborator error: %v", err)
	}
	flat := collabRes.Flatten()
	if !strings.Contains(flat, `"artex_native_oast_failover"`) || !strings.Contains(flat, `"payload_id"`) {
		t.Fatalf("expected diagnostic fallback to mint port_oast canary, got: %s", flat)
	}
	if ts.isBurpCircuitOpen() {
		t.Fatal("diagnostic collaborator response must not open Burp circuit breaker")
	}

	// 2. Dry-Run & preflightProgramHTTP consistency across webBurpActiveScan, webBurpVerifyIssue, authRequest, and apiContract.
	_ = getOrInitTaskBountyGovernor(ts.taskID).SetPolicy(guard.BountyScopePolicy{
		ProgramName:     "dryrun-lab",
		InScopeDomains:  []string{"example.com"},
		AllowPrivateLab: false,
	})
	ts.SetProgramProfile(&db.ProgramProfile{
		DryRun:   true,
		Excluded: []string{"/admin"},
	})
	ctx := context.Background()

	scanRes, _ := ts.webBurpActiveScan().Call(ctx, json.RawMessage(`{"target_url":"https://example.com/api"}`), nil)
	if !strings.Contains(scanRes.Flatten(), "Dry-Run") && !strings.Contains(scanRes.Flatten(), "dry-run") {
		t.Fatalf("expected web_burp_active_scan to enforce dryRun, got: %s", scanRes.Flatten())
	}

	verRes, _ := ts.webBurpVerifyIssue().Call(ctx, json.RawMessage(`{"issue_type":"idor","url":"https://example.com/api","method":"POST"}`), nil)
	if !strings.Contains(verRes.Flatten(), "dry-run") {
		t.Fatalf("expected web_burp_verify_issue POST under dryRun to be blocked by preflightProgramHTTP, got: %s", verRes.Flatten())
	}

	verExcl, _ := ts.webBurpVerifyIssue().Call(ctx, json.RawMessage(`{"issue_type":"cors","url":"https://example.com/admin/users","method":"GET"}`), nil)
	if !strings.Contains(verExcl.Flatten(), "excluded") {
		t.Fatalf("expected web_burp_verify_issue GET on excluded path to be blocked by preflightProgramHTTP, got: %s", verExcl.Flatten())
	}

	verSQLiGet, _ := ts.webBurpVerifyIssue().Call(ctx, json.RawMessage(`{"issue_type":"sqli","url":"https://example.com/search?q=1","method":"GET"}`), nil)
	if !strings.Contains(verSQLiGet.Flatten(), "Dry-Run") && !strings.Contains(verSQLiGet.Flatten(), "dry-run") {
		t.Fatalf("expected web_burp_verify_issue GET sqli under dryRun to be blocked, got: %s", verSQLiGet.Flatten())
	}

	contractExcl, _ := ts.apiContract().Call(ctx, json.RawMessage(`{"url":"https://example.com/admin/openapi.json"}`), nil)
	if !strings.Contains(contractExcl.Flatten(), "excluded") {
		t.Fatalf("expected api_contract to enforce preflightProgramHTTP excluded rules, got: %s", contractExcl.Flatten())
	}
}
