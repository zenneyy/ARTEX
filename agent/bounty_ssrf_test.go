package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestAgent_BountyScopeTools(t *testing.T) {
	ts := &ToolSet{}
	t.Cleanup(func() {
		if gov := getOrInitTaskBountyGovernor(ts.taskID); gov != nil {
			_ = gov.SetPolicy(guard.BountyScopePolicy{
				ProgramName:        "DefaultProgram",
				InScopeDomains:     []string{"*"},
				DisallowPrivateIPs: false,
				EnforceRateLimit:   false,
			})
		}
	})

	setTool := ts.bountySetScopePolicy()
	valTool := ts.bountyValidateTarget()
	logTool := ts.bountyGetAuditLog()

	ctx := context.Background()

	// 1. Configure Policy
	policyInput := map[string]any{
		"program_name":         "H1-MegaCorp",
		"in_scope_domains":     []string{"*.megacorp.com", "megacorp.com"},
		"in_scope_ports":       []int{80, 443, 8443},
		"out_of_scope_domains": []string{"payment.megacorp.com", "auth.megacorp.com"},
		"disallow_private_ips": true,
		"max_requests_per_sec": 15.0,
		"enforce_rate_limit":   true,
	}
	rawPolicy, _ := json.Marshal(policyInput)
	res, err := setTool.Call(ctx, rawPolicy, nil)
	if err != nil {
		t.Fatalf("bountySetScopePolicy failed: %v", err)
	}
	if !strings.Contains(res.Flatten(), "active") {
		t.Fatalf("Expected active status, got: %s", res.Flatten())
	}

	// 2. Validate Allowed In-Scope
	rawValid, _ := json.Marshal(map[string]any{"target": "https://api.megacorp.com/v1/users"})
	resValid, err := valTool.Call(ctx, rawValid, nil)
	if err != nil {
		t.Fatalf("bountyValidateTarget failed: %v", err)
	}
	if !strings.Contains(resValid.Flatten(), `"allowed": true`) && !strings.Contains(resValid.Flatten(), `"allowed":true`) {
		t.Errorf("Expected allowed: true for in-scope api.megacorp.com, got: %s", resValid.Flatten())
	}

	// 3. Validate Excluded Out-of-Scope
	rawExcluded, _ := json.Marshal(map[string]any{"target": "https://payment.megacorp.com/checkout"})
	resExcluded, err := valTool.Call(ctx, rawExcluded, nil)
	if err != nil {
		t.Fatalf("bountyValidateTarget failed: %v", err)
	}
	if strings.Contains(resExcluded.Flatten(), `"allowed": true`) || strings.Contains(resExcluded.Flatten(), `"allowed":true`) {
		t.Errorf("Expected allowed: false for excluded payment.megacorp.com, got: %s", resExcluded.Flatten())
	}

	// 4. Validate Private IP Block
	rawPrivate, _ := json.Marshal(map[string]any{"target": "http://10.0.0.5:8080/admin"})
	resPrivate, err := valTool.Call(ctx, rawPrivate, nil)
	if err != nil {
		t.Fatalf("bountyValidateTarget failed: %v", err)
	}
	if strings.Contains(resPrivate.Flatten(), `"allowed": true`) || strings.Contains(resPrivate.Flatten(), `"allowed":true`) {
		t.Errorf("Expected allowed: false for private IP 10.0.0.5, got: %s", resPrivate.Flatten())
	}

	// 5. Check Audit Log
	resLog, err := logTool.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("bountyGetAuditLog failed: %v", err)
	}
	if !strings.Contains(resLog.Flatten(), "total_evaluations") {
		t.Errorf("Expected total_evaluations in audit log display, got: %s", resLog.Flatten())
	}
}

func TestAgent_ReportGenerateBountySubmission(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "bounty_agent_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	ts := &ToolSet{}
	tool := ts.reportGenerateBountySubmission()

	input := map[string]any{
		"title":              "Blind SSRF on Webhook Endpoint Leading to Internal Recon",
		"vuln_class":         "Server-Side Request Forgery (SSRF)",
		"target_endpoint":    "https://api.megacorp.com/webhooks/subscribe",
		"cwe_id":             "CWE-918",
		"cvss_vector":        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
		"cvss_score":         8.6,
		"severity":           "HIGH",
		"technical_summary":  "The webhook subscription endpoint accepts arbitrary destination URLs and issues backend GET requests without validating destination addresses.",
		"reproduction_steps": []string{"Post webhook with candidate canary", "Observe DNS callback"},
		"curl_command":       "curl -X POST https://api.megacorp.com/webhooks/subscribe -d 'url=http://canary.oob.artex.internal/'",
		"pov_payload":        "http://canary.oob.artex.internal/",
		"extracted_proof":    `{"dns_lookup": "received from 52.1.2.3"}`,
		"business_impact":    "Attacker can port scan internal VPC services.",
		"remediation":        "Implement strict IP egress allowlist.",
		"out_dir":            tempDir,
	}

	raw, _ := json.Marshal(input)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("reportGenerateBountySubmission failed: %v", err)
	}

	display := res.Flatten()
	if !strings.Contains(display, "markdown_report_path") || !strings.Contains(display, "json_manifest_path") {
		t.Errorf("Expected markdown_report_path and json_manifest_path in result, got: %s", display)
	}

	// Verify file on disk
	files, err := os.ReadDir(tempDir)
	if err != nil || len(files) < 2 {
		t.Fatalf("Expected at least 2 files in out_dir, got %d (err: %v)", len(files), err)
	}
}

func TestAgent_WebCrawlStateGraph(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "stategraph_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	outJSON := filepath.Join(tempDir, "state_graph.json")

	// Dummy mock web server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`
			<!DOCTYPE html>
			<html>
			<head><title>Test App</title></head>
			<body>
				<div class="sc-12345">
					<h1>Main View</h1>
					<button aria-label="Dashboard">Open Dashboard</button>
					<button aria-label="Sign Out">Sign Out</button>
				</div>
			</body>
			</html>
		`))
	}))
	defer server.Close()

	ts := &ToolSet{}
	ts.SetTaskID(99140)
	if _, serr := SetTaskBountyPolicy(99140, guard.BountyScopePolicy{
		ProgramName:     "state-graph-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	t.Cleanup(func() { CleanupTaskBountyGovernor(99140) })
	ts.PrimitiveGraph()
	tool := ts.webCrawlStateGraph()

	input := map[string]any{
		"url":        server.URL,
		"max_states": 5,
		"max_depth":  2,
		"headless":   true,
		"out_json":   outJSON,
	}

	raw, _ := json.Marshal(input)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("webCrawlStateGraph failed: %v", err)
	}

	display := res.Flatten()
	if !strings.Contains(display, "success") {
		t.Fatalf("Expected success status, got: %s", display)
	}
	if !strings.Contains(display, "total_states") {
		t.Errorf("Expected total_states in display, got: %s", display)
	}
}

func TestAgent_WebPivotCloudSSRF(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "cloudssrf_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	outJSON := filepath.Join(tempDir, "cloud_ssrf_report.json")

	// Mock server that returns AWS credentials when url parameter is queried
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		injectedURL := r.URL.Query().Get("url")
		if strings.Contains(injectedURL, "iam/security-credentials/") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{
				"Code": "Success",
				"AccessKeyId": "AKIAIOSFODNN7TESTING",
				"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				"Token": "AQoDYXdzEJr111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111"
			}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer server.Close()

	ts := &ToolSet{}
	ts.SetTaskID(99195)
	if _, serr := SetTaskBountyPolicy(99195, guard.BountyScopePolicy{
		ProgramName:     "cloud-ssrf-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	t.Cleanup(func() { CleanupTaskBountyGovernor(99195) })
	ts.PrimitiveGraph()
	tool := ts.webPivotCloudSSRF()

	input := map[string]any{
		"url":        server.URL + "/proxy?url=",
		"param":      "url",
		"method":     "GET",
		"oob_domain": "test.oob.artex.internal",
		"out_json":   outJSON,
	}

	raw, _ := json.Marshal(input)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("webPivotCloudSSRF failed: %v", err)
	}

	display := res.Flatten()
	if !strings.Contains(display, "success") {
		t.Fatalf("Expected success status, got: %s", display)
	}
	if !strings.Contains(display, "blind_oob_canary") {
		t.Errorf("Expected blind_oob_canary in display, got: %s", display)
	}
}
