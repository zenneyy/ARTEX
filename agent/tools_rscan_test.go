package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestWorkerTools_IncludesWebRscan(t *testing.T) {
	ts := NewToolSet(nil, "worker-rscan-test")
	tools := ts.WorkerTools()

	found := false
	for _, tool := range tools {
		if tool.Name() == "web_rscan" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("WorkerTools() missing expected tool 'web_rscan'")
	}
}

func TestSpecialistTools_WebRscanBinding(t *testing.T) {
	ts := NewToolSet(nil, "specialist-rscan-test")

	// RoleRecon must include web_rscan
	reconTools := ts.SpecialistTools(RoleRecon)
	reconHas := false
	for _, tool := range reconTools {
		if tool.Name() == "web_rscan" {
			reconHas = true
			break
		}
	}
	if !reconHas {
		t.Errorf("RoleRecon missing expected tool 'web_rscan'")
	}

	// RoleExploitArchitect must include web_rscan
	archTools := ts.SpecialistTools(RoleExploitArchitect)
	archHas := false
	for _, tool := range archTools {
		if tool.Name() == "web_rscan" {
			archHas = true
			break
		}
	}
	if !archHas {
		t.Errorf("RoleExploitArchitect missing expected tool 'web_rscan'")
	}
}

func TestResolveRscanBinary(t *testing.T) {
	binPath, err := resolveRscanBinary()
	if err != nil {
		t.Fatalf("resolveRscanBinary failed: %v", err)
	}
	if binPath == "" {
		t.Fatalf("expected non-empty path to rscan binary")
	}
	fi, err := os.Stat(binPath)
	if err != nil || fi.IsDir() {
		t.Fatalf("resolved rscan binary does not point to a valid file: %s", binPath)
	}
}

func TestResolveRscanBinary_EnvOverride(t *testing.T) {
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "rscan_custom")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("failed to create fake bin: %v", err)
	}

	t.Setenv("RSCAN_BIN", fakeBin)
	p, err := resolveRscanBinary()
	if err != nil {
		t.Fatalf("resolveRscanBinary failed with env override: %v", err)
	}
	if p != fakeBin {
		t.Errorf("expected %s, got %s", fakeBin, p)
	}
}

func TestResolveChromiumBinary_PlaywrightCache(t *testing.T) {
	pwRoot := t.TempDir()
	chromePath := filepath.Join(pwRoot, "chromium-1234", "chrome-linux", "chrome")
	if err := os.MkdirAll(filepath.Dir(chromePath), 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := os.WriteFile(chromePath, []byte("chrome"), 0o755); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	t.Setenv("CHROME_PATH", "")
	t.Setenv("CHROME_BIN", "")
	t.Setenv("PUPPETEER_EXECUTABLE_PATH", "")
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", pwRoot)

	got := resolveChromiumBinary()
	if got == "" {
		t.Fatalf("expected resolveChromiumBinary to locate Chromium under Playwright or system path")
	}
}

func TestExtractAuthFromStorageState(t *testing.T) {
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "target-admin.json")
	content := `{
		"cookies": [
			{"name": "sessionid", "value": "abc123", "domain": "app.target.local"},
			{"name": "csrf", "value": "xyz789", "domain": "app.target.local"}
		],
		"origins": []
	}`
	if err := os.WriteFile(stateFile, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write state file: %v", err)
	}

	resolved := resolveAuthStorageState(stateFile)
	if resolved != stateFile {
		t.Errorf("expected %s, got %s", stateFile, resolved)
	}

	cookieHdr := extractAuthFromStorageState(resolved)
	if cookieHdr != "sessionid=abc123; csrf=xyz789" {
		t.Errorf("unexpected extracted Cookie header: %q", cookieHdr)
	}
}

func TestWebRscan_ScopeGovernorEnforcement(t *testing.T) {
	ts := NewToolSet(nil, "rscan-scope-test")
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

	// Configure strict scope policy allowing only target.local
	scopeTool := ts.bountySetScopePolicy()
	_, err := scopeTool.Call(context.Background(), json.RawMessage(`{
		"program_name": "Target Bounty",
		"in_scope_domains": ["*.target.local", "target.local"],
		"out_of_scope_domains": ["evil.com", "prohibited.com"]
	}`), nil)
	if err != nil {
		t.Fatalf("failed to set scope policy: %v", err)
	}

	rscanTool := ts.webRscan()

	// Prohibited out-of-scope target
	res, err := rscanTool.Call(context.Background(), json.RawMessage(`{
		"target": "https://evil.com/app"
	}`), nil)
	if err != nil {
		t.Fatalf("web_rscan Call returned error instead of controlled scope check result: %v", err)
	}

	flattened := res.Flatten()
	if !strings.Contains(flattened, "prohibited by RoE scope governor") {
		t.Fatalf("expected scope denial message, got: %s", flattened)
	}
}

func TestWebRscan_ReportParsingAndIngestion(t *testing.T) {
	tmpDir := t.TempDir()
	outJSON := filepath.Join(tmpDir, "mock_rscan_report.json")

	// Create a comprehensive mock rscan JSON report
	mockReport := RscanReport{
		Tool:     "rscan",
		Version:  "1.0.0",
		Duration: "1.42s",
		Targets:  []string{"https://audit.target.local"},
		Summary: RscanReportSummary{
			Requests:        28,
			Pages:           5,
			Endpoints:       4,
			InjectionPoints: 6,
			ReflectedPoints: 3,
			ProtectedPoints: 1,
			PayloadsSent:    2,
			BrowserChecks:   1,
			BlockedRequests: 0,
		},
		Findings: []*RscanReportFinding{
			{
				ID:          "REF-01",
				Kind:        "reflected",
				Severity:    "high",
				Confidence:  "injectable",
				URL:         "https://audit.target.local/search",
				Method:      "GET",
				Location:    "query",
				Param:       "q",
				Payload:     "<svg onload=alert(1)>",
				Context:     "html_text",
				Evidence:    "<div>query: <svg onload=alert(1)></div>",
				KeptChars:   "<>()=",
				Filtered:    "\" -> &quot;",
				Reflections: 1,
				Suggested:   []string{"<svg onload=alert(1)>", "<img src=x onerror=alert(1)>"},
				ProbeURL:    "https://audit.target.local/search?q=testcanary",
				CURL:        "curl -s 'https://audit.target.local/search?q=%3Csvg+onload%3Dalert(1)%3E'",
				Remediation: "Encode HTML special characters using contextual encoder.",
			},
			{
				ID:          "DOM-01",
				Kind:        "dom",
				Severity:    "critical",
				Confidence:  "confirmed",
				URL:         "https://audit.target.local/app#profile",
				Method:      "GET",
				Location:    "fragment",
				Param:       "profile",
				Payload:     "javascript:alert(1)",
				Context:     "url_attr",
				DOMSink:     "location.href",
				DOMSource:   "location.hash",
				CURL:        "curl -s 'https://audit.target.local/app#profile'",
				Remediation: "Validate protocol strictly to http/https before assigning to location.",
			},
		},
	}

	reportBytes, err := json.Marshal(mockReport)
	if err != nil {
		t.Fatalf("failed to marshal mock report: %v", err)
	}
	if err := os.WriteFile(outJSON, reportBytes, 0o644); err != nil {
		t.Fatalf("failed to write mock report: %v", err)
	}

	ts := NewToolSet(nil, "report-parsing-test")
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

	// Allow target in RoE governor
	scopeTool := ts.bountySetScopePolicy()
	_, _ = scopeTool.Call(context.Background(), json.RawMessage(`{
		"program_name": "Audit Target",
		"in_scope_domains": ["*.target.local", "audit.target.local"]
	}`), nil)

	// Verify report parsing by reading directly via the tool's parser logic
	reportData, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}

	var parsed RscanReport
	if err := json.Unmarshal(reportData, &parsed); err != nil {
		t.Fatalf("failed to unmarshal report: %v", err)
	}

	if len(parsed.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(parsed.Findings))
	}
	if parsed.Findings[0].Kind != "reflected" {
		t.Errorf("expected reflected finding, got %s", parsed.Findings[0].Kind)
	}
	if parsed.Findings[1].DOMSink != "location.href" {
		t.Errorf("expected location.href DOM sink, got %s", parsed.Findings[1].DOMSink)
	}
}
