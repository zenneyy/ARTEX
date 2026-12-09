package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestWorkerTools_IncludesAllOffensiveTools(t *testing.T) {
	ts := &ToolSet{}
	tools := ts.WorkerTools()

	expectedOffensiveTools := []string{
		"http_request",
		"diff_responses",
		"api_contract",
		"patch_diff",
		"poc_scaffold",
		"fuzz_param",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	}

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range expectedOffensiveTools {
		if !toolMap[name] {
			t.Errorf("WorkerTools missing offensive tool: %q", name)
		}
	}
}

func TestSpecialistTools_OffensiveRoleBindings(t *testing.T) {
	ts := &ToolSet{}

	checkToolsPresent := func(role SpecialistRole, expected []string) {
		tools := ts.SpecialistTools(role)
		toolMap := make(map[string]bool)
		for _, tool := range tools {
			toolMap[tool.Name()] = true
		}
		for _, name := range expected {
			if !toolMap[name] {
				t.Errorf("Role %v missing expected tool: %q", role, name)
			}
		}
	}

	// 1. RoleRecon
	checkToolsPresent(RoleRecon, []string{
		"http_request",
		"diff_responses",
		"api_contract",
		"host_tools",
	})

	// 2. RoleStaticResearch
	checkToolsPresent(RoleStaticResearch, []string{
		"patch_diff",
		"poc_scaffold",
		"host_tools",
	})

	// 3. RoleFuzzer
	checkToolsPresent(RoleFuzzer, []string{
		"fuzz_param",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	})

	// 4. RoleDebuggerTriage
	checkToolsPresent(RoleDebuggerTriage, []string{
		"patch_diff",
		"poc_scaffold",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	})

	// 5. RoleExploitArchitect (All 11 tools)
	checkToolsPresent(RoleExploitArchitect, []string{
		"http_request",
		"diff_responses",
		"api_contract",
		"patch_diff",
		"poc_scaffold",
		"fuzz_param",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	})
}

func TestOffensiveTools_ScopeGovernorEnforcement(t *testing.T) {
	ts := &ToolSet{}

	// Setup a strict bounty scope policy
	gov := getOrInitBountyGovernor()
	err := gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "TestProgram",
		InScopeDomains:     []string{"*.target.com"},
		OutOfScopeDomains:  []string{"payment.target.com"},
		DisallowPrivateIPs: true,
		EnforceRateLimit:   false,
	})
	if err != nil {
		t.Fatalf("Failed to set test policy: %v", err)
	}

	// 1. In-scope domain should pass
	allowed, reason := ts.checkTaskScope("https://api.target.com/v1/users")
	if !allowed {
		t.Errorf("Expected api.target.com to be allowed, got blocked: %s", reason)
	}

	// 2. Explicitly out-of-scope domain should be blocked
	allowed, reason = ts.checkTaskScope("https://payment.target.com/checkout")
	if allowed {
		t.Errorf("Expected payment.target.com to be blocked")
	} else if !strings.Contains(reason, "Bounty RoE 拦截") {
		t.Errorf("Expected Bounty RoE拦截 reason, got: %s", reason)
	}

	// 3. RFC1918 / Cloud metadata should be blocked
	allowed, reason = ts.checkTaskScope("http://169.254.169.254/latest/meta-data")
	if allowed {
		t.Errorf("Expected 169.254.169.254 to be blocked")
	}

	// 4. Out-of-scope third party should be blocked
	allowed, reason = ts.checkTaskScope("https://victim.com/index.html")
	if allowed {
		t.Errorf("Expected victim.com to be blocked")
	}

	// Reset to permissive default for other tests
	_ = gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "DefaultProgram",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: false,
	})
}

func TestOffensiveTools_DiffResponses(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.diffResponses()

	respA := `{"status": "ok", "user": {"id": 1, "role": "admin", "name": "alice"}}`
	respB := `{"status": "ok", "user": {"id": 2, "role": "user", "name": "bob"}}`

	args, _ := json.Marshal(map[string]any{
		"text_a": respA,
		"text_b": respB,
	})

	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("diffResponses call failed: %v", err)
	}

	content := res.Flatten()
	if !strings.Contains(content, "sensitive_shifts") && !strings.Contains(content, "value_changes_count") {
		t.Errorf("Expected differences in diffResponses output, got: %s", content)
	}
}

func TestOffensiveTools_PatchDiffAST(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.patchDiff()

	diff := `diff --git a/handler.go b/handler.go
index 1111111..2222222 100644
--- a/handler.go
+++ b/handler.go
@@ -10,6 +10,8 @@ func HandleRequest(r *http.Request) {
+	if !user.IsAdmin() {
+		return
+	}
 	ExecuteAction()
 }
`
	args, _ := json.Marshal(map[string]any{
		"diff_text": diff,
	})

	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("patchDiff call failed: %v", err)
	}

	content := res.Flatten()
	if !strings.Contains(content, "IsAdmin") && !strings.Contains(content, "added_guards") {
		t.Errorf("Expected patchDiff to extract IsAdmin guard, got: %s", content)
	}
}

func TestOffensiveTools_HostTools(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.hostTools()

	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("hostTools call failed: %v", err)
	}

	content := res.Flatten()
	if !strings.Contains(content, "available_count") || !strings.Contains(content, "summary") {
		t.Errorf("Expected hostTools to return available_count and summary, got: %s", content)
	}
}

func TestOffensiveTools_ReadBoundedSSE(t *testing.T) {
	resp := &http.Response{
		Header: http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}},
		Body:   io.NopCloser(strings.NewReader("event: put\ndata: {\"ok\":true}\n\n")),
	}
	captured, isSSE, err := readBoundedHTTPBody(resp, 65536, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("readBoundedHTTPBody failed: %v", err)
	}
	if !isSSE || !strings.Contains(string(captured), `"ok":true`) {
		t.Fatalf("unexpected SSE capture: isSSE=%v body=%q", isSSE, string(captured))
	}
}
