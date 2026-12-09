package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

// TestOffensiveTools_IntegrationPipeline verifies the complete tool lifecycle:
// RoE policy configuration -> AST diff analysis -> PoC scaffolding -> Scope enforcement -> Response diffing -> Host tools -> Finding registration.
func TestOffensiveTools_IntegrationPipeline(t *testing.T) {
	ts := &ToolSet{runDir: t.TempDir()}

	// 1. Setup local mock target service
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		if auth == "Bearer admin-token" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","role":"admin","user":{"id":1,"name":"Alice","level":"superadmin"}}`))
		} else {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","role":"user","user":{"id":2,"name":"Bob","level":"viewer"}}`))
		}
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	serverURL := server.URL
	serverHost, _, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(serverURL, "http://"), "https://"))

	// 2. Configure Bug Bounty RoE Scope Policy
	gov := getOrInitBountyGovernor()
	err := gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "PipelineIntegrationTest",
		InScopeDomains:     []string{serverHost, "*.target.local"},
		OutOfScopeDomains:  []string{"payment.target.local", "auth.partner.local"},
		DisallowPrivateIPs: false, // allow local test server
		EnforceRateLimit:   false,
	})
	if err != nil {
		t.Fatalf("Failed to set RoE scope policy: %v", err)
	}

	// Reset policy at test end
	t.Cleanup(func() {
		_ = gov.SetPolicy(guard.BountyScopePolicy{
			ProgramName:        "DefaultProgram",
			InScopeDomains:     []string{"*"},
			DisallowPrivateIPs: false,
		})
	})

	// 3. Step A: AST Patch Diffing (patch_diff)
	diffSample := `diff --git a/handler.go b/handler.go
index 1000000..2000000 100644
--- a/handler.go
+++ b/handler.go
@@ -15,6 +15,9 @@ func ProfileHandler(w http.ResponseWriter, r *http.Request) {
+	if !auth.HasRole("ADMIN") {
+		return http.StatusForbidden
+	}
 	RenderAdminProfile()
 }
`
	patchTool := ts.patchDiff()
	patchArgs, _ := json.Marshal(map[string]any{
		"diff_text": diffSample,
	})
	patchRes, err := patchTool.Call(context.Background(), json.RawMessage(patchArgs), nil)
	if err != nil {
		t.Fatalf("patch_diff call failed: %v", err)
	}
	patchOut := patchRes.Flatten()
	if !strings.Contains(patchOut, "HasRole") && !strings.Contains(patchOut, "added_guards") {
		t.Errorf("Expected patch_diff to identify added guard, got: %s", patchOut)
	}

	// 4. Step B: PoC Scaffold Synthesis (poc_scaffold)
	pocTool := ts.pocScaffold()
	pocArgs, _ := json.Marshal(map[string]any{
		"vuln_class":   "bfla_idor",
		"target_url":   serverURL + "/api/v1/profile",
		"method":       "GET",
		"script_name":  "test_verify_bfla.py",
		"assert_mode":  "status_code",
		"assert_value": "200",
	})
	pocRes, err := pocTool.Call(context.Background(), json.RawMessage(pocArgs), nil)
	if err != nil {
		t.Fatalf("poc_scaffold call failed: %v", err)
	}
	pocOut := pocRes.Flatten()
	if !strings.Contains(pocOut, "requests") && !strings.Contains(pocOut, "test_verify_bfla.py") {
		t.Errorf("Expected poc_scaffold to generate verification script, got: %s", pocOut)
	}

	// 5. Step C: RoE Out-of-Scope Containment
	allowed, reason := ts.checkTaskScope("https://payment.target.local/checkout")
	if allowed {
		t.Errorf("Expected payment.target.local to be blocked by scope policy")
	}
	if !strings.Contains(reason, "Bounty RoE 拦截") {
		t.Errorf("Expected Bounty RoE拦截 message, got: %s", reason)
	}

	// 6. Step D: Stateful HTTP Requests (http_request)
	httpTool := ts.httpRequest()

	// Request as normal user (session "user-sess")
	reqUserArgs, _ := json.Marshal(map[string]any{
		"url":     serverURL + "/api/v1/profile",
		"method":  "GET",
		"session": "user-sess",
	})
	resUser, err := httpTool.Call(context.Background(), json.RawMessage(reqUserArgs), nil)
	if err != nil {
		t.Fatalf("http_request (user) failed: %v", err)
	}
	userBody := resUser.Flatten()

	// Request as admin (session "admin-sess")
	reqAdminArgs, _ := json.Marshal(map[string]any{
		"url":     serverURL + "/api/v1/profile",
		"method":  "GET",
		"session": "admin-sess",
		"headers": map[string]string{
			"Authorization": "Bearer admin-token",
		},
	})
	resAdmin, err := httpTool.Call(context.Background(), json.RawMessage(reqAdminArgs), nil)
	if err != nil {
		t.Fatalf("http_request (admin) failed: %v", err)
	}
	adminBody := resAdmin.Flatten()

	// 7. Step E: Semantic Response Diffing (diff_responses)
	diffTool := ts.diffResponses()
	diffArgs, _ := json.Marshal(map[string]any{
		"text_a": userBody,
		"text_b": adminBody,
	})
	diffRes, err := diffTool.Call(context.Background(), json.RawMessage(diffArgs), nil)
	if err != nil {
		t.Fatalf("diff_responses call failed: %v", err)
	}
	diffOut := diffRes.Flatten()
	if !strings.Contains(diffOut, "sensitive_shifts") && !strings.Contains(diffOut, "value_changes_count") {
		t.Errorf("Expected sensitive shifts detected between user and admin responses, got: %s", diffOut)
	}

	// 8. Step F: Host Tools Inventory (host_tools)
	hostTool := ts.hostTools()
	hostRes, err := hostTool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("host_tools call failed: %v", err)
	}
	hostOut := hostRes.Flatten()
	if !strings.Contains(hostOut, "available_count") || !strings.Contains(hostOut, "summary") {
		t.Errorf("Expected host_tools inventory summary, got: %s", hostOut)
	}

	// 9. Step G: Primitive Registration into Knowledge Graph
	pg := ts.PrimitiveGraph()
	if pg != nil {
		p := pg.Register(Primitive{
			Class:      ClassAuthBypass,
			Name:       "BFLA: GET /api/v1/profile",
			Confidence: "verified",
			Yields: []Capability{
				{
					Type:  "ACCESS",
					Key:   "ADMIN_PROFILE_READ",
					Value: serverURL + "/api/v1/profile",
				},
			},
		})
		if p.ID == "" {
			t.Errorf("Expected non-empty primitive ID upon registration")
		}
	}
}
