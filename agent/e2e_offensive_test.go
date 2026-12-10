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

// TestAutonomousExploitAgent_EndToEnd verifies the full closed-loop autonomous chain:
// Task-scoped RoE enforcement -> patch_diff guard inversion -> poc_scaffold synthesis ->
// stateful http_request execution & dial/scope interception -> diff_responses semantic shift ->
// host_tools inventory -> shared multi-worker PrimitiveGraph -> blackboard chain promotion -> SARIF export.
func TestAutonomousExploitAgent_EndToEnd(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	const strictTaskID int64 = 98501
	const liveTaskID int64 = 98502
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(strictTaskID)
		CleanupTaskBountyGovernor(liveTaskID)
		CleanupTaskSessions(strictTaskID)
		CleanupTaskSessions(liveTaskID)
	})

	// Shared task-scoped primitive graph connecting Worker 1 (recon/triage) and Worker 2 (exploit/reporting).
	sharedPG := NewPrimitiveGraph()

	worker1 := NewToolSet(nil, "worker-recon")
	worker1.SetTaskID(strictTaskID)
	worker1.SetPrimitiveGraph(sharedPG)

	worker2 := NewToolSet(nil, "worker-exploit-architect")
	worker2.SetTaskID(liveTaskID)
	worker2.SetPrimitiveGraph(sharedPG)

	// ------------------------------------------------------------------
	// Step 1: Strict RoE Policy & Out-of-Scope / SSRF Containment
	// ------------------------------------------------------------------
	res, err := worker1.bountySetScopePolicy().Call(ctx, json.RawMessage(`{
		"program_name": "E2E-Strict-RoE",
		"in_scope_domains": ["*.target.local"],
		"out_of_scope_domains": ["payment.target.local"],
		"disallow_private_ips": true,
		"enforce_rate_limit": false
	}`), nil)
	if err != nil {
		t.Fatalf("bounty_set_scope_policy failed: %v", err)
	}
	var roeResp map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &roeResp); err != nil || roeResp["status"] != "active" {
		t.Fatalf("unexpected bounty_set_scope_policy response: %s (%v)", res.Flatten(), err)
	}

	// Out-of-scope domain must be blocked by RoE before egress
	oosRes, err := worker1.httpRequest().Call(ctx, json.RawMessage(`{
		"url": "https://payment.target.local/checkout",
		"method": "GET"
	}`), nil)
	if err != nil {
		t.Fatalf("http_request out-of-scope call returned unexpected error: %v", err)
	}
	if oosText := oosRes.Flatten(); !strings.Contains(oosText, "Bounty RoE 拦截") {
		t.Fatalf("expected out-of-scope domain to be blocked by Bounty RoE, got: %s", oosText)
	}

	// Cloud metadata IP must be blocked when disallow_private_ips=true
	ssrfRes, err := worker1.httpRequest().Call(ctx, json.RawMessage(`{
		"url": "http://169.254.169.254/latest/meta-data/",
		"method": "GET"
	}`), nil)
	if err != nil {
		t.Fatalf("http_request metadata call returned unexpected error: %v", err)
	}
	if ssrfText := ssrfRes.Flatten(); !strings.Contains(ssrfText, "范围安全拦截") {
		t.Fatalf("expected metadata IP to be blocked by scope guard, got: %s", ssrfText)
	}

	// ------------------------------------------------------------------
	// Step 2: Patch Diffing & AST Guard Inversion
	// ------------------------------------------------------------------
	authPatchDiff := `diff --git a/api/profile.go b/api/profile.go
index a1b2c3d..e4f5a6b 100644
--- a/api/profile.go
+++ b/api/profile.go
@@ -42,4 +42,7 @@ func GetAdminProfile(w http.ResponseWriter, r *http.Request) {
+	if !user.IsAdmin() {
+		http.Error(w, "forbidden", http.StatusForbidden)
+		return
+	}
 	ServeAdminProfile(w, r)
 }
`
	patchArgs, _ := json.Marshal(map[string]any{"diff_text": authPatchDiff})
	patchRes, err := worker1.patchDiff().Call(ctx, patchArgs, nil)
	if err != nil {
		t.Fatalf("patch_diff failed: %v", err)
	}
	if patchText := patchRes.Flatten(); !strings.Contains(patchText, "IsAdmin") {
		t.Fatalf("expected patch_diff to extract IsAdmin guard, got: %s", patchText)
	}

	// ------------------------------------------------------------------
	// Step 3: Live Loopback Server & Stateful HTTP Execution
	// ------------------------------------------------------------------
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "artex_sess", Value: "user-token-123", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"logged_in":true}`))
		case "/profile":
			cookieVal := ""
			if c, err := r.Cookie("artex_sess"); err == nil {
				cookieVal = c.Value
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("role") == "admin" && cookieVal == "user-token-123" {
				_, _ = w.Write([]byte(`{"status":"ok","user":{"id":1,"role":"admin","secret_panel":true}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok","user":{"id":2,"role":"user","secret_panel":false}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Task 2 allows only loopback 127.0.0.1 via server-side policy (isolated from Task 1's strict RoE).
	if _, err := SetTaskBountyPolicy(liveTaskID, guard.BountyScopePolicy{
		ProgramName:        "E2E-Loopback-Lab",
		InScopeDomains:     []string{"127.0.0.1", "localhost"},
		DisallowPrivateIPs: false,
		AllowPrivateLab:    true,
		EnforceRateLimit:   false,
	}); err != nil {
		t.Fatalf("worker2 SetTaskBountyPolicy failed: %v", err)
	}

	// Confirm Task 1 still blocks payment.target.local (cross-task isolation check).
	stillBlocked, _ := worker1.bountyValidateTarget().Call(ctx, json.RawMessage(`{"target":"https://payment.target.local"}`), nil)
	if !strings.Contains(stillBlocked.Flatten(), `"allowed":false`) && !strings.Contains(stillBlocked.Flatten(), `"allowed": false`) {
		t.Fatalf("expected Task 1 policy isolation to remain active, got: %s", stillBlocked.Flatten())
	}

	// Perform login to persist cookie into task-scoped session jar
	loginArgs, _ := json.Marshal(map[string]any{
		"url":     srv.URL + "/login",
		"method":  "GET",
		"session": "e2e-auth",
	})
	loginRes, err := worker2.httpRequest().Call(ctx, loginArgs, nil)
	if err != nil {
		t.Fatalf("login http_request failed: %v", err)
	}
	var loginPayload map[string]any
	if err := json.Unmarshal([]byte(loginRes.Flatten()), &loginPayload); err != nil {
		t.Fatalf("parse login http_request result: %v (%s)", err, loginRes.Flatten())
	}
	if loginBody, _ := loginPayload["body"].(string); !strings.Contains(loginBody, `"logged_in":true`) {
		t.Fatalf("expected login body with logged_in=true, got: %+v", loginPayload)
	}

	// Fetch baseline user profile & escalated admin profile reusing cookie jar
	baseArgs, _ := json.Marshal(map[string]any{
		"url":     srv.URL + "/profile",
		"method":  "GET",
		"session": "e2e-auth",
	})
	baseRes, err := worker2.httpRequest().Call(ctx, baseArgs, nil)
	if err != nil {
		t.Fatalf("baseline profile http_request failed: %v", err)
	}
	var basePayload map[string]any
	if err := json.Unmarshal([]byte(baseRes.Flatten()), &basePayload); err != nil {
		t.Fatalf("parse baseline http_request result: %v (%s)", err, baseRes.Flatten())
	}
	baseBody, _ := basePayload["body"].(string)
	if !strings.Contains(baseBody, `"role":"user"`) {
		t.Fatalf("expected baseline body with role user, got: %+v", basePayload)
	}

	adminArgs, _ := json.Marshal(map[string]any{
		"url":     srv.URL + "/profile?role=admin",
		"method":  "GET",
		"session": "e2e-auth",
	})
	adminRes, err := worker2.httpRequest().Call(ctx, adminArgs, nil)
	if err != nil {
		t.Fatalf("admin profile http_request failed: %v", err)
	}
	var adminPayload map[string]any
	if err := json.Unmarshal([]byte(adminRes.Flatten()), &adminPayload); err != nil {
		t.Fatalf("parse admin http_request result: %v (%s)", err, adminRes.Flatten())
	}
	adminBody, _ := adminPayload["body"].(string)
	if !strings.Contains(adminBody, `"role":"admin"`) {
		t.Fatalf("expected cookie-reused admin body with role admin, got: %+v", adminPayload)
	}

	// ------------------------------------------------------------------
	// Step 4: Semantic Response Diffing on Live HTTP Bodies
	// ------------------------------------------------------------------
	diffArgs, _ := json.Marshal(map[string]any{
		"text_a":  baseBody,
		"text_b":  adminBody,
		"label_a": "standard_user",
		"label_b": "forged_admin",
	})
	diffRes, err := worker2.diffResponses().Call(ctx, diffArgs, nil)
	if err != nil {
		t.Fatalf("diff_responses failed: %v", err)
	}
	diffText := diffRes.Flatten()
	if !strings.Contains(diffText, "sensitive_shifts") || !strings.Contains(diffText, "admin") {
		t.Fatalf("expected semantic shift detection in diff_responses, got: %s", diffText)
	}

	// ------------------------------------------------------------------
	// Step 5: Weaponized PoC Script Generation (written cleanly to tmpDir)
	// ------------------------------------------------------------------
	pocScriptPath := filepath.Join(tmpDir, "e2e_auth_bypass_poc.py")
	pocArgs, _ := json.Marshal(map[string]any{
		"vuln_class":       "auth_bypass",
		"target_url":       srv.URL + "/profile?role=admin",
		"method":           "GET",
		"success_criteria": `"role":"admin"`,
		"script_name":      pocScriptPath,
		"auto_verify":      false,
	})
	pocRes, err := worker2.pocScaffold().Call(ctx, pocArgs, nil)
	if err != nil {
		t.Fatalf("poc_scaffold failed: %v", err)
	}
	pocBytes, err := os.ReadFile(pocScriptPath)
	if err != nil {
		t.Fatalf("expected generated PoC script at %s: %v (%s)", pocScriptPath, err, pocRes.Flatten())
	}
	pocCode := string(pocBytes)
	if !strings.Contains(pocCode, "sys.exit(0 if success else 1)") || !strings.Contains(pocCode, srv.URL) {
		t.Fatalf("unexpected PoC script contents:\n%s", pocCode)
	}

	// ------------------------------------------------------------------
	// Step 6: Host Tools Discovery
	// ------------------------------------------------------------------
	htRes, err := worker2.hostTools().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("host_tools failed: %v", err)
	}
	var htOut map[string]any
	if err := json.Unmarshal([]byte(htRes.Flatten()), &htOut); err != nil {
		t.Fatalf("parse host_tools JSON: %v", err)
	}
	if cnt, ok := htOut["available_count"].(float64); !ok || cnt <= 0 {
		t.Fatalf("expected available_count > 0 from host_tools, got: %+v", htOut)
	}

	// ------------------------------------------------------------------
	// Step 7: Cross-Worker Primitive Chaining -> Blackboard Promotion -> SARIF
	// ------------------------------------------------------------------
	prim1Args := json.RawMessage(`{
		"class": "AUTH_BYPASS",
		"name": "BFLA Role Parameter Tampering",
		"confidence": "verified",
		"asset_id": 501,
		"yields": [{"type": "credential", "key": "admin_session", "value": "user-token-123"}],
		"context": {"file": "api/profile.go", "line": 42, "evidence": "role=admin bypasses IsAdmin() guard"}
	}`)
	if r1, err := worker1.recordPrimitive().Call(ctx, prim1Args, nil); err != nil || !strings.Contains(r1.Flatten(), "registered") {
		t.Fatalf("worker1 record_primitive failed: %v / %s", err, r1.Flatten())
	}

	prim2Args := json.RawMessage(`{
		"class": "CODE_EXECUTION",
		"name": "Admin Plugin Upload RCE",
		"confidence": "observed",
		"asset_id": 501,
		"requires": [{"type": "credential", "key": "admin_session"}],
		"yields": [{"type": "shell", "key": "root_exec", "value": "uid=0"}],
		"context": {"file": "api/plugin.go", "line": 88, "evidence": "admin upload executes shared library"}
	}`)
	r2, err := worker2.recordPrimitive().Call(ctx, prim2Args, nil)
	if err != nil {
		t.Fatalf("worker2 record_primitive failed: %v", err)
	}
	var r2Out map[string]any
	_ = json.Unmarshal([]byte(r2.Flatten()), &r2Out)
	prim2Data, _ := r2Out["primitive"].(map[string]any)
	goalID, _ := prim2Data["id"].(string)
	if goalID == "" {
		t.Fatalf("expected primitive ID from record_primitive, got: %s", r2.Flatten())
	}

	// Verify Blackboard sees both workers' primitives and synthesized chain
	bbStateRes, err := worker2.blackboardGetState().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("blackboard_get_state failed: %v", err)
	}
	if bbText := bbStateRes.Flatten(); !strings.Contains(bbText, "BFLA Role Parameter Tampering") || !strings.Contains(bbText, goalID) {
		t.Fatalf("expected blackboard state to reflect cross-worker chain, got: %s", bbText)
	}

	promoteArgs, _ := json.Marshal(map[string]any{"goal_id": goalID})
	promoteRes, err := worker2.blackboardPromoteChain().Call(ctx, promoteArgs, nil)
	if err != nil {
		t.Fatalf("blackboard_promote_chain failed: %v", err)
	}
	if pText := promoteRes.Flatten(); !strings.Contains(pText, `"status":"promoted"`) && !strings.Contains(pText, `"status": "promoted"`) {
		t.Fatalf("expected promoted chain status, got: %s", pText)
	}

	// Export verified findings & primitives to OASIS SARIF v2.1.0 report
	sarifPath := filepath.Join(tmpDir, "e2e_report.sarif.json")
	sarifArgs, _ := json.Marshal(map[string]any{
		"out_path": sarifPath,
		"asset_id": 501,
	})
	if sarifRes, err := worker2.reportGenerateSARIF().Call(ctx, sarifArgs, nil); err != nil {
		t.Fatalf("report_generate_sarif failed: %v (%s)", err, sarifRes.Flatten())
	}
	sarifBytes, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("failed reading SARIF output %s: %v", sarifPath, err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got: %v", sarifDoc["version"])
	}
}
