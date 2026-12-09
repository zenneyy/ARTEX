package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestWorkerTools_IncludesAuthConcurrency(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expected := map[string]bool{
		"web_test_auth_matrix":      false,
		"web_test_race_condition":   false,
		"web_audit_endpoint_access": false,
	}

	for _, tool := range tools {
		if _, ok := expected[tool.Name()]; ok {
			expected[tool.Name()] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestSpecialistTools_AuthConcurrencyBinding(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")

	// 1. RoleRecon must include auth matrix and endpoint audit
	reconTools := ts.SpecialistTools(RoleRecon)
	reconNames := make(map[string]bool)
	for _, tool := range reconTools {
		reconNames[tool.Name()] = true
	}

	for _, name := range []string{"web_test_auth_matrix", "web_audit_endpoint_access"} {
		if !reconNames[name] {
			t.Errorf("RoleRecon missing expected tool: %s", name)
		}
	}

	// 2. RoleExploitArchitect must include race condition, auth matrix, and endpoint audit
	archTools := ts.SpecialistTools(RoleExploitArchitect)
	archNames := make(map[string]bool)
	for _, tool := range archTools {
		archNames[tool.Name()] = true
	}

	for _, name := range []string{"web_test_race_condition", "web_test_auth_matrix", "web_audit_endpoint_access"} {
		if !archNames[name] {
			t.Errorf("RoleExploitArchitect missing expected tool: %s", name)
		}
	}
}

func TestAuthMatrix_ToolExecution(t *testing.T) {
	// Spin up mock server with IDOR and secure endpoints
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/users/", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		// Vulnerable IDOR: allows tok_alice and tok_bob to view user 1001's data
		if auth == "Bearer tok_alice" || auth == "Bearer tok_bob" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"user_id": "1001", "name": "Alice Corp", "role": "admin"}`))
		} else {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error": "Unauthorized"}`))
		}
	})

	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	defer server.Close()

	time.Sleep(100 * time.Millisecond)

	tmpDir := t.TempDir()
	epPath := filepath.Join(tmpDir, "endpoints.json")
	rolesPath := filepath.Join(tmpDir, "roles.json")
	outPath := filepath.Join(tmpDir, "report.json")

	endpoints := []map[string]any{
		{"method": "GET", "url": fmt.Sprintf("http://127.0.0.1:%d/api/v1/users/{user_id}/profile", port)},
	}
	roles := map[string]any{
		"roles": map[string]any{
			"user_a": map[string]any{
				"headers":   map[string]string{"Authorization": "Bearer tok_alice"},
				"resources": map[string]string{"user_id": "1001"},
			},
			"user_b": map[string]any{
				"headers":   map[string]string{"Authorization": "Bearer tok_bob"},
				"resources": map[string]string{"user_id": "1002"},
			},
			"unauthenticated": map[string]any{
				"headers": map[string]string{},
			},
		},
	}

	epBytes, _ := json.Marshal(endpoints)
	rolesBytes, _ := json.Marshal(roles)
	_ = os.WriteFile(epPath, epBytes, 0644)
	_ = os.WriteFile(rolesPath, rolesBytes, 0644)

	ts := NewToolSet(nil, "auth-test")
	ts.SetTaskID(88101)
	if _, serr := SetTaskBountyPolicy(88101, guard.BountyScopePolicy{
		ProgramName:     "auth-test-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	matrixTool := ts.webTestAuthMatrix()

	input := fmt.Sprintf(`{
		"endpoints_json": %q,
		"roles_config": %q,
		"out_json": %q,
		"asset_id": 42
	}`, epPath, rolesPath, outPath)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	res, err := matrixTool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("web_test_auth_matrix failed: %v", err)
	}

	flattened := res.Flatten()
	if len(flattened) == 0 {
		t.Fatalf("expected non-empty output")
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(flattened), &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v (raw: %s)", err, flattened)
	}

	if parsed["status"] != "success" {
		t.Errorf("expected status 'success', got %v (output: %v, error: %v)", parsed["status"], parsed["output"], parsed["error"])
	}

	findingsCount, _ := parsed["findings_count"].(float64)
	if findingsCount < 1 {
		t.Errorf("expected at least 1 IDOR finding, got %v", findingsCount)
	}
}

func TestRaceCondition_ToolExecution(t *testing.T) {
	// Spin up mock server simulating coupon redemption race condition
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	redeemed := false
	successes := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/coupon/redeem", func(w http.ResponseWriter, r *http.Request) {
		// Vulnerable window: delay check-to-set
		mu.Lock()
		alreadyRedeemed := redeemed
		mu.Unlock()

		if !alreadyRedeemed {
			time.Sleep(15 * time.Millisecond)
			mu.Lock()
			redeemed = true
			successes++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status": "redeemed"}`))
		} else {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error": "already used"}`))
		}
	})

	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	defer server.Close()

	time.Sleep(100 * time.Millisecond)

	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "race_report.json")

	ts := NewToolSet(nil, "race-test")
	ts.SetTaskID(88102)
	if _, serr := SetTaskBountyPolicy(88102, guard.BountyScopePolicy{
		ProgramName:     "race-test-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	raceTool := ts.webTestRaceCondition()

	input := fmt.Sprintf(`{
		"url": "http://127.0.0.1:%d/api/v1/coupon/redeem",
		"method": "POST",
		"body": "{\"code\": \"DISCOUNT\"}",
		"concurrency": 8,
		"expected_success": 1,
		"out_json": %q,
		"asset_id": 99
	}`, port, outPath)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	res, err := raceTool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("web_test_race_condition failed: %v", err)
	}

	flattened := res.Flatten()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(flattened), &parsed); err != nil {
		t.Fatalf("failed to unmarshal output: %v", err)
	}

	if parsed["status"] != "success" {
		t.Errorf("expected status 'success', got %v (output: %v, error: %v)", parsed["status"], parsed["output"], parsed["error"])
	}
}

func TestAuditEndpointAccess_ToolExecution(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"profile": "data"}`))
	})

	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	defer server.Close()

	time.Sleep(100 * time.Millisecond)

	ts := NewToolSet(nil, "audit-test")
	auditTool := ts.webAuditEndpointAccess()

	input := fmt.Sprintf(`{
		"url": "http://127.0.0.1:%d/api/v1/profile",
		"method": "GET",
		"owner_headers": {"Authorization": "Bearer owner"},
		"attacker_headers": {"Authorization": "Bearer attacker"}
	}`, port)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := auditTool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("web_audit_endpoint_access failed: %v", err)
	}

	flattened := res.Flatten()
	if len(flattened) == 0 {
		t.Fatalf("expected non-empty output")
	}
}
