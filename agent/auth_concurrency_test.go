package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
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

func TestRaceCondition_BountyGateAndCapabilityCaps(t *testing.T) {
	// 1. Restricted bounty policy (programProfile == nil, AllowPrivateLab == false) must reject race bursts without maximum_destructive
	ts := NewToolSet(nil, "race-gate")
	ts.SetTaskID(88103)
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(88103)
		RegisterTaskCapability(88103, 0, "")
	})
	if _, serr := SetTaskBountyPolicy(88103, guard.BountyScopePolicy{
		ProgramName:     "strict-bounty",
		InScopeDomains:  []string{"example.com"},
		AllowPrivateLab: false,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	res, err := ts.webTestRaceCondition().Call(context.Background(), json.RawMessage(`{"url":"https://example.com/redeem","concurrency":10}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(res.Flatten(), "maximum_destructive") {
		t.Fatalf("expected restricted bounty posture to require maximum_destructive for race bursts, got: %s", res.Flatten())
	}

	// 2. DryRun mode must block even GET race bursts
	ts.dryRun = true
	resDry, err := ts.webTestRaceCondition().Call(context.Background(), json.RawMessage(`{"url":"https://example.com/redeem","method":"GET","concurrency":4}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(resDry.Flatten(), "dry-run") {
		t.Fatalf("expected dry-run block on race burst, got: %s", resDry.Flatten())
	}
	ts.dryRun = false

	// 3. Strict stealth without AllowRace suppresses race bursts cleanly without nil-deref when programProfile == nil
	tsLab := NewToolSet(nil, "race-cap")
	tsLab.SetTaskID(88104)
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(88104)
		RegisterTaskCapability(88104, 0, "")
	})
	RegisterTaskCapability(88104, 4, db.StealthStrict)
	if _, serr := SetTaskBountyPolicy(88104, guard.BountyScopePolicy{
		ProgramName:     "lab",
		InScopeDomains:  []string{"127.0.0.1"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	outPath := filepath.Join(t.TempDir(), "race_cap.json")
	callArgs := fmt.Sprintf(`{"url":"http://127.0.0.1:%d/r","concurrency":20,"out_json":%q}`, port, outPath)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	strictRes, err := tsLab.webTestRaceCondition().Call(ctx, json.RawMessage(callArgs), nil)
	if err != nil {
		t.Fatalf("strict race call failed: %v", err)
	}
	if !strings.Contains(strictRes.Flatten(), "stealth_suppressed") {
		t.Fatalf("expected StealthStrict without AllowRace to return stealth_suppressed, got: %s", strictRes.Flatten())
	}

	// 4. Balanced stealth + Level 4 capability with unrestricted authorized lab caps concurrency <= 3 (StealthMaxConcurrent=3) without nil-deref
	RegisterTaskCapability(88104, 4, db.StealthBalanced)
	capRes, err := tsLab.webTestRaceCondition().Call(ctx, json.RawMessage(callArgs), nil)
	if err != nil {
		t.Fatalf("race call failed: %v", err)
	}
	var parsed map[string]any
	if jErr := json.Unmarshal([]byte(capRes.Flatten()), &parsed); jErr != nil {
		t.Fatalf("invalid json: %v (%s)", jErr, capRes.Flatten())
	}
	tgt, _ := parsed["target"].(map[string]any)
	if tgt == nil || int(tgt["concurrency"].(float64)) > 3 {
		t.Fatalf("expected balanced stealth + level-4 cap <= 3 applied without nil deref, got target=%v (full=%s)", tgt, capRes.Flatten())
	}
}
