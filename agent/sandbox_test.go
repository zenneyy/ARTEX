package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxVerifyPoVTool_Success(t *testing.T) {
	ts := NewToolSet(nil, "worker-verifier")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)

	// Register an observed candidate primitive
	prim := pg.Register(Primitive{
		Class:      ClassCodeExecution,
		Name:       "Candidate Buffer Overflow RCE",
		Confidence: "observed",
	})

	// Create a dummy PoV script that exits with 0 (Standard CRS Oracle Contract)
	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "exploit_pov.py")
	povCode := `import sys
print("[+] Target exploitation confirmed!")
sys.exit(0)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	tool := ts.sandboxVerifyPoV()
	ctx := context.Background()

	inJSON, _ := json.Marshal(map[string]any{
		"pov_script":          povFile,
		"primitive_id":        prim.ID,
		"expected_vuln_class": "CODE_EXECUTION",
		"timeout_sec":         5,
		"backend":             "process_jail",
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("sandbox_verify_pov call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "completed" {
		t.Errorf("Expected status=completed, got %v", out["status"])
	}
	if out["verified"] != true {
		t.Errorf("Expected verified=true, got %v", out["verified"])
	}
	if out["oracle_status"] != "SUCCESS" {
		t.Errorf("Expected oracle_status=SUCCESS, got %v", out["oracle_status"])
	}
	if out["primitive_promoted"] != true {
		t.Errorf("Expected primitive_promoted=true, got %v", out["primitive_promoted"])
	}

	// Verify state promotion in PrimitiveGraph!
	updated, ok := pg.Get(prim.ID)
	if !ok {
		t.Fatal("Primitive not found in graph")
	}
	if updated.Confidence != "verified" {
		t.Errorf("Expected confidence=verified, got %s", updated.Confidence)
	}
}

func TestSandboxVerifyPoVTool_Failed(t *testing.T) {
	ts := NewToolSet(nil, "worker-verifier")

	// Create a dummy PoV script that fails with Exit 1
	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "failed_pov.py")
	povCode := `import sys
print("[-] Exploit payload failed to trigger breach")
sys.exit(1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	tool := ts.sandboxVerifyPoV()
	ctx := context.Background()

	inJSON, _ := json.Marshal(map[string]any{
		"pov_script":  povFile,
		"timeout_sec": 5,
		"backend":     "process_jail",
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if out["verified"] != false {
		t.Errorf("Expected verified=false, got %v", out["verified"])
	}
	if out["oracle_status"] != "EXPLOIT_FAILED" {
		t.Errorf("Expected oracle_status=EXPLOIT_FAILED, got %v", out["oracle_status"])
	}
}

func TestSandboxExecuteCommandTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-exec")
	tool := ts.sandboxExecuteCommand()
	ctx := context.Background()

	inJSON, _ := json.Marshal(map[string]any{
		"command":     []string{"python", "-c", "print('hello_sandbox_cluster')"},
		"timeout_sec": 5,
		"backend":     "process_jail",
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	stdout, _ := out["stdout"].(string)
	if !strings.Contains(stdout, "hello_sandbox_cluster") {
		t.Errorf("Expected stdout to contain 'hello_sandbox_cluster', got %q", stdout)
	}

	exitCode, _ := out["exit_code"].(float64)
	if int(exitCode) != 0 {
		t.Errorf("Expected exit_code=0, got %v", exitCode)
	}
}

func TestSandboxListBackendsTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tool := ts.sandboxListBackends()
	ctx := context.Background()

	res, err := tool.Call(ctx, []byte("{}"), nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	available, ok := out["available_backends"].([]any)
	if !ok || len(available) == 0 {
		t.Fatalf("Expected non-empty available_backends: %+v", out)
	}

	foundProcessJail := false
	for _, b := range available {
		if str, ok := b.(string); ok && str == "process_jail" {
			foundProcessJail = true
		}
	}
	if !foundProcessJail {
		t.Errorf("Expected process_jail to be available: %+v", available)
	}
}

func TestWorkerTools_IncludesSandbox(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expectedTools := map[string]bool{
		"sandbox_verify_pov":      false,
		"sandbox_execute_command": false,
		"sandbox_list_backends":   false,
	}

	for _, tool := range tools {
		if _, ok := expectedTools[tool.Name()]; ok {
			expectedTools[tool.Name()] = true
		}
	}

	for name, found := range expectedTools {
		if !found {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestSpecialistTools_IncludesSandboxVerify(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")

	checkSpecialistHasTool := func(role SpecialistRole, toolName string) {
		tools := ts.SpecialistTools(role)
		found := false
		for _, tool := range tools {
			if tool.Name() == toolName {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Specialist %s missing expected tool %s", role, toolName)
		}
	}

	checkSpecialistHasTool(RoleExploitArchitect, "sandbox_verify_pov")
	checkSpecialistHasTool(RoleDebuggerTriage, "sandbox_verify_pov")
	checkSpecialistHasTool(RoleFuzzer, "sandbox_verify_pov")
}
