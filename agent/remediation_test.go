package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemediationSynthesizePatchTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-research")
	tool := ts.remediationSynthesizePatch()

	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "buffer_overflow.c")
	code := `
#include <stdio.h>
#include <string.h>

void process_input(const char *in, size_t len) {
    char local_buf[32];
    memcpy(local_buf, in, len);
}
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	inJSON, _ := json.Marshal(map[string]any{
		"source_file": srcFile,
		"line":        7,
		"vuln_class":  "heap-buffer-overflow",
		"out_dir":     tmpDir,
		"apply":       false,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "success" {
		t.Errorf("Expected status=success, got %+v", out)
	}

	diff, _ := out["unified_diff"].(string)
	if !strings.Contains(diff, "Bounds Check") && !strings.Contains(diff, "size") {
		t.Errorf("Expected bounds check in diff: %s", diff)
	}
}

func TestRemediationVerifyDualCriteriaTool_Success(t *testing.T) {
	ts := NewToolSet(nil, "worker-architect")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)

	prim := pg.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "Buffer Overflow in process_input",
		Confidence: "verified",
	})

	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "service.c")
	code := `
#include <string.h>
void process_input(const char *in, size_t n) {
    char buf[32];
    memcpy(buf, in, n);
}
int main() { return 0; }
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	// Neutralized PoV that fails with exit 1 -> Criterion 1 passes
	povFile := filepath.Join(tmpDir, "test_pov.py")
	povCode := `import sys
# Exploit fails safely
sys.exit(1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	tool := ts.remediationVerifyDualCriteria()
	ctx := context.Background()

	inJSON, _ := json.Marshal(map[string]any{
		"source_file":   srcFile,
		"pov_script":    povFile,
		"vuln_class":    "heap-buffer-overflow",
		"fault_line":    5,
		"primitive_id":  prim.ID,
		"build_command": "echo build_ok",
		"test_command":  "echo unit_tests_passed",
		"out_dir":       tmpDir,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "completed" {
		t.Errorf("Expected status=completed, got %v", out["status"])
	}
	if out["dual_verified"] != true {
		t.Errorf("Expected dual_verified=true, got %v", out["dual_verified"])
	}
	if out["pov_neutralized"] != true {
		t.Errorf("Expected pov_neutralized=true, got %v", out["pov_neutralized"])
	}
	if out["tests_passed"] != true {
		t.Errorf("Expected tests_passed=true, got %v", out["tests_passed"])
	}

	// Verify state promotion to "remediated" in PrimitiveGraph!
	updated, ok := pg.Get(prim.ID)
	if !ok {
		t.Fatal("Primitive not found")
	}
	if updated.Confidence != "remediated" {
		t.Errorf("Expected confidence=remediated, got %s", updated.Confidence)
	}
}

func TestRemediationApplyPatchTool_ApplyAndRollback(t *testing.T) {
	ts := NewToolSet(nil, "worker-research")
	runDir := t.TempDir()
	ts.SetRunDir(runDir)
	tool := ts.remediationApplyPatch()

	// Out-of-tree paths must be rejected by PathPolicy/confinement.
	outsideFile := filepath.Join(t.TempDir(), "outside.c")
	_ = os.WriteFile(outsideFile, []byte("int main(void){return 0;}\n"), 0o644)
	outsideJSON, _ := json.Marshal(map[string]any{
		"source_file": outsideFile,
		"vuln_class":  "heap-use-after-free",
		"line":        1,
		"rollback":    false,
	})
	if resOut, errOut := tool.Call(context.Background(), outsideJSON, nil); errOut == nil && !resOut.IsError && !strings.Contains(resOut.Flatten(), "error") {
		t.Fatalf("Expected out-of-tree source_file to be rejected, got: %s", resOut.Flatten())
	}

	srcFile := filepath.Join(runDir, "simple.c")
	code := `
#include <stdlib.h>
void cleanup(void *p) {
    free(p);
}
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. Apply patch
	applyJSON, _ := json.Marshal(map[string]any{
		"source_file": srcFile,
		"vuln_class":  "heap-use-after-free",
		"line":        4,
		"rollback":    false,
	})

	res, err := tool.Call(ctx, applyJSON, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	var outApply map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &outApply)
	if outApply["status"] != "success" {
		t.Fatalf("Expected apply status=success, got %+v", outApply)
	}

	// Verify file was modified
	patchedContent, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(patchedContent), "p = NULL") {
		t.Errorf("Patched file missing 'p = NULL': %s", string(patchedContent))
	}

	// 2. Rollback patch
	rollbackJSON, _ := json.Marshal(map[string]any{
		"source_file": srcFile,
		"rollback":    true,
	})

	res, err = tool.Call(ctx, rollbackJSON, nil)
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	var outRollback map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &outRollback)
	if outRollback["status"] != "success" || outRollback["action"] != "rollback" {
		t.Fatalf("Expected rollback status=success, got %+v", outRollback)
	}

	// Verify file was restored
	restoredContent, err := os.ReadFile(srcFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredContent) != code {
		t.Errorf("Restored content mismatch: got %q, want %q", string(restoredContent), code)
	}
}

func TestWorkerTools_IncludesRemediation(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expectedTools := map[string]bool{
		"remediation_synthesize_patch":     false,
		"remediation_verify_dual_criteria": false,
		"remediation_apply_patch":          false,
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

func TestSpecialistTools_IncludesRemediation(t *testing.T) {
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

	checkSpecialistHasTool(RoleStaticResearch, "remediation_synthesize_patch")
	checkSpecialistHasTool(RoleStaticResearch, "remediation_apply_patch")
	checkSpecialistHasTool(RoleExploitArchitect, "remediation_verify_dual_criteria")
}
