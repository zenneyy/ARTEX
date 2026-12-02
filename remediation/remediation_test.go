package remediation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestSynthesizePatch_BufferOverflow(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "parser.c")
	code := `
#include <stdio.h>
#include <string.h>

void parse_frame(const char *data, size_t size) {
    char buf[64];
    memcpy(buf, data, size);
    printf("parsed %zu bytes\n", size);
}
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	engine := NewRemediationEngine(nil)
	ctx := context.Background()

	res, err := engine.SynthesizePatch(ctx, srcFile, 7, "heap-buffer-overflow", "", tmpDir, false)
	if err != nil {
		t.Fatalf("SynthesizePatch failed: %v", err)
	}

	if res["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", res)
	}

	diff, ok := res["unified_diff"].(string)
	if !ok || len(diff) == 0 {
		t.Fatal("Missing unified_diff in output")
	}

	if !strings.Contains(diff, "Bounds Check") && !strings.Contains(diff, "size") {
		t.Errorf("Diff does not contain expected bounds check: %s", diff)
	}
}

func TestSynthesizePatch_UseAfterFree(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "cleanup.c")
	code := `
#include <stdlib.h>

void cleanup_session(void *session) {
    free(session);
}
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	engine := NewRemediationEngine(nil)
	ctx := context.Background()

	res, err := engine.SynthesizePatch(ctx, srcFile, 5, "heap-use-after-free", "", tmpDir, false)
	if err != nil {
		t.Fatalf("SynthesizePatch failed: %v", err)
	}

	diff, _ := res["unified_diff"].(string)
	if !strings.Contains(diff, "session = NULL") {
		t.Errorf("Diff does not contain expected pointer nulling: %s", diff)
	}
}

func TestVerifyDualCriteria_Success(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "target.c")
	code := `
#include <stdio.h>
int main() {
    printf("ok\n");
    return 0;
}
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	// PoV script that FAILS (exits 1) -> Criterion 1 (PoV Neutralization) PASSES!
	povFile := filepath.Join(tmpDir, "neutralized_pov.py")
	povCode := `import sys
# Target rejected the exploit payload safely
sys.exit(1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := sandbox.NewSandboxManager()
	engine := NewRemediationEngine(mgr)
	ctx := context.Background()

	req := PatchRequest{
		SourceFile:   srcFile,
		PoVScript:    povFile,
		VulnClass:    "heap-buffer-overflow",
		FaultLine:    4,
		BuildCommand: "echo build_ok",
		TestCommand:  "echo all_tests_passed",
		OutDir:       tmpDir,
	}

	receipt, err := engine.VerifyDualCriteria(ctx, req)
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}

	if !receipt.DualVerified {
		t.Errorf("Expected DualVerified=true, got %+v", receipt)
	}
	if !receipt.PoVNeutralized {
		t.Error("Expected PoVNeutralized=true")
	}
	if !receipt.RegressionTestsPassed {
		t.Error("Expected RegressionTestsPassed=true")
	}
	if receipt.ReceiptID == "" || !strings.HasPrefix(receipt.ReceiptID, "patch_rcpt_") {
		t.Errorf("Invalid ReceiptID: %s", receipt.ReceiptID)
	}
}

func TestVerifyDualCriteria_IncompletePatchFails(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "target.c")
	code := `int main() { return 0; }`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	// PoV script that STILL SUCCEEDS (exits 0) -> Criterion 1 FAILS (PoV was NOT neutralized!)
	povFile := filepath.Join(tmpDir, "surviving_pov.py")
	povCode := `import sys
# Exploit still succeeded!
sys.exit(0)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := sandbox.NewSandboxManager()
	engine := NewRemediationEngine(mgr)
	ctx := context.Background()

	req := PatchRequest{
		SourceFile:          srcFile,
		PoVScript:           povFile,
		VulnClass:           "heap-buffer-overflow",
		FaultLine:           1,
		BuildCommand:        "python -c \"print('build ok')\"",
		TestCommand:         "python -c \"print('tests ok')\"",
		MaxRepairIterations: 1,
		OutDir:              tmpDir,
	}

	receipt, err := engine.VerifyDualCriteria(ctx, req)
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}

	if receipt.DualVerified {
		t.Errorf("Expected DualVerified=false when PoV survives, got %+v", receipt)
	}
	if receipt.PoVNeutralized {
		t.Error("Expected PoVNeutralized=false when PoV exits 0")
	}
}

func TestVerifyDualCriteria_VerifiesRebuiltPatchedArtifactWithFullProjectTree(t *testing.T) {
	tmpDir := t.TempDir()

	// Supporting project file that must be materialized alongside SourceFile inside the sandbox.
	headerFile := filepath.Join(tmpDir, "project_defs.h")
	if err := os.WriteFile(headerFile, []byte("#define MAX_FRAME 64\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "parser.c")
	code := `#include "project_defs.h"
#include <string.h>
int parse_frame(const char *data, size_t size) {
    char buf[64];
    memcpy(buf, data, size);
    return 0;
}
`
	if err := os.WriteFile(srcFile, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	// Host unpatched binary marker (still vulnerable).
	targetBin := filepath.Join(tmpDir, "target_artifact.txt")
	if err := os.WriteFile(targetBin, []byte("VULNERABLE"), 0o644); err != nil {
		t.Fatal(err)
	}

	// PoV script checks the target file inside sandbox: exits 0 only if STILL VULNERABLE,
	// exits 1 once the sandbox rebuild upgrades target_artifact.txt to PATCHED.
	povFile := filepath.Join(tmpDir, "check_pov.py")
	povCode := `import os, sys
p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "target_artifact.txt")
data = open(p, "r", encoding="utf-8").read().strip() if os.path.exists(p) else ""
sys.exit(0 if data == "VULNERABLE" else 1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	// BuildCommand verifies both project_defs.h (full tree materialization) AND Bounds Check
	// in patched parser.c before emitting PATCHED target_artifact.txt into sandbox WorkDir.
	mgr := sandbox.NewSandboxManager()
	pyCmd := sandbox.ResolvePythonBin()
	if b := mgr.DefaultBackend(); b == sandbox.BackendWSL || b == sandbox.BackendDocker {
		pyCmd = "python3"
	}
	buildCmd := pyCmd + ` -c "import os; assert os.path.exists('project_defs.h'); assert 'Bounds Check' in open('parser.c').read(); open('target_artifact.txt','w').write('PATCHED')"`

	engine := NewRemediationEngine(mgr)
	receipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:   srcFile,
		TargetBinary: targetBin,
		PoVScript:    povFile,
		VulnClass:    "heap-buffer-overflow",
		FaultLine:    5,
		BuildCommand: buildCmd,
		TestCommand:  pyCmd + " -c \"print('ok')\"",
		OutDir:       tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}
	if !receipt.DualVerified || !receipt.PoVNeutralized || !receipt.RegressionTestsPassed {
		t.Fatalf("expected DualVerified against rebuilt sandbox artifact + headers, got %+v", receipt)
	}
}
