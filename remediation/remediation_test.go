package remediation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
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
#include <string.h>
void process(const char *src, size_t len) {
    char buf[64];
    memcpy(buf, src, len);
}
int main() { return 0; }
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
		FaultLine:    5,
		BuildCommand: "echo build_ok",
		TestCommand:  "echo all_tests_passed",
		OutDir:       tmpDir,
	}

	receipt, err := engine.VerifyDualCriteria(ctx, req)
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}

	if !receipt.DualVerified || strings.TrimSpace(receipt.PatchDiff) == "" || len(receipt.FilesTouched) == 0 {
		t.Errorf("Expected DualVerified=true with non-empty diff and FilesTouched, got %+v", receipt)
	}
	if receipt.OriginalSourceHash == receipt.PatchedSourceHash {
		t.Errorf("Expected PatchedSourceHash != OriginalSourceHash on real patch")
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

func TestVerifyDualCriteria_RejectsNoOpEmptyDiff(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "noop.c")
	if err := os.WriteFile(srcFile, []byte("int main() { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	povFile := filepath.Join(tmpDir, "pov.py")
	if err := os.WriteFile(povFile, []byte("import sys\nsys.exit(1)\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := sandbox.NewSandboxManager()
	engine := NewRemediationEngine(mgr)
	receipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:          srcFile,
		PoVScript:           povFile,
		VulnClass:           "heap-buffer-overflow",
		FaultLine:           1,
		MaxRepairIterations: 1,
		BuildCommand:        "echo ok",
		TestCommand:         "echo ok",
		OutDir:              tmpDir,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if receipt.DualVerified {
		t.Fatalf("empty/no-op patch diff must NEVER be marked DualVerified=true")
	}
	tx, _ := engine.TxManager().BeginTransaction(tmpDir)
	if _, serr := engine.TxManager().StageDiff(tx.ID, ""); serr == nil {
		t.Fatalf("StageDiff(\"\") must reject empty unified diff")
	}
	_ = engine.TxManager().RollbackTransaction(tx.ID)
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

func TestRemediationEngine_LLMRepairFallbackHook(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "vuln.c")
	origSrc := `int check(int a) {
    return a + 10;
}
`
	if err := os.WriteFile(srcFile, []byte(origSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	targetBin := filepath.Join(tmpDir, "target_bin")
	if err := os.WriteFile(targetBin, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	povFile := filepath.Join(tmpDir, "pov.py")
	povCode := `import os, sys
vt = os.environ.get("ARTEX_VERIFY_TARGET", "")
data = open(vt, "r").read() if vt and os.path.exists(vt) else ""
sys.exit(1 if "SAFE" in data else 0)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := sandbox.NewSandboxManager()
	pyCmd := sandbox.ResolvePythonBin()
	if b := mgr.DefaultBackend(); b == sandbox.BackendWSL || b == sandbox.BackendDocker {
		pyCmd = "python3"
	}
	buildCmd := pyCmd + ` -c "src=open('vuln.c').read(); open('target_bin','w').write('SAFE' if 'a < 0' in src else 'OLD')"`

	engine := NewRemediationEngine(mgr)
	hookCalled := false
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		hookCalled = true
		return `--- a/vuln.c
+++ b/vuln.c
@@ -1,3 +1,4 @@
 int check(int a) {
+    if (a < 0) return -1;
     return a + 10;
 }
`, nil
	})

	receipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:          srcFile,
		TargetBinary:        targetBin,
		PoVScript:           povFile,
		VulnClass:           "integer-overflow",
		FaultLine:           2,
		BuildCommand:        buildCmd,
		TestCommand:         pyCmd + " -c \"print('ok')\"",
		MaxRepairIterations: 2,
		OutDir:              tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria error: %v", err)
	}
	if !hookCalled || !receipt.DualVerified || !receipt.PoVNeutralized || receipt.PatchedSourceHash == "" || receipt.PatchedSourceHash == receipt.OriginalSourceHash {
		t.Fatalf("expected LLM repair fallback to produce updated hash + dual-verified patch, hookCalled=%v receipt=%+v", hookCalled, receipt)
	}
}

func TestVerifyDualCriteria_Criterion3BenchmarkGate(t *testing.T) {
	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
		if _, err := exec.LookPath("clang"); err != nil {
			t.Skip("C compiler unavailable for compiled-binary benchmark test")
		}
	}

	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "work.c")
	unpatchedSrc := `#include <stdlib.h>
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 10;
    volatile int acc = 0;
    for (int i = 0; i < 1000; i++) acc += i;
    if (n < 0) return 42;
    return 0;
}
`
	if err := os.WriteFile(srcFile, []byte(unpatchedSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	unpatchedBin := filepath.Join(tmpDir, "work_bin")
	if out, err := exec.Command(cc, "-O1", srcFile, "-o", unpatchedBin).CombinedOutput(); err != nil {
		t.Skipf("compiler failed (%v): %s", err, string(out))
	}

	// PoV passes when argument -1 triggers return code 42 (unpatched), neutralized when patched returns 1.
	povFile := filepath.Join(tmpDir, "pov_neg.py")
	povCode := `import os, subprocess, sys
target = os.environ.get("ARTEX_VERIFY_TARGET", "")
if not target:
    sys.exit(2)
rc = subprocess.run([target, "-1"]).returncode
sys.exit(0 if rc == 42 else 1)
`
	if err := os.WriteFile(povFile, []byte(povCode), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := sandbox.NewSandboxManager()
	engine := NewRemediationEngine(mgr)

	// Case 1: Lightweight fix passes Criteria 1, 2, and Criterion 3 Benchmark Gate automatically.
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return `--- a/work.c
+++ b/work.c
@@ -3,5 +3,5 @@
     int n = argc > 1 ? atoi(argv[1]) : 10;
     volatile int acc = 0;
     for (int i = 0; i < 1000; i++) acc += i;
-    if (n < 0) return 42;
+    if (n < 0) return 1;
     return 0;
 }
`, nil
	})
	receipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:          srcFile,
		TargetBinary:        unpatchedBin,
		PoVScript:           povFile,
		VulnClass:           "custom-logic-bug",
		FaultLine:           6,
		BuildCommand:        cc + " -O1 work.c -o work_bin",
		TestCommand:         "./work_bin 5",
		MaxRepairIterations: 2,
		BenchmarkIterations: 5,
		OutDir:              tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}
	if !receipt.DualVerified || !receipt.BenchmarkPassed || receipt.Benchmark == nil || !receipt.Benchmark.Passed {
		t.Fatalf("expected Criterion 3 auto-enabled on ELF executables to pass cleanly, got receipt=%+v bench=%+v", receipt, receipt.Benchmark)
	}

	// Case 2: Bloated usleep(15000) patch triggers Criterion 3 rejection + rollback when overhead exceeds tight CPU cap.
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return `--- a/work.c
+++ b/work.c
@@ -1,7 +1,9 @@
 #include <stdlib.h>
+#include <unistd.h>
 int main(int argc, char **argv) {
     int n = argc > 1 ? atoi(argv[1]) : 10;
     volatile int acc = 0;
     for (int i = 0; i < 1000; i++) acc += i;
-    if (n < 0) return 42;
+    usleep(15000);
+    if (n < 0) return 1;
     return 0;
 }
`, nil
	})
	bloatedReceipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:            srcFile,
		TargetBinary:          unpatchedBin,
		PoVScript:             povFile,
		VulnClass:             "custom-logic-bug",
		FaultLine:             6,
		BuildCommand:          cc + " -O1 work.c -o work_bin",
		TestCommand:           "./work_bin 5",
		MaxRepairIterations:   2,
		BenchmarkIterations:   3,
		BenchmarkCPUThreshold: 5.0,
		BenchmarkRSSThreshold: 50.0,
		ApplyToDisk:           true,
		OutDir:                tmpDir,
	})
	if err != nil {
		t.Fatalf("bloated VerifyDualCriteria error: %v", err)
	}
	if bloatedReceipt.DualVerified || bloatedReceipt.BenchmarkPassed {
		t.Fatalf("expected bloated patch to fail Criterion 3 benchmark gate, got receipt=%+v bench=%+v", bloatedReceipt, bloatedReceipt.Benchmark)
	}
	diskSrc, _ := os.ReadFile(srcFile)
	if strings.Contains(string(diskSrc), "usleep") {
		t.Fatalf("expected failed Criterion 3 transaction to roll back without mutating disk source")
	}
}

func TestVerifyDualCriteria_UnlimitedConvergesPast30AndStallsOnBuildFailure(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "unlim.c")
	if err := os.WriteFile(srcFile, []byte("int f() { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pyCmd := sandbox.ResolvePythonBin()
	mgr := sandbox.NewSandboxManager()
	if b := mgr.DefaultBackend(); b == sandbox.BackendWSL || b == sandbox.BackendDocker {
		pyCmd = "python3"
	}

	// Case 1: Unlimited mode must not stop at 30 iterations when diagnostics/diffs keep changing.
	engine := NewRemediationEngine(mgr)
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		val := req.Attempt
		if req.Attempt == 32 {
			val = 999
		}
		return fmt.Sprintf("--- a/unlim.c\n+++ b/unlim.c\n@@ -1,1 +1,1 @@\n-int f() { return 0; }\n+int f() { return %d; }\n", val), nil
	})
	buildCmd := pyCmd + ` -c "import sys; s=open('unlim.c').read(); sys.exit(0 if '999' in s else 1)"`
	receipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:   srcFile,
		VulnClass:    "custom",
		FaultLine:    1,
		BuildCommand: buildCmd,
		Unlimited:    true,
		OutDir:       tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}
	if !receipt.DualVerified || receipt.IterationsUsed != 32 {
		t.Fatalf("expected convergence at iteration 32 past old 30-cap, got verified=%v iters=%d", receipt.DualVerified, receipt.IterationsUsed)
	}

	// Case 2: Identical BUILD_FAILURE + identical diff triggers shouldAbortUnlimitedStall at StallCutoff=2.
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return "--- a/unlim.c\n+++ b/unlim.c\n@@ -1,1 +1,1 @@\n-int f() { return 0; }\n+int f() { return 1; }\n", nil
	})
	stallReceipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:   srcFile,
		VulnClass:    "custom",
		FaultLine:    1,
		BuildCommand: pyCmd + ` -c "import sys; sys.stderr.write('same build error\n'); sys.exit(1)"`,
		Unlimited:    true,
		StallCutoff:  2,
		OutDir:       tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria stall test error: %v", err)
	}
	if stallReceipt.DualVerified || stallReceipt.IterationsUsed != 2 {
		t.Fatalf("expected stall abort on iteration 2 for repeated BUILD_FAILURE, got verified=%v iters=%d", stallReceipt.DualVerified, stallReceipt.IterationsUsed)
	}
}

func TestVerifyDualCriteria_MaterializeSymlinkFailsLoudly(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	outsideDir := filepath.Join(base, "outside")
	_ = os.MkdirAll(projDir, 0o755)
	_ = os.MkdirAll(outsideDir, 0o755)
	secret := filepath.Join(outsideDir, "secret.txt")
	_ = os.WriteFile(secret, []byte("SECRET"), 0o600)
	srcFile := filepath.Join(projDir, "app.c")
	_ = os.WriteFile(srcFile, []byte("int f() { return 0; }\n"), 0o644)
	if err := os.Symlink(secret, filepath.Join(projDir, "escape_link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	engine := NewRemediationEngine(sandbox.NewSandboxManager())
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return "--- a/app.c\n+++ b/app.c\n@@ -1,1 +1,1 @@\n-int f() { return 0; }\n+int f() { return 1; }\n", nil
	})
	_, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:          srcFile,
		VulnClass:           "custom",
		FaultLine:           1,
		BuildCommand:        "echo should_not_run",
		MaxRepairIterations: 1,
		OutDir:              base,
	})
	if err == nil || !strings.Contains(err.Error(), "materialize VFS") {
		t.Fatalf("expected MaterializeToDir symlink failure to abort loudly, got err=%v", err)
	}
}

func TestRemediationConfigOverrides(t *testing.T) {
	tmp := t.TempDir()
	customWork := filepath.Join(tmp, "custom_fuzz_ws")
	customSkill := filepath.Join(tmp, "custom_skills")
	scriptDir := filepath.Join(customSkill, "remediation", "scripts")
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scriptFile := filepath.Join(scriptDir, "custom_only_script.py")
	if err := os.WriteFile(scriptFile, []byte("# ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	prevEnv := os.Getenv("ARTEX_SKILL_DIR")
	_ = os.Setenv("ARTEX_SKILL_DIR", customSkill)
	t.Cleanup(func() {
		if prevEnv == "" {
			_ = os.Unsetenv("ARTEX_SKILL_DIR")
		} else {
			_ = os.Setenv("ARTEX_SKILL_DIR", prevEnv)
		}
	})

	prevSnap := config.Snapshot()
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Runner.FuzzWorkspaceDir = customWork
	})
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.Runner.FuzzWorkspaceDir = prevSnap.Config.Runner.FuzzWorkspaceDir
		})
	})

	if got := defaultRemediationOutDir(); got != customWork {
		t.Fatalf("defaultRemediationOutDir = %q, want %q", got, customWork)
	}
	if got := resolveSkillScript("skills", "remediation", "scripts", "custom_only_script.py"); filepath.Clean(got) != filepath.Clean(scriptFile) {
		t.Fatalf("resolveSkillScript = %q, want %q", got, scriptFile)
	}
}

func TestVerifyDualCriteria_UnlimitedStallsOnRepeatedLLMHookError(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "err_stall.c")
	if err := os.WriteFile(srcFile, []byte("int f() { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	engine := NewRemediationEngine(sandbox.NewSandboxManager())
	engine.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return "", errors.New("backend unavailable")
	})
	receipt, err := engine.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:  srcFile,
		VulnClass:   "custom",
		FaultLine:   1,
		Unlimited:   true,
		StallCutoff: 2,
		OutDir:      tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria error: %v", err)
	}
	if receipt.DualVerified || receipt.IterationsUsed != 2 {
		t.Fatalf("expected stall abort at iter 2 on repeated LLM hook error, got verified=%v iters=%d", receipt.DualVerified, receipt.IterationsUsed)
	}
}
