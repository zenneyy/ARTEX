package remediation

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestCL_ExecutionErrorNotMarkedNeutralized(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "vuln.c")
	if err := os.WriteFile(srcFile, []byte("int f(int a){return a;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	targetBin := filepath.Join(tmpDir, "target_bin")
	if err := os.WriteFile(targetBin, []byte("BIN"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Missing/broken PoV script yields OracleStatus=EXECUTION_ERROR; must NOT mark PoVNeutralized=true.
	brokenPoV := filepath.Join(tmpDir, "does_not_exist_pov.py")
	mgr := sandbox.NewSandboxManager()
	pyCmd := sandbox.ResolvePythonBin()
	if b := mgr.DefaultBackend(); b == sandbox.BackendWSL || b == sandbox.BackendDocker {
		pyCmd = "python3"
	}

	eng := NewRemediationEngine(mgr)
	eng.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return `--- a/vuln.c
+++ b/vuln.c
@@ -1 +1,2 @@
-int f(int a){return a;}
+int f(int a){if(a<0)return -1;return a;}
`, nil
	})
	receipt, err := eng.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:          srcFile,
		TargetBinary:        targetBin,
		PoVScript:           brokenPoV,
		VulnClass:           "buffer-overflow",
		FaultLine:           1,
		BuildCommand:        pyCmd + ` -c "open('target_bin','w').write('PATCHED')"`,
		TestCommand:         pyCmd + ` -c "print('ok')"`,
		MaxRepairIterations: 1,
		OutDir:              tmpDir,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if receipt.PoVNeutralized || receipt.DualVerified {
		t.Fatalf("broken/EXECUTION_ERROR PoV must NEVER mark PoVNeutralized or DualVerified, got %+v", receipt)
	}
}
