package remediation

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestPlan2B_StallCutoffDefaultsToFour(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "stall4.c")
	if err := os.WriteFile(srcFile, []byte("int f() { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pyCmd := sandbox.ResolvePythonBin()
	mgr := sandbox.NewSandboxManager()
	if b := mgr.DefaultBackend(); b == sandbox.BackendWSL || b == sandbox.BackendDocker {
		pyCmd = "python3"
	}

	eng := NewRemediationEngine(mgr)
	eng.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		return "--- a/stall4.c\n+++ b/stall4.c\n@@ -1,1 +1,1 @@\n-int f() { return 0; }\n+int f() { return 1; }\n", nil
	})
	receipt, err := engineVerifyWithDefaultStall(eng, srcFile, pyCmd, tmpDir)
	if err != nil {
		t.Fatalf("VerifyDualCriteria error: %v", err)
	}
	if receipt.DualVerified || receipt.IterationsUsed != 4 {
		t.Fatalf("expected default unlimited stall cutoff >= 4 (IterationsUsed=4), got verified=%v iters=%d", receipt.DualVerified, receipt.IterationsUsed)
	}
}

func engineVerifyWithDefaultStall(eng *RemediationEngine, srcFile, pyCmd, tmpDir string) (*PatchReceipt, error) {
	return eng.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:   srcFile,
		VulnClass:    "custom",
		FaultLine:    1,
		BuildCommand: pyCmd + ` -c "import sys; sys.stderr.write('constant build failure\n'); sys.exit(1)"`,
		Unlimited:    true,
		OutDir:       tmpDir,
	})
}

func TestPlan2B_SkipsRedundantSynthesizePatchOnRetryWithLLMHook(t *testing.T) {
	tmpDir := t.TempDir()
	skillRoot := filepath.Join(tmpDir, "skills")
	scriptDir := filepath.Join(skillRoot, "remediation", "scripts")
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	countFile := filepath.Join(tmpDir, "synth_count.txt")
	fakeSynth := fmt.Sprintf(`import json, sys
p = %q
with open(p, "a", encoding="utf-8") as f:
    f.write("1\n")
print(json.dumps({
    "status": "success",
    "unified_diff": "--- a/app.c\n+++ b/app.c\n@@ -1,1 +1,1 @@\n-int f() { return 0; }\n+int f() { return 1; }\n",
    "patch_file": "",
    "patched_hash": "abc"
}))
`, countFile)
	if err := os.WriteFile(filepath.Join(scriptDir, "patch_synthesizer.py"), []byte(fakeSynth), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SKILL_DIR", skillRoot)

	srcFile := filepath.Join(tmpDir, "app.c")
	if err := os.WriteFile(srcFile, []byte("int f() { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pyCmd := sandbox.ResolvePythonBin()
	mgr := sandbox.NewSandboxManager()
	if b := mgr.DefaultBackend(); b == sandbox.BackendWSL || b == sandbox.BackendDocker {
		pyCmd = "python3"
	}

	eng := NewRemediationEngine(mgr)
	var sawLang, sawCPG, sawRel bool
	eng.SetLLMRepairHook(func(ctx context.Context, req LLMRepairRequest) (string, error) {
		if req.Language == "c" {
			sawLang = true
		}
		if strings.Contains(req.CPGContext, "sink_slice") {
			sawCPG = true
		}
		if _, ok := req.RelatedFiles["helper.h"]; ok {
			sawRel = true
		}
		val := 10 + req.Attempt
		if req.Attempt == 3 {
			val = 777
		}
		return fmt.Sprintf("--- a/app.c\n+++ b/app.c\n@@ -1,1 +1,1 @@\n-int f() { return 0; }\n+int f() { return %d; }\n", val), nil
	})
	helperPath := filepath.Join(tmpDir, "helper.h")
	if err := os.WriteFile(helperPath, []byte("#define HELPER_OK 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	receipt, err := eng.VerifyDualCriteria(context.Background(), PatchRequest{
		SourceFile:          srcFile,
		VulnClass:           "custom",
		FaultLine:           1,
		CPGContext:          "sink_slice: app.c:1",
		RelatedFiles:        []string{helperPath},
		BuildCommand:        pyCmd + ` -c "import sys; s=open('app.c').read(); sys.exit(0 if '777' in s else 1)"`,
		MaxRepairIterations: 3,
		OutDir:              tmpDir,
	})
	if err != nil {
		t.Fatalf("VerifyDualCriteria failed: %v", err)
	}
	if !receipt.DualVerified || receipt.IterationsUsed != 3 {
		t.Fatalf("expected convergence on iter 3, got verified=%v iters=%d", receipt.DualVerified, receipt.IterationsUsed)
	}
	if !sawLang || !sawCPG || !sawRel {
		t.Fatalf("expected Language/CPGContext/RelatedFiles populated in LLMRepairRequest: lang=%v cpg=%v rel=%v", sawLang, sawCPG, sawRel)
	}

	rawCount, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatalf("failed reading synth count file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawCount)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected SynthesizePatch to run ONLY on iter 1 (skipped on iter 2 and 3 with LLMRepairHook), ran %d times", len(lines))
	}
}

func TestPlan2B_VFSMaterializeHardlinksUnmodifiedAndIsolatesStaged(t *testing.T) {
	base := t.TempDir()
	projDir := filepath.Join(base, "proj")
	subDir := filepath.Join(projDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	unmodPath := filepath.Join(subDir, "unmodified.txt")
	modPath := filepath.Join(projDir, "modified.c")
	delPath := filepath.Join(projDir, "deleted.txt")
	if err := os.WriteFile(unmodPath, []byte("UNCHANGED_DATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modPath, []byte("ORIGINAL_CODE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(delPath, []byte("TO_DELETE"), 0o644); err != nil {
		t.Fatal(err)
	}

	vfs := NewMemoryVFS(projDir)
	if err := vfs.WriteFile("modified.c", []byte("PATCHED_CODE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := vfs.RemoveFile("deleted.txt"); err != nil {
		t.Fatal(err)
	}

	shadowDir := filepath.Join(base, "shadow")
	if err := vfs.MaterializeToDir(shadowDir); err != nil {
		t.Fatalf("MaterializeToDir failed: %v", err)
	}

	// Unmodified file must be present and hardlinked on the same filesystem.
	origInfo, err := os.Stat(unmodPath)
	if err != nil {
		t.Fatal(err)
	}
	shadowUnmodInfo, err := os.Stat(filepath.Join(shadowDir, "sub", "unmodified.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(origInfo, shadowUnmodInfo) {
		t.Fatalf("expected unmodified file in same TempDir filesystem to be hardlinked via os.Link")
	}

	// Modified file must NEVER share an inode with original on disk.
	origModInfo, err := os.Stat(modPath)
	if err != nil {
		t.Fatal(err)
	}
	shadowModPath := filepath.Join(shadowDir, "modified.c")
	shadowModInfo, err := os.Stat(shadowModPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(origModInfo, shadowModInfo) {
		t.Fatalf("staged modified file must NOT be hardlinked to physical disk file")
	}
	gotOrigMod, _ := os.ReadFile(modPath)
	if string(gotOrigMod) != "ORIGINAL_CODE" {
		t.Fatalf("physical modified.c was mutated: %q", string(gotOrigMod))
	}
	gotShadowMod, _ := os.ReadFile(shadowModPath)
	if string(gotShadowMod) != "PATCHED_CODE" {
		t.Fatalf("shadow modified.c mismatch: %q", string(gotShadowMod))
	}

	// Deleted file must be absent from shadowDir but intact on disk.
	if _, err := os.Stat(filepath.Join(shadowDir, "deleted.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted file should not exist in shadowDir")
	}
	if _, err := os.Stat(delPath); err != nil {
		t.Fatalf("deleted file on physical disk should remain intact: %v", err)
	}
}
