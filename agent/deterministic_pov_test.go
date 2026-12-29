package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestAgentDeterministicPoVTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-architect")
	ctx := context.Background()

	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "exploit.py")
	_ = os.WriteFile(povFile, []byte("import sys; sys.exit(0)\n"), 0o755)

	targetBin := filepath.Join(tmpDir, "target")
	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
	}
	src := filepath.Join(tmpDir, "target.c")
	_ = os.WriteFile(src, []byte("int main() { return 0; }\n"), 0o644)
	if out, err := exec.Command(cc, src, "-o", targetBin).CombinedOutput(); err != nil {
		t.Skipf("compiler unavailable: %v, out: %s", err, string(out))
	}

	detTool := ts.sandboxVerifyDeterministicPoV()
	input, _ := json.Marshal(map[string]any{
		"pov_script":            povFile,
		"target_binary":         targetBin,
		"trials":                5,
		"required_success_rate": 0.90,
		"expected_vuln_class":   "MEMORY_CORRUPTION",
	})

	res, err := detTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("sandbox_verify_deterministic_pov failed: %v", err)
	}

	var out struct {
		Status          string  `json:"status"`
		Verified        bool    `json:"verified"`
		IsDeterministic bool    `json:"is_deterministic"`
		SuccessRate     float64 `json:"success_rate"`
		Trials          int     `json:"trials"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to decode output: %v; raw=%s", err, res.Flatten())
	}

	if !out.Verified || !out.IsDeterministic || out.SuccessRate != 1.0 {
		t.Errorf("unexpected deterministic PoV output: %+v", out)
	}
}

func TestAgentDifferentialFuzzTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	ctx := context.Background()

	tmpDir := t.TempDir()
	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
	}

	uSrc := filepath.Join(tmpDir, "u.c")
	pSrc := filepath.Join(tmpDir, "p.c")
	_ = os.WriteFile(uSrc, []byte("int main() { return 0; }\n"), 0o644)
	_ = os.WriteFile(pSrc, []byte("int main() { return 0; }\n"), 0o644)

	uBin := filepath.Join(tmpDir, "u_bin")
	pBin := filepath.Join(tmpDir, "p_bin")

	if _, err := exec.Command(cc, uSrc, "-o", uBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}
	if _, err := exec.Command(cc, pSrc, "-o", pBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}

	diffTool := ts.remediationDifferentialFuzz()
	input, _ := json.Marshal(map[string]any{
		"unpatched_binary": uBin,
		"patched_binary":   pBin,
		"max_inputs":       15,
		"timeout_sec":      1.0,
		"out_dir":          filepath.Join(tmpDir, "out"),
	})

	res, err := diffTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("remediation_differential_fuzz failed: %v", err)
	}

	var out struct {
		Status             string `json:"status"`
		TotalInputsTested  int    `json:"total_inputs_tested"`
		RegressionDetected bool   `json:"regression_detected"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse output: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" || out.RegressionDetected {
		t.Errorf("unexpected differential fuzz output: %+v", out)
	}
}

func TestAgentAIxCCPackagerTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-architect")
	ctx := context.Background()

	tmpDir := t.TempDir()
	povFile := filepath.Join(tmpDir, "pov.py")
	_ = os.WriteFile(povFile, []byte("print('breach')\n"), 0o755)

	pkgTool := ts.reportGenerateAIxCCPackage()
	input, _ := json.Marshal(map[string]any{
		"patch_diff": "--- a/test.c\n+++ b/test.c\n@@ -1 +1 @@\n-old\n+new\n",
		"pov_script": povFile,
		"out_dir":    tmpDir,
	})

	res, err := pkgTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("report_generate_aixcc_package failed: %v", err)
	}

	var out struct {
		Success      bool     `json:"success"`
		PackageDir   string   `json:"package_dir"`
		FilesCreated []string `json:"files_created"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse packager output: %v; raw=%s", err, res.Flatten())
	}

	if !out.Success || out.PackageDir == "" || len(out.FilesCreated) < 4 {
		t.Errorf("unexpected packager output: %+v", out)
	}
}

func TestDeterministicPoV_PathPolicyAndMaxOutputBytes(t *testing.T) {
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	outsidePoV := filepath.Join(outsideDir, "outside.py")
	_ = os.WriteFile(outsidePoV, []byte("import sys; sys.exit(0)\n"), 0o644)

	ts := NewToolSet(nil, "worker-architect")
	ts.SetRunDir(workDir)
	pp := guard.DefaultTaskPathPolicy(workDir, workDir, "", "", "")
	ctx := guard.WithPathPolicy(context.Background(), pp)

	in, _ := json.Marshal(map[string]any{
		"pov_script":    outsidePoV,
		"target_binary": filepath.Join(workDir, "target"),
	})
	res, err := ts.sandboxVerifyDeterministicPoV().Call(ctx, in, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !strings.Contains(res.Flatten(), "error") {
		t.Fatalf("expected PathPolicy confinement error for outside pov_script, got: %s", res.Flatten())
	}
}
