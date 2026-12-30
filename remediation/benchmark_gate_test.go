package remediation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPatchBenchmark_EfficientPatchPasses(t *testing.T) {
	tmpDir := t.TempDir()

	unpatchedSrc := filepath.Join(tmpDir, "unpatched.c")
	patchedSrc := filepath.Join(tmpDir, "patched.c")

	code := `int main() { volatile int s = 0; for(int i=0; i<1000; i++) s+=i; return 0; }`
	_ = os.WriteFile(unpatchedSrc, []byte(code), 0o644)
	_ = os.WriteFile(patchedSrc, []byte(code), 0o644)

	uBin := filepath.Join(tmpDir, "u_bin")
	pBin := filepath.Join(tmpDir, "p_bin")

	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
	}
	if _, err := exec.Command(cc, "-O1", unpatchedSrc, "-o", uBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}
	if _, err := exec.Command(cc, "-O1", patchedSrc, "-o", pBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}

	ctx := context.Background()
	req := BenchmarkRequest{
		UnpatchedBinary: uBin,
		PatchedBinary:   pBin,
		Iterations:      5,
		CPUThresholdPct: 20.0,
		RSSThresholdPct: 20.0,
	}

	receipt, err := RunPatchBenchmark(ctx, req)
	if err != nil {
		t.Fatalf("RunPatchBenchmark failed: %v", err)
	}

	if receipt.Status != "success" {
		t.Errorf("expected status success, got %s", receipt.Status)
	}
	if !receipt.Passed {
		t.Errorf("expected efficient patch to pass benchmark gate: %+v", receipt)
	}
	if receipt.Evaluation != "PASSED_PERFORMANCE_GATE" {
		t.Errorf("expected PASSED_PERFORMANCE_GATE, got %s", receipt.Evaluation)
	}
}

func TestPatchBenchmark_BloatedPatchRejected(t *testing.T) {
	tmpDir := t.TempDir()

	unpatchedSrc := filepath.Join(tmpDir, "fast.c")
	fastCode := `int main() { return 0; }`
	_ = os.WriteFile(unpatchedSrc, []byte(fastCode), 0o644)

	patchedSrc := filepath.Join(tmpDir, "slow.c")
	// Sleeps 5ms -> introduces massive relative overhead over fast 0ms binary
	slowCode := `
#include <unistd.h>
int main() {
    usleep(5000); // 5ms sleep overhead
    return 0;
}
`
	_ = os.WriteFile(patchedSrc, []byte(slowCode), 0o644)

	uBin := filepath.Join(tmpDir, "fast_bin")
	pBin := filepath.Join(tmpDir, "slow_bin")

	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
	}
	if _, err := exec.Command(cc, "-O1", unpatchedSrc, "-o", uBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}
	if _, err := exec.Command(cc, "-O1", patchedSrc, "-o", pBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}

	ctx := context.Background()
	req := BenchmarkRequest{
		UnpatchedBinary: uBin,
		PatchedBinary:   pBin,
		Iterations:      3,
		CPUThresholdPct: 5.0, // tight 5% ceiling
		RSSThresholdPct: 10.0,
	}

	receipt, err := RunPatchBenchmark(ctx, req)
	if err != nil {
		t.Fatalf("RunPatchBenchmark failed: %v", err)
	}

	if receipt.Passed {
		t.Errorf("expected slow bloated patch to be rejected, but it passed: %+v", receipt)
	}
	if !strings.Contains(receipt.Evaluation, "REJECTED_HIGH_CPU_OVERHEAD") {
		t.Errorf("expected evaluation to contain REJECTED_HIGH_CPU_OVERHEAD, got %s", receipt.Evaluation)
	}
}

func TestBuildBenchmarkArgs_ConsistentDefaultIterations(t *testing.T) {
	args := buildBenchmarkArgs("script.py", BenchmarkRequest{
		UnpatchedBinary: "/tmp/u",
		PatchedBinary:   "/tmp/p",
	})
	joined := strings.Join(args, " ")
	want := "--iterations 10"
	if DefaultBenchmarkIterations != 10 || !strings.Contains(joined, want) {
		t.Fatalf("expected default iterations %d in args %v", DefaultBenchmarkIterations, args)
	}
	if !strings.Contains(joined, "--cpu-threshold 5.00") || !strings.Contains(joined, "--rss-threshold 10.00") {
		t.Fatalf("expected default 5.00 CPU and 10.00 RSS thresholds in args %v", args)
	}
}
