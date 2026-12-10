package remediation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDifferentialFuzz_CleanPatch(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Unpatched target in C: crashes if input starts with 'X'
	unpatchedSrc := filepath.Join(tmpDir, "unpatched.c")
	unpatchedCode := `
#include <stdio.h>
#include <stdlib.h>
int main() {
    int c = getchar();
    if (c == 'X') {
        abort(); // crash on X
    }
    return 0;
}
`
	_ = os.WriteFile(unpatchedSrc, []byte(unpatchedCode), 0o644)

	// 2. Patched clean target in C: handles 'X' safely without crash
	patchedSrc := filepath.Join(tmpDir, "patched.c")
	patchedCode := `
#include <stdio.h>
#include <stdlib.h>
int main() {
    int c = getchar();
    if (c == 'X') {
        return 0; // safely handled
    }
    return 0;
}
`
	_ = os.WriteFile(patchedSrc, []byte(patchedCode), 0o644)

	unpatchedBin := filepath.Join(tmpDir, "unpatched")
	patchedBin := filepath.Join(tmpDir, "patched")

	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
	}
	if out, err := exec.Command(cc, "-O0", unpatchedSrc, "-o", unpatchedBin).CombinedOutput(); err != nil {
		t.Skipf("compiler unavailable: %v, out: %s", err, string(out))
	}
	if out, err := exec.Command(cc, "-O0", patchedSrc, "-o", patchedBin).CombinedOutput(); err != nil {
		t.Skipf("compiler unavailable: %v, out: %s", err, string(out))
	}

	corpusDir := filepath.Join(tmpDir, "corpus")
	_ = os.MkdirAll(corpusDir, 0o755)
	_ = os.WriteFile(filepath.Join(corpusDir, "seed1"), []byte("hello"), 0o644)
	_ = os.WriteFile(filepath.Join(corpusDir, "seed2"), []byte("world"), 0o644)

	ctx := context.Background()
	req := DifferentialFuzzRequest{
		UnpatchedBinary: unpatchedBin,
		PatchedBinary:   patchedBin,
		CorpusDir:       corpusDir,
		PoVSeed:         filepath.Join(corpusDir, "seed1"),
		MaxInputs:       20,
		TimeoutSec:      2.0,
		OutDir:          filepath.Join(tmpDir, "diff_out"),
	}

	report, err := RunDifferentialFuzz(ctx, req)
	if err != nil {
		t.Fatalf("RunDifferentialFuzz failed: %v", err)
	}

	if report.Status != "success" {
		t.Errorf("expected status success, got %s", report.Status)
	}
	if report.RegressionDetected {
		t.Errorf("unexpected regression detected for clean patch: %+v", report)
	}
	if report.IncompleteFixDetected {
		t.Errorf("unexpected incomplete fix detected for clean patch: %+v", report)
	}
}

func TestDifferentialFuzz_RegressionDetected(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Unpatched target: exits 0 normally on benign inputs
	unpatchedSrc := filepath.Join(tmpDir, "unpatched.c")
	unpatchedCode := `
#include <stdio.h>
int main() {
    return 0; // passes all inputs
}
`
	_ = os.WriteFile(unpatchedSrc, []byte(unpatchedCode), 0o644)

	// 2. Patched buggy target: introduces regression crash on any input!
	patchedSrc := filepath.Join(tmpDir, "patched_buggy.c")
	patchedCode := `
#include <stdio.h>
#include <stdlib.h>
int main() {
    abort(); // regression! crashes on every input
    return 0;
}
`
	_ = os.WriteFile(patchedSrc, []byte(patchedCode), 0o644)

	unpatchedBin := filepath.Join(tmpDir, "unpatched")
	patchedBin := filepath.Join(tmpDir, "patched_buggy")

	cc := "gcc"
	if _, err := exec.LookPath("gcc"); err != nil {
		cc = "clang"
	}
	if _, err := exec.Command(cc, "-O0", unpatchedSrc, "-o", unpatchedBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}
	if _, err := exec.Command(cc, "-O0", patchedSrc, "-o", patchedBin).CombinedOutput(); err != nil {
		t.Skip("compiler unavailable")
	}

	corpusDir := filepath.Join(tmpDir, "corpus")
	_ = os.MkdirAll(corpusDir, 0o755)
	_ = os.WriteFile(filepath.Join(corpusDir, "seed1"), []byte("test"), 0o644)

	ctx := context.Background()
	req := DifferentialFuzzRequest{
		UnpatchedBinary: unpatchedBin,
		PatchedBinary:   patchedBin,
		CorpusDir:       corpusDir,
		MaxInputs:       10,
		TimeoutSec:      2.0,
		OutDir:          filepath.Join(tmpDir, "diff_out"),
	}

	report, err := RunDifferentialFuzz(ctx, req)
	if err != nil {
		t.Fatalf("RunDifferentialFuzz failed: %v", err)
	}

	if !report.RegressionDetected {
		t.Errorf("expected regression to be detected for aborting patched binary: %+v", report)
	}
	if len(report.RegressionSeeds) == 0 {
		t.Errorf("expected regression seeds to be captured")
	}
}
