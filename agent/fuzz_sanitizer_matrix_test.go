package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerTools_IncludesSanitizerAndCoverage(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"fuzz_build_sanitizer_matrix", "fuzz_distill_corpus", "fuzz_get_coverage_bitmap"} {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestSpecialistTools_Fuzzer_HasSanitizerAndCoverage(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")
	tools := ts.SpecialistTools(RoleFuzzer)

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"fuzz_build_sanitizer_matrix", "fuzz_distill_corpus", "fuzz_get_coverage_bitmap"} {
		if !toolMap[name] {
			t.Errorf("RoleFuzzer missing expected tool: %s", name)
		}
	}
}

func TestCoverageBitmap_64KBEdgeHashing(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_sancov_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	seedFile := filepath.Join(tempDir, "seed_sample.bin")
	if err := os.WriteFile(seedFile, []byte("SAMPLE_FUZZER_SEED_INPUT_12345"), 0644); err != nil {
		t.Fatalf("failed to write seed file: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	// Compile a genuine SanCov/ASan-instrumented binary so coverage extraction measures real PCs (no synthetic hashing).
	srcPath := filepath.Join(tempDir, "target.c")
	hdrPath := filepath.Join(tempDir, "target.h")
	_ = os.WriteFile(hdrPath, []byte("#include <stddef.h>\n#include <stdint.h>\nint cov_target(const uint8_t *data, size_t size);\n"), 0644)
	_ = os.WriteFile(srcPath, []byte(`#include <stddef.h>
#include <stdint.h>
int cov_target(const uint8_t *data, size_t size) {
    if (size > 3 && data[0] == 'S' && data[1] == 'A' && data[2] == 'M') {
        return 1;
    }
    return 0;
}
`), 0644)
	mIn, _ := json.Marshal(map[string]any{
		"project_dir":   tempDir,
		"func_name":     "cov_target",
		"header":        hdrPath,
		"sanitizer":     "asan",
		"sancov":        true,
		"extra_sources": []string{srcPath},
		"out_dir":       filepath.Join(tempDir, "bin_out"),
	})
	matrixRes, merr := ts.fuzzBuildSanitizerMatrix().Call(ctx, mIn, nil)
	if merr != nil {
		t.Fatalf("fuzz_build_sanitizer_matrix failed: %v", merr)
	}
	var matrixOut struct {
		Status        string `json:"status"`
		HarnessBinary string `json:"harness_binary"`
	}
	if err := json.Unmarshal([]byte(matrixRes.Flatten()), &matrixOut); err != nil || matrixOut.Status != "success" || matrixOut.HarnessBinary == "" {
		t.Fatalf("expected compiled instrumented binary for coverage test, got: %s", matrixRes.Flatten())
	}

	covTool := ts.fuzzGetCoverageBitmap()

	input, _ := json.Marshal(map[string]any{
		"binary": matrixOut.HarnessBinary,
		"seed":   seedFile,
	})

	res, err := covTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("fuzz_get_coverage_bitmap failed: %v", err)
	}

	var out struct {
		TotalEdges   int     `json:"total_edges"`
		DensityPct   float64 `json:"density_pct"`
		BitmapSHA256 string  `json:"bitmap_sha256"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.TotalEdges <= 0 {
		t.Errorf("expected positive total edges, got: %d", out.TotalEdges)
	}
	if out.BitmapSHA256 == "" {
		t.Errorf("expected non-empty bitmap SHA256")
	}
}

func TestCorpusDistiller_SetCoverMinimization(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_distill_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	inDir := filepath.Join(tempDir, "in_corpus")
	outDir := filepath.Join(tempDir, "distilled_corpus")
	_ = os.MkdirAll(inDir, 0755)

	// Create 4 seeds: seed1, seed2 (duplicate of 1), seed3 (distinct), seed4 (subset of 1)
	_ = os.WriteFile(filepath.Join(inDir, "seed1.bin"), []byte("UNIQUE_SEED_ALPHA_123"), 0644)
	_ = os.WriteFile(filepath.Join(inDir, "seed2.bin"), []byte("UNIQUE_SEED_ALPHA_123"), 0644)   // Duplicate
	_ = os.WriteFile(filepath.Join(inDir, "seed3.bin"), []byte("DIFFERENT_SEED_BETA_999"), 0644) // Distinct
	_ = os.WriteFile(filepath.Join(inDir, "seed4.bin"), []byte("UNIQUE_SEED_ALPHA"), 0644)       // Subset

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	distillTool := ts.fuzzDistillCorpus()

	input, _ := json.Marshal(map[string]any{
		"input_dir": inDir,
		"out_dir":   outDir,
	})

	res, err := distillTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("fuzz_distill_corpus failed: %v", err)
	}

	var out struct {
		Status             string  `json:"status"`
		InitialSeedCount   int     `json:"initial_seed_count"`
		DistilledSeedCount int     `json:"distilled_seed_count"`
		PrunedSeedCount    int     `json:"pruned_seed_count"`
		ReductionPct       float64 `json:"reduction_pct"`
		CoveragePreserve   float64 `json:"coverage_preservation_pct"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Fatalf("expected status success, got: %s", out.Status)
	}
	if out.InitialSeedCount != 4 {
		t.Errorf("expected 4 initial seeds, got: %d", out.InitialSeedCount)
	}
	if out.DistilledSeedCount >= 4 {
		t.Errorf("expected corpus to be distilled to < 4 seeds, got: %d", out.DistilledSeedCount)
	}
	if out.CoveragePreserve != 100.0 {
		t.Errorf("expected 100%% coverage preservation, got: %f", out.CoveragePreserve)
	}

	// Verify that output directory contains distilled seeds
	entries, _ := os.ReadDir(outDir)
	if len(entries) != out.DistilledSeedCount {
		t.Errorf("expected %d files in distilled directory, got: %d", out.DistilledSeedCount, len(entries))
	}
}

func TestFuzzBuildSanitizerMatrix_Invocation(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_matrix_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	headerPath := filepath.Join(tempDir, "target.h")
	headerCode := `
#ifndef TARGET_H
#define TARGET_H
#include <stddef.h>
#include <stdint.h>

int process_data(const uint8_t *data, size_t sz);

#endif
`
	if err := os.WriteFile(headerPath, []byte(headerCode), 0644); err != nil {
		t.Fatalf("failed to write header: %v", err)
	}

	sourcePath := filepath.Join(tempDir, "target.c")
	sourceCode := `
#include "target.h"
#include <string.h>

int process_data(const uint8_t *data, size_t sz) {
    if (sz == 0) return 0;
    char buf[32];
    size_t n = sz > 30 ? 30 : sz;
    memcpy(buf, data, n);
    return 0;
}
`
	if err := os.WriteFile(sourcePath, []byte(sourceCode), 0644); err != nil {
		t.Fatalf("failed to write source: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	matrixTool := ts.fuzzBuildSanitizerMatrix()

	input, _ := json.Marshal(map[string]any{
		"project_dir":   tempDir,
		"func_name":     "process_data",
		"header":        headerPath,
		"sanitizer":     "ubsan",
		"extra_sources": []string{sourcePath},
		"out_dir":       filepath.Join(tempDir, "ubsan_out"),
	})

	res, err := matrixTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("fuzz_build_sanitizer_matrix failed: %v", err)
	}

	var out struct {
		Status        string `json:"status"`
		SanitizerMode string `json:"sanitizer_mode"`
		HarnessBinary string `json:"harness_binary"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.SanitizerMode != "ubsan" {
		t.Errorf("expected sanitizer_mode ubsan, got: %s", out.SanitizerMode)
	}
	if out.Status != "success" {
		t.Errorf("expected build success, got: %s", out.Status)
	}
	if out.HarnessBinary == "" {
		t.Errorf("expected non-empty harness_binary")
	}
}
