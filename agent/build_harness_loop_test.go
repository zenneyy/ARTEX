package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerTools_IncludesBuildViableHarness(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	if !toolMap["build_synthesize_viable_harness"] {
		t.Errorf("WorkerTools() missing expected tool: build_synthesize_viable_harness")
	}
}

func TestSpecialistTools_Fuzzer_HasViableHarness(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")
	tools := ts.SpecialistTools(RoleFuzzer)

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	if !toolMap["build_synthesize_viable_harness"] {
		t.Errorf("RoleFuzzer missing expected tool: build_synthesize_viable_harness")
	}
}

func TestEntrypointAnalyzer_Discovery(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_entrypoint_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	incDir := filepath.Join(tempDir, "include")
	_ = os.MkdirAll(incDir, 0755)

	headerCode := `
#ifndef DECODER_H
#define DECODER_H
#include <stddef.h>
#include <stdint.h>

int decode_stream(const uint8_t *raw_data, size_t data_len);

#endif
`
	headerPath := filepath.Join(incDir, "decoder.h")
	if err := os.WriteFile(headerPath, []byte(headerCode), 0644); err != nil {
		t.Fatalf("failed to write header: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	synthTool := ts.buildSynthesizeViableHarness()

	// Call tool with verify_viability = false to only test code synthesis & repair
	doVerify := false
	input, _ := json.Marshal(map[string]any{
		"project_dir":       tempDir,
		"func_name":         "decode_stream",
		"header":            headerPath,
		"verify_viability":  doVerify,
		"max_repair_rounds": 1,
		"out_dir":           filepath.Join(tempDir, "fuzz_out"),
	})

	res, err := synthTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("build_synthesize_viable_harness failed: %v", err)
	}

	var out struct {
		Status        string `json:"status"`
		FuncName      string `json:"func_name"`
		HarnessSource string `json:"harness_source"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.FuncName != "decode_stream" {
		t.Errorf("expected func_name decode_stream, got: %s", out.FuncName)
	}
	if out.HarnessSource == "" {
		t.Errorf("expected non-empty harness_source")
	}

	// Verify generated harness source contains decoder.h and decode_stream call
	content, rErr := os.ReadFile(out.HarnessSource)
	if rErr != nil {
		t.Fatalf("failed to read generated harness: %v", rErr)
	}
	harnessStr := string(content)
	if !containsStr(harnessStr, "decoder.h") {
		t.Errorf("expected harness to include decoder.h")
	}
	if !containsStr(harnessStr, "decode_stream(") {
		t.Errorf("expected harness to invoke decode_stream")
	}
}

func TestBuildSynthesizeViableHarness_EndToEndWithCompiler(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_harness_e2e_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	incDir := filepath.Join(tempDir, "include")
	srcDir := filepath.Join(tempDir, "src")
	_ = os.MkdirAll(incDir, 0755)
	_ = os.MkdirAll(srcDir, 0755)

	headerCode := `
#ifndef PACKET_H
#define PACKET_H
#include <stddef.h>
#include <stdint.h>

int parse_packet_data(const uint8_t *data, size_t sz);

#endif
`
	headerPath := filepath.Join(incDir, "packet.h")
	if err := os.WriteFile(headerPath, []byte(headerCode), 0644); err != nil {
		t.Fatalf("failed to write header: %v", err)
	}

	sourceCode := `
#include "packet.h"
#include <string.h>

int parse_packet_data(const uint8_t *data, size_t sz) {
    if (sz < 4) return -1;
    char buf[64];
    size_t copy_sz = sz > 60 ? 60 : sz;
    memcpy(buf, data, copy_sz);
    return 0;
}
`
	sourcePath := filepath.Join(srcDir, "packet.c")
	if err := os.WriteFile(sourcePath, []byte(sourceCode), 0644); err != nil {
		t.Fatalf("failed to write source: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	synthTool := ts.buildSynthesizeViableHarness()

	outDir := filepath.Join(tempDir, "fuzz_out")
	input, _ := json.Marshal(map[string]any{
		"project_dir":       tempDir,
		"func_name":         "parse_packet_data",
		"header":            headerPath,
		"extra_sources":     []string{sourcePath},
		"verify_viability":  true,
		"max_repair_rounds": 3,
		"out_dir":           outDir,
	})

	res, err := synthTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("build_synthesize_viable_harness failed: %v", err)
	}

	var out struct {
		Status        string   `json:"status"`
		FuncName      string   `json:"func_name"`
		HarnessSource string   `json:"harness_source"`
		HarnessBinary string   `json:"harness_binary"`
		RoundsUsed    int      `json:"rounds_used"`
		Repairs       []string `json:"repairs_applied"`
		Viability     struct {
			IsViable     bool   `json:"is_viable"`
			EdgeCoverage int    `json:"edge_coverage"`
			Verdict      string `json:"verdict"`
			Score        int    `json:"viability_score"`
		} `json:"viability"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Fatalf("expected status success, got: %s", out.Status)
	}
	if out.HarnessBinary == "" {
		t.Fatalf("expected compiled harness binary, got empty")
	}
	if !out.Viability.IsViable {
		t.Errorf("expected harness to be viable, got: %+v", out.Viability)
	}
	if out.Viability.Verdict != "VIABLE" && out.Viability.Verdict != "SHALLOW" {
		t.Errorf("expected VIABLE or SHALLOW verdict, got: %s", out.Viability.Verdict)
	}
}

func containsStr(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
