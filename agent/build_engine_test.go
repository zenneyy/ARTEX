package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerTools_IncludesBuildEngine(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	expected := []string{
		"build_ingest_project",
		"build_compile_instrumented",
		"build_extract_api_signatures",
		"build_synthesize_harness",
	}

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range expected {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected build-engine tool: %s", name)
		}
	}
}

func TestSpecialistTools_BuildEngineBinding(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")

	// Check RoleStaticResearch has build_ingest_project & build_extract_api_signatures
	staticTools := ts.SpecialistTools(RoleStaticResearch)
	sMap := make(map[string]bool)
	for _, tool := range staticTools {
		sMap[tool.Name()] = true
	}
	if !sMap["build_ingest_project"] || !sMap["build_extract_api_signatures"] {
		t.Errorf("RoleStaticResearch missing expected build tools: %+v", sMap)
	}

	// Check RoleFuzzer has build_ingest_project, build_compile_instrumented, build_extract_api_signatures, build_synthesize_harness
	fuzzerTools := ts.SpecialistTools(RoleFuzzer)
	fMap := make(map[string]bool)
	for _, tool := range fuzzerTools {
		fMap[tool.Name()] = true
	}
	for _, name := range []string{"build_ingest_project", "build_compile_instrumented", "build_extract_api_signatures", "build_synthesize_harness"} {
		if !fMap[name] {
			t.Errorf("RoleFuzzer missing expected build tool: %s", name)
		}
	}
}

func TestBuildEngine_EndToEndPipeline(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_build_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	incDir := filepath.Join(tempDir, "include")
	srcDir := filepath.Join(tempDir, "src")
	_ = os.MkdirAll(incDir, 0755)
	_ = os.MkdirAll(srcDir, 0755)

	headerContent := `#ifndef TARGET_PARSER_H
#define TARGET_PARSER_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int state;
} TargetParser;

TargetParser* parser_init(void);
int parser_parse(TargetParser *parser, const uint8_t *data, size_t length);
void parser_free(TargetParser *parser);

#endif
`
	headerPath := filepath.Join(incDir, "target_parser.h")
	if err := os.WriteFile(headerPath, []byte(headerContent), 0644); err != nil {
		t.Fatalf("failed to write header: %v", err)
	}

	srcContent := `#include "target_parser.h"
#include <stdlib.h>

TargetParser* parser_init(void) {
    TargetParser *p = (TargetParser*)malloc(sizeof(TargetParser));
    if (p) p->state = 1;
    return p;
}

int parser_parse(TargetParser *parser, const uint8_t *data, size_t length) {
    if (!parser || !data || length == 0) return -1;
    return 0;
}

void parser_free(TargetParser *parser) {
    if (parser) free(parser);
}
`
	srcPath := filepath.Join(srcDir, "target_parser.c")
	if err := os.WriteFile(srcPath, []byte(srcContent), 0644); err != nil {
		t.Fatalf("failed to write src: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	// 1. Test build_ingest_project
	ingestTool := ts.buildIngestProject()
	ingestInput, _ := json.Marshal(map[string]any{
		"project_dir": tempDir,
		"build_type":  "raw",
	})
	ingestRes, err := ingestTool.Call(ctx, ingestInput, nil)
	if err != nil {
		t.Fatalf("build_ingest_project tool call failed: %v", err)
	}
	ingestStr := ingestRes.Flatten()
	if !json.Valid([]byte(ingestStr)) {
		t.Fatalf("build_ingest_project returned invalid JSON: %s", ingestStr)
	}
	var ingestJSON map[string]any
	_ = json.Unmarshal([]byte(ingestStr), &ingestJSON)
	if ingestJSON["status"] != "success" {
		t.Errorf("build_ingest_project expected status success, got: %+v", ingestJSON)
	}

	// 2. Test build_extract_api_signatures
	extractTool := ts.buildExtractAPISignatures()
	extractInput, _ := json.Marshal(map[string]any{
		"project_dir": tempDir,
		"min_score":   10,
	})
	extractRes, err := extractTool.Call(ctx, extractInput, nil)
	if err != nil {
		t.Fatalf("build_extract_api_signatures tool call failed: %v", err)
	}
	var extractJSON map[string]any
	_ = json.Unmarshal([]byte(extractRes.Flatten()), &extractJSON)
	if extractJSON["status"] != "success" {
		t.Errorf("build_extract_api_signatures failed: %+v", extractJSON)
	}
	candidates, ok := extractJSON["fuzzable_candidates"].([]any)
	if !ok || len(candidates) == 0 {
		t.Errorf("build_extract_api_signatures found no candidates: %+v", extractJSON)
	}

	// 3. Test build_synthesize_harness
	synthTool := ts.buildSynthesizeHarness()
	manifestPath := filepath.Join(tempDir, ".artex_build", "build_manifest.json")
	harnessOutDir := filepath.Join(tempDir, "fuzz_out")
	synthInput, _ := json.Marshal(map[string]any{
		"func_name":     "parser_parse",
		"header":        headerPath,
		"manifest_json": manifestPath,
		"out_dir":       harnessOutDir,
		"compile":       false,
	})
	synthRes, err := synthTool.Call(ctx, synthInput, nil)
	if err != nil {
		t.Fatalf("build_synthesize_harness tool call failed: %v", err)
	}
	var synthJSON map[string]any
	_ = json.Unmarshal([]byte(synthRes.Flatten()), &synthJSON)
	if synthJSON["status"] != "success" {
		t.Errorf("build_synthesize_harness failed: %+v", synthJSON)
	}

	harnessFile, ok := synthJSON["harness_file"].(string)
	if !ok || harnessFile == "" {
		t.Fatalf("expected harness_file path, got: %+v", synthJSON)
	}

	harnessBytes, err := os.ReadFile(harnessFile)
	if err != nil {
		t.Fatalf("failed to read synthesized harness: %v", err)
	}
	harnessCode := string(harnessBytes)

	if !filepath.IsAbs(harnessFile) {
		t.Errorf("harness_file should be absolute, got %s", harnessFile)
	}
	if len(harnessCode) < 50 {
		t.Errorf("harness code suspiciously short: %s", harnessCode)
	}

	// 4. Test min_score=0 is preserved (not overwritten to 30)
	zeroRes, err := extractTool.Call(ctx, json.RawMessage(`{"project_dir":`+mustMarshalJSONString(tempDir)+`,"min_score":0}`), nil)
	if err != nil {
		t.Fatalf("min_score=0 call failed: %v", err)
	}
	var zeroJSON map[string]any
	if err := json.Unmarshal([]byte(zeroRes.Flatten()), &zeroJSON); err != nil || zeroJSON["status"] != "success" {
		t.Fatalf("expected success with min_score=0, got %s", zeroRes.Flatten())
	}
}

func mustMarshalJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
