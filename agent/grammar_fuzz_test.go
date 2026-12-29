package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerTools_IncludesGrammarFuzz(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	expected := []string{
		"fuzz_extract_dictionary",
		"fuzz_generate_grammar_corpus",
		"fuzz_synthesize_grammar_harness",
		"fuzz_start_protocol_daemon",
	}

	for _, name := range expected {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected grammar fuzz tool: %s", name)
		}
	}
}

func TestSpecialistTools_Fuzzer_HasGrammarTools(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")
	tools := ts.SpecialistTools(RoleFuzzer)

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{
		"fuzz_extract_dictionary",
		"fuzz_generate_grammar_corpus",
		"fuzz_synthesize_grammar_harness",
		"fuzz_start_protocol_daemon",
	} {
		if !toolMap[name] {
			t.Errorf("RoleFuzzer missing expected tool: %s", name)
		}
	}
}

func TestGrammarFuzz_EndToEndPipeline(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_grammar_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	cCode := `
#include <string.h>

int parse_protocol_packet(const char *buf, int len) {
    if (strncmp(buf, "HEADER_TOKEN", 12) == 0 && strcmp(buf + 12, "AUTHORIZED_ADMIN") == 0) {
        return 1;
    }
    return 0;
}
`
	srcFile := filepath.Join(tempDir, "protocol.c")
	if err := os.WriteFile(srcFile, []byte(cCode), 0644); err != nil {
		t.Fatalf("failed to write test source: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	// 1. Test fuzz_extract_dictionary
	dictTool := ts.fuzzExtractDictionary()
	dictOutPath := filepath.Join(tempDir, "test.dict")
	dictInput, _ := json.Marshal(map[string]any{
		"project_dir": tempDir,
		"out_dict":    dictOutPath,
	})
	dictRes, err := dictTool.Call(ctx, dictInput, nil)
	if err != nil {
		t.Fatalf("fuzz_extract_dictionary tool call failed: %v", err)
	}
	var dictOut map[string]any
	if err := json.Unmarshal([]byte(dictRes.Flatten()), &dictOut); err != nil {
		t.Fatalf("failed to parse dict response: %v; raw=%s", err, dictRes.Flatten())
	}
	if dictOut["status"] != "success" {
		t.Errorf("fuzz_extract_dictionary expected status success, got: %+v", dictOut)
	}

	dictBytes, err := os.ReadFile(dictOutPath)
	if err != nil {
		t.Fatalf("failed to read generated dict file: %v", err)
	}
	dictStr := string(dictBytes)
	if !strings.Contains(dictStr, "AUTHORIZED_ADMIN") && !strings.Contains(dictStr, "HEADER_TOKEN") {
		t.Errorf("dict file missing expected comparison tokens: %s", dictStr)
	}

	// 2. Test fuzz_generate_grammar_corpus (JSON and TLV)
	corpusTool := ts.fuzzGenerateGrammarCorpus()
	jsonCorpusDir := filepath.Join(tempDir, "corpus_json")
	corpusInput, _ := json.Marshal(map[string]any{
		"grammar": "json",
		"count":   5,
		"out_dir": jsonCorpusDir,
	})
	corpusRes, err := corpusTool.Call(ctx, corpusInput, nil)
	if err != nil {
		t.Fatalf("fuzz_generate_grammar_corpus tool call failed: %v", err)
	}
	var corpusOut map[string]any
	if err := json.Unmarshal([]byte(corpusRes.Flatten()), &corpusOut); err != nil {
		t.Fatalf("failed to parse corpus response: %v; raw=%s", err, corpusRes.Flatten())
	}
	if corpusOut["status"] != "success" {
		t.Errorf("fuzz_generate_grammar_corpus expected status success, got: %+v", corpusOut)
	}
	files, ok := corpusOut["files"].([]any)
	if !ok || len(files) != 5 {
		t.Errorf("expected 5 generated seed files, got: %+v", corpusOut)
	}

	// 3. Test fuzz_synthesize_grammar_harness
	harnessTool := ts.fuzzSynthesizeGrammarHarness()
	harnessOutDir := filepath.Join(tempDir, "harness_out")
	harnessInput, _ := json.Marshal(map[string]any{
		"func_name": "parse_protocol_packet",
		"out_dir":   harnessOutDir,
		"compile":   false,
	})
	harnessRes, err := harnessTool.Call(ctx, harnessInput, nil)
	if err != nil {
		t.Fatalf("fuzz_synthesize_grammar_harness tool call failed: %v", err)
	}
	var harnessOut map[string]any
	if err := json.Unmarshal([]byte(harnessRes.Flatten()), &harnessOut); err != nil {
		t.Fatalf("failed to parse harness response: %v; raw=%s", err, harnessRes.Flatten())
	}
	if harnessOut["status"] != "success" {
		t.Errorf("fuzz_synthesize_grammar_harness expected status success, got: %+v", harnessOut)
	}
	if harnessOut["custom_mutator_linked"] != true {
		t.Errorf("expected custom_mutator_linked to be true")
	}
}

func TestGrammarFuzz_PathPolicyConfinement(t *testing.T) {
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	ts := NewToolSet(nil, "worker-test")
	ts.SetRunDir(workDir)
	res, err := ts.fuzzGenerateGrammarCorpus().Call(context.Background(), json.RawMessage(`{"grammar":"json","out_dir":`+mustMarshalJSONString(outsideDir)+`}`), nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !strings.Contains(res.Flatten(), "error") {
		t.Fatalf("expected confinement error for out_dir outside runDir, got: %s", res.Flatten())
	}
}
