package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerTools_IncludesWholeProgramCPG(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"cpg_build_whole_program_graph", "cpg_find_interprocedural_taint"} {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected CPG tool: %s", name)
		}
	}
}

func TestSpecialistTools_StaticResearch_HasCPG(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")
	tools := ts.SpecialistTools(RoleStaticResearch)

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"cpg_build_whole_program_graph", "cpg_find_interprocedural_taint", "cpg_scan_taint_paths"} {
		if !toolMap[name] {
			t.Errorf("RoleStaticResearch missing expected tool: %s", name)
		}
	}
}

func TestCPG_EndToEndInterproceduralTaint(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_cpg_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	srcDir := filepath.Join(tempDir, "src")
	_ = os.MkdirAll(srcDir, 0755)

	mainContent := `
extern void process_packet(const char *buf, int len);

int main(int argc, char **argv) {
    char raw_packet[256];
    int n = read(0, raw_packet, 256);
    if (n > 0) {
        process_packet(raw_packet, n);
    }
    return 0;
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.c"), []byte(mainContent), 0644); err != nil {
		t.Fatalf("failed to write main.c: %v", err)
	}

	parserContent := `
extern void copy_into_cache(const char *data, int sz);

void process_packet(const char *buf, int len) {
    copy_into_cache(buf, len);
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "parser.c"), []byte(parserContent), 0644); err != nil {
		t.Fatalf("failed to write parser.c: %v", err)
	}

	cacheContent := `
#include <string.h>

void copy_into_cache(const char *data, int sz) {
    char local_cache[64];
    memcpy(local_cache, data, sz);
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "cache.c"), []byte(cacheContent), 0644); err != nil {
		t.Fatalf("failed to write cache.c: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	// 1. Test cpg_build_whole_program_graph
	cgTool := ts.cpgBuildWholeProgramGraph()
	cgJSONPath := filepath.Join(tempDir, "call_graph.json")
	cgInput, _ := json.Marshal(map[string]any{
		"project_dir": tempDir,
		"out_json":    cgJSONPath,
	})
	cgRes, err := cgTool.Call(ctx, cgInput, nil)
	if err != nil {
		t.Fatalf("cpg_build_whole_program_graph tool call failed: %v", err)
	}
	var cgOut map[string]any
	if err := json.Unmarshal([]byte(cgRes.Flatten()), &cgOut); err != nil {
		t.Fatalf("failed to parse call graph response: %v; raw=%s", err, cgRes.Flatten())
	}
	if cgOut["status"] != "success" {
		t.Errorf("cpg_build_whole_program_graph expected status success, got: %+v", cgOut)
	}

	// 2. Test cpg_find_interprocedural_taint
	taintTool := ts.cpgFindInterproceduralTaint()
	taintInput, _ := json.Marshal(map[string]any{
		"call_graph": cgJSONPath,
		"sink_class": "MEMORY_CORRUPTION",
	})
	taintRes, err := taintTool.Call(ctx, taintInput, nil)
	if err != nil {
		t.Fatalf("cpg_find_interprocedural_taint tool call failed: %v", err)
	}
	var taintOut struct {
		Status           string `json:"status"`
		TotalCandidates  int    `json:"total_candidates"`
		UnmitigatedCount int    `json:"unmitigated_count"`
		Candidates       []struct {
			VulnClass    string   `json:"vuln_class"`
			SinkFunction string   `json:"sink_function"`
			CallChain    []string `json:"call_chain"`
			IsSanitized  bool     `json:"is_sanitized"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(taintRes.Flatten()), &taintOut); err != nil {
		t.Fatalf("failed to parse taint response: %v; raw=%s", err, taintRes.Flatten())
	}

	if taintOut.Status != "success" {
		t.Errorf("expected status success, got: %s", taintOut.Status)
	}
	if taintOut.UnmitigatedCount == 0 || len(taintOut.Candidates) == 0 {
		t.Fatalf("expected at least 1 unmitigated candidate across files, got 0")
	}

	cand := taintOut.Candidates[0]
	if cand.SinkFunction != "memcpy" {
		t.Errorf("expected sink memcpy, got %s", cand.SinkFunction)
	}
	if cand.VulnClass != "MEMORY_CORRUPTION" {
		t.Errorf("expected vuln class MEMORY_CORRUPTION, got %s", cand.VulnClass)
	}
	if cand.IsSanitized {
		t.Errorf("expected is_sanitized false for unmitigated memcpy, got true")
	}

	// Verify call chain connects main -> process_packet -> copy_into_cache -> memcpy
	chainStr := ""
	for i, funcName := range cand.CallChain {
		if i > 0 {
			chainStr += " -> "
		}
		chainStr += funcName
	}
	expectedChain := "main -> process_packet -> copy_into_cache -> memcpy"
	if chainStr != expectedChain {
		t.Errorf("expected call chain '%s', got '%s'", expectedChain, chainStr)
	}
}
