package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkerTools_IncludesSemanticCPG(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"cpg_extract_semantic_slice", "cpg_generate_vulnerability_hypotheses"} {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected semantic CPG tool: %s", name)
		}
	}
}

func TestSpecialistTools_StaticResearch_HasSemanticCPG(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")
	tools := ts.SpecialistTools(RoleStaticResearch)

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{"cpg_extract_semantic_slice", "cpg_generate_vulnerability_hypotheses"} {
		if !toolMap[name] {
			t.Errorf("RoleStaticResearch missing expected tool: %s", name)
		}
	}
}

func TestSemanticAST_MultiLanguageExtraction(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_ast_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// 1. C/C++ Test File
	cCode := `
#include <stdio.h>
#include <string.h>

int parse_header(const char *buf, size_t len) {
    char dest[64];
    if (len > 0) {
        memcpy(dest, buf + 4, len);
    }
    return 0;
}
`
	cFile := filepath.Join(tempDir, "target.c")
	if err := os.WriteFile(cFile, []byte(cCode), 0644); err != nil {
		t.Fatalf("failed to write C file: %v", err)
	}

	// 2. Python Test File
	pyCode := `
import os
import subprocess

def execute_cmd(user_arg: str):
    if len(user_arg) > 0:
        os.system(user_arg)
`
	pyFile := filepath.Join(tempDir, "target.py")
	if err := os.WriteFile(pyFile, []byte(pyCode), 0644); err != nil {
		t.Fatalf("failed to write Python file: %v", err)
	}

	// 3. Java Test File
	javaCode := `
public class PayloadHandler {
    public static void processInput(String data, int length) {
        if (length > 0) {
            Runtime.getRuntime().exec(data);
        }
    }
}
`
	javaFile := filepath.Join(tempDir, "PayloadHandler.java")
	if err := os.WriteFile(javaFile, []byte(javaCode), 0644); err != nil {
		t.Fatalf("failed to write Java file: %v", err)
	}

	// 4. Go Test File
	goCode := `
package main

import "os/exec"

func RunUserCommand(cmd string) error {
    if len(cmd) > 0 {
        return exec.Command("sh", "-c", cmd).Run()
    }
    return nil
}
`
	goFile := filepath.Join(tempDir, "main.go")
	if err := os.WriteFile(goFile, []byte(goCode), 0644); err != nil {
		t.Fatalf("failed to write Go file: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	// Rank across the multi-language directory
	hypoTool := ts.cpgGenerateVulnerabilityHypotheses()
	input, _ := json.Marshal(map[string]any{
		"project_dir": tempDir,
		"top_n":       10,
	})
	res, err := hypoTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("cpg_generate_vulnerability_hypotheses failed: %v", err)
	}

	var out struct {
		Status           string `json:"status"`
		TotalScanned     int    `json:"total_scanned"`
		TotalHypotheses  int    `json:"total_hypotheses"`
		RankedHypotheses []struct {
			HypothesisID   string `json:"hypothesis_id"`
			VulnClass      string `json:"vuln_class"`
			TargetFunction string `json:"target_function"`
			TargetFile     string `json:"target_file"`
			RiskScore      int    `json:"risk_score"`
			SuspiciousLine int    `json:"suspicious_line"`
		} `json:"ranked_hypotheses"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse JSON response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Fatalf("expected status success, got: %s", out.Status)
	}
	if out.TotalScanned < 3 {
		t.Errorf("expected at least 3 functions scanned across multi-language files, got: %d", out.TotalScanned)
	}
	if out.TotalHypotheses < 2 {
		t.Errorf("expected at least 2 hypotheses generated, got: %d", out.TotalHypotheses)
	}

	// Verify that vulnerable functions appear in ranked hypotheses
	foundMem := false
	foundCmd := false
	for _, h := range out.RankedHypotheses {
		if h.VulnClass == "MEMORY_CORRUPTION" && h.TargetFunction == "parse_header" {
			foundMem = true
		}
		if h.VulnClass == "CODE_EXECUTION" {
			foundCmd = true
		}
	}

	if !foundMem {
		t.Errorf("expected to find MEMORY_CORRUPTION hypothesis for parse_header")
	}
	if !foundCmd {
		t.Errorf("expected to find CODE_EXECUTION hypothesis across python/java/go files")
	}
}

func TestSemanticProgramSlicing_BackwardAndForward(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_slice_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	cCode := `
#include <stdio.h>
#include <string.h>

void handle_packet(const char *in, int offset, int chunk_len) {
    char scratch[128];
    int adjusted_len = chunk_len - 4;
    if (offset >= 0 && offset < 50) {
        if (adjusted_len > 0) {
            memcpy(scratch + offset, in, adjusted_len);
        }
    }
}
`
	srcFile := filepath.Join(tempDir, "handler.c")
	if err := os.WriteFile(srcFile, []byte(cCode), 0644); err != nil {
		t.Fatalf("failed to write handler.c: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()
	sliceTool := ts.cpgExtractSemanticSlice()

	// Slicing on line 11 (memcpy) with variable "adjusted_len"
	input, _ := json.Marshal(map[string]any{
		"file":      srcFile,
		"line":      11,
		"variable":  "adjusted_len",
		"direction": "backward",
		"max_depth": 15,
	})

	res, err := sliceTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("cpg_extract_semantic_slice failed: %v", err)
	}

	var sliceOut struct {
		Status            string   `json:"status"`
		TargetFunction    string   `json:"target_function"`
		SliceLines        []int    `json:"slice_lines"`
		FormattedCode     string   `json:"formatted_code"`
		ControlPredicates []struct {
			Line      int    `json:"line"`
			Condition string `json:"condition"`
			Type      string `json:"type"`
		} `json:"control_predicates"`
		DefUseChain []struct {
			Line int    `json:"line"`
			Var  string `json:"var"`
			Expr string `json:"expr"`
		} `json:"def_use_chain"`
		TaintedParameters []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"tainted_parameters"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &sliceOut); err != nil {
		t.Fatalf("failed to parse slice response: %v; raw=%s", err, res.Flatten())
	}

	if sliceOut.Status != "success" {
		t.Fatalf("expected status success, got: %s", sliceOut.Status)
	}
	if sliceOut.TargetFunction != "handle_packet" {
		t.Errorf("expected target_function handle_packet, got: %s", sliceOut.TargetFunction)
	}
	if len(sliceOut.SliceLines) == 0 {
		t.Fatalf("expected non-empty slice lines")
	}

	// Verify def-use chain captured adjusted_len
	foundDef := false
	for _, d := range sliceOut.DefUseChain {
		if d.Var == "adjusted_len" {
			foundDef = true
			break
		}
	}
	if !foundDef {
		t.Errorf("expected def-use chain to capture adjusted_len definition")
	}

	// Verify tainted parameter was identified
	foundParam := false
	for _, p := range sliceOut.TaintedParameters {
		if p.Name == "chunk_len" {
			foundParam = true
			break
		}
	}
	if !foundParam {
		t.Errorf("expected tainted_parameters to include chunk_len")
	}
}

func TestVulnerabilityHypothesis_PrimitiveRegistration(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_vh_reg_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	cCode := `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int safe_utility(int a, int b) {
    return a + b;
}

void parse_dynamic_chunk(char *src, int len) {
    char *buf = (char *)malloc(64);
    if (len > 0) {
        memcpy(buf, src, len);
    }
}

void dispatch_system_exec(char *user_input) {
    system(user_input);
}
`
	srcFile := filepath.Join(tempDir, "service.c")
	if err := os.WriteFile(srcFile, []byte(cCode), 0644); err != nil {
		t.Fatalf("failed to write service.c: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)

	ctx := context.Background()
	hypoTool := ts.cpgGenerateVulnerabilityHypotheses()

	input, _ := json.Marshal(map[string]any{
		"file":     srcFile,
		"top_n":    5,
		"asset_id": 999,
	})

	res, err := hypoTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("cpg_generate_vulnerability_hypotheses failed: %v", err)
	}

	var out struct {
		Status               string      `json:"status"`
		TotalScanned         int         `json:"total_scanned"`
		TotalHypotheses      int         `json:"total_hypotheses"`
		RankedHypotheses     []struct {
			HypothesisID       string `json:"hypothesis_id"`
			VulnClass          string `json:"vuln_class"`
			TargetFunction     string `json:"target_function"`
			RiskScore          int    `json:"risk_score"`
			RecommendedHarness string `json:"recommended_harness_entry"`
		} `json:"ranked_hypotheses"`
		RegisteredPrimitives []Primitive `json:"registered_primitives"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Fatalf("expected status success, got: %s", out.Status)
	}
	if out.TotalScanned != 3 {
		t.Errorf("expected 3 functions scanned, got: %d", out.TotalScanned)
	}
	if out.TotalHypotheses < 2 {
		t.Errorf("expected at least 2 hypotheses, got: %d", out.TotalHypotheses)
	}

	// Verify that registered primitives were recorded into PrimitiveGraph
	prims := pg.List()
	if len(prims) == 0 {
		t.Errorf("expected primitives registered into PrimitiveGraph, got 0")
	}

	foundMemPrim := false
	foundCmdPrim := false
	for _, p := range prims {
		if p.Class == ClassMemoryCorruption {
			foundMemPrim = true
		}
		if p.Class == ClassCodeExecution {
			foundCmdPrim = true
		}
	}

	if !foundMemPrim {
		t.Errorf("expected PrimitiveGraph to contain ClassMemoryCorruption primitive")
	}
	if !foundCmdPrim {
		t.Errorf("expected PrimitiveGraph to contain ClassCodeExecution primitive")
	}
}
