package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCPGScanTaintPaths_DetectsUnmitigatedFlow(t *testing.T) {
	ts := NewToolSet(nil, "worker-auditor")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.cpgScanTaintPaths()

	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "cpg_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// Create vulnerable Python test file
	vulnPy := `
import os
from flask import request

def handler():
    user_cmd = request.args.get("cmd")
    os.system(user_cmd)
`
	srcFile := filepath.Join(tmpDir, "app.py")
	if err := os.WriteFile(srcFile, []byte(vulnPy), 0644); err != nil {
		t.Fatal(err)
	}

	inJSON, _ := json.Marshal(map[string]any{
		"dir":      tmpDir,
		"file":     srcFile,
		"asset_id": 999,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("cpgScanTaintPaths call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode output: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", out)
	}

	unmitigatedCount, ok := out["unmitigated_count"].(float64)
	if !ok || unmitigatedCount != 1 {
		t.Fatalf("Expected unmitigated_count=1, got %+v", out)
	}

	// Verify primitive was automatically registered in PrimitiveGraph
	prims := pg.List()
	if len(prims) != 1 {
		t.Fatalf("Expected 1 registered primitive in PrimitiveGraph from CPG, got %d", len(prims))
	}

	p := prims[0]
	if p.Class != ClassCodeExecution {
		t.Errorf("Expected ClassCodeExecution, got %s", p.Class)
	}
	if len(p.Yields) == 0 || p.Yields[0].Key != "ARBITRARY_COMMAND_EXECUTION" {
		t.Errorf("Expected Yield Key=ARBITRARY_COMMAND_EXECUTION, got %+v", p.Yields)
	}
}

func TestCPGScanTaintPaths_DetectsMemoryCorruptionInC(t *testing.T) {
	ts := NewToolSet(nil, "worker-auditor")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.cpgScanTaintPaths()

	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "cpg_c_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	vulnC := `
#include <stdio.h>
#include <string.h>

void process_request(int sock) {
    char packet[512];
    char dest_buf[64];
    read(sock, packet, sizeof(packet));
    strcpy(dest_buf, packet);
}
`
	srcFile := filepath.Join(tmpDir, "server.c")
	if err := os.WriteFile(srcFile, []byte(vulnC), 0644); err != nil {
		t.Fatal(err)
	}

	inJSON, _ := json.Marshal(map[string]any{
		"dir":      tmpDir,
		"file":     srcFile,
		"asset_id": 888,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("cpgScanTaintPaths call failed: %v", err)
	}

	var out map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &out)

	if out["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", out)
	}

	unmitigatedCount, ok := out["unmitigated_count"].(float64)
	if !ok || unmitigatedCount != 1 {
		t.Fatalf("Expected unmitigated_count=1, got %+v", out)
	}

	prims := pg.List()
	if len(prims) != 1 {
		t.Fatalf("Expected 1 registered primitive in PrimitiveGraph from C CPG, got %d", len(prims))
	}

	p := prims[0]
	if p.Class != ClassMemoryCorruption {
		t.Errorf("Expected ClassMemoryCorruption, got %s", p.Class)
	}
}
