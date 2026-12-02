package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCRSEndToEndPipeline proves the seamless integration across all subsystems:
// 1. Static CPG identifies an unmitigated source-to-sink injection
// 2. Headless Debugger executes crashing input, catches signal, and scores controllability
// 3. PoV Forge synthesizes standalone executable PoV verification script
// 4. PrimitiveGraph automatically links the primitives into a complete ExploitChain
func TestCRSEndToEndPipeline(t *testing.T) {
	ts := NewToolSet(nil, "crs-coordinator")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)

	cpgTool := ts.cpgScanTaintPaths()
	debuggerTool := ts.debuggerTriageBinary()
	forgeTool := ts.forgeSynthesizePoV()
	chainTool := ts.resolveChains()

	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "crs_e2e_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// Step 1: Run Static CPG Taint Analysis on a target file
	vulnPy := `
import os
from flask import request

def trigger():
    cmd = request.args.get("exec")
    os.system(cmd)
`
	srcFile := filepath.Join(tmpDir, "target_api.py")
	if err := os.WriteFile(srcFile, []byte(vulnPy), 0644); err != nil {
		t.Fatal(err)
	}

	cpgIn, _ := json.Marshal(map[string]any{
		"dir":      tmpDir,
		"file":     srcFile,
		"asset_id": 501,
	})
	resCPG, err := cpgTool.Call(ctx, cpgIn, nil)
	if err != nil {
		t.Fatalf("cpgTool call failed: %v", err)
	}
	var cpgOut map[string]any
	_ = json.Unmarshal([]byte(resCPG.Flatten()), &cpgOut)
	if cpgOut["status"] != "success" || cpgOut["unmitigated_count"].(float64) < 1 {
		t.Fatalf("CPG stage failed to discover unmitigated path: %+v", cpgOut)
	}

	// Step 2: Headless Debugger triages a native crash dump
	gdbTrace := `
---GDB_CRASH_INFO_START---
Program received signal SIGSEGV, Segmentation fault.
0x4141414141414141 in ?? ()
---GDB_REGISTERS_START---
rip            0x4141414141414141  0x4141414141414141
rsp            0x7fffffffe058      0x7fffffffe058
---GDB_DISASM_START---
=> 0x4141414141414141:	bad instruction
---GDB_BT_START---
#0  0x4141414141414141 in ?? ()
---GDB_INFO_END---
`
	dbgIn, _ := json.Marshal(map[string]any{
		"binary":    "/bin/vuln_app",
		"raw_trace": gdbTrace,
		"asset_id":  502,
	})
	resDbg, err := debuggerTool.Call(ctx, dbgIn, nil)
	if err != nil {
		t.Fatalf("debuggerTool call failed: %v", err)
	}
	var dbgOut map[string]any
	_ = json.Unmarshal([]byte(resDbg.Flatten()), &dbgOut)
	if dbgOut["status"] != "success" {
		t.Fatalf("Debugger stage failed: %+v", dbgOut)
	}

	// Step 3: Exploit Forge synthesizes executable PoV
	forgeIn, _ := json.Marshal(map[string]any{
		"vuln_class": "CODE_EXECUTION",
		"target":     "10.10.10.50",
		"port":       8080,
		"payload":    "GET /shell?exec=id HTTP/1.1\r\n\r\n",
		"check":      "b'uid=0' in response",
		"out_dir":    tmpDir,
		"asset_id":   501,
	})
	resForge, err := forgeTool.Call(ctx, forgeIn, nil)
	if err != nil {
		t.Fatalf("forgeTool call failed: %v", err)
	}
	var forgeOut map[string]any
	_ = json.Unmarshal([]byte(resForge.Flatten()), &forgeOut)
	if forgeOut["status"] != "success" {
		t.Fatalf("Forge stage failed: %+v", forgeOut)
	}

	// Step 4: Resolve exploit chains across the registered primitives
	chainIn, _ := json.Marshal(map[string]any{
		"target_class": "CODE_EXECUTION",
	})
	resChain, err := chainTool.Call(ctx, chainIn, nil)
	if err != nil {
		t.Fatalf("chainTool call failed: %v", err)
	}
	var chainOut map[string]any
	_ = json.Unmarshal([]byte(resChain.Flatten()), &chainOut)

	totalChains := chainOut["total_chains"].(float64)
	if totalChains < 1 {
		t.Fatalf("Expected at least 1 verified exploit chain in graph, got %v", totalChains)
	}

	// Verify PoV file on disk
	povPath := forgeOut["pov_file"].(string)
	povData, err := os.ReadFile(povPath)
	if err != nil || !strings.Contains(string(povData), "10.10.10.50") {
		t.Fatalf("PoV file was not generated properly on disk")
	}

	// Verify that primitives were correctly populated
	allPrims := pg.List()
	if len(allPrims) < 3 {
		t.Fatalf("Expected at least 3 primitives (CPG, Debugger, Weaponized PoV), got %d", len(allPrims))
	}
}
