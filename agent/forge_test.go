package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestForgeSynthesizePoV_GeneratesExecutablePoVAndRegistersPrimitive(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-forge")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.forgeSynthesizePoV()

	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "pov_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	inJSON, _ := json.Marshal(map[string]any{
		"vuln_class": "CODE_EXECUTION",
		"target":     "127.0.0.1",
		"port":       9001,
		"payload":    "GET /shell HTTP/1.1\r\n\r\n",
		"check":      "b'root@' in response",
		"out_dir":    tmpDir,
		"asset_id":   1234,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("forgeSynthesizePoV call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode output: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", out)
	}

	povFile, ok := out["pov_file"].(string)
	if !ok || povFile == "" {
		t.Fatalf("Missing pov_file in output")
	}

	// Verify PoV content contains python contract
	content, err := os.ReadFile(povFile)
	if err != nil {
		t.Fatalf("Failed to read generated PoV script: %v", err)
	}

	if !strings.Contains(string(content), "sys.exit(0)") {
		t.Errorf("PoV script missing success exit condition")
	}
	if !strings.Contains(string(content), "127.0.0.1") {
		t.Errorf("PoV script missing target host")
	}

	// Verify that the weaponized PoV is automatically recorded in the PrimitiveGraph
	prims := pg.List()
	if len(prims) != 1 {
		t.Fatalf("Expected 1 registered primitive in PrimitiveGraph from PoV forge, got %d", len(prims))
	}

	p := prims[0]
	if p.Class != ClassCodeExecution {
		t.Errorf("Expected ClassCodeExecution, got %s", p.Class)
	}
	if len(p.Yields) == 0 || p.Yields[0].Type != "WEAPONIZED_POV" {
		t.Errorf("Expected Yield Type=WEAPONIZED_POV, got %+v", p.Yields)
	}
}

func TestForgeFindGadgets_CyclicPatternAndOffsetSolver(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-forge")
	tool := ts.forgeFindGadgets()

	ctx := context.Background()

	// 1. Generate cyclic pattern
	genJSON, _ := json.Marshal(map[string]any{
		"pattern_len": 200,
	})
	resGen, err := tool.Call(ctx, genJSON, nil)
	if err != nil {
		t.Fatalf("tool call failed: %v", err)
	}
	var outGen map[string]any
	_ = json.Unmarshal([]byte(resGen.Flatten()), &outGen)
	if outGen["pattern_length"].(float64) != 200 {
		t.Fatalf("Expected pattern_length=200, got %+v", outGen)
	}

	// 2. Solve cyclic offset for known sub-sequence 'Aa0' (start = 0), 'Ba0' (start = 30)
	solveJSON, _ := json.Marshal(map[string]any{
		"find_offset": "Aa0",
	})
	resSolve, err := tool.Call(ctx, solveJSON, nil)
	if err != nil {
		t.Fatalf("tool call failed: %v", err)
	}
	var outSolve map[string]any
	_ = json.Unmarshal([]byte(resSolve.Flatten()), &outSolve)
	if outSolve["offset"].(float64) != 0 {
		t.Errorf("Expected offset=0 for Aa0, got %v", outSolve["offset"])
	}
}

func TestForgeSolveConstraints_SMTZ3BitVector(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-forge")
	tool := ts.forgeSolveConstraints()

	ctx := context.Background()

	// Solve mathematical bit-vector arithmetic: (x ^ 0x5a) == 0x22 and x + y == 0x100
	inJSON, _ := json.Marshal(map[string]any{
		"variables": []map[string]any{
			{"name": "x", "bits": 32},
			{"name": "y", "bits": 32},
		},
		"constraints": []string{
			"(x ^ 0x5a) == 0x22",
			"x + y == 0x100",
		},
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("tool call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode output: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "sat" {
		t.Fatalf("Expected status=sat from Z3 SMT solver, got %+v", out)
	}

	hexSol, ok := out["hex_solution"].(map[string]any)
	if !ok {
		t.Fatalf("Missing hex_solution in SMT output: %+v", out)
	}

	if hexSol["x"] != "0x78" || hexSol["y"] != "0x88" {
		t.Errorf("Unexpected SMT solution model: x=%v, y=%v (expected x=0x78, y=0x88)", hexSol["x"], hexSol["y"])
	}
}

func TestForgeSolveConstraints_BadCharacters(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-forge")
	tool := ts.forgeSolveConstraints()

	ctx := context.Background()

	inJSON, _ := json.Marshal(map[string]any{
		"solve_bad_chars": true,
		"length":          8,
		"bad_chars":       []string{"0x00", "0x0a", "0x0d", "0x20"},
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("tool call failed: %v", err)
	}

	var out map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &out)

	if out["status"] != "sat" {
		t.Fatalf("Expected status=sat for bad character elimination, got %+v", out)
	}

	cleanHex, ok := out["clean_hex"].(string)
	if !ok || len(cleanHex) != 16 {
		t.Fatalf("Expected 16 hex chars (8 bytes), got %v", cleanHex)
	}

	prohibited := map[string]bool{"00": true, "0a": true, "0d": true, "20": true}
	for i := 0; i < len(cleanHex); i += 2 {
		byteHex := strings.ToLower(cleanHex[i : i+2])
		if prohibited[byteHex] {
			t.Errorf("Clean hex buffer contains prohibited byte 0x%s at offset %d: %s", byteHex, i/2, cleanHex)
		}
	}
}

func TestForgeSynthesizePoV_TruthfulnessAndValidation(t *testing.T) {
	ts := NewToolSet(nil, "worker-exploit-forge")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.forgeSynthesizePoV()
	ctx := context.Background()

	// 1. Missing target or vuln_class must fail cleanly
	badRes, err := tool.Call(ctx, json.RawMessage(`{"vuln_class":"CODE_EXECUTION","target":""}`), nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !strings.Contains(badRes.Flatten(), "required") {
		t.Fatalf("expected error on absent target, got: %s", badRes.Flatten())
	}

	// 2. Seed upstream heap/ROP primitive and verify PoV synthesis stays unverified/observed
	pg.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "Upstream ROP Context",
		Confidence: "inferred",
		Context:    map[string]any{"source_tool": "forge_find_gadgets", "offset": 72},
	})
	tmpDir := t.TempDir()
	inJSON, _ := json.Marshal(map[string]any{
		"vuln_class": "CODE_EXECUTION",
		"target":     "127.0.0.1",
		"port":       9001,
		"payload":    "AAAA",
		"out_dir":    tmpDir,
	})
	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if out["default_oracle_used"] != true || out["verification_status"] != "unverified_synthesized_only" {
		t.Fatalf("expected truthfulness flags for defaulted check, got: %+v", out)
	}
	if _, hasUpstream := out["upstream_forge_context"]; !hasUpstream {
		t.Fatalf("expected upstream_forge_context wired into forge_synthesize_pov, got: %+v", out)
	}
	for _, p := range pg.List() {
		if p.Name == "Weaponized PoV: CODE_EXECUTION on 127.0.0.1" && p.Confidence == "verified" {
			t.Fatalf("synthesized PoV must not be marked Confidence=verified before sandbox verification")
		}
	}
}
