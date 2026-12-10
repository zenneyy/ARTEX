package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFuzzGenerateHarnessTool(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	tool := ts.fuzzGenerateHarness()

	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "fuzz_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	inJSON, _ := json.Marshal(map[string]any{
		"func":      "parse_network_frame",
		"header":    "protocol.h",
		"out_dir":   tmpDir,
		"is_string": false,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("fuzzGenerateHarness call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", out)
	}

	harnessFile, ok := out["harness_file"].(string)
	if !ok || harnessFile == "" {
		t.Fatalf("Missing harness_file in output: %+v", out)
	}

	content, err := os.ReadFile(harnessFile)
	if err != nil {
		t.Fatalf("Failed to read generated harness file: %v", err)
	}

	if !strings.Contains(string(content), "LLVMFuzzerTestOneInput") {
		t.Errorf("Generated harness missing LLVMFuzzerTestOneInput")
	}
	if !strings.Contains(string(content), "parse_network_frame(Data, Size)") {
		t.Errorf("Generated harness missing call to target function")
	}
}

func TestFuzzTriageCrashTool_RegistersPrimitive(t *testing.T) {
	ts := NewToolSet(nil, "worker-fuzzer")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.fuzzTriageCrash()

	ctx := context.Background()

	rawAsanTrace := `
=================================================================
==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010 at pc 0x0000004f1234 bp 0x7ffe1234 sp 0x7ffe1230
WRITE of size 8 at 0x602000000010 thread T0
    #0 0x4f1233 in parse_network_frame src/parser.c:42:10
    #1 0x4f2200 in LLVMFuzzerTestOneInput src/fuzz_harness.c:15:5
0x602000000010 is located 0 bytes inside of 16-byte region [0x602000000010,0x602000000020)
freed by thread T0 here:
    #0 0x49520d in free compiler-rt/lib/asan/asan_malloc_linux.cpp:123
    #1 0x4f1150 in cleanup_frame src/parser.c:20:5
previously allocated by thread T0 here:
    #0 0x49558d in malloc compiler-rt/lib/asan/asan_malloc_linux.cpp:145
    #1 0x4f10a0 in init_frame src/parser.c:10:5
SUMMARY: AddressSanitizer: heap-use-after-free src/parser.c:42:10 in parse_network_frame
=================================================================
`

	inJSON, _ := json.Marshal(map[string]any{
		"trace_text": rawAsanTrace,
		"asset_id":   555,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("fuzzTriageCrash call failed: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("Failed to decode response: %v; raw=%s", err, res.Flatten())
	}

	if out["status"] != "success" {
		t.Fatalf("Expected status=success, got %+v", out)
	}

	triage, ok := out["triage"].(map[string]any)
	if !ok {
		t.Fatalf("Missing triage block in output")
	}

	if triage["crash_type"] != "heap-use-after-free" {
		t.Errorf("Expected crash_type=heap-use-after-free, got %v", triage["crash_type"])
	}
	if triage["access_type"] != "WRITE" {
		t.Errorf("Expected access_type=WRITE, got %v", triage["access_type"])
	}

	// Verify that the crash automatically converted into a registered Primitive in PrimitiveGraph!
	list := pg.List()
	if len(list) != 1 {
		t.Fatalf("Expected 1 registered primitive in PrimitiveGraph from ASan triage, got %d", len(list))
	}

	prim := list[0]
	if prim.Class != ClassMemoryCorruption {
		t.Errorf("Expected ClassMemoryCorruption, got %s", prim.Class)
	}
	if len(prim.Yields) == 0 || prim.Yields[0].Key != "CONTROLLED_WRITE" {
		t.Errorf("Expected Yield Key=CONTROLLED_WRITE, got %+v", prim.Yields)
	}
}
