package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerTools_IncludesConcolic(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	tools := ts.WorkerTools()

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range []string{
		"forge_concolic_solve_path",
		"forge_dissect_binary_crash",
		"forge_model_heap_layout",
	} {
		if !toolMap[name] {
			t.Errorf("WorkerTools() missing expected tool: %s", name)
		}
	}
}

func TestSpecialistTools_DebuggerAndArchitect_HaveConcolic(t *testing.T) {
	ts := NewToolSet(nil, "specialist-test")

	// 1. RoleDebuggerTriage
	dTools := ts.SpecialistTools(RoleDebuggerTriage)
	dMap := make(map[string]bool)
	for _, tool := range dTools {
		dMap[tool.Name()] = true
	}
	if !dMap["forge_dissect_binary_crash"] || !dMap["forge_concolic_solve_path"] {
		t.Errorf("RoleDebuggerTriage missing expected concolic tools: %+v", dMap)
	}

	// 2. RoleExploitArchitect
	eTools := ts.SpecialistTools(RoleExploitArchitect)
	eMap := make(map[string]bool)
	for _, tool := range eTools {
		eMap[tool.Name()] = true
	}
	if !eMap["forge_concolic_solve_path"] || !eMap["forge_model_heap_layout"] {
		t.Errorf("RoleExploitArchitect missing expected concolic tools: %+v", eMap)
	}
}

func TestHeapModeler_SafeLinkingAndDisplacement(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	heapTool := ts.forgeModelHeapLayout()
	input, _ := json.Marshal(map[string]any{
		"allocations":       []int{32, 64, 128},
		"src_idx":           0,
		"dst_idx":           1,
		"base_addr":         "0x55555555a000",
		"safe_link_target":  "0x7ffff7fbc4a0",
		"safe_link_storage": "0x55555555a020",
	})

	res, err := heapTool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("forge_model_heap_layout tool call failed: %v", err)
	}

	var out struct {
		Status         string `json:"status"`
		HeapSimulation struct {
			TotalHeapSpan int `json:"total_heap_span"`
			Chunks        []struct {
				Index          int    `json:"index"`
				ChunkSize      int    `json:"chunk_size"`
				ChunkAddr      string `json:"chunk_addr"`
				HeaderSizeVal  string `json:"header_size_val"`
				UsableCapacity int    `json:"usable_capacity"`
			} `json:"chunks"`
		} `json:"heap_simulation"`
		Displacement struct {
			BytesToTargetPrevSize int  `json:"bytes_to_target_prev_size"`
			BytesToTargetHeader   int  `json:"bytes_to_target_header"`
			BytesToTargetPayload  int  `json:"bytes_to_target_payload"`
			IsAdjacent            bool `json:"is_adjacent"`
		} `json:"displacement"`
		SafeLinking struct {
			OriginalTargetPtr    string `json:"original_target_ptr"`
			StorageAddress       string `json:"storage_address"`
			MaskedValue          string `json:"masked_value"`
			VerificationRecovery string `json:"verification_recovered"`
			Verified             bool   `json:"verified"`
		} `json:"safe_linking"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to decode heap modeler response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Errorf("expected status success, got: %s", out.Status)
	}

	if len(out.HeapSimulation.Chunks) != 3 {
		t.Fatalf("expected 3 simulated chunks, got %d", len(out.HeapSimulation.Chunks))
	}

	// Verify chunk alignment: 32 requested -> 48 bytes chunk size on 64-bit
	c0 := out.HeapSimulation.Chunks[0]
	if c0.ChunkSize != 48 {
		t.Errorf("expected chunk 0 size 48 (aligned), got %d", c0.ChunkSize)
	}

	// Verify displacement between chunk 0 user data (0x10) and chunk 1 prev_size (0x30) is 32 bytes,
	// and mchunk_size header (0x38) is 40 bytes.
	if out.Displacement.BytesToTargetPrevSize != 32 {
		t.Errorf("expected bytes_to_target_prev_size 32, got %d", out.Displacement.BytesToTargetPrevSize)
	}
	if out.Displacement.BytesToTargetHeader != 40 {
		t.Errorf("expected bytes_to_target_header 40, got %d", out.Displacement.BytesToTargetHeader)
	}
	if !out.Displacement.IsAdjacent {
		t.Errorf("expected is_adjacent true for chunks 0 and 1")
	}

	// Verify safe-linking verification
	if !out.SafeLinking.Verified {
		t.Errorf("expected safe-linking verification true, got false (masked=%s, recovered=%s)",
			out.SafeLinking.MaskedValue, out.SafeLinking.VerificationRecovery)
	}
}

func TestBinaryDissector_Execution(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "artex_dissect_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	// Write simple assembly/binary file
	// We can use any small binary or test with dissector tool directly
	dummyBin := filepath.Join(tempDir, "test.bin")
	// 16 bytes of x86_64 instructions:
	// 55                push rbp
	// 48 89 e5          mov rbp, rsp
	// 48 83 ec 10       sub rsp, 0x10
	// c7 45 fc 00 00 00 mov dword ptr [rbp - 4], 0
	// c9                leave
	// c3                ret
	rawOpcodes := []byte{
		0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
		0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00, 0x00, 0xc9, 0xc3,
	}
	if err := os.WriteFile(dummyBin, rawOpcodes, 0755); err != nil {
		t.Fatalf("failed to write dummy binary: %v", err)
	}

	ts := NewToolSet(nil, "worker-test")
	ctx := context.Background()

	tool := ts.forgeDissectBinaryCrash()
	input, _ := json.Marshal(map[string]any{
		"binary":  dummyBin,
		"address": "0x0",
		"window":  4,
	})

	res, err := tool.Call(ctx, input, nil)
	if err != nil {
		t.Fatalf("forge_dissect_binary_crash call failed: %v", err)
	}

	var out struct {
		Status            string `json:"status"`
		InstructionsCount int    `json:"instructions_count"`
		Instructions      []struct {
			Address  string `json:"address"`
			Mnemonic string `json:"mnemonic"`
			OpStr    string `json:"op_str"`
		} `json:"instructions"`
	}

	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("failed to parse dissector response: %v; raw=%s", err, res.Flatten())
	}

	if out.Status != "success" {
		t.Errorf("expected status success, got: %s", out.Status)
	}
	if out.InstructionsCount == 0 {
		t.Errorf("expected disassembled instructions count > 0, got 0")
	}
}

func TestHeapModeler_RejectsEmptyAllocations(t *testing.T) {
	ts := NewToolSet(nil, "worker-test")
	res, err := ts.forgeModelHeapLayout().Call(context.Background(), json.RawMessage(`{"allocations":[]}`), nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !strings.Contains(res.Flatten(), "non-empty") {
		t.Fatalf("expected validation error for empty allocations, got: %s", res.Flatten())
	}
}
