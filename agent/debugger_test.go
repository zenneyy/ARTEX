package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDebuggerTriageBinary_RIPOverwriteRegistersCodeExecution(t *testing.T) {
	ts := NewToolSet(nil, "worker-debugger")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.debuggerTriageBinary()

	ctx := context.Background()

	// Simulated GDB crash dump showing direct RIP overwrite with 'A's (0x4141414141414141)
	gdbTrace := `
Starting program: /vuln_binary 
---GDB_CRASH_INFO_START---
Program received signal SIGSEGV, Segmentation fault.
0x4141414141414141 in ?? ()
---GDB_REGISTERS_START---
rax            0x0                 0
rbx            0x0                 0
rcx            0x7fffffffe000      140737488347136
rdx            0x7fffffffe010      140737488347152
rsi            0x555555556010      93824992231440
rdi            0x1                 1
rbp            0x4141414141414141  0x4141414141414141
rsp            0x7fffffffe058      0x7fffffffe058
rip            0x4141414141414141  0x4141414141414141
eflags         0x10202             [ IF RF ]
---GDB_DISASM_START---
=> 0x4141414141414141:	Cannot access memory at address 0x4141414141414141
---GDB_BT_START---
#0  0x4141414141414141 in ?? ()
#1  0x00007fffffffe058 in ?? ()
---GDB_INFO_END---
`

	inJSON, _ := json.Marshal(map[string]any{
		"binary":    "/vuln_binary",
		"raw_trace": gdbTrace,
		"asset_id":  777,
	})

	res, err := tool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("debuggerTriageBinary call failed: %v", err)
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
		t.Fatalf("Missing triage map in output")
	}

	if triage["signal"] != "SIGSEGV" {
		t.Errorf("Expected signal=SIGSEGV, got %v", triage["signal"])
	}
	if triage["fault_pc"] != "0x4141414141414141" {
		t.Errorf("Expected fault_pc=0x4141414141414141, got %v", triage["fault_pc"])
	}

	// Verify that the crash automatically converted into a registered Primitive in PrimitiveGraph!
	list := pg.List()
	if len(list) != 1 {
		t.Fatalf("Expected 1 registered primitive in PrimitiveGraph from debugger triage, got %d", len(list))
	}

	prim := list[0]
	if prim.Class != ClassCodeExecution {
		t.Errorf("Expected ClassCodeExecution for RIP control, got %s", prim.Class)
	}
	if len(prim.Yields) == 0 || prim.Yields[0].Key != "CONTROLLED_PROGRAM_COUNTER" {
		t.Errorf("Expected Yield Key=CONTROLLED_PROGRAM_COUNTER, got %+v", prim.Yields)
	}
}

func TestDebuggerTriageBinary_IgnoresNonCrashSignalNone(t *testing.T) {
	ts := NewToolSet(nil, "worker-debugger")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	tool := ts.debuggerTriageBinary()

	normalExitTrace := `
---GDB_CRASH_INFO_START---
[Inferior 1 (process 123) exited normally]
---GDB_REGISTERS_START---
---GDB_DISASM_START---
---GDB_BT_START---
---GDB_INFO_END---
`
	inJSON, _ := json.Marshal(map[string]any{
		"binary":    "/normal_binary",
		"raw_trace": normalExitTrace,
	})
	res, err := tool.Call(context.Background(), inJSON, nil)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if len(pg.List()) != 0 {
		t.Fatalf("expected 0 primitives when Signal == NONE (normal exit), got %d (%s)", len(pg.List()), res.Flatten())
	}
}
