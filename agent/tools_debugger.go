package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// debuggerTriageBinary creates the tool enabling automated CPU register & crash triage.
func (t *ToolSet) debuggerTriageBinary() actool.CoreTool {
	return writeTool(
		"debugger_triage_binary",
		"Execute a native binary under a headless debugger (GDB/LLDB) with a crashing payload, catch termination signals (SIGSEGV/SIGBUS), extract CPU register frames, inspect faulting instructions, evaluate exploitability controllability (e.g. RIP overwrite, controlled write), and automatically register the findings into the exploit PrimitiveGraph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to the target native binary executable.",
				},
				"payload": map[string]any{
					"type":        "string",
					"description": "Path to the crashing payload input file (passed via stdin/arguments).",
				},
				"args": map[string]any{
					"type":        "string",
					"description": "Optional CLI arguments to pass to the binary.",
				},
				"raw_trace": map[string]any{
					"type":        "string",
					"description": "Optional raw GDB/LLDB terminal output to parse directly if already captured.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID.",
				},
			},
			"required": []any{"binary"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary   string `json:"binary"`
				Payload  string `json:"payload"`
				Args     string `json:"args"`
				RawTrace string `json:"raw_trace"`
				AssetID  int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "debugger", "scripts", "headless_debugger.py")
			cmdArgs := []string{scriptPath, "--binary", in.Binary}
			if in.Payload != "" {
				cmdArgs = append(cmdArgs, "--payload", in.Payload)
			}
			if in.Args != "" {
				cmdArgs = append(cmdArgs, "--args", in.Args)
			}

			var tmpTraceFile string
			if in.RawTrace != "" {
				f, err := os.CreateTemp("", "gdb_trace_*.txt")
				if err == nil {
					tmpTraceFile = f.Name()
					_, _ = f.WriteString(in.RawTrace)
					_ = f.Close()
					defer os.Remove(tmpTraceFile)
					cmdArgs = append(cmdArgs, "--raw-trace", tmpTraceFile)
				}
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), cmdArgs...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("headless debugger failed: %v", err),
					"output": string(out),
				})
			}

			var res struct {
				Status  string `json:"status"`
				Message string `json:"message"`
				Triage  struct {
					Crashed         bool              `json:"crashed"`
					Signal          string            `json:"signal"`
					FaultPC         string            `json:"fault_pc"`
					Registers       map[string]string `json:"registers"`
					Instructions    []string          `json:"instructions"`
					Backtrace       []string          `json:"backtrace"`
					Controllability string            `json:"controllability"`
					PrimitiveClass  string            `json:"primitive_class"`
				} `json:"triage"`
			}

			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Automatically register into PrimitiveGraph!
			pg := t.PrimitiveGraph()
			var registered Primitive
			if pg != nil && res.Triage.Crashed {
				pClass := PrimitiveClass(res.Triage.PrimitiveClass)
				if pClass == "" || pClass == "NONE" {
					pClass = ClassMemoryCorruption
				}

				var yields []Capability
				if pClass == ClassCodeExecution {
					yields = append(yields, Capability{
						Type:  "CAPABILITY",
						Key:   "CONTROLLED_PROGRAM_COUNTER",
						Value: fmt.Sprintf("RIP/PC: %s", res.Triage.FaultPC),
					})
				} else if pClass == ClassArbitraryWrite {
					yields = append(yields, Capability{
						Type:  "PRIMITIVE",
						Key:   "CONTROLLED_MEMORY_WRITE",
						Value: fmt.Sprintf("Faulting PC: %s", res.Triage.FaultPC),
					})
				}

				registered = pg.Register(Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Debugger Signal %s at %s (%s)", res.Triage.Signal, res.Triage.FaultPC, filepath.Base(in.Binary)),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     yields,
					Context: map[string]any{
						"signal":          res.Triage.Signal,
						"fault_pc":        res.Triage.FaultPC,
						"registers":       res.Triage.Registers,
						"instructions":    res.Triage.Instructions,
						"controllability": res.Triage.Controllability,
					},
				})
			}

			return jsonResult(map[string]any{
				"status":               res.Status,
				"triage":               res.Triage,
				"registered_primitive": registered,
			})
		},
	)
}
