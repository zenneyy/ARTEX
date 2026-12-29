package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/guard"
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
			if strings.TrimSpace(in.Binary) == "" {
				return jsonResult(map[string]any{"error": "binary is required"})
			}
			if _, hasPP := guard.PathPolicyFromContext(ctx); hasPP || strings.TrimSpace(in.RawTrace) == "" {
				var pErr error
				if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.Payload != "" {
				var pErr error
				if in.Payload, pErr = t.resolveConfinedBinToolPath(ctx, in.Payload, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "debugger", "scripts", "headless_debugger.py")
			useWSL := in.RawTrace == "" && shouldUseWSLForTarget(in.Binary)
			conv := func(p string) string {
				if useWSL && p != "" {
					return toWSLPath(p)
				}
				return p
			}
			cmdArgs := []string{conv(scriptPath), "--binary", conv(in.Binary)}
			if in.Payload != "" {
				cmdArgs = append(cmdArgs, "--payload", conv(in.Payload))
			}
			if in.Args != "" {
				cmdArgs = append(cmdArgs, "--args", in.Args)
			}

			var tmpTraceFile string
			if in.RawTrace != "" {
				traceDir := t.sharedDir()
				if traceDir == "" {
					traceDir = t.defaultWorkPath("debugger_tmp")
				} else {
					traceDir = filepath.Join(traceDir, "debugger_tmp")
				}
				if err := os.MkdirAll(traceDir, 0o770); err == nil {
					_ = os.Chmod(traceDir, 0o770)
				}
				f, err := os.CreateTemp(traceDir, "gdb_trace_*.txt")
				if err == nil {
					tmpTraceFile = f.Name()
					_, _ = f.WriteString(in.RawTrace)
					_ = f.Close()
					_ = os.Chmod(tmpTraceFile, 0o660)
					defer os.Remove(tmpTraceFile)
					cmdArgs = append(cmdArgs, "--raw-trace", conv(tmpTraceFile))
				}
			}

			var out []byte
			var err error
			if useWSL {
				out, err = t.runWSLPythonTool(ctx, cmdArgs, nil, 120*time.Second)
			} else {
				dbgWorkDir := t.defaultWorkPath("debugger_tmp")
				if in.RawTrace == "" && strings.TrimSpace(in.Binary) != "" {
					dbgWorkDir = filepath.Dir(in.Binary)
				}
				out, err = t.runTaskPythonTool(ctx, dbgWorkDir, cmdArgs, nil)
			}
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

			// Automatically register into PrimitiveGraph only when a real crash signal/fault indicator is observed (BIN-21).
			pg := t.PrimitiveGraph()
			var registered Primitive
			sigUpper := strings.ToUpper(strings.TrimSpace(res.Triage.Signal))
			ucUpper := strings.ToUpper(strings.TrimSpace(res.Triage.PrimitiveClass))
			ctrlUpper := strings.ToUpper(strings.TrimSpace(res.Triage.Controllability))
			hasFaultIndicator := (sigUpper != "" && sigUpper != "NONE") ||
				(ucUpper != "" && ucUpper != "NONE") ||
				(ctrlUpper != "" && ctrlUpper != "NONE")
			if pg != nil && res.Triage.Crashed && hasFaultIndicator {
				pClass := ClassMemoryCorruption
				if ucUpper != "" && ucUpper != "NONE" {
					pClass = normalizePrimitiveClass(ucUpper)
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

				registered = t.persistPrimitive(in.AssetID, Primitive{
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
				}, true)
			}

			return jsonResult(map[string]any{
				"status":               res.Status,
				"triage":               res.Triage,
				"registered_primitive": registered,
			})
		},
	)
}
