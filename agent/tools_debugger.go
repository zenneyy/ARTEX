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

type debuggerTriageResult struct {
	Status    string `json:"status"`
	InputMode string `json:"input_mode,omitempty"`
	Message   string `json:"message"`
	Triage    struct {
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

func (t *ToolSet) runHeadlessDebuggerTriage(ctx context.Context, binary, payload, extraArgs, rawTrace string) (*debuggerTriageResult, []byte, error) {
	return t.runHeadlessDebuggerTriageWithMode(ctx, binary, payload, extraArgs, rawTrace, "stdin")
}

func (t *ToolSet) runHeadlessDebuggerTriageWithMode(ctx context.Context, binary, payload, extraArgs, rawTrace, inputMode string) (*debuggerTriageResult, []byte, error) {
	if strings.TrimSpace(binary) == "" {
		return nil, nil, fmt.Errorf("binary is required")
	}
	mode := strings.ToLower(strings.TrimSpace(inputMode))
	if mode == "" {
		mode = "stdin"
	}
	switch mode {
	case "stdin", "file", "argv":
	default:
		return nil, nil, fmt.Errorf("unsupported input_mode %q (expected stdin, file, or argv)", inputMode)
	}
	if _, hasPP := guard.PathPolicyFromContext(ctx); hasPP || strings.TrimSpace(rawTrace) == "" {
		var pErr error
		if binary, pErr = t.resolveConfinedBinToolPath(ctx, binary, "", false); pErr != nil {
			return nil, nil, pErr
		}
	}
	if payload != "" {
		var pErr error
		if payload, pErr = t.resolveConfinedBinToolPath(ctx, payload, "", false); pErr != nil {
			return nil, nil, pErr
		}
	}

	scriptPath := resolveSkillScript("skills", "debugger", "scripts", "headless_debugger.py")
	useWSL := rawTrace == "" && shouldUseWSLForTarget(binary)
	conv := func(p string) string {
		if useWSL && p != "" {
			return toWSLPath(p)
		}
		return p
	}
	cmdArgs := []string{conv(scriptPath), "--binary", conv(binary), "--input-mode", mode}
	if payload != "" {
		cmdArgs = append(cmdArgs, "--payload", conv(payload))
	}
	if extraArgs != "" {
		cmdArgs = append(cmdArgs, "--args", extraArgs)
	}

	if rawTrace != "" {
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
			tmpTraceFile := f.Name()
			_, _ = f.WriteString(rawTrace)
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
		if rawTrace == "" && strings.TrimSpace(binary) != "" {
			dbgWorkDir = filepath.Dir(binary)
		}
		out, err = t.runTaskPythonTool(ctx, dbgWorkDir, cmdArgs, nil)
	}
	if err != nil {
		return nil, out, fmt.Errorf("headless debugger failed: %w", err)
	}

	var res debuggerTriageResult
	if uErr := json.Unmarshal(out, &res); uErr != nil {
		return nil, out, nil
	}
	return &res, out, nil
}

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
				"input_mode": map[string]any{
					"type":        "string",
					"enum":        []any{"stdin", "file", "argv"},
					"description": "Payload delivery mode to pass via --input-mode (stdin, file, or argv; default stdin).",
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
				Binary    string `json:"binary"`
				Payload   string `json:"payload"`
				Args      string `json:"args"`
				InputMode string `json:"input_mode"`
				RawTrace  string `json:"raw_trace"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			res, out, err := t.runHeadlessDebuggerTriageWithMode(ctx, in.Binary, in.Payload, in.Args, in.RawTrace, in.InputMode)
			if err != nil {
				if out != nil {
					return jsonResult(map[string]any{
						"error":  err.Error(),
						"output": string(out),
					})
				}
				return jsonResult(map[string]any{"error": err.Error()})
			}
			if res == nil {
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
						"source_tool":     "debugger_triage_binary",
						"input_mode":      res.InputMode,
						"signal":          res.Triage.Signal,
						"fault_pc":        res.Triage.FaultPC,
						"registers":       res.Triage.Registers,
						"instructions":    res.Triage.Instructions,
						"controllability": res.Triage.Controllability,
					},
				}, true)
			}

			outMap := map[string]any{
				"status":               res.Status,
				"triage":               res.Triage,
				"registered_primitive": registered,
			}
			if res.InputMode != "" {
				outMap["input_mode"] = res.InputMode
			}
			return jsonResult(outMap)
		},
	)
}
