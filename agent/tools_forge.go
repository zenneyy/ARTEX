package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// forgeSynthesizePoV creates the tool enabling automated Proof-of-Vulnerability script synthesis.
func (t *ToolSet) forgeSynthesizePoV() actool.CoreTool {
	return writeTool(
		"forge_synthesize_pov",
		"Synthesize a standalone, executable Proof-of-Vulnerability (PoV) exploit test script adhering to the standard CRS oracle contract (Exit 0 on successful breach, Exit 1 on failure). Automatically registers the weaponized PoV into the exploit PrimitiveGraph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"vuln_class": map[string]any{
					"type":        "string",
					"enum":        []any{"CODE_EXECUTION", "AUTH_BYPASS", "MEMORY_CORRUPTION", "ARBITRARY_WRITE", "ARBITRARY_READ", "SSRF_PIVOT"},
					"description": "Vulnerability classification for the exploit.",
				},
				"target": map[string]any{
					"type":        "string",
					"description": "Target host/domain or local binary path.",
				},
				"port": map[string]any{
					"type":        "integer",
					"description": "Target network port (0 if target is a local binary).",
				},
				"payload": map[string]any{
					"type":        "string",
					"description": "Exploit payload string or buffer.",
				},
				"check": map[string]any{
					"type":        "string",
					"description": "Python expression asserting success (e.g. \"b'root:' in response\" or \"len(response) > 0\").",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for the synthesized PoV script.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID.",
				},
			},
			"required": []any{"vuln_class", "target"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				VulnClass string `json:"vuln_class"`
				Target    string `json:"target"`
				Port      int    `json:"port"`
				Payload   string `json:"payload"`
				Check     string `json:"check"`
				OutDir    string `json:"out_dir"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutDir == "" {
				in.OutDir = "./fuzz_workspace"
			}
			if in.Check == "" {
				in.Check = "len(response) > 0"
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "pov_builder.py")
			cmdArgs := []string{
				scriptPath,
				"--vuln-class", in.VulnClass,
				"--target", in.Target,
				"--port", strconv.Itoa(in.Port),
				"--payload", in.Payload,
				"--check", in.Check,
				"--out-dir", in.OutDir,
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), cmdArgs...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("PoV builder failed: %v", err),
					"output": string(out),
				})
			}

			var res struct {
				Status    string `json:"status"`
				PoVFile   string `json:"pov_file"`
				Target    string `json:"target"`
				VulnClass string `json:"vuln_class"`
			}
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Automatically register weaponized PoV into PrimitiveGraph
			pg := t.PrimitiveGraph()
			var registered Primitive
			if pg != nil {
				pClass := PrimitiveClass(in.VulnClass)
				if pClass == "" {
					pClass = ClassCodeExecution
				}

				registered = pg.Register(Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Weaponized PoV: %s on %s", in.VulnClass, filepath.Base(in.Target)),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields: []Capability{
						{
							Type:  "WEAPONIZED_POV",
							Key:   in.VulnClass,
							Value: res.PoVFile,
						},
					},
					Context: map[string]any{
						"pov_script": res.PoVFile,
						"target":     in.Target,
						"port":       in.Port,
					},
				})
			}

			return jsonResult(map[string]any{
				"status":               res.Status,
				"pov_file":             res.PoVFile,
				"registered_primitive": registered,
			})
		},
	)
}

// forgeFindGadgets scans binaries for ROP gadgets and solves cyclic buffer offsets.
func (t *ToolSet) forgeFindGadgets() actool.CoreTool {
	return writeTool(
		"forge_find_gadgets",
		"Scan a native executable binary for Return-Oriented Programming (ROP) gadgets (pop rdi, pop rsi, syscall, ret) and generate/solve De Bruijn cyclic offset patterns for stack buffer overflows.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to binary to scan for ROP gadgets.",
				},
				"pattern_len": map[string]any{
					"type":        "integer",
					"description": "Length of De Bruijn cyclic pattern to generate.",
				},
				"find_offset": map[string]any{
					"type":        "string",
					"description": "Hex value (e.g. 0x61616162) or string needle to find in cyclic pattern.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary     string `json:"binary"`
				PatternLen int    `json:"pattern_len"`
				FindOffset string `json:"find_offset"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "rop_forge.py")
			var cmdArgs []string
			cmdArgs = append(cmdArgs, scriptPath)
			if in.Binary != "" {
				cmdArgs = append(cmdArgs, "--binary", in.Binary)
			}
			if in.PatternLen > 0 {
				cmdArgs = append(cmdArgs, "--pattern-len", strconv.Itoa(in.PatternLen))
			}
			if in.FindOffset != "" {
				cmdArgs = append(cmdArgs, "--find-offset", in.FindOffset)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), cmdArgs...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("ROP forge failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			_ = json.Unmarshal(out, &res)
			return jsonResult(res)
		},
	)
}

// forgeSolveConstraints provides SMT (Z3) bit-vector arithmetic and bad-character solving.
func (t *ToolSet) forgeSolveConstraints() actool.CoreTool {
	return writeTool(
		"forge_solve_constraints",
		"Formally solve mathematical path constraints, bit-vector arithmetic, branch inversion conditions, and bad-character elimination for exploit payloads using the Z3 Theorem Prover (Microsoft Research).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"variables": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"name": map[string]any{"type": "string"},
							"bits": map[string]any{"type": "integer", "default": 32},
						},
						"required": []any{"name"},
					},
					"description": "Bit-vector variable symbols with their bit-widths (e.g. 8, 16, 32, 64).",
				},
				"constraints": map[string]any{
					"type": "array",
					"items": map[string]any{"type": "string"},
					"description": "Python/Z3 boolean expressions over the variables (e.g. [\"(x ^ 0x5a) == 0x22\", \"x + y == 0x100\"]).",
				},
				"solve_bad_chars": map[string]any{
					"type":        "boolean",
					"description": "Whether to solve for a buffer avoiding specific prohibited bytes.",
				},
				"length": map[string]any{
					"type":        "integer",
					"description": "Buffer length when solving bad characters.",
				},
				"bad_chars": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Prohibited hex bytes (e.g. [\"0x00\", \"0x0a\", \"0x0d\"]).",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Variables      []map[string]any `json:"variables"`
				Constraints    []string         `json:"constraints"`
				SolveBadChars  bool             `json:"solve_bad_chars"`
				Length         int              `json:"length"`
				BadChars       []string         `json:"bad_chars"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "smt_solver.py")
			var cmdArgs []string
			cmdArgs = append(cmdArgs, scriptPath)

			var stdinBytes []byte
			if in.SolveBadChars {
				cmdArgs = append(cmdArgs, "--solve-bad-chars")
				if in.Length > 0 {
					cmdArgs = append(cmdArgs, "--length", strconv.Itoa(in.Length))
				}
				if len(in.BadChars) > 0 {
					cmdArgs = append(cmdArgs, "--bad-chars")
					cmdArgs = append(cmdArgs, in.BadChars...)
				}
			} else {
				payload := map[string]any{
					"variables":   in.Variables,
					"constraints": in.Constraints,
				}
				stdinBytes, _ = json.Marshal(payload)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), cmdArgs...)
			if len(stdinBytes) > 0 {
				cmd.Stdin = strings.NewReader(string(stdinBytes))
			}

			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("SMT solver failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			return jsonResult(res)
		},
	)
}
