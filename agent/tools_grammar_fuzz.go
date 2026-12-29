package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// fuzzExtractDictionary extracts project-specific comparison tokens and magic constants into a .dict file.
func (t *ToolSet) fuzzExtractDictionary() actool.CoreTool {
	return writeTool(
		"fuzz_extract_dictionary",
		"Scan target C/C++ project source files and headers to automatically extract string comparison tokens (strcmp, strncmp, memcmp) and hex magic constants into a standard libFuzzer/AFL compatible .dict file.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to the target project directory.",
				},
				"out_dict": map[string]any{
					"type":        "string",
					"description": "Output path for the generated .dict file (defaults to <project_dir>/.artex_build/fuzz.dict).",
				},
			},
			"required": []any{"project_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string `json:"project_dir"`
				OutDict    string `json:"out_dict"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			if in.OutDict == "" {
				if strings.TrimSpace(in.ProjectDir) != "" {
					in.OutDict = filepath.Join(in.ProjectDir, ".artex_build", "fuzz.dict")
				} else {
					in.OutDict = t.defaultWorkPath(".artex_build", "fuzz.dict")
				}
			}
			if in.OutDict, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDict, in.ProjectDir, true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "dictionary_extractor.py")
			args := []string{scriptPath, "--project-dir", in.ProjectDir, "--out-dict", in.OutDict}

			out, err := t.runTaskPythonTool(ctx, in.ProjectDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Dictionary extractor failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// fuzzGenerateGrammarCorpus produces structured initial seed cases conforming to complex grammars.
func (t *ToolSet) fuzzGenerateGrammarCorpus() actool.CoreTool {
	return writeTool(
		"fuzz_generate_grammar_corpus",
		"Generate a high-quality initial seed corpus conforming to complex grammars (JSON, XML, SQL, TLV/Binary, HTTP) with embedded boundary values (integer limits, deep recursive nesting, format strings, oversized allocations) to penetrate parser gates.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"grammar": map[string]any{
					"type":        "string",
					"enum":        []string{"json", "xml", "sql", "tlv", "binary", "http"},
					"description": "Grammar type to generate.",
				},
				"count": map[string]any{
					"type":        "integer",
					"description": "Number of structured seed files to generate (defaults to 10).",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Directory to save generated seed files.",
				},
			},
			"required": []any{"grammar"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Grammar string `json:"grammar"`
				Count   int    `json:"count"`
				OutDir  string `json:"out_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Count <= 0 {
				in.Count = 10
			}
			if in.OutDir == "" {
				in.OutDir = t.defaultWorkPath("fuzz_workspace", fmt.Sprintf("corpus_%s", in.Grammar))
			}
			var pErr error
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "grammar_engine.py")
			args := []string{
				scriptPath,
				"--grammar", in.Grammar,
				"--count", fmt.Sprintf("%d", in.Count),
				"--out-dir", in.OutDir,
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Grammar corpus generator failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// fuzzSynthesizeGrammarHarness synthesizes a libFuzzer harness with embedded LLVMFuzzerCustomMutator.
func (t *ToolSet) fuzzSynthesizeGrammarHarness() actool.CoreTool {
	return writeTool(
		"fuzz_synthesize_grammar_harness",
		"Synthesize a structure-aware libFuzzer harness with embedded custom mutator (LLVMFuzzerCustomMutator) enabled, linking the in-process C grammar mutator to achieve AST-level in-memory mutations without dropping test cases at parser validation.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"func_name": map[string]any{
					"type":        "string",
					"description": "Name of the target C/C++ function to fuzz.",
				},
				"header": map[string]any{
					"type":        "string",
					"description": "Header file declaring target function.",
				},
				"manifest_json": map[string]any{
					"type":        "string",
					"description": "Optional build manifest path.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for harness and compiled binary.",
				},
				"compile": map[string]any{
					"type":        "boolean",
					"description": "Whether to immediately compile and link the harness with custom mutator.",
				},
			},
			"required": []any{"func_name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				FuncName     string `json:"func_name"`
				Header       string `json:"header"`
				ManifestJSON string `json:"manifest_json"`
				OutDir       string `json:"out_dir"`
				Compile      bool   `json:"compile"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutDir == "" {
				in.OutDir = t.defaultWorkPath("fuzz_workspace")
			}
			var pErr error
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.Header != "" {
				if in.Header, pErr = t.resolveConfinedBinToolPath(ctx, in.Header, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.ManifestJSON != "" {
				if in.ManifestJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.ManifestJSON, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			// Path to in-process custom mutator source
			mutatorC := resolveSkillScript("skills", "fuzz-brain", "include", "grammar_mutator.c")

			synthScript := resolveSkillScript("skills", "build-engine", "scripts", "auto_harness_synth.py")
			args := []string{
				synthScript,
				"--func-name", in.FuncName,
				"--out-dir", in.OutDir,
			}
			if in.Header != "" {
				args = append(args, "--header", in.Header)
			}
			if in.ManifestJSON != "" {
				args = append(args, "--manifest-json", in.ManifestJSON)
			}
			if in.Compile {
				args = append(args, "--compile", "--extra-sources", mutatorC)
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Grammar harness synthesizer failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			res["custom_mutator_linked"] = true
			return jsonResult(res)
		},
	)
}

// fuzzStartProtocolDaemon launches stateful network protocol fuzzing against TCP/UDP daemons.
func (t *ToolSet) fuzzStartProtocolDaemon() actool.CoreTool {
	return writeTool(
		"fuzz_start_protocol_daemon",
		"Launch stateful multi-stage protocol fuzzing against target network services (TCP/UDP), executing sequence flows (Handshake -> Authentication -> Mutated Payload), monitoring daemon liveliness, and capturing replayable session files on crashes.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host": map[string]any{
					"type":        "string",
					"description": "Target service host (defaults to 127.0.0.1).",
				},
				"port": map[string]any{
					"type":        "integer",
					"description": "Target service port.",
				},
				"proto": map[string]any{
					"type":        "string",
					"enum":        []string{"tcp", "udp"},
					"description": "Transport protocol (tcp or udp).",
				},
				"grammar": map[string]any{
					"type":        "string",
					"enum":        []string{"json", "tlv", "binary", "http", "http2", "grpc", "redis", "raw"},
					"description": "Payload grammar type (defaults to json).",
				},
				"iterations": map[string]any{
					"type":        "integer",
					"description": "Number of test iterations to execute (defaults to CapabilityProfile/RuntimeConfig, 200 baseline, 0 = exhaustion-driven).",
				},
				"timeout": map[string]any{
					"type":        "number",
					"description": "Socket timeout in seconds (defaults to 1.5).",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for session logs and crash dumps.",
				},
			},
			"required": []any{"port"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Host       string  `json:"host"`
				Port       int     `json:"port"`
				Proto      string  `json:"proto"`
				Grammar    string  `json:"grammar"`
				Iterations *int    `json:"iterations"`
				Timeout    float64 `json:"timeout"`
				OutDir     string  `json:"out_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Host == "" {
				in.Host = "127.0.0.1"
			}
			if in.Proto == "" {
				in.Proto = "tcp"
			}
			if in.Grammar == "" {
				in.Grammar = "json"
			}
			capProf := EffectiveCapabilityProfile(t.taskID)
			rc := RuntimeConfigSnapshot()
			iterations := 200
			exhaustionDriven := false
			if in.Iterations != nil {
				if *in.Iterations <= 0 {
					exhaustionDriven = true
				} else {
					iterations = *in.Iterations
				}
			} else if capProf.IsUnlimited || capProf.IsKnobUnlimited(capProf.IntruderMaxRequests) {
				exhaustionDriven = true
			} else if capProf.IntruderMaxRequests > 0 && capProf.IntruderMaxRequests < iterations {
				iterations = capProf.IntruderMaxRequests
			}
			if exhaustionDriven {
				stallCutoff := capProf.Protection.UnlimitedStallCutoff
				if stallCutoff <= 0 {
					stallCutoff = 4
				}
				iterations = stallCutoff * 250
				if rc != nil && rc.MaxFieldBytes > 0 && rc.MaxFieldBytes < iterations {
					iterations = rc.MaxFieldBytes
				}
			}
			if in.Timeout <= 0 {
				in.Timeout = 1.5
				if rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
					in.Timeout = in.Timeout * rc.TimeoutScale
				}
			}
			if in.OutDir == "" {
				in.OutDir = t.defaultWorkPath("fuzz_workspace", "protocol_fuzz")
			}
			var pErr error
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "protocol_daemon.py")
			args := []string{
				scriptPath,
				"--host", in.Host,
				"--port", fmt.Sprintf("%d", in.Port),
				"--proto", in.Proto,
				"--grammar", in.Grammar,
				"--iterations", fmt.Sprintf("%d", iterations),
				"--timeout", fmt.Sprintf("%.2f", in.Timeout),
				"--out-dir", in.OutDir,
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Protocol daemon failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			return jsonResult(res)
		},
	)
}
