package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// resolveConfinedBinToolPath validates rawPath against ctx's guard.PathPolicy (when present)
// and rejects partial/rooted/symlink escapes via EvalSymlinks.
func (t *ToolSet) resolveConfinedBinToolPath(ctx context.Context, rawPath, baseDir string, isWrite bool) (string, error) {
	cleaned := strings.TrimSpace(rawPath)
	if cleaned == "" {
		return "", nil
	}
	if guard.IsUnsafePartialOrRootedPath(cleaned) {
		return "", fmt.Errorf("拒绝使用不安全的驱动器相对或根相对路径: %s", rawPath)
	}
	effBase := strings.TrimSpace(baseDir)
	if effBase == "" && t != nil {
		effBase = strings.TrimSpace(t.runDir)
	}
	if pp, ok := guard.PathPolicyFromContext(ctx); ok {
		if reason, blocked := pp.ValidatePath(cleaned, effBase, isWrite); blocked {
			return "", fmt.Errorf("%s", reason)
		}
		cand := cleaned
		if !filepath.IsAbs(cand) && effBase != "" {
			cand = filepath.Join(effBase, cand)
		}
		if abs, err := filepath.Abs(cand); err == nil {
			cand = abs
		}
		if resolved, rerr := filepath.EvalSymlinks(cand); rerr == nil {
			return resolved, nil
		}
		if parentResolved, perr := filepath.EvalSymlinks(filepath.Dir(cand)); perr == nil {
			return filepath.Join(parentResolved, filepath.Base(cand)), nil
		}
		return cand, nil
	}
	if taskRoot := t.taskWorkRoot(); taskRoot != "" {
		cand := cleaned
		if !filepath.IsAbs(cand) && effBase != "" {
			cand = filepath.Join(effBase, cand)
		}
		return sandbox.ResolveConfinedPath(taskRoot, cand, false)
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("路径解析失败 %q: %w", rawPath, err)
	}
	if resolved, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		return resolved, nil
	}
	if parentResolved, perr := filepath.EvalSymlinks(filepath.Dir(abs)); perr == nil {
		return filepath.Join(parentResolved, filepath.Base(abs)), nil
	}
	return abs, nil
}

// truncateUTF8Tail truncates s from the front so at most maxBytes of tail remain without splitting a UTF-8 rune.
func truncateUTF8Tail(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func splitCommandArgsBuild(cmd string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	inToken := false
	for _, r := range cmd {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
		case r == '\'' || r == '"':
			quote = r
			inToken = true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}

// buildIngestProject ingests a C/C++ target repository, discovers the build system,
// and generates a compile_commands.json compilation database.
func (t *ToolSet) buildIngestProject() actool.CoreTool {
	return writeTool(
		"build_ingest_project",
		"Autonomously ingest a C/C++ target project repository, automatically detect the build system (CMake, Autotools, Make, Meson, or raw files), intercept compiler invocations to generate compile_commands.json, and extract global include search paths, compiler definitions, and source catalogs.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to the target project root directory.",
				},
				"build_type": map[string]any{
					"type":        "string",
					"enum":        []string{"auto", "cmake", "autotools", "make", "meson", "raw"},
					"description": "Optional build system type override (defaults to auto).",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Directory to write compile_commands.json and build_manifest.json (defaults to <project_dir>/.artex_build).",
				},
				"build_cmd": map[string]any{
					"type":        "string",
					"description": "Optional custom build command string (e.g. 'make -j4').",
				},
			},
			"required": []any{"project_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string `json:"project_dir"`
				BuildType  string `json:"build_type"`
				OutDir     string `json:"out_dir"`
				BuildCmd   string `json:"build_cmd"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutDir == "" {
				if strings.TrimSpace(in.ProjectDir) != "" {
					in.OutDir = filepath.Join(in.ProjectDir, ".artex_build")
				} else {
					in.OutDir = t.defaultWorkPath(".artex_build")
				}
			}
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.BuildType == "" {
				in.BuildType = "auto"
			}

			scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "build_interceptor.py")
			args := []string{scriptPath, "--project-dir", in.ProjectDir, "--build-type", in.BuildType, "--out-dir", in.OutDir}

			if in.BuildCmd != "" {
				args = append(args, "--build-cmd-str", in.BuildCmd)
			}

			var execRes *sandbox.ExecResult
			var err error
			if shouldUseWSLForCompiler() {
				wslArgs := []string{toWSLPath(scriptPath), "--project-dir", toWSLPath(in.ProjectDir), "--build-type", in.BuildType, "--out-dir", toWSLPath(in.OutDir)}
				if in.BuildCmd != "" {
					wslArgs = append(wslArgs, "--build-cmd-str", in.BuildCmd)
				}
				var wOut []byte
				wOut, err = t.runWSLPythonTool(ctx, wslArgs, nil, 5*time.Minute)
				execRes = &sandbox.ExecResult{Output: string(wOut)}
				if err != nil {
					return jsonResult(map[string]any{
						"error":  fmt.Sprintf("build interceptor execution failed: %v", err),
						"output": string(wOut),
					})
				}
			} else {
				execRes, err = sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
					Program: resolvePythonBin(),
					Args:    args,
					Env:     t.pythonExecEnv(),
					Timeout: 5 * time.Minute,
				})
				if err != nil {
					return jsonResult(map[string]any{
						"error": fmt.Sprintf("build interceptor execution failed: %v", err),
					})
				}
				if execRes.ExitCode != 0 || execRes.Error != "" {
					return jsonResult(map[string]any{
						"error":  fmt.Sprintf("build interceptor execution failed (exit %d): %s", execRes.ExitCode, execRes.Error),
						"output": execRes.Output,
					})
				}
			}

			var res map[string]any
			if parseErr := json.Unmarshal([]byte(execRes.Output), &res); parseErr != nil {
				return jsonResult(map[string]any{
					"status": "raw_output",
					"output": execRes.Output,
				})
			}
			return jsonResult(res)
		},
	)
}

// buildCompileInstrumented executes an instrumented build of the target project using the compiler wrapper.
func (t *ToolSet) buildCompileInstrumented() actool.CoreTool {
	return writeTool(
		"build_compile_instrumented",
		"Execute a compilation of the target project using ARTEX compiler wrappers (artex-cc / artex-cxx) to automatically inject AddressSanitizer (-fsanitize=fuzzer-no-link,address,undefined), debug symbols (-g -O1), and coverage instrumentation passes.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to the target project root directory.",
				},
				"build_cmd": map[string]any{
					"type":        "string",
					"description": "Build command to execute (e.g. 'make -j4' or 'ninja'). Defaults to 'make'.",
				},
				"enable_coverage": map[string]any{
					"type":        "boolean",
					"description": "Whether to inject Clang source coverage instrumentation passes (-fprofile-instr-generate -fcoverage-mapping).",
				},
				"sanitizer": map[string]any{
					"type":        "string",
					"enum":        []any{"asan", "msan", "ubsan", "tsan", "asan+ubsan"},
					"description": "Sanitizer matrix mode (default asan).",
				},
				"sancov": map[string]any{
					"type":        "boolean",
					"description": "Whether to inject Sancov trace-pc-guard,trace-cmp instrumentation.",
				},
				"log_file": map[string]any{
					"type":        "string",
					"description": "Optional path to log intercepted compilation units.",
				},
			},
			"required": []any{"project_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir     string `json:"project_dir"`
				BuildCmd       string `json:"build_cmd"`
				EnableCoverage bool   `json:"enable_coverage"`
				Sanitizer      string `json:"sanitizer"`
				Sancov         bool   `json:"sancov"`
				LogFile        string `json:"log_file"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.LogFile != "" {
				if in.LogFile, pErr = t.resolveConfinedBinToolPath(ctx, in.LogFile, in.ProjectDir, true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			if in.BuildCmd == "" {
				in.BuildCmd = "make"
			}

			wrapperDir, err := filepath.Abs(resolveSkillScript("skills", "build-engine", "scripts"))
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to resolve wrapper directory: %v", err)})
			}

			var ccPath, cxxPath string
			if os.PathSeparator == '\\' {
				ccPath = filepath.Join(wrapperDir, "artex-cc.bat")
				cxxPath = filepath.Join(wrapperDir, "artex-cxx.bat")
			} else {
				ccPath = filepath.Join(wrapperDir, "artex-cc")
				cxxPath = filepath.Join(wrapperDir, "artex-cxx")
			}

			tokens := splitCommandArgsBuild(in.BuildCmd)
			if len(tokens) == 0 {
				tokens = []string{"make"}
			}
			extraEnv := append(t.pythonExecEnv(),
				fmt.Sprintf("CC=%s", ccPath),
				fmt.Sprintf("CXX=%s", cxxPath),
			)
			if in.EnableCoverage {
				extraEnv = append(extraEnv, "ARTEX_INSTRUMENT_COVERAGE=1")
			}
			if in.Sancov {
				extraEnv = append(extraEnv, "ARTEX_INSTRUMENT_SANCOV=1")
			}
			if strings.TrimSpace(in.Sanitizer) != "" {
				extraEnv = append(extraEnv, fmt.Sprintf("ARTEX_SANITIZER_MODE=%s", strings.ToLower(strings.TrimSpace(in.Sanitizer))))
			}
			if in.LogFile != "" {
				extraEnv = append(extraEnv, fmt.Sprintf("ARTEX_COMPILE_LOG=%s", in.LogFile))
			}

			execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program:    tokens[0],
				Args:       tokens[1:],
				WorkingDir: in.ProjectDir,
				Env:        extraEnv,
				Timeout:    10 * time.Minute,
			})
			if err != nil {
				return jsonResult(map[string]any{
					"status":      false,
					"exit_code":   -1,
					"output":      err.Error(),
					"project_dir": in.ProjectDir,
				})
			}
			return jsonResult(map[string]any{
				"status":      execRes.ExitCode == 0 && execRes.Error == "",
				"exit_code":   execRes.ExitCode,
				"output":      execRes.Output,
				"project_dir": in.ProjectDir,
			})
		},
	)
}

// buildExtractAPISignatures extracts exported C/C++ function prototypes and classifies argument semantics.
func (t *ToolSet) buildExtractAPISignatures() actool.CoreTool {
	return readTool(
		"build_extract_api_signatures",
		"Parse target C/C++ header files (.h, .hpp) into an AST, extract exported function signatures, classify parameter semantics (BUFFER_DATA, BUFFER_SIZE, STRING_PARAM, SCALAR_NUMERIC, CONTEXT_HANDLE), detect init/cleanup lifecycle pairs, and score fuzzability suitability.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to the target project directory to scan for headers.",
				},
				"headers": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Optional explicit list of header file paths to parse.",
				},
				"min_score": map[string]any{
					"type":        "integer",
					"description": "Minimum fuzzability score filter (0-100, defaults to 30).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Optional file path to persist the extracted signatures JSON.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string   `json:"project_dir"`
				Headers    []string `json:"headers"`
				MinScore   *int     `json:"min_score"`
				OutJSON    string   `json:"out_json"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir != "" {
				if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			for i, h := range in.Headers {
				if in.Headers[i], pErr = t.resolveConfinedBinToolPath(ctx, h, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.OutJSON != "" {
				if in.OutJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, in.ProjectDir, true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			minScore := 30
			if in.MinScore != nil {
				minScore = *in.MinScore
				if minScore < 0 {
					minScore = 0
				}
			}

			scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "type_extractor.py")
			args := []string{scriptPath, "--min-score", fmt.Sprintf("%d", minScore)}

			if len(in.Headers) > 0 {
				args = append(args, "--headers")
				args = append(args, in.Headers...)
			} else if in.ProjectDir != "" {
				args = append(args, "--project-dir", in.ProjectDir)
			} else {
				return jsonResult(map[string]any{"error": "either project_dir or headers must be provided"})
			}

			if in.OutJSON != "" {
				args = append(args, "--out-json", in.OutJSON)
			}

			out, err := t.runTaskPythonTool(ctx, in.ProjectDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("type extractor execution failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{
					"status": "raw_output",
					"output": string(out),
				})
			}
			return jsonResult(res)
		},
	)
}

// buildSynthesizeHarness synthesizes a lifecycle-aware LLVMFuzzerTestOneInput harness.
func (t *ToolSet) buildSynthesizeHarness() actool.CoreTool {
	return writeTool(
		"build_synthesize_harness",
		"Synthesize an idiomatic, lifecycle-aware LLVMFuzzerTestOneInput harness for a target function using extracted AST parameter classifications and build manifest metadata. Handles argument slicing, null-terminators, and context teardown.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"func_name": map[string]any{
					"type":        "string",
					"description": "Name of the target C/C++ function to fuzz.",
				},
				"header": map[string]any{
					"type":        "string",
					"description": "Path to the header file declaring the target function.",
				},
				"signatures_json": map[string]any{
					"type":        "string",
					"description": "Optional path to signatures JSON output from build_extract_api_signatures.",
				},
				"manifest_json": map[string]any{
					"type":        "string",
					"description": "Optional path to build_manifest.json from build_ingest_project.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory to save the synthesized harness code.",
				},
				"compile": map[string]any{
					"type":        "boolean",
					"description": "Whether to immediately compile and link the harness with AddressSanitizer and project objects.",
				},
				"is_cpp": map[string]any{
					"type":        "boolean",
					"description": "Whether to generate and compile harness as C++ (clang++).",
				},
				"extra_sources": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Optional extra source or object files to link against.",
				},
			},
			"required": []any{"func_name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				FuncName       string   `json:"func_name"`
				Header         string   `json:"header"`
				SignaturesJSON string   `json:"signatures_json"`
				ManifestJSON   string   `json:"manifest_json"`
				OutDir         string   `json:"out_dir"`
				Compile        bool     `json:"compile"`
				IsCPP          bool     `json:"is_cpp"`
				ExtraSources   []string `json:"extra_sources"`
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
			if in.SignaturesJSON != "" {
				if in.SignaturesJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.SignaturesJSON, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.ManifestJSON != "" {
				if in.ManifestJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.ManifestJSON, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			for i, s := range in.ExtraSources {
				if in.ExtraSources[i], pErr = t.resolveConfinedBinToolPath(ctx, s, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "auto_harness_synth.py")
			args := []string{scriptPath, "--func-name", in.FuncName, "--out-dir", in.OutDir}

			if in.Header != "" {
				args = append(args, "--header", in.Header)
			}
			if in.SignaturesJSON != "" {
				args = append(args, "--signatures-json", in.SignaturesJSON)
			}
			if in.ManifestJSON != "" {
				args = append(args, "--manifest-json", in.ManifestJSON)
			}
			if in.Compile {
				args = append(args, "--compile")
			}
			if in.IsCPP {
				args = append(args, "--is-cpp")
			}
			if len(in.ExtraSources) > 0 {
				args = append(args, "--extra-sources")
				args = append(args, in.ExtraSources...)
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("harness synthesizer execution failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{
					"status": "raw_output",
					"output": string(out),
				})
			}
			return jsonResult(res)
		},
	)
}

// applyHarnessLLMRepair applies either a unified diff or raw C/C++ replacement returned by LLMRepairFunc.
func applyHarnessLLMRepair(origBytes []byte, llmReply string) []byte {
	trimmed := strings.TrimSpace(llmReply)
	if trimmed == "" {
		return nil
	}
	if strings.Contains(trimmed, "@@") {
		if ud, err := remediation.ParseUnifiedDiff(trimmed); err == nil && len(ud.Patches) > 0 {
			if res, pErr := remediation.ApplyPatch(origBytes, ud.Patches[0], 4); pErr == nil && len(res.PatchedBytes) > 0 {
				return res.PatchedBytes
			}
		}
	}
	// Accept fenced C/C++ code block if the hook returned full repaired harness source.
	if strings.Contains(trimmed, "```") {
		lines := strings.Split(trimmed, "\n")
		var inside bool
		var body []string
		for _, ln := range lines {
			st := strings.TrimSpace(ln)
			if strings.HasPrefix(st, "```") {
				if !inside {
					inside = true
					continue
				}
				break
			}
			if inside {
				body = append(body, ln)
			}
		}
		joined := strings.TrimSpace(strings.Join(body, "\n"))
		if strings.Contains(joined, "LLVMFuzzerTestOneInput") {
			return []byte(joined + "\n")
		}
	}
	if strings.Contains(trimmed, "LLVMFuzzerTestOneInput") {
		return []byte(trimmed + "\n")
	}
	return nil
}

// buildSynthesizeViableHarness synthesizes a viable LLVMFuzzerTestOneInput harness through closed-loop compiler repair and viability verification.
func (t *ToolSet) buildSynthesizeViableHarness() actool.CoreTool {
	return writeTool(
		"build_synthesize_viable_harness",
		"Autonomously synthesize an idiomatic, lifecycle-aware LLVMFuzzerTestOneInput harness for a target function, execute an iterative Clang compiler repair loop to resolve missing headers and undefined linker symbols, and verify runtime viability through calibration edge coverage measurement.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to target project root directory.",
				},
				"func_name": map[string]any{
					"type":        "string",
					"description": "Name of the target C/C++ function to fuzz.",
				},
				"header": map[string]any{
					"type":        "string",
					"description": "Optional path to the header file declaring the target function.",
				},
				"compile_commands": map[string]any{
					"type":        "string",
					"description": "Optional path to compile_commands.json from build_ingest_project.",
				},
				"max_repair_rounds": map[string]any{
					"type":        "integer",
					"description": "Maximum number of iterative compiler repair rounds (default: 5).",
				},
				"verify_viability": map[string]any{
					"type":        "boolean",
					"description": "Whether to execute a calibration run measuring target edge coverage (default: true).",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory to save the synthesized harness and compiled binary.",
				},
				"is_cpp": map[string]any{
					"type":        "boolean",
					"description": "Whether to generate and compile harness as C++ (clang++).",
				},
				"extra_sources": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Optional extra source or object files to link against.",
				},
				"sanitizer": map[string]any{
					"type":        "string",
					"enum":        []any{"asan", "msan", "ubsan", "tsan", "asan+ubsan"},
					"description": "Sanitizer matrix mode (default asan+ubsan).",
				},
				"sancov": map[string]any{
					"type":        "boolean",
					"description": "Whether to inject -fsanitize-coverage=trace-pc-guard,trace-cmp.",
				},
			},
			"required": []any{"project_dir", "func_name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir      string   `json:"project_dir"`
				FuncName        string   `json:"func_name"`
				Header          string   `json:"header"`
				CompileCommands string   `json:"compile_commands"`
				MaxRepairRounds *int     `json:"max_repair_rounds"`
				VerifyViability *bool    `json:"verify_viability"`
				OutDir          string   `json:"out_dir"`
				IsCPP           bool     `json:"is_cpp"`
				ExtraSources    []string `json:"extra_sources"`
				Sanitizer       string   `json:"sanitizer"`
				Sancov          bool     `json:"sancov"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutDir == "" {
				in.OutDir = t.defaultWorkPath("fuzz_workspace")
			}
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.Header != "" {
				if in.Header, pErr = t.resolveConfinedBinToolPath(ctx, in.Header, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.CompileCommands != "" {
				if in.CompileCommands, pErr = t.resolveConfinedBinToolPath(ctx, in.CompileCommands, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			for i, s := range in.ExtraSources {
				if in.ExtraSources[i], pErr = t.resolveConfinedBinToolPath(ctx, s, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			maxRepairRounds := HarnessCompileRoundsFor(t.taskID)
			if in.MaxRepairRounds != nil {
				maxRepairRounds = *in.MaxRepairRounds
				if maxRepairRounds < 0 {
					maxRepairRounds = 0
				}
			}
			unlimitedRounds := maxRepairRounds == 0
			doVerify := true
			if in.VerifyViability != nil {
				doVerify = *in.VerifyViability
			}

			// Step 1: Run closed-loop compiler repair (using WSL toolchain on Windows when native compiler is absent)
			repairScript := resolveSkillScript("skills", "build-engine", "scripts", "harness_compiler_loop.py")
			useWSL := shouldUseWSLForCompiler()
			buildLoopArgs := func(overrideFile string, rounds int) []string {
				conv := func(p string) string {
					if useWSL && p != "" {
						return toWSLPath(p)
					}
					return p
				}
				a := []string{
					conv(repairScript),
					"--project-dir", conv(in.ProjectDir),
					"--func-name", in.FuncName,
					"--out-dir", conv(in.OutDir),
					"--max-rounds", fmt.Sprintf("%d", rounds),
				}
				if in.Header != "" {
					a = append(a, "--header", conv(in.Header))
				}
				if in.CompileCommands != "" {
					a = append(a, "--compile-commands", conv(in.CompileCommands))
				}
				if in.IsCPP {
					a = append(a, "--is-cpp")
				}
				if len(in.ExtraSources) > 0 {
					a = append(a, "--extra-sources")
					for _, s := range in.ExtraSources {
						a = append(a, conv(s))
					}
				}
				if strings.TrimSpace(in.Sanitizer) != "" {
					a = append(a, "--sanitizer", strings.ToLower(strings.TrimSpace(in.Sanitizer)))
				}
				if in.Sancov || doVerify {
					a = append(a, "--sancov")
				}
				if overrideFile != "" {
					a = append(a, "--harness-override", conv(overrideFile))
				}
				return a
			}

			runLoop := func(args []string) ([]byte, error) {
				if useWSL {
					return t.runWSLPythonTool(ctx, args, nil, 5*time.Minute)
				}
				return t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			}

			out, err := runLoop(buildLoopArgs("", maxRepairRounds))
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Harness compiler repair loop failed: %v", err),
					"output": string(out),
				})
			}

			var loopRes struct {
				Status         string   `json:"status"`
				FuncName       string   `json:"func_name"`
				HarnessSource  string   `json:"harness_source"`
				HarnessBinary  string   `json:"harness_binary"`
				CMPLogBinary   string   `json:"cmplog_binary"`
				CMPLogStatus   string   `json:"cmplog_status"`
				RoundsUsed     int      `json:"rounds_used"`
				RepairsApplied []string `json:"repairs_applied"`
				CompilerOutput string   `json:"compiler_output"`
			}
			if parseErr := json.Unmarshal(out, &loopRes); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			loopRes.HarnessSource = fromWSLPath(loopRes.HarnessSource)
			loopRes.HarnessBinary = fromWSLPath(loopRes.HarnessBinary)
			loopRes.CMPLogBinary = fromWSLPath(loopRes.CMPLogBinary)

			// Step 1b: Go->Python LLM repair callback for non-trivial API/type/linker errors
			if loopRes.Status != "success" && loopRes.HarnessSource != "" {
				if hook := getGlobalLLMRepairHook(); hook != nil {
					maxLLMRounds := 2
					if !unlimitedRounds && maxRepairRounds > 0 && maxRepairRounds < maxLLMRounds {
						maxLLMRounds = maxRepairRounds
					}
					for attempt := 1; attempt <= maxLLMRounds && loopRes.Status != "success"; attempt++ {
						origBytes, rErr := os.ReadFile(loopRes.HarnessSource)
						if rErr != nil {
							break
						}
						llmReply, hErr := hook(ctx, remediation.LLMRepairRequest{
							SourceFile:   loopRes.HarnessSource,
							VulnClass:    "harness_compile_repair",
							FaultLine:    1,
							OriginalCode: string(origBytes),
							Diagnostics:  loopRes.CompilerOutput,
							Attempt:      attempt,
						})
						if hErr != nil || strings.TrimSpace(llmReply) == "" {
							break
						}
						repairedBytes := applyHarnessLLMRepair(origBytes, llmReply)
						if len(repairedBytes) == 0 || string(repairedBytes) == string(origBytes) {
							break
						}
						overridePath := filepath.Join(in.OutDir, fmt.Sprintf("harness_llm_repair_%d%s", attempt, filepath.Ext(loopRes.HarnessSource)))
						if wErr := os.WriteFile(overridePath, repairedBytes, 0o644); wErr != nil {
							break
						}
						nextRounds := 0
						if !unlimitedRounds {
							nextRounds = max(1, maxRepairRounds-loopRes.RoundsUsed)
						}
						reOut, reErr := runLoop(buildLoopArgs(overridePath, nextRounds))
						if reErr != nil {
							break
						}
						prevRepairs := append([]string(nil), loopRes.RepairsApplied...)
						if json.Unmarshal(reOut, &loopRes) != nil {
							break
						}
						loopRes.HarnessSource = fromWSLPath(loopRes.HarnessSource)
						loopRes.HarnessBinary = fromWSLPath(loopRes.HarnessBinary)
						loopRes.CMPLogBinary = fromWSLPath(loopRes.CMPLogBinary)
						loopRes.RepairsApplied = append(prevRepairs, append([]string{fmt.Sprintf("Round LLM-%d: applied Go->Python LLM repair callback", attempt)}, loopRes.RepairsApplied...)...)
					}
				}
			}

			// Step 2: If compiled successfully and verification requested, run viability verifier
			var viabilityRes map[string]any
			var viabilityErr string
			if doVerify && loopRes.HarnessBinary != "" {
				viabilityScript := resolveSkillScript("skills", "build-engine", "scripts", "harness_viability_verifier.py")
				var vOut []byte
				var vErr error
				if shouldUseWSLForTarget(loopRes.HarnessBinary) {
					vOut, vErr = t.runWSLPythonTool(ctx, []string{toWSLPath(viabilityScript), "--binary", toWSLPath(loopRes.HarnessBinary), "--runs", "20", "--timeout", "5"}, nil, 60*time.Second)
				} else {
					vOut, vErr = t.runTaskPythonTool(ctx, filepath.Dir(loopRes.HarnessBinary), []string{viabilityScript, "--binary", loopRes.HarnessBinary, "--runs", "20", "--timeout", "5"}, nil)
				}
				if vErr != nil {
					viabilityErr = vErr.Error()
				}
				if len(vOut) > 0 {
					if uErr := json.Unmarshal(vOut, &viabilityRes); uErr != nil && viabilityErr == "" {
						viabilityErr = fmt.Sprintf("decode viability output: %v", uErr)
					}
				}
			}

			outPayload := map[string]any{
				"status":          loopRes.Status,
				"func_name":       loopRes.FuncName,
				"harness_source":  loopRes.HarnessSource,
				"harness_binary":  loopRes.HarnessBinary,
				"cmplog_binary":   loopRes.CMPLogBinary,
				"cmplog_status":   loopRes.CMPLogStatus,
				"rounds_used":     loopRes.RoundsUsed,
				"repairs_applied": loopRes.RepairsApplied,
				"compiler_output": loopRes.CompilerOutput,
				"viability":       viabilityRes,
			}
			if viabilityErr != "" {
				outPayload["viability_error"] = viabilityErr
			}
			isViable := loopRes.Status == "success" && strings.TrimSpace(loopRes.HarnessBinary) != ""
			if doVerify {
				if iv, ok := viabilityRes["is_viable"].(bool); ok {
					isViable = isViable && iv
				} else if st, _ := viabilityRes["status"].(string); st != "" && st != "success" {
					isViable = false
				}
			}
			if isViable {
				if rt := t.CRSRuntime(); rt != nil {
					queued := rt.QueueBinaryTarget(CRSBinaryTarget{
						Path:   loopRes.HarnessBinary,
						Kind:   detectBinaryTargetKind(loopRes.HarnessBinary),
						Source: "build_synthesize_viable_harness",
					})
					outPayload["queued_to_crs"] = queued
					if queued {
						outPayload["recommended_next"] = "fuzz_start_daemon"
					}
				}
			}
			return jsonResult(outPayload)
		},
	)
}

// javaBuildProject ingests Maven, Gradle, or raw Java projects to extract dependencies and candidate entrypoints.
func (t *ToolSet) javaBuildProject() actool.CoreTool {
	return writeTool(
		"java_build_project",
		"Autonomously ingest a Java target project repository (Maven pom.xml, Gradle build.gradle, or raw javac), resolve dependencies and runtime classpath, and discover candidate public API entrypoints for Jazzer fuzzing.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to target Java project root directory.",
				},
				"build_tool": map[string]any{
					"type":        "string",
					"enum":        []string{"auto", "maven", "gradle", "javac"},
					"description": "Optional build tool override (defaults to auto).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Optional output path to save java_build_manifest.json.",
				},
			},
			"required": []any{"project_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string `json:"project_dir"`
				BuildTool  string `json:"build_tool"`
				OutJSON    string `json:"out_json"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutJSON != "" {
				if in.OutJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, in.ProjectDir, true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			if in.BuildTool == "" {
				in.BuildTool = "auto"
			}

			scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "java_build_interceptor.py")
			args := []string{
				scriptPath,
				"--project-dir", in.ProjectDir,
				"--build-tool", in.BuildTool,
			}
			if in.OutJSON != "" {
				args = append(args, "--out-json", in.OutJSON)
			}

			out, err := t.runTaskPythonTool(ctx, in.ProjectDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Java build interceptor failed: %v", err),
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

// javaSynthesizeJazzerHarness synthesizes a Jazzer fuzz harness and security hooks for a target Java class/method.
func (t *ToolSet) javaSynthesizeJazzerHarness() actool.CoreTool {
	return writeTool(
		"java_synthesize_jazzer_harness",
		"Synthesize an idiomatic Jazzer fuzz harness (fuzzerTestOneInput with FuzzedDataProvider) and security vulnerability sanitizer hooks for a target Java class and method.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"class_name": map[string]any{
					"type":        "string",
					"description": "Fully qualified target class name (e.g. 'com.example.codec.PacketDecoder').",
				},
				"method_name": map[string]any{
					"type":        "string",
					"description": "Target method name to fuzz (e.g. 'decodePacket').",
				},
				"param_types": map[string]any{
					"type":        "string",
					"description": "Comma-separated parameter types (e.g. 'byte[],int').",
				},
				"is_static": map[string]any{
					"type":        "boolean",
					"description": "Whether the target method is static.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for the generated Java harness files.",
				},
				"with_sanitizers": map[string]any{
					"type":        "boolean",
					"description": "Whether to also generate ArtexSecurityHooks.java (default: true).",
				},
			},
			"required": []any{"class_name", "method_name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ClassName      string `json:"class_name"`
				MethodName     string `json:"method_name"`
				ParamTypes     string `json:"param_types"`
				IsStatic       bool   `json:"is_static"`
				OutDir         string `json:"out_dir"`
				WithSanitizers *bool  `json:"with_sanitizers"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutDir == "" {
				in.OutDir = t.defaultWorkPath("fuzz_workspace", "jazzer")
			}
			var pErr error
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.ParamTypes == "" {
				in.ParamTypes = "byte[]"
			}
			doSanitizers := true
			if in.WithSanitizers != nil {
				doSanitizers = *in.WithSanitizers
			}

			// Step 1: Synthesize Jazzer harness
			synthScript := resolveSkillScript("skills", "fuzz-brain", "scripts", "jazzer_harness_synth.py")
			args := []string{
				synthScript,
				"--class-name", in.ClassName,
				"--method-name", in.MethodName,
				"--param-types", in.ParamTypes,
				"--out-dir", in.OutDir,
			}
			if in.IsStatic {
				args = append(args, "--is-static")
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Jazzer harness synthesizer failed: %v", err),
					"output": string(out),
				})
			}

			var synthRes map[string]any
			if parseErr := json.Unmarshal(out, &synthRes); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Step 2: Generate security sanitizers in both sanitizers/ and outDir (for javac compilation)
			var sanitizersRes map[string]any
			if doSanitizers {
				sanitizerScript := resolveSkillScript("skills", "fuzz-brain", "scripts", "java_vuln_sanitizers.py")
				sanDir := filepath.Join(in.OutDir, "sanitizers")
				sOut, _ := t.runTaskPythonTool(ctx, in.OutDir, []string{sanitizerScript, "--out-dir", sanDir}, nil)
				_ = json.Unmarshal(sOut, &sanitizersRes)
				if rawHooks, rErr := os.ReadFile(filepath.Join(sanDir, "ArtexSecurityHooks.java")); rErr == nil {
					_ = os.WriteFile(filepath.Join(in.OutDir, "ArtexSecurityHooks.java"), rawHooks, 0o644)
				}
			}

			synthRes["security_sanitizers"] = sanitizersRes
			return jsonResult(synthRes)
		},
	)
}

type jazzerRuntime struct {
	BinPath string
	JarPath string
	JavaBin string
}

func resolveJazzerRuntime() jazzerRuntime {
	rt := jazzerRuntime{}
	if jbin, err := exec.LookPath("java"); err == nil {
		rt.JavaBin = jbin
	}
	if custom := strings.TrimSpace(os.Getenv("JAZZER_BIN")); custom != "" {
		if fi, err := os.Stat(custom); err == nil && !fi.IsDir() {
			rt.BinPath = custom
		}
	}
	if rt.BinPath == "" {
		if bin, err := exec.LookPath("jazzer"); err == nil {
			rt.BinPath = bin
		}
	}
	if rt.BinPath == "" {
		for _, cand := range []string{
			"/usr/local/bin/jazzer",
			"/opt/jazzer/jazzer",
			filepath.Join(os.Getenv("JAZZER_HOME"), "jazzer"),
		} {
			if cand != "" {
				if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
					rt.BinPath = cand
					break
				}
			}
		}
	}
	for _, jarCand := range []string{
		strings.TrimSpace(os.Getenv("JAZZER_JAR")),
		filepath.Join(os.Getenv("JAZZER_HOME"), "jazzer_standalone.jar"),
		"/opt/jazzer/jazzer_standalone.jar",
		"/usr/local/lib/jazzer_standalone.jar",
	} {
		if jarCand != "" {
			if fi, err := os.Stat(jarCand); err == nil && !fi.IsDir() {
				rt.JarPath = jarCand
				break
			}
		}
	}
	return rt
}

func (r jazzerRuntime) Ready() bool {
	return r.BinPath != "" || (r.JarPath != "" && r.JavaBin != "")
}

var (
	jazzerCovRe    = regexp.MustCompile(`cov:\s*(\d+)\s+ft:\s*(\d+).*?exec/s:\s*(\d+)`)
	jazzerIssueRe  = regexp.MustCompile(`==\s*Java Exception:\s*([^\r\n]+)`)
	jazzerHookExRe = regexp.MustCompile(`com\.code_intelligence\.jazzer\.api\.FuzzerSecurityIssue\w*[^\r\n]*`)
)

func parseJazzerTelemetry(output string) (map[string]any, []string) {
	cov := map[string]any{}
	matches := jazzerCovRe.FindAllStringSubmatch(output, -1)
	if len(matches) > 0 {
		last := matches[len(matches)-1]
		cov["edges"], _ = strconv.Atoi(last[1])
		cov["features"], _ = strconv.Atoi(last[2])
		cov["execs_per_sec"], _ = strconv.Atoi(last[3])
	}

	seen := map[string]bool{}
	var issues []string
	for _, m := range jazzerIssueRe.FindAllStringSubmatch(output, -1) {
		msg := strings.TrimSpace(m[1])
		if msg != "" && !seen[msg] {
			seen[msg] = true
			issues = append(issues, msg)
		}
	}
	for _, m := range jazzerHookExRe.FindAllString(output, -1) {
		msg := strings.TrimSpace(m)
		if msg != "" && !seen[msg] {
			seen[msg] = true
			issues = append(issues, msg)
		}
	}
	return cov, issues
}

// javaRunFuzzer compiles (if needed) and runs a Jazzer JVM fuzzing harness with
// security sanitizers, parsing edge coverage and JVM vulnerability exceptions.
func (t *ToolSet) javaRunFuzzer() actool.CoreTool {
	return writeTool(
		"java_run_fuzzer",
		"Compile and execute a Jazzer JVM fuzzing harness with security sanitizers, measuring code coverage and capturing critical JVM vulnerability exceptions.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"harness_file": map[string]any{
					"type":        "string",
					"description": "Path to generated Jazzer harness Java file.",
				},
				"classpath": map[string]any{
					"type":        "string",
					"description": "Optional runtime classpath for target dependencies.",
				},
				"runs": map[string]any{
					"type":        "integer",
					"description": "Number of fuzzing calibration runs (default: 20).",
				},
				"timeout": map[string]any{
					"type":        "integer",
					"description": "Execution timeout in seconds (default: 5).",
				},
				"prepare_only": map[string]any{
					"type":        "boolean",
					"description": "Only generate run_jazzer.sh launch script without executing Jazzer.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Optional asset ID for registering discovered JVM vulnerabilities.",
				},
			},
			"required": []any{"harness_file"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				HarnessFile string `json:"harness_file"`
				Classpath   string `json:"classpath"`
				Runs        int    `json:"runs"`
				Timeout     int    `json:"timeout"`
				PrepareOnly bool   `json:"prepare_only"`
				AssetID     int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Runs <= 0 {
				in.Runs = 20
			}
			if in.Timeout <= 0 {
				in.Timeout = 5
			}

			if strings.TrimSpace(in.HarnessFile) == "" {
				return jsonResult(map[string]any{"error": "harness_file is required"})
			}
			var pErr error
			if in.HarnessFile, pErr = t.resolveConfinedBinToolPath(ctx, in.HarnessFile, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			harnessDir := filepath.Dir(in.HarnessFile)
			targetClass := strings.TrimSuffix(filepath.Base(in.HarnessFile), ".java")
			cp := strings.TrimSpace(in.Classpath)
			if cp == "" {
				cp = harnessDir
			} else if !strings.Contains(cp, harnessDir) {
				cp = harnessDir + string(os.PathListSeparator) + cp
			}

			hooksFile := filepath.Join(harnessDir, "ArtexSecurityHooks.java")
			if _, statErr := os.Stat(hooksFile); statErr != nil {
				altHooks := filepath.Join(harnessDir, "sanitizers", "ArtexSecurityHooks.java")
				if _, aErr := os.Stat(altHooks); aErr == nil {
					hooksFile = altHooks
				}
			}
			hasHooks := false
			if _, statErr := os.Stat(hooksFile); statErr == nil {
				hasHooks = true
			} else if _, classErr := os.Stat(filepath.Join(harnessDir, "fuzz", "sanitizers", "ArtexSecurityHooks.class")); classErr == nil {
				hasHooks = true
			}

			// Always write reproducible launch script
			runScript := filepath.Join(harnessDir, "run_jazzer.sh")
			customHookFlag := ""
			if hasHooks {
				customHookFlag = " --custom_hooks=fuzz.sanitizers.ArtexSecurityHooks"
			}
			scriptContent := fmt.Sprintf("#!/usr/bin/env bash\n# Jazzer JVM Fuzzer Launcher\njazzer --cp=%s --target_class=%s%s -runs=%d -max_total_time=%d\n",
				cp, targetClass, customHookFlag, in.Runs, in.Timeout)
			_ = os.WriteFile(runScript, []byte(scriptContent), 0755)

			rt := resolveJazzerRuntime()
			if in.PrepareOnly {
				return jsonResult(map[string]any{
					"status":       "prepared",
					"harness_file": in.HarnessFile,
					"run_script":   runScript,
					"classpath":    cp,
					"runs":         in.Runs,
					"timeout":      in.Timeout,
					"jazzer_ready": rt.Ready(),
				})
			}

			if !rt.Ready() {
				return jsonResult(map[string]any{
					"status":       "jazzer_unavailable",
					"jazzer_ready": false,
					"harness_file": in.HarnessFile,
					"run_script":   runScript,
					"classpath":    cp,
					"error":        "jazzer runtime not installed on host (checked PATH, JAZZER_BIN, JAZZER_HOME, and /opt/jazzer/jazzer_standalone.jar)",
				})
			}

			// Compile .java harness (and sibling ArtexSecurityHooks.java if present) when javac is available.
			if strings.HasSuffix(in.HarnessFile, ".java") {
				compileCP := cp
				if rt.JarPath != "" {
					compileCP = compileCP + string(os.PathListSeparator) + rt.JarPath
				}
				javaFiles := []string{in.HarnessFile}
				if _, statErr := os.Stat(hooksFile); statErr == nil {
					javaFiles = append(javaFiles, hooksFile)
				}
				compileArgs := append([]string{"-cp", compileCP, "-d", harnessDir}, javaFiles...)
				if sandbox.ActiveRunner().IsRemote() {
					if compOut, compErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
						Program:    "javac",
						Args:       compileArgs,
						Env:        t.pythonExecEnv(),
						WorkingDir: harnessDir,
					}); compErr != nil {
						return jsonResult(map[string]any{
							"status":       "compile_failed",
							"jazzer_ready": true,
							"harness_file": in.HarnessFile,
							"run_script":   runScript,
							"error":        fmt.Sprintf("javac failed: %v", compErr),
							"output":       string(compOut),
						})
					}
				} else if javacBin, err := exec.LookPath("javac"); err == nil {
					if compOut, compErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
						Program:    javacBin,
						Args:       compileArgs,
						Env:        t.pythonExecEnv(),
						WorkingDir: harnessDir,
					}); compErr != nil {
						return jsonResult(map[string]any{
							"status":       "compile_failed",
							"jazzer_ready": true,
							"harness_file": in.HarnessFile,
							"run_script":   runScript,
							"error":        fmt.Sprintf("javac failed: %v", compErr),
							"output":       string(compOut),
						})
					}
				}
			}

			runCtx, cancel := context.WithTimeout(ctx, time.Duration(in.Timeout+15)*time.Second)
			defer cancel()

			jazzerArgs := []string{
				"--cp=" + cp,
				"--target_class=" + targetClass,
				fmt.Sprintf("-runs=%d", in.Runs),
				fmt.Sprintf("-max_total_time=%d", in.Timeout),
			}
			if hasHooks {
				jazzerArgs = append(jazzerArgs, "--custom_hooks=fuzz.sanitizers.ArtexSecurityHooks")
			}
			prog := rt.JavaBin
			runArgs := append([]string{"-cp", cp + string(os.PathListSeparator) + rt.JarPath, "com.code_intelligence.jazzer.Jazzer"}, jazzerArgs...)
			if rt.BinPath != "" {
				prog = rt.BinPath
				runArgs = jazzerArgs
			}

			execRes, execErr := sandbox.ActiveRunner().Exec(runCtx, sandbox.ExecRequest{
				Program:    prog,
				Args:       runArgs,
				Env:        t.pythonExecEnv(),
				WorkingDir: harnessDir,
				Timeout:    time.Duration(in.Timeout+15) * time.Second,
			})
			outStr := ""
			var runErr error
			if execErr != nil {
				runErr = execErr
				outStr = execErr.Error()
			} else if execRes != nil {
				outStr = execRes.Output
				if execRes.ExitCode != 0 {
					runErr = fmt.Errorf("exit status %d", execRes.ExitCode)
				}
			}
			cov, issues := parseJazzerTelemetry(outStr)

			if len(issues) > 0 {
				for _, iss := range issues {
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      classifyJazzerIssue(iss),
						Name:       fmt.Sprintf("Jazzer JVM Issue (%s): %s", targetClass, iss),
						Confidence: "verified",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Context: map[string]any{
							"harness_file": in.HarnessFile,
							"target_class": targetClass,
							"exception":    iss,
						},
					}, true)
				}
			}

			outStr = truncateUTF8Tail(outStr, 6000)
			status := "completed"
			if len(issues) > 0 {
				status = "crash_found"
			} else if runErr != nil {
				status = "execution_error"
			}

			res := map[string]any{
				"status":          status,
				"jazzer_ready":    true,
				"harness_file":    in.HarnessFile,
				"run_script":      runScript,
				"classpath":       cp,
				"target_class":    targetClass,
				"runs":            in.Runs,
				"timeout":         in.Timeout,
				"coverage":        cov,
				"security_issues": issues,
				"issues_count":    len(issues),
				"output":          outStr,
			}
			if runErr != nil && len(issues) == 0 {
				res["error"] = runErr.Error()
			}
			return jsonResult(res)
		},
	)
}

func classifyJazzerIssue(iss string) PrimitiveClass {
	low := strings.ToLower(iss)
	switch {
	case strings.Contains(low, "ssrf"), strings.Contains(low, "server side request forgery"):
		return ClassSSRFPivot
	case strings.Contains(low, "pathtraversal"), strings.Contains(low, "path traversal"),
		strings.Contains(low, "sqlinjection"), strings.Contains(low, "sql injection"),
		strings.Contains(low, "ldapinjection"), strings.Contains(low, "xpathinjection"):
		return ClassArbitraryRead
	case strings.Contains(low, "regexinjection"), strings.Contains(low, "outofmemory"),
		strings.Contains(low, "stackoverflow"), strings.Contains(low, "timeout"),
		strings.Contains(low, "infinite loop"):
		return ClassDoSResource
	default:
		return ClassCodeExecution
	}
}
