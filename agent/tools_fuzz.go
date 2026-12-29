package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func shouldUseWSLForTarget(targetPath string) bool {
	return runtime.GOOS == "windows" && !sandbox.ActiveRunner().IsRemote() && isELFBinary(targetPath)
}

func shouldUseWSLForCompiler() bool {
	if runtime.GOOS != "windows" || sandbox.ActiveRunner().IsRemote() {
		return false
	}
	if _, err := exec.LookPath("clang"); err == nil {
		return false
	}
	if _, err := exec.LookPath("gcc"); err == nil {
		return false
	}
	_, err := exec.LookPath("wsl")
	return err == nil
}

func appendWSLEnv(baseEnv []string, pathKeys ...string) []string {
	pathSet := map[string]bool{}
	for _, pk := range pathKeys {
		pathSet[pk] = true
	}
	var wslKeys []string
	for _, kv := range baseEnv {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" && k != "WSLENV" {
			if pathSet[k] {
				wslKeys = append(wslKeys, k+"/u")
			} else {
				wslKeys = append(wslKeys, k)
			}
		}
	}
	if len(wslKeys) == 0 {
		return baseEnv
	}
	return append(append([]string(nil), baseEnv...), "WSLENV="+strings.Join(wslKeys, ":"))
}

func (t *ToolSet) runWSLPythonTool(ctx context.Context, wslArgs []string, extraEnv []string, baseTimeout time.Duration, wslPathKeys ...string) ([]byte, error) {
	env := append(t.pythonExecEnv(), extraEnv...)
	env = appendWSLEnv(env, wslPathKeys...)
	timeout := ResolvePythonExecTimeout(ctx, env, baseTimeout, 0)
	return sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: "wsl",
		Args:    append([]string{"-e", "python3"}, wslArgs...),
		Env:     env,
		Timeout: timeout,
	})
}

// fuzzGenerateHarness creates the tool that automatically synthesizes libFuzzer harnesses.
func (t *ToolSet) fuzzGenerateHarness() actool.CoreTool {
	return writeTool(
		"fuzz_generate_harness",
		"Analyze a target function/interface and synthesize an instrumented LLVMFuzzerTestOneInput harness and clang compilation recipe with AddressSanitizer (ASan).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"func": map[string]any{
					"type":        "string",
					"description": "Name of the target C/C++ function to fuzz (e.g. 'parse_packet', 'process_payload').",
				},
				"header": map[string]any{
					"type":        "string",
					"description": "Header file declaring the target function.",
				},
				"sources": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "C/C++ source files to compile and link into the fuzzer binary.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for the synthesized harness and build artifacts.",
				},
				"is_string": map[string]any{
					"type":        "boolean",
					"description": "Whether to convert input data to a null-terminated C string before calling the function.",
				},
				"is_cpp": map[string]any{
					"type":        "boolean",
					"description": "Whether the target is C++.",
				},
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Optional project root to auto-analyze target entrypoint header, C++ mode, and parameter roles via entrypoint_analyzer.py.",
				},
				"compile_commands": map[string]any{
					"type":        "string",
					"description": "Optional path to compile_commands.json for build-flag discovery.",
				},
			},
			"required": []any{"func"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Func            string   `json:"func"`
				Header          string   `json:"header"`
				Sources         []string `json:"sources"`
				OutDir          string   `json:"out_dir"`
				IsString        bool     `json:"is_string"`
				IsCPP           bool     `json:"is_cpp"`
				ProjectDir      string   `json:"project_dir"`
				CompileCommands string   `json:"compile_commands"`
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
			if in.ProjectDir != "" {
				if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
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
			for i, s := range in.Sources {
				if in.Sources[i], pErr = t.resolveConfinedBinToolPath(ctx, s, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			var epAnalysis map[string]any
			if in.ProjectDir != "" {
				epScript := resolveSkillScript("skills", "build-engine", "scripts", "entrypoint_analyzer.py")
				epArgs := []string{epScript, "--project-dir", in.ProjectDir, "--func-name", in.Func}
				if in.Header != "" {
					epArgs = append(epArgs, "--header", in.Header)
				}
				if in.CompileCommands != "" {
					epArgs = append(epArgs, "--compile-commands", in.CompileCommands)
				}
				epOut, epErr := t.runTaskPythonTool(ctx, in.ProjectDir, epArgs, nil)
				if epErr != nil {
					return jsonResult(map[string]any{
						"error":  fmt.Sprintf("entrypoint_analyzer failed: %v", epErr),
						"output": string(epOut),
					})
				}
				if uErr := json.Unmarshal(epOut, &epAnalysis); uErr != nil {
					return jsonResult(map[string]any{
						"error":  fmt.Sprintf("invalid JSON from entrypoint_analyzer: %v", uErr),
						"output": string(epOut),
					})
				}
				if in.Header == "" {
					if h, _ := epAnalysis["header"].(string); h != "" {
						in.Header = h
					} else if fn, ok := epAnalysis["function"].(map[string]any); ok {
						if h, _ := fn["header"].(string); h != "" {
							in.Header = h
						}
						if !in.IsCPP {
							if cpp, _ := fn["is_cpp"].(bool); cpp {
								in.IsCPP = true
							}
						}
					}
				}
				if !in.IsCPP {
					if cpp, _ := epAnalysis["is_cpp"].(bool); cpp {
						in.IsCPP = true
					}
				}
				if params, ok := epAnalysis["parameters"].([]any); ok && len(params) == 1 {
					if pm, ok := params[0].(map[string]any); ok {
						if role, _ := pm["role"].(string); strings.EqualFold(role, "STRING_PARAM") {
							in.IsString = true
						}
					}
				}
			}

			var rawParams []any
			var lifecycleMap map[string]any
			if epAnalysis != nil {
				rawParams, _ = epAnalysis["parameters"].([]any)
				lifecycleMap, _ = epAnalysis["lifecycle"].(map[string]any)
			}
			initFn, _ := lifecycleMap["init_func"].(string)
			cleanFn, _ := lifecycleMap["cleanup_func"].(string)
			useTypedSynth := len(rawParams) > 2 || initFn != "" || cleanFn != ""

			var out []byte
			var err error
			if useTypedSynth {
				_ = os.MkdirAll(in.OutDir, 0o755)
				sigDoc := map[string]any{
					"fuzzable_candidates": []map[string]any{{
						"name":       in.Func,
						"parameters": rawParams,
					}},
				}
				if initFn != "" || cleanFn != "" {
					sigDoc["lifecycle_pairs"] = []map[string]any{{
						"init_func":    initFn,
						"target_func":  in.Func,
						"cleanup_func": cleanFn,
					}}
				}
				sigBytes, _ := json.Marshal(sigDoc)
				sigFile, sErr := os.CreateTemp(in.OutDir, "ep_sigs_*.json")
				if sErr == nil {
					_, _ = sigFile.Write(sigBytes)
					_ = sigFile.Close()
					defer os.Remove(sigFile.Name())
				}
				synthScript := resolveSkillScript("skills", "build-engine", "scripts", "auto_harness_synth.py")
				synthArgs := []string{synthScript, "--func-name", in.Func, "--out-dir", in.OutDir}
				if sigFile != nil {
					synthArgs = append(synthArgs, "--signatures-json", sigFile.Name())
				}
				if in.Header != "" {
					synthArgs = append(synthArgs, "--header", in.Header)
				}
				if in.IsCPP {
					synthArgs = append(synthArgs, "--is-cpp")
				}
				if len(in.Sources) > 0 {
					synthArgs = append(synthArgs, "--extra-sources")
					synthArgs = append(synthArgs, in.Sources...)
				}
				out, err = t.runTaskPythonTool(ctx, in.OutDir, synthArgs, nil)
			} else {
				scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "harness_generator.py")
				args := []string{scriptPath, "--func", in.Func, "--out-dir", in.OutDir}
				if in.Header != "" {
					args = append(args, "--header", in.Header)
				}
				if len(in.Sources) > 0 {
					args = append(args, "--sources")
					args = append(args, in.Sources...)
				}
				if in.IsString {
					args = append(args, "--is-string")
				}
				if in.IsCPP {
					args = append(args, "--is-cpp")
				}
				out, err = t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("harness generator failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if uErr := json.Unmarshal(out, &res); uErr != nil || res == nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("invalid JSON from harness generator: %v", uErr),
					"output": string(out),
				})
			}
			if epAnalysis != nil {
				res["entrypoint_analysis"] = epAnalysis
				if _, ok := res["parameters"]; !ok {
					res["parameters"] = epAnalysis["parameters"]
				}
				if _, ok := res["lifecycle"]; !ok {
					res["lifecycle"] = epAnalysis["lifecycle"]
				}
			}
			return jsonResult(res)
		},
	)
}

// fuzzTriageCrash parses AddressSanitizer crash dumps and converts them into typed exploitation primitives.
func (t *ToolSet) fuzzTriageCrash() actool.CoreTool {
	return writeTool(
		"fuzz_triage_crash",
		"Ingest AddressSanitizer (ASan/UBSan) crash trace output, determine root-cause crash semantics, generate a reproducible PoV, and register the crash as a typed Primitive into the exploit knowledge graph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"trace_text": map[string]any{
					"type":        "string",
					"description": "Raw stderr output containing AddressSanitizer stack trace.",
				},
				"crash_input": map[string]any{
					"type":        "string",
					"description": "File path to the crash input generated by the fuzzer (e.g. crash-*, leak-*).",
				},
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to the target binary.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Target asset ID.",
				},
			},
			"required": []any{"trace_text"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TraceText  string `json:"trace_text"`
				CrashInput string `json:"crash_input"`
				Binary     string `json:"binary"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.CrashInput != "" {
				if in.CrashInput, pErr = t.resolveConfinedBinToolPath(ctx, in.CrashInput, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.Binary != "" {
				if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "crash_triage.py")
			traceDir := t.sharedDir()
			if traceDir == "" {
				traceDir = t.defaultWorkPath("fuzz_workspace")
			}
			if mkErr := os.MkdirAll(traceDir, 0o770); mkErr == nil {
				_ = os.Chmod(traceDir, 0o770)
			}
			tmpFile, err := os.CreateTemp(traceDir, "asan_trace_*.txt")
			if err != nil {
				tmpFile, err = os.CreateTemp("", "asan_trace_*.txt")
				if err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
			}
			defer os.Remove(tmpFile.Name())
			_, _ = tmpFile.WriteString(in.TraceText)
			_ = tmpFile.Close()
			_ = os.Chmod(tmpFile.Name(), 0o660)

			triageBaseDir := t.defaultWorkPath("fuzz_workspace")
			_ = os.MkdirAll(triageBaseDir, 0o755)
			triageOutDir, mkTmpErr := os.MkdirTemp(triageBaseDir, "triage_*")
			if mkTmpErr != nil {
				triageOutDir = filepath.Join(triageBaseDir, fmt.Sprintf("triage_%d", time.Now().UnixNano()))
				_ = os.MkdirAll(triageOutDir, 0o755)
			}
			args := []string{scriptPath, "--trace-file", tmpFile.Name(), "--out-dir", triageOutDir}
			if in.CrashInput != "" {
				args = append(args, "--crash-input", in.CrashInput)
			}
			if in.Binary != "" {
				args = append(args, "--binary", in.Binary)
			}

			workDir := triageOutDir
			if strings.TrimSpace(in.Binary) != "" {
				workDir = filepath.Dir(in.Binary)
			}
			out, err := t.runTaskPythonTool(ctx, workDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("crash triage script failed: %v", err),
					"output": string(out),
				})
			}

			var res struct {
				Status string `json:"status"`
				Triage struct {
					IsAsan         bool     `json:"is_asan"`
					CrashType      string   `json:"crash_type"`
					PrimitiveClass string   `json:"primitive_class"`
					Description    string   `json:"description"`
					FaultAddress   string   `json:"fault_address"`
					AccessType     string   `json:"access_type"`
					AccessSize     int      `json:"access_size"`
					StackFrames    []string `json:"stack_frames"`
					Exploitability string   `json:"exploitability"`
				} `json:"triage"`
				PoVReproducer string `json:"pov_reproducer"`
			}

			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Automatically register into the typed PrimitiveGraph from Step 2!
			pg := t.PrimitiveGraph()
			var registered Primitive
			if pg != nil && res.Triage.CrashType != "UNKNOWN" {
				pClass := ClassMemoryCorruption
				if strings.TrimSpace(res.Triage.PrimitiveClass) != "" {
					pClass = normalizePrimitiveClass(res.Triage.PrimitiveClass)
				}

				var yields []Capability
				if res.Triage.AccessType == "WRITE" {
					yields = append(yields, Capability{
						Type:  "PRIMITIVE",
						Key:   "CONTROLLED_WRITE",
						Value: fmt.Sprintf("Address: %s, Size: %d", res.Triage.FaultAddress, res.Triage.AccessSize),
					})
				} else if res.Triage.AccessType == "READ" {
					yields = append(yields, Capability{
						Type:  "PRIMITIVE",
						Key:   "MEMORY_LEAK",
						Value: fmt.Sprintf("Address: %s, Size: %d", res.Triage.FaultAddress, res.Triage.AccessSize),
					})
				}

				tier := normalizeExploitabilityTier(res.Triage.Exploitability)
				notifyVerified := tier == "CRITICAL" || tier == "EXPLOITABLE" || tier == "HIGH"
				registered = t.persistPrimitive(in.AssetID, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("%s (%s)", res.Triage.Description, res.Triage.CrashType),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     yields,
					Context: map[string]any{
						"fault_address":  res.Triage.FaultAddress,
						"access_type":    res.Triage.AccessType,
						"access_size":    res.Triage.AccessSize,
						"exploitability": res.Triage.Exploitability,
						"pov_script":     res.PoVReproducer,
						"primary_frame":  strings.Join(res.Triage.StackFrames, " -> "),
						"source_tool":    "fuzz_triage_crash",
					},
				}, notifyVerified)
			}

			return jsonResult(map[string]any{
				"status":               "success",
				"triage":               res.Triage,
				"pov_reproducer":       res.PoVReproducer,
				"registered_primitive": registered,
			})
		},
	)
}

// ─── Continuous Fuzzing Daemon Tools (Phase 3: FuzzBrain Engine) ─────────

// fuzzStartDaemon launches a background fuzzing campaign via the FuzzManager.
func (t *ToolSet) fuzzStartDaemon() actool.CoreTool {
	return writeTool(
		"fuzz_start_daemon",
		"Launch a continuous background fuzzing campaign on an instrumented binary with real-time coverage telemetry, automatic plateau detection, and crash capture. The fuzzer runs as an out-of-band daemon—control it via fuzz_status_daemon, fuzz_inject_seed, and fuzz_stop_daemon.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to the instrumented fuzzer binary (compiled with -fsanitize=fuzzer,address).",
				},
				"corpus_dir": map[string]any{
					"type":        "string",
					"description": "Directory containing the initial corpus seeds. New seeds are also written here.",
				},
				"engine": map[string]any{
					"type":        "string",
					"enum":        []any{"libfuzzer", "afl", "afl++", "honggfuzz", "jazzer", "protocol"},
					"description": "Fuzzing engine to use. Default: libfuzzer.",
				},
				"dict_path": map[string]any{
					"type":        "string",
					"description": "Path to a token dictionary file for mutation guidance.",
				},
				"max_time": map[string]any{
					"type":        "integer",
					"description": "Maximum fuzzing time in seconds. 0 = unlimited.",
				},
				"plateau_timeout": map[string]any{
					"type":        "integer",
					"description": "Seconds without new coverage edges before emitting a STAGNATION_EVENT. Default: 60.",
				},
				"session_id": map[string]any{
					"type":        "string",
					"description": "Optional session identifier. Auto-generated if empty.",
				},
				"artifact_dir": map[string]any{
					"type":        "string",
					"description": "Directory for crash artifacts. Default: <corpus>/../artifacts.",
				},
			},
			"required": []any{"binary", "corpus_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary      string `json:"binary"`
				CorpusDir   string `json:"corpus_dir"`
				Engine      string `json:"engine"`
				DictPath    string `json:"dict_path"`
				MaxTime     int    `json:"max_time"`
				PlateauSec  int    `json:"plateau_timeout"`
				SessionID   string `json:"session_id"`
				ArtifactDir string `json:"artifact_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Engine == "" {
				in.Engine = "libfuzzer"
			}
			if in.PlateauSec <= 0 {
				in.PlateauSec = 60
			}
			if in.SessionID == "" {
				in.SessionID = fmt.Sprintf("fuzz_%d", time.Now().UnixNano())
			}
			var pErr error
			if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.CorpusDir, pErr = t.resolveConfinedBinToolPath(ctx, in.CorpusDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.DictPath != "" {
				if in.DictPath, pErr = t.resolveConfinedBinToolPath(ctx, in.DictPath, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.ArtifactDir != "" {
				if in.ArtifactDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ArtifactDir, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			mgr := t.FuzzMgr()
			daemonCtx := ctx
			if rt := PeekTaskCRSRuntime(t.taskID); rt != nil && rt.Context() != nil {
				daemonCtx = rt.Context()
			}
			tel, err := mgr.StartSession(
				daemonCtx,
				in.SessionID,
				in.Binary,
				in.CorpusDir,
				in.Engine,
				in.DictPath,
				in.MaxTime,
				in.PlateauSec,
				in.ArtifactDir,
				nil,
			)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to start: %v", err)})
			}
			drainedSeeds := 0
			if rt := t.CRSRuntime(); rt != nil {
				if root := t.taskWorkRoot(); root != "" {
					rt.SetWorkRoot(root)
				}
				binSeedLimit := 16
				if EffectiveCapabilityProfile(t.taskID).IsUnlimited {
					binSeedLimit = 0
				}
				for _, bs := range rt.DrainBinarySeeds(binSeedLimit) {
					if _, serr := mgr.InjectSeed(tel.SessionID, bs.RawBytes, bs.Source); serr == nil {
						drainedSeeds++
					}
				}
				_, _ = rt.ConsumeQueuedBinaryTargets(daemonCtx, 4)
				rt.SaveFuzzCheckpoint(FuzzCheckpointSpec{
					SessionID:     tel.SessionID,
					Binary:        in.Binary,
					CorpusDir:     in.CorpusDir,
					Engine:        in.Engine,
					DictPath:      in.DictPath,
					MaxTime:       in.MaxTime,
					PlateauSec:    in.PlateauSec,
					ArtifactDir:   in.ArtifactDir,
					StartedAtUnix: time.Now().Unix(),
				})
			}

			return jsonResult(map[string]any{
				"status":              "started",
				"session_id":          tel.SessionID,
				"pid":                 tel.PID,
				"engine":              tel.Engine,
				"binary":              in.Binary,
				"corpus_dir":          in.CorpusDir,
				"plateau_timeout":     in.PlateauSec,
				"max_time":            in.MaxTime,
				"drained_queue_seeds": drainedSeeds,
			})
		},
	)
}

// fuzzStatusDaemon returns live coverage telemetry for an active fuzzing session.
func (t *ToolSet) fuzzStatusDaemon() actool.CoreTool {
	return readTool(
		"fuzz_status_daemon",
		"Inspect live coverage telemetry, execution speed, edge counts, plateau status, and crash count for a running fuzzing campaign. Use to monitor continuous fuzzing progress and detect when seed injection or strategy change is needed.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{
					"type":        "string",
					"description": "ID of the fuzzing session to inspect.",
				},
			},
			"required": []any{"session_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			mgr := t.FuzzMgr()
			tel, err := mgr.GetStatus(in.SessionID)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			// Also get crashes and stagnation events
			crashes, _ := mgr.GetCrashes(in.SessionID)
			stagEvents, _ := mgr.GetStagnationEvents(in.SessionID)

			return jsonResult(map[string]any{
				"telemetry":         tel,
				"crashes":           crashes,
				"stagnation_events": stagEvents,
			})
		},
	)
}

// fuzzInjectSeed injects a fresh seed into an active fuzzing campaign to break coverage plateaus.
func (t *ToolSet) fuzzInjectSeed() actool.CoreTool {
	return writeTool(
		"fuzz_inject_seed",
		"Inject an SMT-solved, LLM-generated, or manually crafted seed input into an active fuzzing campaign's live corpus. The fuzzer absorbs it without restart, enabling coverage plateau breaking.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{
					"type":        "string",
					"description": "ID of the fuzzing session to inject into.",
				},
				"seed_data": map[string]any{
					"type":        "string",
					"description": "Seed content as a UTF-8 string.",
				},
				"seed_hex": map[string]any{
					"type":        "string",
					"description": "Seed content as hex-encoded bytes (alternative to seed_data).",
				},
				"label": map[string]any{
					"type":        "string",
					"description": "Optional label for the injected seed (e.g. 'smt_solved_branch_42', 'llm_mutation').",
				},
			},
			"required": []any{"session_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				SessionID string `json:"session_id"`
				SeedData  string `json:"seed_data"`
				SeedHex   string `json:"seed_hex"`
				Label     string `json:"label"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			var seedBytes []byte
			if in.SeedHex != "" {
				var err error
				seedBytes, err = hex.DecodeString(in.SeedHex)
				if err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("invalid hex: %v", err)})
				}
			} else if in.SeedData != "" {
				seedBytes = []byte(in.SeedData)
			} else {
				return jsonResult(map[string]any{"error": "must provide seed_data or seed_hex"})
			}

			mgr := t.FuzzMgr()
			result, err := mgr.InjectSeed(in.SessionID, seedBytes, in.Label)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			return jsonResult(result)
		},
	)
}

// fuzzStopDaemon gracefully terminates a fuzzing campaign and returns the full session summary.
func (t *ToolSet) fuzzStopDaemon() actool.CoreTool {
	return writeTool(
		"fuzz_stop_daemon",
		"Gracefully terminate a running fuzzing campaign and retrieve the full session summary including total coverage, crashes found, stagnation events, and coverage progression metrics.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"session_id": map[string]any{
					"type":        "string",
					"description": "ID of the fuzzing session to stop.",
				},
			},
			"required": []any{"session_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			mgr := t.FuzzMgr()
			summary, err := mgr.StopSession(in.SessionID)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			rt := t.CRSRuntime()
			if rt != nil {
				rt.RemoveFuzzCheckpoint(in.SessionID)
			}

			// Auto-register crashes into PrimitiveGraph & wire Driller/Concolic seeds via CRSRuntime
			var registeredPrimitives []Primitive
			drillerQueued := false
			for _, crash := range summary.Crashes {
				if crash.CrashType == "" || crash.CrashType == "UNKNOWN" {
					continue
				}
				if rt != nil && crash.CrashInputPath != "" {
					if rawSeed, rErr := os.ReadFile(crash.CrashInputPath); rErr == nil && len(rawSeed) > 0 {
						rt.QueueBinarySeed(CRSSeedPayload{
							Kind:      "binary",
							SinkClass: "MEMORY",
							RawBytes:  rawSeed,
							Source:    "fuzz_stop_daemon",
						})
					}
				}
				prim := t.persistPrimitive(0, Primitive{
					Class:      ClassMemoryCorruption,
					Name:       fmt.Sprintf("FuzzDaemon Candidate Crash: %s", crash.CrashType),
					Confidence: "observed",
					SourceNode: t.ownerNode,
					Yields: []Capability{
						{
							Type:  "CRASH",
							Key:   crash.CrashType,
							Value: crash.CrashInputPath,
						},
					},
					Context: map[string]any{
						"fault_address": crash.FaultAddress,
						"crash_input":   crash.CrashInputPath,
						"trace_excerpt": truncateUTF8Bytes(crash.TraceExcerpt, 512),
						"session_id":    in.SessionID,
						"source_tool":   "fuzz_stop_daemon",
					},
				}, false)
				registeredPrimitives = append(registeredPrimitives, prim)
			}
			if rt != nil && summary.Binary != "" && (len(summary.StagnationEventList) > 0 || len(summary.Crashes) == 0) {
				kind := "elf"
				if strings.HasSuffix(strings.ToLower(summary.Binary), ".exe") {
					kind = "pe"
				} else if strings.HasSuffix(strings.ToLower(summary.Binary), ".so") {
					kind = "jni_so"
				}
				drillerQueued = rt.QueueBinaryTarget(CRSBinaryTarget{
					Path:   summary.Binary,
					Kind:   kind,
					Source: "fuzz_stop_daemon",
				})
				if len(summary.StagnationEventList) > 0 {
					rt.EmitEvent("crs_fuzz_stagnation", in.SessionID, fmt.Sprintf("session=%s binary=%s corpus=%s ACTION=forge_concolic_solve_path", in.SessionID, summary.Binary, summary.CorpusDir))
				}
			}

			outPayload := map[string]any{
				"summary":               summary,
				"registered_primitives": registeredPrimitives,
				"driller_queued":        drillerQueued,
			}
			if drillerQueued {
				outPayload["recommended_next"] = "forge_concolic_solve_path"
			}
			return jsonResult(outPayload)
		},
	)
}

// fuzzListSessions lists all active fuzzing campaigns.
func (t *ToolSet) fuzzListSessions() actool.CoreTool {
	return readTool(
		"fuzz_list_sessions",
		"List all active continuous fuzzing campaigns with their current coverage telemetry, execution speed, and crash status.",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			mgr := t.FuzzMgr()
			sessions := mgr.ListSessions()
			return jsonResult(map[string]any{
				"sessions": sessions,
				"count":    len(sessions),
			})
		},
	)
}

// fuzzCorpusForge generates initial corpus seeds and token dictionaries.
func (t *ToolSet) fuzzCorpusForge() actool.CoreTool {
	return writeTool(
		"fuzz_corpus_forge",
		"Generate a protocol-aware initial corpus of seed inputs and an AFL/libFuzzer token dictionary for mutation guidance. Supports binary, JSON, and HTTP protocol profiles.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for generated corpus and dictionary.",
				},
				"proto": map[string]any{
					"type":        "string",
					"enum":        []any{"binary", "json", "http"},
					"description": "Protocol profile for seed generation.",
				},
				"tokens": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Extra tokens to include in the dictionary.",
				},
			},
			"required": []any{"out_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				OutDir string   `json:"out_dir"`
				Proto  string   `json:"proto"`
				Tokens []string `json:"tokens"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Proto == "" {
				in.Proto = "binary"
			}
			var pErr error
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "corpus_forge.py")
			args := []string{scriptPath, "--out-dir", in.OutDir, "--proto", in.Proto}
			if len(in.Tokens) > 0 {
				args = append(args, "--tokens")
				args = append(args, in.Tokens...)
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("corpus forge failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if uErr := json.Unmarshal(out, &res); uErr != nil || res == nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("invalid JSON from corpus_forge: %v", uErr),
					"output": string(out),
				})
			}
			return jsonResult(res)
		},
	)
}

// fuzzBuildSanitizerMatrix compiles and instruments a target harness under specific sanitizer matrix profiles.
func (t *ToolSet) fuzzBuildSanitizerMatrix() actool.CoreTool {
	return writeTool(
		"fuzz_build_sanitizer_matrix",
		"Compile and instrument target fuzzing harness under specific sanitizer matrix profiles (asan, msan, ubsan, tsan) with optional Sancov coverage tracking.",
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
				"sanitizer": map[string]any{
					"type":        "string",
					"enum":        []string{"asan", "msan", "ubsan", "tsan"},
					"description": "Sanitizer matrix profile to compile with (default: asan).",
				},
				"header": map[string]any{
					"type":        "string",
					"description": "Optional path to the header file declaring the target function.",
				},
				"sancov": map[string]any{
					"type":        "boolean",
					"description": "Whether to enable Sancov trace-pc-guard and trace-cmp coverage (default: true).",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for the compiled sanitizer binary.",
				},
				"is_cpp": map[string]any{
					"type":        "boolean",
					"description": "Whether to compile harness as C++.",
				},
				"extra_sources": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Optional extra source or object files to link against.",
				},
			},
			"required": []any{"project_dir", "func_name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir   string   `json:"project_dir"`
				FuncName     string   `json:"func_name"`
				Sanitizer    string   `json:"sanitizer"`
				Header       string   `json:"header"`
				Sancov       *bool    `json:"sancov"`
				OutDir       string   `json:"out_dir"`
				IsCPP        bool     `json:"is_cpp"`
				ExtraSources []string `json:"extra_sources"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Sanitizer == "" {
				in.Sanitizer = "asan"
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutDir == "" {
				in.OutDir = t.defaultWorkPath("fuzz_workspace", in.Sanitizer)
			}
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.Header != "" {
				if in.Header, pErr = t.resolveConfinedBinToolPath(ctx, in.Header, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			for i, s := range in.ExtraSources {
				if in.ExtraSources[i], pErr = t.resolveConfinedBinToolPath(ctx, s, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			enableSancov := true
			if in.Sancov != nil {
				enableSancov = *in.Sancov
			}

			scriptPath := resolveSkillScript("skills", "build-engine", "scripts", "harness_compiler_loop.py")
			args := []string{
				scriptPath,
				"--project-dir", in.ProjectDir,
				"--func-name", in.FuncName,
				"--out-dir", in.OutDir,
				"--sanitizer", in.Sanitizer,
			}
			if enableSancov {
				args = append(args, "--sancov")
			}
			if in.Header != "" {
				args = append(args, "--header", in.Header)
			}
			if in.IsCPP {
				args = append(args, "--is-cpp")
			}
			if len(in.ExtraSources) > 0 {
				args = append(args, "--extra-sources")
				args = append(args, in.ExtraSources...)
			}

			extraEnv := []string{fmt.Sprintf("ARTEX_SANITIZER_MODE=%s", in.Sanitizer)}
			if enableSancov {
				extraEnv = append(extraEnv, "ARTEX_INSTRUMENT_SANCOV=1")
			}

			var outBytes []byte
			if shouldUseWSLForCompiler() {
				wslArgs := []string{
					toWSLPath(scriptPath),
					"--project-dir", toWSLPath(in.ProjectDir),
					"--func-name", in.FuncName,
					"--out-dir", toWSLPath(in.OutDir),
					"--sanitizer", in.Sanitizer,
				}
				if enableSancov {
					wslArgs = append(wslArgs, "--sancov")
				}
				if in.Header != "" {
					wslArgs = append(wslArgs, "--header", toWSLPath(in.Header))
				}
				if in.IsCPP {
					wslArgs = append(wslArgs, "--is-cpp")
				}
				if len(in.ExtraSources) > 0 {
					wslArgs = append(wslArgs, "--extra-sources")
					for _, s := range in.ExtraSources {
						wslArgs = append(wslArgs, toWSLPath(s))
					}
				}
				var wErr error
				outBytes, wErr = t.runWSLPythonTool(ctx, wslArgs, extraEnv, 10*time.Minute)
				if wErr != nil {
					return jsonResult(map[string]any{
						"error":  fmt.Sprintf("Sanitizer build failed: %v", wErr),
						"output": string(outBytes),
					})
				}
			} else {
				execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
					Program: resolvePythonBin(),
					Args:    args,
					Env:     append(t.pythonExecEnv(), extraEnv...),
					Timeout: 10 * time.Minute,
				})
				if err != nil {
					return jsonResult(map[string]any{
						"error": fmt.Sprintf("Sanitizer build failed: %v", err),
					})
				}
				if execRes.ExitCode != 0 || execRes.Error != "" {
					return jsonResult(map[string]any{
						"error":  fmt.Sprintf("Sanitizer build failed (exit %d): %s", execRes.ExitCode, execRes.Error),
						"output": execRes.Output,
					})
				}
				outBytes = []byte(execRes.Output)
			}

			var res map[string]any
			if parseErr := json.Unmarshal(outBytes, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(outBytes)})
			}
			res["sanitizer_mode"] = in.Sanitizer
			res["sancov_enabled"] = enableSancov
			return jsonResult(res)
		},
	)
}

// fuzzDistillCorpus executes Greedy Set-Cover corpus distillation across input seeds.
func (t *ToolSet) fuzzDistillCorpus() actool.CoreTool {
	return writeTool(
		"fuzz_distill_corpus",
		"Execute Greedy Set-Cover corpus distillation across input seeds, pruning redundant inputs while strictly preserving 100% of accumulated edge coverage.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"input_dir": map[string]any{
					"type":        "string",
					"description": "Path to input directory containing unpruned seeds.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Path to output directory for distilled seed corpus.",
				},
				"binary": map[string]any{
					"type":        "string",
					"description": "Optional path to instrumented fuzzer binary for dynamic calibration.",
				},
			},
			"required": []any{"input_dir", "out_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				InputDir string `json:"input_dir"`
				OutDir   string `json:"out_dir"`
				Binary   string `json:"binary"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.InputDir, pErr = t.resolveConfinedBinToolPath(ctx, in.InputDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.Binary != "" {
				if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "corpus_distiller.py")
			args := []string{
				scriptPath,
				"--input-dir", in.InputDir,
				"--out-dir", in.OutDir,
			}
			if in.Binary != "" {
				args = append(args, "--binary", in.Binary)
			}

			var out []byte
			var err error
			if in.Binary != "" && shouldUseWSLForTarget(in.Binary) {
				wslArgs := []string{
					toWSLPath(scriptPath),
					"--input-dir", toWSLPath(in.InputDir),
					"--out-dir", toWSLPath(in.OutDir),
					"--binary", toWSLPath(in.Binary),
				}
				out, err = t.runWSLPythonTool(ctx, wslArgs, nil, 120*time.Second)
			} else {
				out, err = t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Corpus distiller failed: %v", err),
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

// fuzzGetCoverageBitmap inspects 64KB Sancov edge coverage bitmap for a seed or corpus.
func (t *ToolSet) fuzzGetCoverageBitmap() actool.CoreTool {
	return writeTool(
		"fuzz_get_coverage_bitmap",
		"Inspect 64KB Sancov edge coverage bitmap for a given seed or corpus, computing transition edge density and SHA256 bitmap fingerprint.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to instrumented fuzzer binary.",
				},
				"seed": map[string]any{
					"type":        "string",
					"description": "Path to single seed file.",
				},
				"corpus": map[string]any{
					"type":        "string",
					"description": "Path to corpus directory.",
				},
				"baseline_bitmap": map[string]any{
					"type":        "string",
					"description": "Optional path to baseline bitmap JSON to compute delta edges.",
				},
				"session_id": map[string]any{
					"type":        "string",
					"description": "Optional running FuzzManager session ID to receive drained Driller/CRS binary seeds.",
				},
			},
			"required": []any{"binary"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary         string `json:"binary"`
				Seed           string `json:"seed"`
				Corpus         string `json:"corpus"`
				BaselineBitmap string `json:"baseline_bitmap"`
				SessionID      string `json:"session_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if strings.TrimSpace(in.Binary) == "" {
				return jsonResult(map[string]any{"error": "binary is required for coverage bitmap extraction"})
			}
			if in.Seed == "" && in.Corpus == "" {
				return jsonResult(map[string]any{"error": "must provide seed or corpus"})
			}
			var pErr error
			if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.Seed != "" {
				if in.Seed, pErr = t.resolveConfinedBinToolPath(ctx, in.Seed, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.Corpus != "" {
				if in.Corpus, pErr = t.resolveConfinedBinToolPath(ctx, in.Corpus, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.BaselineBitmap != "" {
				if in.BaselineBitmap, pErr = t.resolveConfinedBinToolPath(ctx, in.BaselineBitmap, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "coverage_bitmap_engine.py")
			var out []byte
			var err error
			if shouldUseWSLForTarget(in.Binary) {
				wslArgs := []string{toWSLPath(scriptPath), "--binary", toWSLPath(in.Binary)}
				if in.Seed != "" {
					wslArgs = append(wslArgs, "--seed", toWSLPath(in.Seed))
				}
				if in.Corpus != "" {
					wslArgs = append(wslArgs, "--corpus", toWSLPath(in.Corpus))
				}
				if in.BaselineBitmap != "" {
					wslArgs = append(wslArgs, "--baseline-bitmap", toWSLPath(in.BaselineBitmap))
				}
				out, err = t.runWSLPythonTool(ctx, wslArgs, nil, 120*time.Second)
			} else {
				args := []string{scriptPath, "--binary", in.Binary}
				if in.Seed != "" {
					args = append(args, "--seed", in.Seed)
				}
				if in.Corpus != "" {
					args = append(args, "--corpus", in.Corpus)
				}
				if in.BaselineBitmap != "" {
					args = append(args, "--baseline-bitmap", in.BaselineBitmap)
				}
				out, err = t.runTaskPythonTool(ctx, filepath.Dir(in.Binary), args, nil)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Coverage bitmap engine failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			if rt := t.CRSRuntime(); rt != nil {
				totalEdges, _ := res["total_edges"].(float64)
				deltaEdges, hasDelta := res["delta_edges"].(float64)
				if in.Seed != "" && totalEdges > 0 && (!hasDelta || deltaEdges > 0) {
					if seedBytes, rErr := os.ReadFile(in.Seed); rErr == nil && len(seedBytes) > 0 {
						rt.QueueBinarySeed(CRSSeedPayload{
							Kind:      "binary",
							SinkClass: "COVERAGE_SEED",
							RawBytes:  seedBytes,
							Source:    "fuzz_get_coverage_bitmap",
						})
					}
				}
				mgr := t.FuzzMgr()
				drainedInjected := 0
				binSeedLimit := 16
				if EffectiveCapabilityProfile(t.taskID).IsUnlimited {
					binSeedLimit = 0
				}
				for _, bs := range rt.DrainBinarySeeds(binSeedLimit) {
					injected := false
					if in.SessionID != "" && mgr != nil {
						if _, ierr := mgr.InjectSeed(in.SessionID, bs.RawBytes, bs.Source); ierr == nil {
							drainedInjected++
							injected = true
						}
					} else if mgr != nil {
						for _, sess := range mgr.ListSessions() {
							if sess.IsRunning {
								if _, ierr := mgr.InjectSeed(sess.SessionID, bs.RawBytes, bs.Source); ierr == nil {
									drainedInjected++
									injected = true
								}
							}
						}
					}
					if !injected {
						rt.QueueBinarySeed(bs)
						break
					}
				}
				if drainedInjected > 0 {
					res["driller_seeds_injected"] = drainedInjected
				}
				if totalEdges == 0 || (hasDelta && deltaEdges <= 0) {
					kind := "elf"
					if strings.HasSuffix(strings.ToLower(in.Binary), ".exe") {
						kind = "pe"
					}
					rt.QueueBinaryTarget(CRSBinaryTarget{
						Path:   in.Binary,
						Kind:   kind,
						Source: "fuzz_get_coverage_bitmap",
					})
					res["driller_recommended"] = true
					res["recommended_next"] = "forge_concolic_solve_path"
				}
			}
			return jsonResult(res)
		},
	)
}

// fuzzNormalizeTrace normalizes an AddressSanitizer or UBSan crash trace into canonical frames and signature.
func (t *ToolSet) fuzzNormalizeTrace() actool.CoreTool {
	return readTool(
		"fuzz_normalize_trace",
		"Sanitize and normalize an AddressSanitizer/UBSan/MSan/TSan crash trace: strips non-deterministic pointer addresses, instruction offset drift, and compiler thunk routines; resolves canonical source anchors and allocation/free stacks with deterministic SHA-256 signature.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"trace_text": map[string]any{
					"type":        "string",
					"description": "Raw stderr output containing AddressSanitizer crash trace.",
				},
			},
			"required": []any{"trace_text"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TraceText string `json:"trace_text"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			trace, err := t.CrashRegistry().NormalizeTrace(ctx, in.TraceText)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(trace)
		},
	)
}

// fuzzDedupCrashes batch-deduplicates crash files from a directory into unique root-cause clusters.
func (t *ToolSet) fuzzDedupCrashes() actool.CoreTool {
	return writeTool(
		"fuzz_dedup_crashes",
		"Batch ingest a directory of fuzzer crash artifacts (crash-*, leak-*), cluster them into unique root-cause bug buckets by canonical signature, and elect minified primary crash seeds (Team 42 FuzzingBrain standard).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"crash_dir": map[string]any{
					"type":        "string",
					"description": "Directory containing crash artifact files.",
				},
			},
			"required": []any{"crash_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				CrashDir string `json:"crash_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.CrashDir, pErr = t.resolveConfinedBinToolPath(ctx, in.CrashDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			res, err := t.CrashRegistry().ClusterBatch(ctx, in.CrashDir)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(res)
		},
	)
}

// fuzzGetUniqueCrashes retrieves active in-memory crash clusters ranked by exploitability priority.
func (t *ToolSet) fuzzGetUniqueCrashes() actool.CoreTool {
	return readTool(
		"fuzz_get_unique_crashes",
		"Retrieve deduplicated crash clusters tracked by the active crash registry, ranked by exploitability priority (CRITICAL > HIGH > MEDIUM > LOW) and hit frequency.",
		map[string]any{
			"type": "object",
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			clusters := t.CrashRegistry().GetClusters()
			return jsonResult(map[string]any{
				"status":      "success",
				"unique_bugs": len(clusters),
				"clusters":    clusters,
			})
		},
	)
}

// fuzzCMPMutate synthesizes comparison-directed seeds from trace-cmp operands or magic specs
// and optionally injects them into a live FuzzManager daemon session.
func (t *ToolSet) fuzzCMPMutate() actool.CoreTool {
	return writeTool(
		"fuzz_cmp_mutate",
		"Break comparison/magic-byte coverage plateaus using cmp_directed_mutator.py: parses trace-cmp logs or explicit operand specs to patch seed offsets deterministically, optionally injecting produced seeds into a live fuzzing daemon.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"seed": map[string]any{
					"type":        "string",
					"description": "Path to input seed file to mutate.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for mutated seed files.",
				},
				"trace_log": map[string]any{
					"type":        "string",
					"description": "Optional path to Clang trace-cmp comparison operand log.",
				},
				"cmp_spec": map[string]any{
					"type":        "string",
					"description": "Optional JSON array string of comparison specs, e.g. [{\"type\":\"CMP32\",\"val\":1347093252}].",
				},
				"session_id": map[string]any{
					"type":        "string",
					"description": "Optional active FuzzManager session ID to receive injected mutated seeds.",
				},
			},
			"required": []any{"seed"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Seed      string `json:"seed"`
				OutDir    string `json:"out_dir"`
				TraceLog  string `json:"trace_log"`
				CMPSpec   string `json:"cmp_spec"`
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.Seed, pErr = t.resolveConfinedBinToolPath(ctx, in.Seed, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if strings.TrimSpace(in.OutDir) == "" {
				if strings.TrimSpace(in.Seed) != "" {
					in.OutDir = filepath.Join(filepath.Dir(in.Seed), "cmp_mutated")
				} else {
					in.OutDir = t.defaultWorkPath("cmp_mutated")
				}
			}
			if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.TraceLog != "" {
				if in.TraceLog, pErr = t.resolveConfinedBinToolPath(ctx, in.TraceLog, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "cmp_directed_mutator.py")
			args := []string{scriptPath, "--seed", in.Seed, "--out-dir", in.OutDir}
			if in.TraceLog != "" {
				args = append(args, "--trace-log", in.TraceLog)
			}
			if in.CMPSpec != "" {
				args = append(args, "--cmp-spec", in.CMPSpec)
			}

			out, err := t.runTaskPythonTool(ctx, in.OutDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("cmp_directed_mutator failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			injectedCount := 0
			if in.SessionID != "" {
				if muts, ok := res["mutations"].([]any); ok {
					mgr := t.FuzzMgr()
					for _, item := range muts {
						m, ok := item.(map[string]any)
						if !ok {
							continue
						}
						filePath, _ := m["file"].(string)
						strat, _ := m["strategy"].(string)
						if filePath != "" {
							if data, rErr := os.ReadFile(filePath); rErr == nil {
								if _, injErr := mgr.InjectSeed(in.SessionID, data, "cmp_"+strat); injErr == nil {
									injectedCount++
								}
							}
						}
					}
				}
				res["injected_to_session"] = in.SessionID
				res["injected_count"] = injectedCount
			}
			return jsonResult(res)
		},
	)
}
