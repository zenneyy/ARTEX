package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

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
				in.OutDir = "./fuzz_workspace"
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
				if epOut, epErr := sandbox.CommandContext(ctx, resolvePythonBin(), epArgs...).CombinedOutput(); epErr == nil {
					if json.Unmarshal(epOut, &epAnalysis) == nil {
						if in.Header == "" {
							if fn, ok := epAnalysis["function"].(map[string]any); ok {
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
					}
				}
			}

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

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("harness generator failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			_ = json.Unmarshal(out, &res)
			if res != nil && epAnalysis != nil {
				res["entrypoint_analysis"] = epAnalysis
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

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "crash_triage.py")
			tmpFile, err := os.CreateTemp("", "asan_trace_*.txt")
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			defer os.Remove(tmpFile.Name())
			_, _ = tmpFile.WriteString(in.TraceText)
			_ = tmpFile.Close()

			args := []string{scriptPath, "--trace-file", tmpFile.Name()}
			if in.CrashInput != "" {
				args = append(args, "--crash-input", in.CrashInput)
			}
			if in.Binary != "" {
				args = append(args, "--binary", in.Binary)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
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
				pClass := PrimitiveClass(res.Triage.PrimitiveClass)
				if pClass == "" {
					pClass = ClassMemoryCorruption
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

				registered = pg.Register(Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("%s (%s)", res.Triage.Description, res.Triage.CrashType),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     yields,
					Context: map[string]any{
						"fault_address":   res.Triage.FaultAddress,
						"access_type":     res.Triage.AccessType,
						"access_size":     res.Triage.AccessSize,
						"exploitability":  res.Triage.Exploitability,
						"pov_script":      res.PoVReproducer,
						"primary_frame":   strings.Join(res.Triage.StackFrames, " -> "),
					},
				})

				// Dual-write to persistent PostgreSQL PrimitiveStore if attached
				if t.ps != nil && t.taskID > 0 {
					var assetIDPtr *int64
					if in.AssetID > 0 {
						assetIDPtr = &in.AssetID
					}
					var sourceNodePtr *int64
					if t.ownerNode > 0 {
						sourceNodePtr = &t.ownerNode
					}
					var yieldsItems []db.CapabilityItem
					for _, y := range yields {
						yieldsItems = append(yieldsItems, db.CapabilityItem{Type: y.Type, Key: y.Key, Value: y.Value})
					}
					_, _ = t.ps.Insert(ctx, db.InsertPrimitiveReq{
						TaskID:       t.taskID,
						AssetID:      assetIDPtr,
						SourceNodeID: sourceNodePtr,
						Class:        string(pClass),
						Name:         fmt.Sprintf("%s (%s)", res.Triage.Description, res.Triage.CrashType),
						Confidence:   "verified",
						Yields:       yieldsItems,
						Context: map[string]any{
							"fault_address":  res.Triage.FaultAddress,
							"access_type":    res.Triage.AccessType,
							"access_size":    res.Triage.AccessSize,
							"exploitability": res.Triage.Exploitability,
							"pov_script":     res.PoVReproducer,
							"primary_frame":  strings.Join(res.Triage.StackFrames, " -> "),
						},
					})
				}
			}

			return jsonResult(map[string]any{
				"status":             "success",
				"triage":             res.Triage,
				"pov_reproducer":     res.PoVReproducer,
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
					"enum":        []any{"libfuzzer", "afl", "afl++"},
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

			return jsonResult(map[string]any{
				"status":           "started",
				"session_id":       tel.SessionID,
				"pid":              tel.PID,
				"engine":           tel.Engine,
				"binary":           in.Binary,
				"corpus_dir":       in.CorpusDir,
				"plateau_timeout":  in.PlateauSec,
				"max_time":         in.MaxTime,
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
				"telemetry":          tel,
				"crashes":            crashes,
				"stagnation_events":  stagEvents,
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

			// Auto-register crashes into PrimitiveGraph
			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			for _, crash := range summary.Crashes {
				if crash.CrashType == "" || crash.CrashType == "UNKNOWN" {
					continue
				}
				prim := pg.Register(Primitive{
					Class:      ClassMemoryCorruption,
					Name:       fmt.Sprintf("FuzzDaemon Crash: %s", crash.CrashType),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					Yields: []Capability{
						{
							Type:  "CRASH",
							Key:   crash.CrashType,
							Value: crash.CrashInputPath,
						},
					},
					Context: map[string]any{
						"fault_address":   crash.FaultAddress,
						"crash_input":     crash.CrashInputPath,
						"trace_excerpt":   crash.TraceExcerpt[:min(len(crash.TraceExcerpt), 512)],
						"session_id":      in.SessionID,
					},
				})
				registeredPrimitives = append(registeredPrimitives, prim)

				// Dual-write to persistent PostgreSQL PrimitiveStore if attached
				if t.ps != nil && t.taskID > 0 {
					var sourceNodePtr *int64
					if t.ownerNode > 0 {
						sourceNodePtr = &t.ownerNode
					}
					yieldsItems := []db.CapabilityItem{
						{Type: "CRASH", Key: crash.CrashType, Value: crash.CrashInputPath},
					}
					_, _ = t.ps.Insert(ctx, db.InsertPrimitiveReq{
						TaskID:       t.taskID,
						SourceNodeID: sourceNodePtr,
						Class:        string(ClassMemoryCorruption),
						Name:         fmt.Sprintf("FuzzDaemon Crash: %s", crash.CrashType),
						Confidence:   "verified",
						Yields:       yieldsItems,
						Context: map[string]any{
							"fault_address": crash.FaultAddress,
							"crash_input":   crash.CrashInputPath,
							"trace_excerpt": crash.TraceExcerpt[:min(len(crash.TraceExcerpt), 512)],
							"session_id":    in.SessionID,
						},
					})
				}
			}

			return jsonResult(map[string]any{
				"summary":               summary,
				"registered_primitives": registeredPrimitives,
			})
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

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "corpus_forge.py")
			args := []string{scriptPath, "--out-dir", in.OutDir, "--proto", in.Proto}
			if len(in.Tokens) > 0 {
				args = append(args, "--tokens")
				args = append(args, in.Tokens...)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("corpus forge failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			_ = json.Unmarshal(out, &res)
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
			if in.OutDir == "" {
				in.OutDir = filepath.Join("./fuzz_workspace", in.Sanitizer)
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

			execRes, err := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
				Program: resolvePythonBin(),
				Args:    args,
				Env:     extraEnv,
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

			var res map[string]any
			if parseErr := json.Unmarshal([]byte(execRes.Output), &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": execRes.Output})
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

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "corpus_distiller.py")
			args := []string{
				scriptPath,
				"--input-dir", in.InputDir,
				"--out-dir", in.OutDir,
			}
			if in.Binary != "" {
				args = append(args, "--binary", in.Binary)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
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
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary         string `json:"binary"`
				Seed           string `json:"seed"`
				Corpus         string `json:"corpus"`
				BaselineBitmap string `json:"baseline_bitmap"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "coverage_bitmap_engine.py")
			var args []string
			if in.Binary != "" {
				args = append(args, "--binary", in.Binary)
			}
			if in.Seed != "" {
				args = append(args, "--seed", in.Seed)
			}
			if in.Corpus != "" {
				args = append(args, "--corpus", in.Corpus)
			}
			if in.BaselineBitmap != "" {
				args = append(args, "--baseline-bitmap", in.BaselineBitmap)
			}

			if in.Seed == "" && in.Corpus == "" {
				return jsonResult(map[string]any{"error": "must provide seed or corpus"})
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), append([]string{scriptPath}, args...)...)
			out, err := cmd.CombinedOutput()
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

			trace, err := DefaultCrashRegistry.NormalizeTrace(ctx, in.TraceText)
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

			res, err := DefaultCrashRegistry.ClusterBatch(ctx, in.CrashDir)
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
			clusters := DefaultCrashRegistry.GetClusters()
			return jsonResult(map[string]any{
				"status":       "success",
				"unique_bugs":  len(clusters),
				"clusters":     clusters,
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
			if strings.TrimSpace(in.OutDir) == "" {
				in.OutDir = filepath.Join(filepath.Dir(in.Seed), "cmp_mutated")
			}

			scriptPath := resolveSkillScript("skills", "fuzz-brain", "scripts", "cmp_directed_mutator.py")
			args := []string{scriptPath, "--seed", in.Seed, "--out-dir", in.OutDir}
			if in.TraceLog != "" {
				args = append(args, "--trace-log", in.TraceLog)
			}
			if in.CMPSpec != "" {
				args = append(args, "--cmp-spec", in.CMPSpec)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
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
