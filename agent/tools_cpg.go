package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func collectCPGEndpoints(t *ToolSet, rawCandidates ...string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			seen[s] = true
			out = append(out, s)
			return
		}
		if strings.HasPrefix(s, "/") && len(s) > 1 && !strings.ContainsAny(s, " \t\r\n") {
			ext := strings.ToLower(filepath.Ext(s))
			switch ext {
			case ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".rs", ".rb", ".php":
				return
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, raw := range rawCandidates {
		add(raw)
	}
	if t != nil && t.as != nil && t.taskID > 0 {
		if assets, err := t.as.QueryDSLInScope("", "endpoint", t.taskID, 24, 0); err == nil {
			for _, a := range assets {
				add(a.URL)
				if len(out) >= 24 {
					break
				}
			}
		}
	}
	if t != nil && t.ts != nil && len(out) < 24 {
		if facts, err := t.ts.ListByKind(db.KindFact, 48); err == nil {
			for _, f := range facts {
				var fp map[string]any
				if json.Unmarshal(f.Payload, &fp) != nil {
					continue
				}
				if u, ok := fp["url"].(string); ok {
					add(u)
				}
				if p, ok := fp["path"].(string); ok {
					add(p)
				}
				if len(out) >= 24 {
					break
				}
			}
		}
	}
	return out
}

// cpgBuildWholeProgramGraph generates a directed Call Graph across all project translation units.
func (t *ToolSet) cpgBuildWholeProgramGraph() actool.CoreTool {
	return writeTool(
		"cpg_build_whole_program_graph",
		"Analyze all translation units in a project directory to construct a global directed Call Graph (CG), mapping callers to callees with argument-to-parameter bindings and identifying all program entrypoints.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Path to the target project directory.",
				},
				"compile_commands": map[string]any{
					"type":        "string",
					"description": "Optional path to compile_commands.json from build_ingest_project.",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Output path for the generated call_graph.json (defaults to <project_dir>/.artex_cpg/call_graph.json).",
				},
			},
			"required": []any{"project_dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir      string `json:"project_dir"`
				CompileCommands string `json:"compile_commands"`
				OutJSON         string `json:"out_json"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.CompileCommands != "" {
				if in.CompileCommands, pErr = t.resolveConfinedBinToolPath(ctx, in.CompileCommands, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			if in.OutJSON == "" {
				if strings.TrimSpace(in.ProjectDir) != "" {
					in.OutJSON = filepath.Join(in.ProjectDir, ".artex_cpg", "call_graph.json")
				} else {
					in.OutJSON = t.defaultWorkPath(".artex_cpg", "call_graph.json")
				}
			}
			if in.OutJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, in.ProjectDir, true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			scriptPath := resolveSkillScript("skills", "cpg-taint", "scripts", "cpg_graph_builder.py")
			args := []string{scriptPath, "--project-dir", in.ProjectDir, "--out-json", in.OutJSON}
			if in.CompileCommands != "" {
				args = append(args, "--compile-commands", in.CompileCommands)
			}

			out, err := t.runTaskPythonTool(ctx, in.ProjectDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Call graph builder execution failed: %v", err),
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

// cpgFindInterproceduralTaint queries the whole-program graph for cross-file dataflow reachability.
func (t *ToolSet) cpgFindInterproceduralTaint() actool.CoreTool {
	return writeTool(
		"cpg_find_interprocedural_taint",
		"Execute multi-pass interprocedural taint propagation across project files, tracing dataflow from external sources (network, file reads, CLI argv, API inputs) into critical sinks (memcpy, free, system, printf). Extracts multi-hop code slices and prioritizes recommended targets for fuzzer harness synthesis.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"call_graph": map[string]any{
					"type":        "string",
					"description": "Path to call_graph.json generated by cpg_build_whole_program_graph.",
				},
				"sink_class": map[string]any{
					"type":        "string",
					"enum":        []string{"", "MEMORY_CORRUPTION", "CODE_EXECUTION", "ARBITRARY_READ", "FORMAT_STRING", "ALLOCATION_OVERFLOW", "USE_AFTER_FREE"},
					"description": "Optional vulnerability class filter.",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Output path for the generated taint_candidates.json.",
				},
				"binary": map[string]any{
					"type":        "string",
					"description": "Optional compiled ELF binary path to resolve PIE-rebased sink RVAs into target_sinks.json.",
				},
				"target_sinks_json": map[string]any{
					"type":        "string",
					"description": "Optional output path for concolic-ready target_sinks.json (auto-defaults alongside out_json when binary is supplied).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
			"required": []any{"call_graph"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				CallGraph       string `json:"call_graph"`
				SinkClass       string `json:"sink_class"`
				OutJSON         string `json:"out_json"`
				Binary          string `json:"binary"`
				TargetSinksJSON string `json:"target_sinks_json"`
				AssetID         int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.CallGraph, pErr = t.resolveConfinedBinToolPath(ctx, in.CallGraph, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			if in.OutJSON == "" {
				in.OutJSON = filepath.Join(filepath.Dir(in.CallGraph), "taint_candidates.json")
			}
			if in.OutJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.Binary != "" {
				if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
				if strings.TrimSpace(in.TargetSinksJSON) == "" {
					in.TargetSinksJSON = filepath.Join(filepath.Dir(in.OutJSON), "target_sinks.json")
				}
			}
			if in.TargetSinksJSON != "" {
				if in.TargetSinksJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.TargetSinksJSON, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			// Step A: Run interprocedural taint propagation
			taintScript := resolveSkillScript("skills", "cpg-taint", "scripts", "interprocedural_taint.py")
			useWSL := in.Binary != "" && shouldUseWSLForTarget(in.Binary)
			conv := func(p string) string {
				if useWSL && p != "" {
					return toWSLPath(p)
				}
				return p
			}
			args := []string{conv(taintScript), "--call-graph", conv(in.CallGraph), "--out-json", conv(in.OutJSON)}
			if in.SinkClass != "" {
				args = append(args, "--sink-class", in.SinkClass)
			}
			if in.Binary != "" {
				args = append(args, "--binary", conv(in.Binary))
			}
			if in.TargetSinksJSON != "" {
				args = append(args, "--target-sinks-json", conv(in.TargetSinksJSON))
			}

			var out []byte
			var err error
			if useWSL {
				out, err = t.runWSLPythonTool(ctx, args, nil, 120*time.Second)
			} else {
				out, err = t.runTaskPythonTool(ctx, filepath.Dir(in.OutJSON), args, nil)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Interprocedural taint engine failed: %v", err),
					"output": string(out),
				})
			}

			var taintRes struct {
				Status           string `json:"status"`
				TotalCandidates  int    `json:"total_candidates"`
				UnmitigatedCount int    `json:"unmitigated_count"`
				SanitizedCount   int    `json:"sanitized_count"`
				TargetSinksJSON  string `json:"target_sinks_json"`
				Candidates       []struct {
					CandidateID  string   `json:"candidate_id"`
					VulnClass    string   `json:"vuln_class"`
					SinkFunction string   `json:"sink_function"`
					SinkFile     string   `json:"sink_file"`
					SinkLine     int      `json:"sink_line"`
					SinkCall     string   `json:"sink_call"`
					SourceFunc   string   `json:"source_function"`
					SourceFile   string   `json:"source_file"`
					SourceLine   int      `json:"source_line"`
					CallChain    []string `json:"call_chain"`
					IsSanitized  bool     `json:"is_sanitized"`
					Score        int      `json:"exploitability_score"`
				} `json:"candidates"`
			}

			if parseErr := json.Unmarshal(out, &taintRes); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			resolvedTargetSinks := fromWSLPath(taintRes.TargetSinksJSON)
			if resolvedTargetSinks == "" && in.TargetSinksJSON != "" {
				if fi, sErr := os.Stat(in.TargetSinksJSON); sErr == nil && fi.Mode().IsRegular() {
					resolvedTargetSinks = in.TargetSinksJSON
				}
			}
			if resolvedTargetSinks != "" {
				if rt := t.CRSRuntime(); rt != nil {
					rt.SetTargetSinksJSON(resolvedTargetSinks)
				}
			}

			// Step B: Rank and extract source slices
			rankScript := resolveSkillScript("skills", "cpg-taint", "scripts", "taint_candidate_ranker.py")
			rankOutJSON := filepath.Join(filepath.Dir(in.CallGraph), "ranked_taint_slices.json")
			rankOut, _ := t.runTaskPythonTool(ctx, filepath.Dir(in.CallGraph), []string{rankScript, "--taint-json", in.OutJSON, "--out-json", rankOutJSON}, nil)

			var rankRes map[string]any
			_ = json.Unmarshal(rankOut, &rankRes)

			// Step C: Automatically register unmitigated candidates into durable PrimitiveGraph
			var registeredPrimitives []Primitive
			var sinkCalls, sinkFiles, routeCands []string
			for _, cand := range taintRes.Candidates {
				if cand.IsSanitized {
					continue
				}
				sinkCalls = append(sinkCalls, cand.SinkCall)
				routeCands = append(routeCands, cand.SourceFunc, cand.SinkCall)
				for _, step := range cand.CallChain {
					if step != "" && step != cand.SinkCall {
						sinkCalls = append(sinkCalls, step)
						routeCands = append(routeCands, step)
					}
				}
				if cand.SinkFile != "" {
					sinkFiles = append(sinkFiles, cand.SinkFile)
				}

				pClass := ClassMemoryCorruption
				if strings.TrimSpace(cand.VulnClass) != "" {
					pClass = normalizePrimitiveClass(cand.VulnClass)
				}

				var yields []Capability
				switch pClass {
				case ClassCodeExecution:
					yields = append(yields, Capability{
						Type:  "CAPABILITY",
						Key:   "ARBITRARY_COMMAND_EXECUTION",
						Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(cand.SinkFile), cand.SinkLine, cand.SinkCall),
					})
				case ClassMemoryCorruption:
					yields = append(yields, Capability{
						Type:  "CAPABILITY",
						Key:   "MEMORY_CORRUPTION",
						Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(cand.SinkFile), cand.SinkLine, cand.SinkCall),
					})
				case ClassSSRFPivot:
					yields = append(yields, Capability{
						Type:  "ACCESS",
						Key:   "SSRF_NETWORK_PIVOT",
						Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(cand.SinkFile), cand.SinkLine, cand.SinkCall),
					})
				}

				prim := t.persistPrimitive(in.AssetID, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Interprocedural Taint: %s (%s)", cand.VulnClass, filepath.Base(cand.SinkFile)),
					Confidence: "inferred",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     yields,
					Context: map[string]any{
						"sink_function": cand.SinkFunction,
						"sink_file":     cand.SinkFile,
						"sink_line":     cand.SinkLine,
						"sink_call":     cand.SinkCall,
						"source_func":   cand.SourceFunc,
						"source_file":   cand.SourceFile,
						"call_chain":    cand.CallChain,
						"score":         cand.Score,
						"source_tool":   "cpg_find_interprocedural_taint",
					},
				}, false)
				registeredPrimitives = append(registeredPrimitives, prim)
			}
			lang := inferNativeLangFromFiles(sinkFiles...)
			var binTargets []string
			if in.Binary != "" && len(sinkCalls) > 0 {
				binTargets = append(binTargets, in.Binary)
			}
			forwarded := forwardStaticSinksToFuzzersWithLang(t, "cpg_find_interprocedural_taint", lang, nil, sinkCalls, collectCPGEndpoints(t, routeCands...), binTargets...)

			outMap := map[string]any{
				"status":                "success",
				"total_candidates":      taintRes.TotalCandidates,
				"unmitigated_count":     taintRes.UnmitigatedCount,
				"sanitized_count":       taintRes.SanitizedCount,
				"ranked_slices_file":    rankOutJSON,
				"fuzzing_targets":       rankRes["fuzzing_targets"],
				"candidates":            taintRes.Candidates,
				"registered_primitives": registeredPrimitives,
				"forwarded_to_fuzzers":  forwarded,
			}
			if resolvedTargetSinks != "" {
				outMap["target_sinks_json"] = resolvedTargetSinks
			}
			return jsonResult(outMap)
		},
	)
}

// cpgScanTaintPaths enables autonomous AST and static taint analysis on target repositories.
func (t *ToolSet) cpgScanTaintPaths() actool.CoreTool {
	return writeTool(
		"cpg_scan_taint_paths",
		"Perform static Code Property Graph (CPG) source-to-sink taint reachability analysis across target source files to discover unmitigated vulnerabilities (command injection, memory corruption, path traversal, SSRF). Automatically registers unmitigated paths as candidate Primitives in the exploit graph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"dir": map[string]any{
					"type":        "string",
					"description": "Directory of the target source code repository to analyze.",
				},
				"file": map[string]any{
					"type":        "string",
					"description": "Optional single source file to analyze directly.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID.",
				},
			},
			"required": []any{"dir"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Dir     string `json:"dir"`
				File    string `json:"file"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			var pErr error
			if in.Dir, pErr = t.resolveConfinedBinToolPath(ctx, in.Dir, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.File != "" {
				if in.File, pErr = t.resolveConfinedBinToolPath(ctx, in.File, in.Dir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "cpg-taint", "scripts", "cpg_analyzer.py")
			args := []string{scriptPath, "--dir", in.Dir}
			if in.File != "" {
				args = append(args, "--file", in.File)
			}

			out, err := t.runTaskPythonTool(ctx, in.Dir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("CPG analyzer execution failed: %v", err),
					"output": string(out),
				})
			}

			var res struct {
				Status           string `json:"status"`
				TotalPaths       int    `json:"total_paths"`
				UnmitigatedPaths []struct {
					File        string `json:"file"`
					SourceLine  int    `json:"source_line"`
					Source      string `json:"source"`
					SinkLine    int    `json:"sink_line"`
					Sink        string `json:"sink"`
					SinkClass   string `json:"sink_class"`
					TaintedVar  string `json:"tainted_var"`
					IsSanitized bool   `json:"is_sanitized"`
				} `json:"unmitigated_paths"`
				SanitizedPaths []any `json:"sanitized_paths"`
			}

			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Automatically register unmitigated taint paths into PrimitiveGraph!
			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			if pg != nil {
				for _, path := range res.UnmitigatedPaths {
					pClass := ClassCodeExecution
					if strings.TrimSpace(path.SinkClass) != "" {
						pClass = normalizePrimitiveClass(path.SinkClass)
					}

					var yields []Capability
					switch pClass {
					case ClassCodeExecution:
						yields = append(yields, Capability{
							Type:  "CAPABILITY",
							Key:   "ARBITRARY_COMMAND_EXECUTION",
							Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(path.File), path.SinkLine, path.Sink),
						})
					case ClassMemoryCorruption:
						yields = append(yields, Capability{
							Type:  "CAPABILITY",
							Key:   "MEMORY_CORRUPTION",
							Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(path.File), path.SinkLine, path.Sink),
						})
					case ClassSSRFPivot:
						yields = append(yields, Capability{
							Type:  "ACCESS",
							Key:   "SSRF_NETWORK_PIVOT",
							Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(path.File), path.SinkLine, path.Sink),
						})
					}

					prim := t.persistPrimitive(in.AssetID, Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("Static Taint: %s (%s)", path.SinkClass, filepath.Base(path.File)),
						Confidence: "inferred",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     yields,
						Context: map[string]any{
							"file":        path.File,
							"source_line": path.SourceLine,
							"source_text": path.Source,
							"sink_line":   path.SinkLine,
							"sink_text":   path.Sink,
							"tainted_var": path.TaintedVar,
						},
					}, false)
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			var sinkTokens []string
			var sinkFiles []string
			var endpoints []string
			for _, path := range res.UnmitigatedPaths {
				if path.TaintedVar != "" {
					sinkTokens = append(sinkTokens, path.TaintedVar)
				}
				if path.Sink != "" {
					sinkTokens = append(sinkTokens, path.Sink)
				}
				if path.File != "" {
					sinkFiles = append(sinkFiles, path.File)
				}
				if strings.HasPrefix(path.Source, "/") {
					endpoints = append(endpoints, path.Source)
				}
			}
			forwarded := forwardStaticSinksToFuzzersWithLang(t, "cpg_scan_taint_paths", inferNativeLangFromFiles(sinkFiles...), nil, sinkTokens, collectCPGEndpoints(t, endpoints...))

			outMap := map[string]any{
				"status":                "success",
				"total_paths":           res.TotalPaths,
				"unmitigated_count":     len(res.UnmitigatedPaths),
				"unmitigated_paths":     res.UnmitigatedPaths,
				"registered_primitives": registeredPrimitives,
			}
			if len(forwarded) > 0 {
				outMap["forwarded_to_fuzzers"] = forwarded
			}
			return jsonResult(outMap)
		},
	)
}

// cpgExtractSemanticSlice extracts a Weiser-style backward, forward, or bidirectional program slice.
func (t *ToolSet) cpgExtractSemanticSlice() actool.CoreTool {
	return writeTool(
		"cpg_extract_semantic_slice",
		"Extract a semantic program slice (backward, forward, or bidirectional) from a target code statement and variable criterion. Isolates def-use chains, controlling branch predicates, and tainted function parameters, stripping non-contributing code.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file": map[string]any{
					"type":        "string",
					"description": "Path to target source file.",
				},
				"line": map[string]any{
					"type":        "integer",
					"description": "Target line number of the slicing criterion.",
				},
				"variable": map[string]any{
					"type":        "string",
					"description": "Optional variable name to slice on.",
				},
				"direction": map[string]any{
					"type":        "string",
					"enum":        []string{"backward", "forward", "bidirectional"},
					"description": "Direction of program slice (default: backward).",
				},
				"max_depth": map[string]any{
					"type":        "integer",
					"description": "Max line hops to traverse (default: 15).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Optional path to save slice JSON.",
				},
			},
			"required": []any{"file", "line"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				File      string `json:"file"`
				Line      int    `json:"line"`
				Variable  string `json:"variable"`
				Direction string `json:"direction"`
				MaxDepth  int    `json:"max_depth"`
				OutJSON   string `json:"out_json"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Direction == "" {
				in.Direction = "backward"
			}
			if in.MaxDepth <= 0 {
				in.MaxDepth = 15
			}
			var pErr error
			if in.File, pErr = t.resolveConfinedBinToolPath(ctx, in.File, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutJSON != "" {
				if in.OutJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "cpg-taint", "scripts", "slice_extractor.py")
			args := []string{
				scriptPath,
				"--file", in.File,
				"--line", fmt.Sprintf("%d", in.Line),
				"--direction", in.Direction,
				"--max-depth", fmt.Sprintf("%d", in.MaxDepth),
			}
			if in.Variable != "" {
				args = append(args, "--var", in.Variable)
			}
			if in.OutJSON != "" {
				args = append(args, "--out-json", in.OutJSON)
			}

			out, err := t.runTaskPythonTool(ctx, filepath.Dir(in.File), args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Semantic slice extractor failed: %v", err),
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

// cpgGenerateVulnerabilityHypotheses partitions the codebase into ranked Vulnerability Hypotheses.
func (t *ToolSet) cpgGenerateVulnerabilityHypotheses() actool.CoreTool {
	return writeTool(
		"cpg_generate_vulnerability_hypotheses",
		"Execute Suspicious-Point partitioning across project source files (C, C++, Go, Python, Java) using grammar AST analysis. Ranks functions by cyclomatic complexity, raw pointer math, and critical sink exposure into ranked Vulnerability Hypotheses (VH). Automatically registers hypotheses with risk_score >= 60 into PrimitiveGraph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project_dir": map[string]any{
					"type":        "string",
					"description": "Root directory of project source code.",
				},
				"file": map[string]any{
					"type":        "string",
					"description": "Optional single source file to evaluate.",
				},
				"language": map[string]any{
					"type":        "string",
					"enum":        []string{"auto", "c", "cpp", "go", "python", "java", "js", "ts", "php"},
					"description": "Optional target language filter (default: auto).",
				},
				"top_n": map[string]any{
					"type":        "integer",
					"description": "Maximum ranked hypotheses to return (default: 10).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Optional path to save hypotheses JSON.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string `json:"project_dir"`
				File       string `json:"file"`
				Language   string `json:"language"`
				TopN       int    `json:"top_n"`
				AssetID    int64  `json:"asset_id"`
				OutJSON    string `json:"out_json"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.TopN <= 0 {
				in.TopN = 10
			}
			if in.Language == "" {
				in.Language = "auto"
			}
			if in.ProjectDir == "" && in.File == "" {
				return jsonResult(map[string]any{"error": "must provide project_dir or file"})
			}
			var pErr error
			if in.ProjectDir != "" {
				if in.ProjectDir, pErr = t.resolveConfinedBinToolPath(ctx, in.ProjectDir, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.File != "" {
				if in.File, pErr = t.resolveConfinedBinToolPath(ctx, in.File, in.ProjectDir, false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.OutJSON != "" {
				if in.OutJSON, pErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, in.ProjectDir, true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "cpg-taint", "scripts", "suspicious_point_ranker.py")
			args := []string{
				scriptPath,
				"--language", in.Language,
				"--top-n", fmt.Sprintf("%d", in.TopN),
			}
			if in.ProjectDir != "" {
				args = append(args, "--project-dir", in.ProjectDir)
			}
			if in.File != "" {
				args = append(args, "--file", in.File)
			}
			if in.OutJSON != "" {
				args = append(args, "--out-json", in.OutJSON)
			}

			out, err := t.runTaskPythonTool(ctx, in.ProjectDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Vulnerability hypothesis generator failed: %v", err),
					"output": string(out),
				})
			}

			var rankRes struct {
				Status           string  `json:"status"`
				ProjectDir       string  `json:"project_dir"`
				TotalScanned     int     `json:"total_functions_scanned"`
				TotalHypotheses  int     `json:"total_hypotheses_generated"`
				HighRiskCount    int     `json:"high_risk_hypotheses_count"`
				AverageScore     float64 `json:"average_risk_score"`
				RankedHypotheses []struct {
					HypothesisID       string         `json:"hypothesis_id"`
					VulnClass          string         `json:"vuln_class"`
					SubType            string         `json:"sub_type"`
					TargetFunction     string         `json:"target_function"`
					TargetFile         string         `json:"target_file"`
					LineRange          []int          `json:"line_range"`
					SuspiciousLine     int            `json:"suspicious_line"`
					SuspiciousOp       string         `json:"suspicious_operation"`
					RiskScore          int            `json:"risk_score"`
					Rationale          string         `json:"rationale"`
					SlicingCriterion   map[string]any `json:"slicing_criterion"`
					RecommendedHarness string         `json:"recommended_harness_entry"`
				} `json:"ranked_hypotheses"`
			}

			if parseErr := json.Unmarshal(out, &rankRes); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Automatically register high-confidence hypotheses (risk_score >= 60) into durable PrimitiveGraph!
			var registeredPrimitives []Primitive
			var hypOps, hypFuncs []string
			for _, hyp := range rankRes.RankedHypotheses {
				if hyp.RiskScore < 60 {
					continue
				}
				hypOps = append(hypOps, hyp.SuspiciousOp)
				if hyp.RecommendedHarness != "" {
					hypFuncs = append(hypFuncs, hyp.RecommendedHarness)
				}

				pClass := ClassMemoryCorruption
				if strings.TrimSpace(hyp.VulnClass) != "" {
					pClass = normalizePrimitiveClass(hyp.VulnClass)
				}

				var yields []Capability
				switch pClass {
				case ClassCodeExecution:
					yields = append(yields, Capability{
						Type:  "CAPABILITY",
						Key:   "ARBITRARY_COMMAND_EXECUTION",
						Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(hyp.TargetFile), hyp.SuspiciousLine, hyp.SuspiciousOp),
					})
				case ClassMemoryCorruption:
					yields = append(yields, Capability{
						Type:  "CAPABILITY",
						Key:   "MEMORY_CORRUPTION",
						Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(hyp.TargetFile), hyp.SuspiciousLine, hyp.SuspiciousOp),
					})
				case ClassSSRFPivot:
					yields = append(yields, Capability{
						Type:  "ACCESS",
						Key:   "SSRF_NETWORK_PIVOT",
						Value: fmt.Sprintf("%s:%d -> %s", filepath.Base(hyp.TargetFile), hyp.SuspiciousLine, hyp.SuspiciousOp),
					})
				}

				prim := t.persistPrimitive(in.AssetID, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Vulnerability Hypothesis: %s (%s)", hyp.HypothesisID, filepath.Base(hyp.TargetFile)),
					Confidence: "inferred",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     yields,
					Context: map[string]any{
						"hypothesis_id":       hyp.HypothesisID,
						"sub_type":            hyp.SubType,
						"target_function":     hyp.TargetFunction,
						"target_file":         hyp.TargetFile,
						"suspicious_line":     hyp.SuspiciousLine,
						"suspicious_op":       hyp.SuspiciousOp,
						"risk_score":          hyp.RiskScore,
						"rationale":           hyp.Rationale,
						"recommended_harness": hyp.RecommendedHarness,
						"source_tool":         "cpg_generate_vulnerability_hypotheses",
					},
				}, false)
				registeredPrimitives = append(registeredPrimitives, prim)
			}
			var routeCands []string
			var hypFiles []string
			for _, hyp := range rankRes.RankedHypotheses {
				if hyp.TargetFile != "" {
					hypFiles = append(hypFiles, hyp.TargetFile)
				}
			}
			routeCands = append(routeCands, hypOps...)
			routeCands = append(routeCands, hypFuncs...)
			forwarded := forwardStaticSinksToFuzzersWithLang(t, "cpg_hypotheses", inferNativeLangFromFiles(hypFiles...), hypOps, hypFuncs, collectCPGEndpoints(t, routeCands...))

			recommendedFollowups := make([]map[string]any, 0, minInt(len(rankRes.RankedHypotheses), 8))
			for _, hyp := range rankRes.RankedHypotheses {
				if hyp.RiskScore < 60 || len(recommendedFollowups) >= 8 {
					continue
				}
				recTool := "fuzz_generate_harness"
				lowVC := strings.ToLower(hyp.VulnClass)
				if strings.Contains(lowVC, "mem") || strings.Contains(lowVC, "overflow") || strings.Contains(lowVC, "uaf") || strings.Contains(lowVC, "auth") {
					recTool = "forge_concolic_solve_path"
				} else if strings.Contains(lowVC, "sqli") || strings.Contains(lowVC, "ssrf") || strings.Contains(lowVC, "xss") || strings.Contains(lowVC, "traversal") {
					recTool = "validate_finding"
				}
				recommendedFollowups = append(recommendedFollowups, map[string]any{
					"hypothesis_id":       hyp.HypothesisID,
					"target_function":     hyp.TargetFunction,
					"target_file":         hyp.TargetFile,
					"suspicious_line":     hyp.SuspiciousLine,
					"recommended_harness": hyp.RecommendedHarness,
					"next_tool":           recTool,
				})
			}

			return jsonResult(map[string]any{
				"status":                "success",
				"project_dir":           rankRes.ProjectDir,
				"total_scanned":         rankRes.TotalScanned,
				"total_hypotheses":      rankRes.TotalHypotheses,
				"high_risk_count":       rankRes.HighRiskCount,
				"average_risk_score":    rankRes.AverageScore,
				"ranked_hypotheses":     rankRes.RankedHypotheses,
				"registered_primitives": registeredPrimitives,
				"forwarded_to_fuzzers":  forwarded,
				"recommended_followups": recommendedFollowups,
			})
		},
	)
}

// cpgAnalyzeRootCause executes AST/CPG backward slicing to localize the introducing root cause site.
func (t *ToolSet) cpgAnalyzeRootCause() actool.CoreTool {
	return readTool(
		"cpg_analyze_root_cause",
		"Perform Weiser-style AST/CPG backward dataflow slicing from an AddressSanitizer crash site along Def-Use chains to identify the true introducing root-cause site (often earlier than the manifestation line), tainted input variables, memory bounds, and remediation recipes.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"source_file": map[string]any{
					"type":        "string",
					"description": "Path to the target source code file where crash occurred.",
				},
				"line": map[string]any{
					"type":        "integer",
					"description": "Line number where crash manifested (1-indexed).",
				},
				"vuln_class": map[string]any{
					"type":        "string",
					"description": "Vulnerability classification (e.g. heap-buffer-overflow, use-after-free, null-dereference).",
				},
				"variable": map[string]any{
					"type":        "string",
					"description": "Optional variable name involved in the memory fault.",
				},
			},
			"required": []any{"source_file", "line"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				SourceFile string `json:"source_file"`
				Line       int    `json:"line"`
				VulnClass  string `json:"vuln_class"`
				Variable   string `json:"variable"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			var pErr error
			if in.SourceFile, pErr = t.resolveConfinedBinToolPath(ctx, in.SourceFile, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			report, err := t.CrashRegistry().analyzeRootCauseWithToolSet(ctx, t, in.SourceFile, in.Line, in.VulnClass, in.Variable)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(report)
		},
	)
}
