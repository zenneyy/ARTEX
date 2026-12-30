package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// fromWSLPath converts a WSL /mnt/<drive>/... path back to a Windows path when running on Windows.
func fromWSLPath(p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	if strings.HasPrefix(p, "/mnt/") && len(p) >= 7 && p[6] == '/' {
		drive := strings.ToUpper(string(p[5]))
		rest := strings.ReplaceAll(p[6:], "/", `\`)
		return drive + ":" + rest
	}
	return p
}

// toWSLPath converts a Windows file path (e.g. C:\foo\bar) to WSL format (/mnt/c/foo/bar).
func toWSLPath(winPath string) string {
	abs, err := filepath.Abs(winPath)
	if err != nil {
		abs = winPath
	}
	vol := filepath.VolumeName(abs)
	if len(vol) >= 2 && vol[1] == ':' {
		drive := strings.ToLower(string(vol[0]))
		rest := strings.ReplaceAll(abs[len(vol):], "\\", "/")
		return fmt.Sprintf("/mnt/%s%s", drive, rest)
	}
	return strings.ReplaceAll(abs, "\\", "/")
}

// forgeConcolicSolvePath inverts branch guards and synthesizes inputs using angr.
func (t *ToolSet) forgeConcolicSolvePath() actool.CoreTool {
	return writeTool(
		"forge_concolic_solve_path",
		"Execute concolic symbolic execution via angr on target executable binaries (ELF or PE), supporting targeted --find-addr solving and automatic Driller-style --corpus-dir frontier exploration. Synthesized concrete inputs are automatically injected into active FuzzMgr sessions or queued to the binary seed plane.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to the target executable binary.",
				},
				"find_addr": map[string]any{
					"type":        "string",
					"description": "Optional target basic block address in hex (e.g. '0x401234'). When omitted, provide corpus_dir for Driller automatic frontier exploration.",
				},
				"avoid_addrs": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Optional list of hex addresses to prune/avoid (e.g. error exits).",
				},
				"corpus_dir": map[string]any{
					"type":        "string",
					"description": "Corpus directory to explore in Driller frontier mode when find_addr is omitted.",
				},
				"target_sinks": map[string]any{
					"type":        "string",
					"description": "Optional target_sinks.json path (from cpg_find_interprocedural_taint) or raw JSON for directed sink solving even without find_addr/corpus_dir.",
				},
				"coverage_bitmap": map[string]any{
					"type":        "string",
					"description": "Optional coverage_bitmap_engine JSON path providing covered_pcs and frontier_blocks to guide Driller frontier solving.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Separate output directory for Driller-synthesized frontier seeds.",
				},
				"max_seeds": map[string]any{
					"type":        "integer",
					"description": "Maximum corpus seeds traced in Driller mode (defaults to 8).",
				},
				"session_id": map[string]any{
					"type":        "string",
					"description": "Optional running FuzzMgr session ID to receive synthesized concrete inputs.",
				},
				"input_size": map[string]any{
					"type":        "integer",
					"description": "Size of symbolic buffer in bytes (defaults to 64).",
				},
				"channel": map[string]any{
					"type":        "string",
					"enum":        []any{"stdin", "argv", "file", "env", "jni"},
					"description": "Input delivery channel for symbolic state (defaults to 'stdin').",
				},
				"func_name": map[string]any{
					"type":        "string",
					"description": "Optional exported symbol name (e.g. 'Java_com_example_check') for JNI/shared library call_state.",
				},
				"timeout": map[string]any{
					"type":        "integer",
					"description": "Exploration timeout in seconds (defaults to 60).",
				},
				"out_file": map[string]any{
					"type":        "string",
					"description": "Output path to save the generated concrete payload file in single-target mode.",
				},
			},
			"required": []any{"binary"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary         string   `json:"binary"`
				FindAddr       string   `json:"find_addr"`
				AvoidAddrs     []string `json:"avoid_addrs"`
				CorpusDir      string   `json:"corpus_dir"`
				TargetSinks    string   `json:"target_sinks"`
				CoverageBitmap string   `json:"coverage_bitmap"`
				OutDir         string   `json:"out_dir"`
				MaxSeeds       int      `json:"max_seeds"`
				SessionID      string   `json:"session_id"`
				InputSize      int      `json:"input_size"`
				Channel        string   `json:"channel"`
				FuncName       string   `json:"func_name"`
				Timeout        int      `json:"timeout"`
				OutFile        string   `json:"out_file"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if strings.TrimSpace(in.FindAddr) == "" && strings.TrimSpace(in.CorpusDir) == "" && strings.TrimSpace(in.TargetSinks) == "" {
				if rt := t.CRSRuntime(); rt != nil && rt.TargetSinksJSON() != "" {
					in.TargetSinks = rt.TargetSinksJSON()
				}
			}
			if strings.TrimSpace(in.FindAddr) == "" && strings.TrimSpace(in.CorpusDir) == "" && strings.TrimSpace(in.TargetSinks) == "" {
				return jsonResult(map[string]any{"error": "must provide find_addr, corpus_dir, or target_sinks"})
			}

			if in.InputSize <= 0 {
				in.InputSize = 64
			}
			if strings.TrimSpace(in.Channel) == "" {
				in.Channel = "stdin"
			}
			if in.Timeout <= 0 {
				in.Timeout = 60
			}
			if in.MaxSeeds <= 0 {
				in.MaxSeeds = 8
			}
			if in.OutFile == "" {
				in.OutFile = t.defaultWorkPath("fuzz_workspace", "concolic_payload.bin")
			}
			if in.CorpusDir != "" && in.OutDir == "" {
				in.OutDir = filepath.Join(filepath.Dir(filepath.Clean(in.CorpusDir)), "driller_frontier")
			}
			var pErr error
			if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.OutFile, pErr = t.resolveConfinedBinToolPath(ctx, in.OutFile, "", true); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			if in.CorpusDir != "" {
				if in.CorpusDir, pErr = t.resolveConfinedBinToolPath(ctx, in.CorpusDir, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if in.OutDir != "" {
				if in.OutDir, pErr = t.resolveConfinedBinToolPath(ctx, in.OutDir, "", true); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			trimmedSinks := strings.TrimSpace(in.TargetSinks)
			isInlineSinksJSON := strings.HasPrefix(trimmedSinks, "{") || strings.HasPrefix(trimmedSinks, "[")
			if trimmedSinks != "" && !isInlineSinksJSON {
				if in.TargetSinks, pErr = t.resolveConfinedBinToolPath(ctx, in.TargetSinks, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}
			if strings.TrimSpace(in.CoverageBitmap) != "" {
				if in.CoverageBitmap, pErr = t.resolveConfinedBinToolPath(ctx, in.CoverageBitmap, "", false); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "concolic_engine.py")
			useWSL := shouldUseWSLForTarget(in.Binary)
			conv := func(p string) string {
				if useWSL {
					return toWSLPath(p)
				}
				return p
			}

			var args []string
			if useWSL {
				args = []string{conv(scriptPath)}
			} else {
				args = []string{scriptPath}
			}
			args = append(args,
				"--binary", conv(in.Binary),
				"--input-size", fmt.Sprintf("%d", in.InputSize),
				"--channel", strings.TrimSpace(in.Channel),
				"--timeout", fmt.Sprintf("%d", in.Timeout),
			)
			if strings.TrimSpace(in.FuncName) != "" {
				args = append(args, "--func-name", strings.TrimSpace(in.FuncName))
			}
			if strings.TrimSpace(in.CoverageBitmap) != "" {
				args = append(args, "--coverage-bitmap", conv(in.CoverageBitmap))
			}
			if trimmedSinks != "" {
				if isInlineSinksJSON {
					args = append(args, "--target-sinks", trimmedSinks)
				} else {
					args = append(args, "--target-sinks", conv(in.TargetSinks))
				}
			}
			if strings.TrimSpace(in.FindAddr) != "" {
				args = append(args, "--find-addr", strings.TrimSpace(in.FindAddr), "--out-file", conv(in.OutFile))
				if len(in.AvoidAddrs) > 0 {
					args = append(args, "--avoid-addrs")
					args = append(args, in.AvoidAddrs...)
				}
			} else if strings.TrimSpace(in.CorpusDir) != "" {
				args = append(args,
					"--corpus-dir", conv(in.CorpusDir),
					"--out-dir", conv(in.OutDir),
					"--max-seeds", fmt.Sprintf("%d", in.MaxSeeds),
				)
			} else {
				args = append(args, "--out-file", conv(in.OutFile))
				if in.OutDir != "" {
					args = append(args, "--out-dir", conv(in.OutDir))
				}
				if len(in.AvoidAddrs) > 0 {
					args = append(args, "--avoid-addrs")
					args = append(args, in.AvoidAddrs...)
				}
			}

			runWorkDir := filepath.Dir(in.OutFile)
			if in.CorpusDir != "" {
				runWorkDir = filepath.Dir(in.OutDir)
			}
			baseBudget := time.Duration(in.Timeout+30) * time.Second
			if baseBudget < 90*time.Second {
				baseBudget = 90 * time.Second
			}

			var out []byte
			var err error
			if useWSL {
				out, err = t.runWSLPythonTool(ctx, args, nil, baseBudget)
			} else {
				out, err = t.runTaskPythonToolWithBudget(ctx, runWorkDir, args, nil, baseBudget, 0)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Concolic engine failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			var seeds [][]byte
			seenSeedHex := map[string]bool{}
			addHexSeed := func(hexStr string) {
				hexStr = strings.TrimSpace(hexStr)
				if hexStr == "" || seenSeedHex[hexStr] {
					return
				}
				if raw, decErr := hex.DecodeString(hexStr); decErr == nil && len(raw) > 0 {
					seenSeedHex[hexStr] = true
					seeds = append(seeds, raw)
				}
			}
			if hexStr, ok := res["payload_hex"].(string); ok {
				addHexSeed(hexStr)
			}
			if cands, ok := res["corpus_candidates"].([]any); ok {
				for _, item := range cands {
					if m, ok := item.(map[string]any); ok {
						if hs, ok := m["payload_hex"].(string); ok {
							addHexSeed(hs)
						}
					}
				}
			}
			if in.CorpusDir != "" && in.OutDir != "" {
				if entries, rerr := os.ReadDir(in.OutDir); rerr == nil {
					for _, ent := range entries {
						if ent.IsDir() {
							continue
						}
						if raw, ferr := os.ReadFile(filepath.Join(in.OutDir, ent.Name())); ferr == nil && len(raw) > 0 {
							seeds = append(seeds, raw)
						}
					}
				}
			}
			injectedCount := 0
			if len(seeds) > 0 {
				mgr := t.FuzzMgr()
				rt := t.CRSRuntime()
				for idx, raw := range seeds {
					label := fmt.Sprintf("driller_angr_%d", idx)
					if in.SessionID != "" && mgr != nil {
						if _, ierr := mgr.InjectSeed(in.SessionID, raw, label); ierr == nil {
							injectedCount++
							continue
						}
					} else if mgr != nil {
						InjectedAny := false
						for _, sess := range mgr.ListSessions() {
							if sess.IsRunning {
								if _, ierr := mgr.InjectSeed(sess.SessionID, raw, label); ierr == nil {
									injectedCount++
									InjectedAny = true
								}
							}
						}
						if InjectedAny {
							continue
						}
					}
					if rt != nil {
						rt.QueueBinarySeed(CRSSeedPayload{
							Kind:      "binary",
							SinkClass: "CONCOLIC_BRANCH",
							RawBytes:  raw,
							Source:    "forge_concolic_solve_path",
						})
					}
				}
			}
			if injectedCount > 0 {
				res["injected_to_fuzzmgr"] = injectedCount
			}
			return jsonResult(res)
		},
	)
}

// forgeDissectBinaryCrash disassembles basic blocks and extracts register controllability around crash sites.
func (t *ToolSet) forgeDissectBinaryCrash() actool.CoreTool {
	return readTool(
		"forge_dissect_binary_crash",
		"Disassemble binary instructions around a crash or target address using Capstone, classify memory read/write instructions (write-what-where primitives), analyze register dependencies, and extract branch jump targets for concolic solving.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to the target executable binary.",
				},
				"address": map[string]any{
					"type":        "string",
					"description": "Optional target instruction or crash address in hex (e.g. '0x401234'). Defaults to the ELF/PE entry point when omitted.",
				},
				"window": map[string]any{
					"type":        "integer",
					"description": "Number of instructions before and after address to inspect (defaults to 8).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Optional associated asset ID for PrimitiveGraph registration.",
				},
			},
			"required": []any{"binary"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary  string `json:"binary"`
				Address string `json:"address"`
				Window  int    `json:"window"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Window <= 0 {
				in.Window = 8
			}
			var pErr error
			if in.Binary, pErr = t.resolveConfinedBinToolPath(ctx, in.Binary, "", false); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "binary_dissector.py")
			var out []byte
			var err error
			if shouldUseWSLForTarget(in.Binary) {
				wslArgs := []string{
					toWSLPath(scriptPath),
					"--binary", toWSLPath(in.Binary),
					"--window", fmt.Sprintf("%d", in.Window),
				}
				if strings.TrimSpace(in.Address) != "" {
					wslArgs = append(wslArgs, "--address", strings.TrimSpace(in.Address))
				}
				out, err = t.runWSLPythonTool(ctx, wslArgs, nil, 120*time.Second)
			} else {
				cmdArgs := []string{
					scriptPath,
					"--binary", in.Binary,
					"--window", fmt.Sprintf("%d", in.Window),
				}
				if strings.TrimSpace(in.Address) != "" {
					cmdArgs = append(cmdArgs, "--address", strings.TrimSpace(in.Address))
				}
				out, err = t.runTaskPythonTool(ctx, filepath.Dir(in.Binary), cmdArgs, nil)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Binary dissector failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			resolvedAddr := strings.TrimSpace(in.Address)
			if resolvedAddr == "" {
				resolvedAddr, _ = res["target_address"].(string)
			}
			if pg := t.PrimitiveGraph(); pg != nil {
				if st, _ := res["status"].(string); st == "success" {
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      ClassMemoryCorruption,
						Name:       fmt.Sprintf("Binary Dissection @ %s (%s)", resolvedAddr, filepath.Base(in.Binary)),
						Confidence: "inferred",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields: []Capability{{
							Type:  "BINARY_DISSECT",
							Key:   resolvedAddr,
							Value: filepath.Base(in.Binary),
						}},
						Context: map[string]any{
							"source_tool":        "forge_dissect_binary_crash",
							"binary":             in.Binary,
							"address":            resolvedAddr,
							"instructions_count": res["instructions_count"],
							"write_primitives":   res["write_primitives"],
						},
					}, false)
				}
			}
			return jsonResult(res)
		},
	)
}

// forgeModelHeapLayout models glibc ptmalloc heap chunks, displacements, and safe-linking pointers.
func (t *ToolSet) forgeModelHeapLayout() actool.CoreTool {
	return readTool(
		"forge_model_heap_layout",
		"Model glibc ptmalloc chunk layout, calculate exact contiguous heap displacements between buffers, derive chunk header overwrite values (size | PREV_INUSE), and compute glibc 2.32+ safe-linking pointer mangling (P ^ (L >> 12)).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"allocations": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "integer",
					},
					"description": "List of contiguous malloc requested sizes in bytes (e.g. [32, 64, 128]).",
				},
				"src_idx": map[string]any{
					"type":        "integer",
					"description": "Index of source chunk experiencing buffer overflow (defaults to 0).",
				},
				"dst_idx": map[string]any{
					"type":        "integer",
					"description": "Index of target chunk to overwrite (defaults to 1).",
				},
				"base_addr": map[string]any{
					"type":        "string",
					"description": "Optional base heap address in hex (defaults to '0x55555555a000').",
				},
				"safe_link_target": map[string]any{
					"type":        "string",
					"description": "Optional target pointer in hex for safe-linking mangling (e.g. '__free_hook' or target chunk).",
				},
				"safe_link_storage": map[string]any{
					"type":        "string",
					"description": "Optional storage address in hex where the pointer will reside.",
				},
				"glibc_version": map[string]any{
					"type":        "string",
					"description": "Target glibc version (e.g. '2.35', supported 2.27-2.39).",
				},
				"bits": map[string]any{
					"type":        "integer",
					"enum":        []any{32, 64},
					"description": "Pointer width in bits (32 or 64, defaults to 64).",
				},
				"solve_overflow": map[string]any{
					"type":        "boolean",
					"description": "Include Z3 integer-overflow sample calculation.",
				},
			},
			"required": []any{"allocations"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Allocations     []int  `json:"allocations"`
				SrcIdx          int    `json:"src_idx"`
				DstIdx          int    `json:"dst_idx"`
				BaseAddr        string `json:"base_addr"`
				SafeLinkTarget  string `json:"safe_link_target"`
				SafeLinkStorage string `json:"safe_link_storage"`
				GlibcVersion    string `json:"glibc_version"`
				Bits            int    `json:"bits"`
				SolveOverflow   bool   `json:"solve_overflow"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if len(in.Allocations) == 0 {
				return jsonResult(map[string]any{"error": "allocations must be a non-empty array of chunk sizes"})
			}
			for i, alloc := range in.Allocations {
				if alloc <= 0 {
					return jsonResult(map[string]any{"error": fmt.Sprintf("allocations[%d] must be positive, got %d", i, alloc)})
				}
			}
			if in.Bits != 0 && in.Bits != 32 && in.Bits != 64 {
				return jsonResult(map[string]any{"error": fmt.Sprintf("bits must be 32 or 64, got %d", in.Bits)})
			}

			if in.BaseAddr == "" {
				in.BaseAddr = "0x55555555a000"
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "heap_modeler.py")
			args := []string{
				scriptPath,
				"--src-idx", fmt.Sprintf("%d", in.SrcIdx),
				"--dst-idx", fmt.Sprintf("%d", in.DstIdx),
				"--base-addr", in.BaseAddr,
			}
			if strings.TrimSpace(in.GlibcVersion) != "" {
				args = append(args, "--glibc-version", strings.TrimSpace(in.GlibcVersion))
			}
			if in.Bits == 32 || in.Bits == 64 {
				args = append(args, "--bits", fmt.Sprintf("%d", in.Bits))
			}
			if in.SolveOverflow {
				args = append(args, "--solve-overflow")
			}
			args = append(args, "--allocations")
			for _, alloc := range in.Allocations {
				args = append(args, fmt.Sprintf("%d", alloc))
			}

			if in.SafeLinkTarget != "" && in.SafeLinkStorage != "" {
				args = append(args, "--safe-link-target", in.SafeLinkTarget, "--safe-link-storage", in.SafeLinkStorage)
			}

			out, err := t.runTaskPythonTool(ctx, t.defaultWorkPath("fuzz_workspace"), args, nil)
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("Heap modeler failed: %v", err),
					"output": string(out),
				})
			}

			var res map[string]any
			if parseErr := json.Unmarshal(out, &res); parseErr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			if pg := t.PrimitiveGraph(); pg != nil {
				if st, _ := res["status"].(string); st == "success" {
					t.persistPrimitive(0, Primitive{
						Class:      ClassMemoryCorruption,
						Name:       fmt.Sprintf("Heap Layout Model (src=%d -> dst=%d)", in.SrcIdx, in.DstIdx),
						Confidence: "inferred",
						SourceNode: t.ownerNode,
						Yields: []Capability{{
							Type:  "HEAP_MODEL",
							Key:   fmt.Sprintf("src_%d_dst_%d", in.SrcIdx, in.DstIdx),
							Value: in.BaseAddr,
						}},
						Context: map[string]any{
							"source_tool":  "forge_model_heap_layout",
							"base_addr":    in.BaseAddr,
							"displacement": res["displacement"],
							"safe_linking": res["safe_linking"],
						},
					}, false)
				}
			}
			return jsonResult(res)
		},
	)
}
