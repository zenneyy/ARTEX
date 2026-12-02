package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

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
		"Execute concolic symbolic execution via angr on target executable binaries (ELF or PE). Traverses VEX IR basic blocks, inverts complex branch guards (magic numbers, checksums, state checks), and synthesizes concrete input bytes that reach a target basic block while avoiding error exits.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"binary": map[string]any{
					"type":        "string",
					"description": "Path to the target executable binary.",
				},
				"find_addr": map[string]any{
					"type":        "string",
					"description": "Target basic block address in hex (e.g. '0x401234').",
				},
				"avoid_addrs": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Optional list of hex addresses to prune/avoid (e.g. error exits).",
				},
				"input_size": map[string]any{
					"type":        "integer",
					"description": "Size of symbolic stdin buffer in bytes (defaults to 32).",
				},
				"timeout": map[string]any{
					"type":        "integer",
					"description": "Exploration timeout in seconds (defaults to 60).",
				},
				"out_file": map[string]any{
					"type":        "string",
					"description": "Output path to save the generated concrete payload file.",
				},
			},
			"required": []any{"binary", "find_addr"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary     string   `json:"binary"`
				FindAddr   string   `json:"find_addr"`
				AvoidAddrs []string `json:"avoid_addrs"`
				InputSize  int      `json:"input_size"`
				Timeout    int      `json:"timeout"`
				OutFile    string   `json:"out_file"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.InputSize <= 0 {
				in.InputSize = 32
			}
			if in.Timeout <= 0 {
				in.Timeout = 60
			}
			if in.OutFile == "" {
				in.OutFile = filepath.Join("./fuzz_workspace", "concolic_payload.bin")
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "concolic_engine.py")

			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				// Use WSL Python where angr is fully operational without Application Control blocks
				wslScript := toWSLPath(scriptPath)
				wslBin := toWSLPath(in.Binary)
				wslOut := toWSLPath(in.OutFile)

				args := []string{
					"-e", "python3", wslScript,
					"--binary", wslBin,
					"--find-addr", in.FindAddr,
					"--input-size", fmt.Sprintf("%d", in.InputSize),
					"--timeout", fmt.Sprintf("%d", in.Timeout),
					"--out-file", wslOut,
				}
				if len(in.AvoidAddrs) > 0 {
					args = append(args, "--avoid-addrs")
					args = append(args, in.AvoidAddrs...)
				}
				cmd = sandbox.CommandContext(ctx, "wsl", args...)
			} else {
				args := []string{
					scriptPath,
					"--binary", in.Binary,
					"--find-addr", in.FindAddr,
					"--input-size", fmt.Sprintf("%d", in.InputSize),
					"--timeout", fmt.Sprintf("%d", in.Timeout),
					"--out-file", in.OutFile,
				}
				if len(in.AvoidAddrs) > 0 {
					args = append(args, "--avoid-addrs")
					args = append(args, in.AvoidAddrs...)
				}
				cmd = sandbox.CommandContext(ctx, "python3", args...)
			}

			out, err := cmd.CombinedOutput()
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
					"description": "Target instruction or crash address in hex (e.g. '0x401234').",
				},
				"window": map[string]any{
					"type":        "integer",
					"description": "Number of instructions before and after address to inspect (defaults to 8).",
				},
			},
			"required": []any{"binary", "address"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Binary  string `json:"binary"`
				Address string `json:"address"`
				Window  int    `json:"window"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Window <= 0 {
				in.Window = 8
			}

			scriptPath := resolveSkillScript("skills", "forge", "scripts", "binary_dissector.py")
			args := []string{
				scriptPath,
				"--binary", in.Binary,
				"--address", in.Address,
				"--window", fmt.Sprintf("%d", in.Window),
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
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
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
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
				"--allocations",
			}
			for _, alloc := range in.Allocations {
				args = append(args, fmt.Sprintf("%d", alloc))
			}

			if in.SafeLinkTarget != "" && in.SafeLinkStorage != "" {
				args = append(args, "--safe-link-target", in.SafeLinkTarget, "--safe-link-storage", in.SafeLinkStorage)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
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
			return jsonResult(res)
		},
	)
}
