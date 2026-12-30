package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	SkillIndexBlock string            // compact catalog of visible skills, capped at 6000 runes inside system[0]
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
}

var (
	toolHooksMu sync.RWMutex

	// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
	// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
	// and visible MCP servers (expanded to mcp__server__tool). It also returns the
	// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
	// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
	//
	// When nil, agents run with only their built-in tools — behavior is unchanged
	// until a user assigns a skill/MCP to the agent in the UI.
	ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())
)

// SetToolAugment sets ToolAugment safely across concurrent worker turns.
func SetToolAugment(fn func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())) {
	toolHooksMu.Lock()
	ToolAugment = fn
	toolHooksMu.Unlock()
}

// GetToolAugment reads ToolAugment safely across concurrent worker turns.
func GetToolAugment() func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func()) {
	toolHooksMu.RLock()
	fn := ToolAugment
	toolHooksMu.RUnlock()
	return fn
}

// SetToolResolve sets ToolResolve safely across concurrent worker turns.
func SetToolResolve(fn func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool) {
	toolHooksMu.Lock()
	ToolResolve = fn
	toolHooksMu.Unlock()
}

// GetToolResolve reads ToolResolve safely across concurrent worker turns.
func GetToolResolve() func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	toolHooksMu.RLock()
	fn := ToolResolve
	toolHooksMu.RUnlock()
	return fn
}

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in base tools are kept as-is — never filtered (内置工具留代码层，不做可见性过滤).
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if augmentFn := GetToolAugment(); augmentFn != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = augmentFn(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if resolveFn := GetToolResolve(); resolveFn != nil {
		out = resolveFn(ctx, agentKey, out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	if AgentKeyFromContext(ctx) == "" && agentKey != "" {
		ctx = WithAgentKey(ctx, agentKey)
	}
	out, def = applyToolVisibility(ctx, out, def)
	for i, t := range out {
		out[i] = &tracedTool{CoreTool: &untrustedTool{CoreTool: guardPanic(t)}}
	}
	return out, def, cleanup
}

// expandWildcardDeferredInfo expands wildcard patterns (e.g. "mcp__burp__*") in
// DeferredInfo.Deferred and DeferredInfo.GlobalNames against the assembled tool list,
// deduplicating names and syncing UnlockSet for inherited/wildcard MCP visibility.
func expandWildcardDeferredInfo(tools []actool.CoreTool, def DeferredInfo) DeferredInfo {
	if len(def.Deferred) == 0 && len(def.GlobalNames) == 0 {
		return def
	}
	expandList := func(in []string) ([]string, bool) {
		if len(in) == 0 {
			return in, false
		}
		hasWild := false
		for _, item := range in {
			if strings.ContainsAny(item, "*?[") {
				hasWild = true
				break
			}
		}
		if !hasWild {
			return in, false
		}
		seen := make(map[string]bool, len(in))
		out := make([]string, 0, len(in))
		for _, item := range in {
			if strings.ContainsAny(item, "*?[") {
				for _, t := range tools {
					if t == nil {
						continue
					}
					n := t.Name()
					if matchToolWildcard(item, n) && !seen[n] {
						seen[n] = true
						out = append(out, n)
					}
				}
				continue
			}
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
		return out, true
	}
	if expanded, changed := expandList(def.Deferred); changed {
		def.Deferred = expanded
	}
	if expanded, changed := expandList(def.GlobalNames); changed {
		def.GlobalNames = expanded
		if def.Unlock != nil {
			def.Unlock.Add(expanded...)
		}
	}
	return def
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

var localExecToolNames = map[string]bool{
	"Bash":         true,
	"job_start":    true,
	"Write":        true,
	"Edit":         true,
	"MultiEdit":    true,
	"NotebookEdit": true,
	"sast_scan":    true,
	"taint_spec":   true,
}

// DropLocalExecTools strips host execution and filesystem mutation tools for agents with local_exec=false.
func DropLocalExecTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		name := t.Name()
		caps := ToolCapabilitiesOf(t)
		if caps.LocalExec || caps.MutatingHostExec || localExecToolNames[name] || strings.HasPrefix(name, "shell_") || strings.HasPrefix(name, "sandbox_") {
			continue
		}
		out = append(out, t)
	}
	return out
}

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) AcceptsRawInput() bool {
	if r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
