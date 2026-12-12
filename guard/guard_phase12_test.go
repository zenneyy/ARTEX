package guard

import (
	"context"
	"encoding/json"
	"testing"
)

func TestMCP_RecursiveTargetExtractionPathPolicyAndProgramProfile(t *testing.T) {
	se := NewScopeEngine(ScopePolicy{
		Name:               "mcp-roe",
		AllowedDomains:     []string{"example.com"},
		AllowUnlistedHosts: false,
		BlockedCIDRs:       DefaultBlockedCIDRs(),
	})
	pp := PathPolicy{
		AllowedReadRoots:  []string{"/app/data/tasks/task1"},
		AllowedWriteRoots: []string{"/app/data/tasks/task1/out"},
	}
	g := NewWithScope(nil, se)
	g.SetTaskID(42)
	ctx := WithPathPolicy(context.Background(), pp)

	// 1. Nested URL inside MCP tool arguments must be caught by ScopeEngine.
	nestedURL, _ := json.Marshal(map[string]any{
		"options": map[string]any{
			"targets": []string{"https://evil-unlisted.invalid/api"},
		},
	})
	if blocked, _, _ := g.Hooks().PreToolUse(ctx, "mcp__fofa__search", nestedURL); !blocked {
		t.Fatal("expected out-of-scope nested MCP target to be blocked")
	}

	// 2. Nested filesystem path inside MCP tool arguments must be caught by PathPolicy.
	nestedRead, _ := json.Marshal(map[string]any{
		"request": map[string]any{
			"file_path": "/etc/shadow",
		},
	})
	if blocked, _, _ := g.Hooks().PreToolUse(ctx, "mcp__filesystem__read_file", nestedRead); !blocked {
		t.Fatal("expected out-of-root nested MCP file_path to be blocked")
	}

	nestedWrite, _ := json.Marshal(map[string]any{
		"params": map[string]any{
			"output_path": "/app/data/tasks/task1/forbidden.txt",
		},
	})
	if blocked, _, _ := g.Hooks().PreToolUse(ctx, "mcp__custom__dump", nestedWrite); !blocked {
		t.Fatal("expected out-of-write-root nested MCP output_path to be blocked")
	}

	// 3. ProgramProfile MCP hook must block and classify as BlockClassProgramPolicy.
	SetProgramProfileMCPHook(func(ctx context.Context, taskID int64, toolName string, input json.RawMessage, targets []TargetDestination) (string, bool, bool) {
		if taskID == 42 && toolName == "mcp__burp__active_scan" {
			return "program profile blocks active scanning", false, true
		}
		return "", false, false
	})
	t.Cleanup(func() { SetProgramProfileMCPHook(nil) })

	var blocks []GuardBlockAttribution
	g.SetOnBlock(func(attr GuardBlockAttribution) {
		blocks = append(blocks, attr)
	})
	allowedTarget, _ := json.Marshal(map[string]any{"url": "https://example.com/api"})
	blocked, reason, _ := g.Hooks().PreToolUse(ctx, "mcp__burp__active_scan", allowedTarget)
	if !blocked {
		t.Fatalf("expected ProgramProfile hook to block mcp__burp__active_scan")
	}
	if len(blocks) == 0 || blocks[len(blocks)-1].Class != BlockClassProgramPolicy {
		t.Fatalf("expected BlockClassProgramPolicy attribution, got %+v (reason=%q)", blocks, reason)
	}
}
