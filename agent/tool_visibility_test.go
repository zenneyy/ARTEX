package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func fakeTool(name, desc string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc,
		Schema: obj(map[string]any{"q": str("query")}),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func TestBM25Index(t *testing.T) {
	idx := newBM25Index(
		[]string{"authz_matrix", "nuclei_scan", "file_upload"},
		[]string{"越权 未授权 IDOR 双身份 接口", "nuclei 模板 扫描 漏洞", "上传 文件 解析"},
	)
	got := idx.search("越权 接口", 2)
	if len(got) == 0 || got[0] != "authz_matrix" {
		t.Fatalf("search = %v", got)
	}
	got = idx.search("nuclei 模板", 1)
	if len(got) != 1 || got[0] != "nuclei_scan" {
		t.Fatalf("search = %v", got)
	}
	if got := idx.search("", 3); len(got) != 0 {
		t.Fatalf("empty query = %v", got)
	}
}

func TestApplyToolVisibility(t *testing.T) {
	t.Setenv("POJUN_TOOL_VISIBILITY_LIMIT", "10")
	var tools []actool.CoreTool
	tools = append(tools, fakeTool("Bash", "run commands"), fakeTool("record_fact", "write fact"))
	for i := 0; i < 20; i++ {
		tools = append(tools, fakeTool(fmt.Sprintf("domain_tool_%d", i), "domain probe "+fmt.Sprint(i)))
	}
	tools = append(tools, fakeTool("authz_matrix", "越权 未授权 双身份 接口"))
	def := DeferredInfo{}
	ctx := WithToolQuery(context.Background(), "越权 接口 双身份")
	out, def := applyToolVisibility(ctx, tools, def)
	if len(def.Deferred) == 0 {
		t.Fatal("expected deferred tools")
	}
	visible := VisibleToolCount(out, def.Deferred)
	if visible > 11 { // limit + search_tools
		t.Fatalf("visible=%d, want <=11", visible)
	}
	if !containsTool(out, "Bash") || !containsTool(out, "record_fact") {
		t.Fatal("essential tools must stay visible")
	}
	if !containsTool(out, "search_tools") {
		t.Fatal("search_tools should be added")
	}
	if !containsTool(out, "authz_matrix") {
		t.Fatalf("BM25-selected authz_matrix should stay visible: %v", def.Deferred)
	}
	for _, n := range def.Deferred {
		if strings.HasPrefix(n, "domain_tool_") == false && n != "authz_matrix" {
			t.Fatalf("unexpected deferred name %q", n)
		}
	}
}

func TestApplyToolVisibilityOff(t *testing.T) {
	t.Setenv("POJUN_TOOL_VISIBILITY_LIMIT", "0")
	tools := []actool.CoreTool{fakeTool("Bash", "run"), fakeTool("x", "x")}
	out, def := applyToolVisibility(context.Background(), tools, DeferredInfo{})
	if len(out) != 2 || len(def.Deferred) != 0 {
		t.Fatalf("limit off should be a no-op: out=%d deferred=%v", len(out), def.Deferred)
	}
}

func TestToolSearchTool(t *testing.T) {
	tools := []actool.CoreTool{
		fakeTool("Bash", "run commands"),
		fakeTool("authz_matrix", "越权 未授权 双身份 接口"),
	}
	idxTool := buildToolSearchTool(tools, map[string]bool{"authz_matrix": true})
	res, err := idxTool.Call(context.Background(), json.RawMessage(`{"query":"越权 接口","limit":5}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	if !strings.Contains(text, "authz_matrix") || !strings.Contains(text, `"deferred":true`) {
		t.Fatalf("search result = %s", text)
	}
}

func containsTool(tools []actool.CoreTool, name string) bool {
	for _, t := range tools {
		if t.Name() == name {
			return true
		}
	}
	return false
}

func TestDefaultToolVisibilityDefersExcessWhilePinningSpecialistCores(t *testing.T) {
	t.Setenv("POJUN_TOOL_VISIBILITY_LIMIT", "")
	ts := NewToolSet(nil, "vis-specialist-test")
	base := ts.SpecialistTools(RoleExploitArchitect)
	out, def := applyToolVisibility(WithToolQuery(context.Background(), "chain oauth token to admin api bypass waf"), base, DeferredInfo{})
	if len(def.Deferred) == 0 {
		t.Fatalf("expected large RoleExploitArchitect toolset (%d) to defer niche tools under default visibility limit", len(base))
	}
	visible := VisibleToolCount(out, def.Deferred)
	if visible > defaultToolVisibilityLimit+1 {
		t.Fatalf("expected visible <= %d (limit+search_tools), got %d", defaultToolVisibilityLimit+1, visible)
	}
	for _, core := range []string{"forge_verify_chain_pov", "blackboard_promote_chain", "blackboard_bridge_chains", "bypass_probe_oracle", "payload_craft_adaptive", "http_request", "record_primitive"} {
		if containsTool(out, core) {
			for _, d := range def.Deferred {
				if d == core {
					t.Errorf("core tool %q must remain eager (non-deferred), found in deferred list", core)
				}
			}
		}
	}
	if !containsTool(out, "request_human_browser_clearance") {
		t.Fatalf("expected request_human_browser_clearance pinned in essential visible tools")
	}
}

func BenchmarkApplyToolVisibility(b *testing.B) {
	b.Setenv("POJUN_TOOL_VISIBILITY_LIMIT", "")
	ts := NewToolSet(nil, "bench-chaining")
	tools := ts.SpecialistTools(RoleChaining)
	ctx := WithToolQuery(context.Background(), "chain oauth token cors idor to admin api bypass waf")
	// Warm once so we measure steady-state turn cost with BM25 caching.
	applyToolVisibility(ctx, tools, DeferredInfo{})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, def := applyToolVisibility(ctx, tools, DeferredInfo{})
		if len(out) == 0 || len(def.Deferred) == 0 {
			b.Fatalf("unexpected visibility result: out=%d deferred=%d", len(out), len(def.Deferred))
		}
	}
}

func TestToolVisibilityRuntimeConfigOffAndWildcard(t *testing.T) {
	t.Cleanup(func() { SetRuntimeConfig(nil) })
	t.Setenv("ARTEX_TOOL_VISIBILITY_LIMIT", "")
	t.Setenv("POJUN_TOOL_VISIBILITY_LIMIT", "")

	zero := 0
	SetRuntimeConfig(&RuntimeConfig{ToolVisibilityLimitValue: &zero})
	tools := []actool.CoreTool{fakeTool("Bash", "run"), fakeTool("mcp__burp__send", "burp"), fakeTool("niche_1", "niche")}
	out, def := applyToolVisibility(context.Background(), tools, DeferredInfo{})
	if len(out) != 3 || len(def.Deferred) != 0 {
		t.Fatalf("RuntimeConfig ToolVisibilityLimit=0 should disable deferral, got out=%d def=%v", len(out), def.Deferred)
	}

	limit := 2
	SetRuntimeConfig(&RuntimeConfig{
		ToolVisibilityLimitValue: &limit,
		EssentialToolPatterns:    []string{"mcp__burp__*"},
	})
	var many []actool.CoreTool
	many = append(many, fakeTool("Bash", "run"), fakeTool("mcp__burp__send", "burp"), fakeTool("mcp__burp__scan", "burp"))
	for i := 0; i < 6; i++ {
		many = append(many, fakeTool(fmt.Sprintf("niche_%d", i), "niche"))
	}
	out2, def2 := applyToolVisibility(context.Background(), many, DeferredInfo{})
	for _, d := range def2.Deferred {
		if strings.HasPrefix(d, "mcp__burp__") {
			t.Fatalf("wildcard pinned tool %q must not be deferred: %v", d, def2.Deferred)
		}
	}
	if !containsTool(out2, "mcp__burp__send") || !containsTool(out2, "mcp__burp__scan") {
		t.Fatalf("expected wildcard pinned tools present")
	}
}
