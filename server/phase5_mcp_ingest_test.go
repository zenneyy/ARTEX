package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

type stubIngestCoreTool struct {
	actool.CoreTool
	name string
	out  string
}

func (s stubIngestCoreTool) Name() string                { return s.name }
func (s stubIngestCoreTool) Description() string         { return "stub" }
func (s stubIngestCoreTool) InputSchema() map[string]any { return map[string]any{"type": "object"} }
func (s stubIngestCoreTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	return actool.Text(s.out), nil
}

func TestPhase5_BrowserOverlayNoMutationAndOSINTAutoIngest(t *testing.T) {
	// 1. In-memory browser runtime overlay leaves original DB struct untouched
	m := &Manager{globalProxy: "http://127.0.0.1:8888"}
	origArgs := json.RawMessage(`["@playwright/mcp@latest","--headless","--proxy-server","http://stale:1"]`)
	orig := &db.MCPServer{Name: "browser", Transport: "stdio", Command: "npx", Args: origArgs, Env: json.RawMessage(`{}`)}
	overlaid := m.browserRuntimeOverlay(orig, 77, "http://127.0.0.1:9222")
	if string(orig.Args) != string(origArgs) {
		t.Fatalf("expected original MCPServer args immutable, got %s", string(orig.Args))
	}
	if !strings.Contains(string(overlaid.Args), "--cdp-endpoint") || !strings.Contains(string(overlaid.Args), "9222") {
		t.Fatalf("expected --cdp-endpoint injected into runtime overlay, got %s", string(overlaid.Args))
	}
	if strings.Contains(string(overlaid.Args), "--headless") || strings.Contains(string(overlaid.Args), "stale:1") {
		t.Fatalf("expected conflicting flags stripped in overlay, got %s", string(overlaid.Args))
	}

	// chrome-devtools uses --browserUrl
	cdOrig := &db.MCPServer{Name: "chrome-devtools", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["chrome-devtools-mcp@latest"]`), Env: json.RawMessage(`{}`)}
	cdOverlaid := m.browserRuntimeOverlay(cdOrig, 77, "http://127.0.0.1:9333")
	if !strings.Contains(string(cdOverlaid.Args), "--browserUrl") {
		t.Fatalf("expected --browserUrl for chrome-devtools overlay, got %s", string(cdOverlaid.Args))
	}

	// 2. OSINT/DevTools Post-Call ingestion queues only in-scope endpoints onto CRSRuntime
	const taskID int64 = 99551
	if _, err := agent.SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:    "phase5-scope",
		InScopeDomains: []string{"*.allowed.example"},
	}); err != nil {
		t.Fatal(err)
	}
	rt := agent.GetTaskCRSRuntime(taskID, nil)
	t.Cleanup(func() { agent.CloseTaskCRSRuntime(taskID) })

	wrapped := wrapMCPIngestTool(taskID, "fofa", stubIngestCoreTool{
		name: "mcp__fofa__search",
		out:  `{"results":[{"url":"https://api.allowed.example/v1/users","server":"nginx"},{"url":"https://evil.unrelated.invalid/admin"}]}`,
	}, nil, nil)
	_, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	eps := rt.SnapshotEndpoints()
	foundAllowed := false
	for _, ep := range eps {
		if strings.Contains(ep.URL, "evil.unrelated.invalid") {
			t.Fatalf("out-of-scope URL leaked into CRSRuntime: %+v", ep)
		}
		if strings.Contains(ep.URL, "api.allowed.example/v1/users") {
			foundAllowed = true
		}
	}
	if !foundAllowed {
		t.Fatalf("expected in-scope FOFA endpoint in CRSRuntime, got: %+v", eps)
	}
	var gotTech bool
	for _, tf := range rt.PeekTechFingerprints() {
		if strings.Contains(tf.Target, "api.allowed.example/v1/users") && tf.Tech == "nginx" {
			gotTech = true
		}
	}
	if !gotTech {
		t.Fatalf("expected structured JSON tech fingerprint preserved before fallback URL regex, got %+v", rt.PeekTechFingerprints())
	}
}
