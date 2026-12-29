package guard

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/norma/hook"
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

func TestWave1OffensiveDefaultsAndHardening(t *testing.T) {
	// 1. Scoped offensive task (SetTaskID > 0) runs deserial traps in audit mode for PoC crafting,
	//    while quarantined paths still hard-block.
	gTask := New()
	gTask.SetTaskID(101)
	pocIn, _ := json.Marshal(map[string]any{"command": `python3 -c "import pickle; pickle.loads(data)"`})
	if blocked, reason, _ := gTask.Hooks().PreToolUse(context.Background(), "Bash", pocIn); blocked {
		t.Fatalf("expected scoped offensive task to audit (not block) deserial PoC, got: %s", reason)
	}
	quarantineIn, _ := json.Marshal(map[string]any{"command": `python3 -c "import pickle; pickle.load(open('untrusted/x.pkl','rb'))"`})
	if blocked, _, _ := gTask.Hooks().PreToolUse(context.Background(), "Bash", quarantineIn); !blocked {
		t.Fatal("expected quarantine deserial path to stay blocked even in audit mode")
	}

	// 2. Bind/listen flags (0.0.0.0) are not flagged as outbound SSRF, while --url=/--proxy=/ws:///gopher:// are extracted.
	se := NewScopeEngine(ScopePolicy{
		Name:               "bind-and-scheme",
		AllowedDomains:     []string{"target.example"},
		AllowUnlistedHosts: false,
	})
	gScope := NewWithScope(nil, se)
	bindCmd, _ := json.Marshal(map[string]any{"command": "python3 -m http.server --bind 0.0.0.0 8080 && curl --url=https://target.example/ping"})
	if blocked, reason, _ := gScope.Hooks().PreToolUse(context.Background(), "Bash", bindCmd); blocked {
		t.Fatalf("expected --bind 0.0.0.0 to be permitted as listen addr, got: %s", reason)
	}
	for _, cmd := range []string{
		"websocat ws://evil.invalid/socket",
		"curl gopher://evil.invalid:6379/_INFO",
		"curl --proxy=http://evil.invalid:8080 https://target.example/",
	} {
		raw, _ := json.Marshal(map[string]any{"command": cmd})
		if blocked, _, _ := gScope.Hooks().PreToolUse(context.Background(), "Bash", raw); !blocked {
			t.Fatalf("expected out-of-scope scheme/flag in %q to be blocked", cmd)
		}
	}

	// 3. Control-plane loopback ports (8787, 5432) are blocked while 8080 stays open; AllowIMDS unlocks IMDS per policy.
	openSE := NewScopeEngine(ScopePolicy{Name: "open", AllowUnlistedHosts: true})
	if err := openSE.CheckTarget(context.Background(), "http://127.0.0.1:8787/api/settings"); err == nil {
		t.Fatal("expected control-plane port 8787 on loopback to be blocked")
	}
	if err := openSE.CheckTarget(context.Background(), "postgres://127.0.0.1:5432/artex"); err == nil {
		t.Fatal("expected control-plane port 5432 on loopback to be blocked")
	}
	if err := openSE.CheckTarget(context.Background(), "http://127.0.0.1:8080/health"); err != nil {
		t.Fatalf("expected lab port 8080 on loopback to be open, got: %v", err)
	}
	imdsSE := NewScopeEngine(ScopePolicy{Name: "imds-lab", AllowUnlistedHosts: true, AllowIMDS: true})
	if err := imdsSE.CheckTarget(context.Background(), "http://169.254.169.254/latest/meta-data/"); err != nil {
		t.Fatalf("expected AllowIMDS=true policy to allow authorized IMDS verification, got: %v", err)
	}

	// 4. PathPolicy: project-qualified config.json allowed, canonical config.json blocked, AllowTargetShadowAudit + config ExtraAllowedRoots honored.
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	runDir := filepath.Join(workDir, "tasks", "1", "i1")
	extraDir := filepath.Join(base, "wordlists")
	cfgPath := filepath.Join(base, "config.json")
	for _, d := range []string{runDir, extraDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(cfgPath, []byte(`{}`), 0o600)
	_ = os.WriteFile(filepath.Join(extraDir, "custom.txt"), []byte("ok"), 0o644)

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Guard.ExtraAllowedRoots = []string{extraDir}
	})
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.Guard = config.GuardConfig{}
		})
	})

	pp := DefaultTaskPathPolicy(workDir, runDir, "", filepath.Join(base, "secrets"), cfgPath)
	if _, blocked := pp.ValidateToolCall("Read", json.RawMessage(`{"file_path":"`+filepath.ToSlash(filepath.Join(extraDir, "custom.txt"))+`"}`)); blocked {
		t.Fatal("expected ExtraAllowedRoots file to be readable")
	}
	if _, blocked := CheckSensitiveCommandText("cat ./target_repo/config.json", pp.DeniedPaths); blocked {
		t.Fatal("expected target project config.json inside subdir to be allowed")
	}
	if _, blocked := CheckSensitiveCommandText("cat config.json", pp.DeniedPaths); !blocked {
		t.Fatal("expected bare config.json to stay blocked")
	}
	pp.AllowTargetShadowAudit = true
	if reason, blocked := pp.ValidatePath("/etc/shadow", runDir, false); blocked && strings.Contains(reason, "凭据") {
		t.Fatalf("expected AllowTargetShadowAudit to skip credential regex block on /etc/shadow, got: %s", reason)
	}

	// 5. PostToolUse separates WAF 403/429 vs 5xx server faults and ignores benign JSON IDs, while tracking payload_*/c2_*/oast_* tools.
	gPost := New()
	gPost.postToolUse(context.Background(), hook.Event{ToolName: "payload_generate", Result: []byte(`{"id":403,"ok":true}`)})
	gPost.postToolUse(context.Background(), hook.Event{ToolName: "oast_poll", Result: []byte(`HTTP/1.1 403 Forbidden`)})
	gPost.postToolUse(context.Background(), hook.Event{ToolName: "c2_task", Result: []byte(`HTTP/1.1 502 Bad Gateway`)})
	attrs := gPost.Attributions()
	if attrs["ok"] != 1 || attrs["blocked"] != 1 || attrs["error"] != 1 {
		t.Fatalf("unexpected postToolUse classification counts: %+v", attrs)
	}
	// Reference unused net package for strict compile cleanliness if needed
	_ = net.IPv4zero
}
