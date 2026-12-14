package guard

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestGuard_DeferredToolUnwrap_NoDoubleAudit(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	runDir := filepath.Join(workDir, "tasks", "1", "i1")
	secretDir := filepath.Join(base, "artex-secrets")
	configPath := filepath.Join(base, "config.json")
	for _, d := range []string{runDir, secretDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(secretDir, "jwt.key"), []byte("secret"), 0o600)
	_ = os.WriteFile(configPath, []byte(`{"dsn":"secret"}`), 0o600)

	se := NewScopeEngine(ScopePolicy{
		Name:           "Strict",
		AllowedDomains: []string{"example.com"},
		AllowedPorts:   []int{80, 443},
	})
	g := NewWithScope(nil, se)
	pp := DefaultTaskPathPolicy(workDir, runDir, "", secretDir, configPath)
	ctx := WithPathPolicy(context.Background(), pp)

	// 1. Deferred ExecuteExtraTool targeting metadata SSRF must be blocked once (not logged as allow+block)
	res1 := runPreHook(t, g, ctx, "ExecuteExtraTool", map[string]any{
		"tool_name": "custom_http_fetch",
		"params": map[string]any{
			"replay_url": "http://100.100.100.200/latest/meta-data/",
		},
	})
	if !res1.Blocked {
		t.Fatalf("expected ExecuteExtraTool SSRF to be blocked by ScopeEngine")
	}

	// 2. Deferred ExecuteExtraTool reading outside PathPolicy via remediation_synthesize_patch must be blocked
	res2 := runPreHook(t, g, ctx, "ExecuteExtraTool", map[string]any{
		"tool_name": "remediation_synthesize_patch",
		"params": map[string]any{
			"source_file": configPath,
			"out_dir":     runDir,
		},
	})
	if !res2.Blocked {
		t.Fatalf("expected ExecuteExtraTool remediation_synthesize_patch reading config.json to be blocked")
	}

	// 3. Audit log must contain only "block" entries (no pre-intercept "allow" double log)
	for _, entry := range g.Audit() {
		if entry.Action != "block" {
			t.Fatalf("expected zero allow audit entries for blocked calls, got: %+v", entry)
		}
	}
}

func TestGuard_NoDoubleAuditOnRuleDenyAndDeferredIntercept(t *testing.T) {
	ic := intercept.New(nil)
	ic.SeedInMemoryForTest([]db.InterceptRule{
		{
			ID:          1,
			Name:        "block-rm",
			Enabled:     true,
			Action:      "deny",
			MatchTarget: "tool_input",
			MatchType:   "regex",
			Pattern:     `rm\s+-rf`,
			Message:     "blocked by policy",
		},
		{
			ID:          2,
			Name:        "block-custom-danger",
			Enabled:     true,
			Action:      "deny",
			MatchTarget: "tool_name",
			MatchType:   "contains",
			Pattern:     "custom_danger",
			Message:     "deferred tool blocked by policy",
		},
	}, []string{"Bash", "custom_*"})
	g := NewWithInterceptor(ic)

	res := runPreHook(t, g, context.Background(), "Bash", map[string]any{"command": "rm -rf /tmp/x"})
	if !res.Blocked {
		t.Fatalf("expected intercept deny rule to block Bash")
	}
	resDef := runPreHook(t, g, context.Background(), "ExecuteExtraTool", map[string]any{
		"tool_name": "custom_danger",
		"params":    map[string]any{"action": "drop-db"},
	})
	if !resDef.Blocked {
		t.Fatalf("expected intercept deny rule to block unwrapped ExecuteExtraTool")
	}
	audit := g.Audit()
	if len(audit) != 2 {
		t.Fatalf("expected exactly 2 block audit entries (zero allow double-logs), got %d: %+v", len(audit), audit)
	}
	for _, e := range audit {
		if e.Action != "block" {
			t.Fatalf("expected strictly block entry, got %+v", e)
		}
	}
}

func TestExtractor_DecimalPorts_And_NestedTargets(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"target_host": "api.example.com:8443",
		"replay_url":  "https://auth.example.com:9443/cb",
		"request_a": map[string]any{
			"url": "https://cdn.example.com:8080/asset",
		},
	})
	dests := ExtractTargets("custom_diff", raw)
	got := map[string]int{}
	for _, d := range dests {
		got[d.Host] = d.Port
	}
	if got["api.example.com"] != 8443 || got["auth.example.com"] != 9443 || got["cdn.example.com"] != 8080 {
		t.Fatalf("expected exact decimal ports extracted, got: %+v", got)
	}
}

func TestBountyScopeGovernor_BlocksNonCanonicalAndCGNATIPs(t *testing.T) {
	gov, err := NewBountyScopeGovernor(BountyScopePolicy{
		ProgramName:        "WildcardExternalOnly",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	blocked := []string{
		"http://0x7f000001/admin",
		"http://2130706433/admin",
		"http://0177.0.0.1/admin",
		"http://[::ffff:127.0.0.1]/admin",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
	}
	for _, u := range blocked {
		if ok, reason := gov.ValidateTarget(u); ok {
			t.Fatalf("expected non-canonical/IMDS target %q to be blocked, got allowed (%s)", u, reason)
		}
	}
	if ok, reason := gov.ValidateTarget("https://example.com/health"); !ok {
		t.Fatalf("expected external domain allowed under wildcard external policy, got rejected: %s", reason)
	}
}

func TestPathPolicy_ExpandedToolsAndURLConfigException(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	runDir := filepath.Join(workDir, "tasks", "1", "i1")
	configPath := filepath.Join(base, "config.json")
	_ = os.MkdirAll(runDir, 0o755)
	_ = os.WriteFile(configPath, []byte(`{"secret":"123"}`), 0o600)

	pp := DefaultTaskPathPolicy(workDir, runDir, "", filepath.Join(base, "secrets"), configPath)
	ctx := WithPathPolicy(context.Background(), pp)
	g := New()

	// Must block local filesystem read of config.json even without /app/ prefix
	if res := runPreHook(t, g, ctx, "Bash", map[string]any{"command": "cat config.json"}); !res.Blocked {
		t.Fatalf("expected local cat config.json to be blocked")
	}
	// Must still allow target web requests referencing /config.json in URL
	if res := runPreHook(t, g, ctx, "Bash", map[string]any{"command": "curl -s https://target.example.com/config.json"}); res.Blocked {
		t.Fatalf("expected URL reference to /config.json on remote target to be allowed, got: %s", res.BlockReason)
	}
	// Expanded tools must enforce PathPolicy
	for _, tc := range []struct {
		tool  string
		input map[string]any
	}{
		{"cpg_build", map[string]any{"project_dir": filepath.Dir(configPath), "out_dir": runDir}},
		{"cpg_build_whole_program_graph", map[string]any{"project_dir": filepath.Dir(configPath), "out_dir": runDir}},
		{"patch_diff", map[string]any{"repo_path": filepath.Dir(configPath), "old_ref": "v1", "new_ref": "v2"}},
		{"debugger_inspect_crash", map[string]any{"crash_file": configPath, "out_dir": runDir}},
		{"web_rscan", map[string]any{"cookies_file": configPath, "out_dir": runDir}},
		{"report_export_sarif", map[string]any{"input_json": filepath.Join(runDir, "a.json"), "out_path": filepath.Join(base, "outside.sarif")}},
	} {
		if res := runPreHook(t, g, ctx, tc.tool, tc.input); !res.Blocked {
			t.Fatalf("expected %s with out-of-sandbox path to be blocked", tc.tool)
		}
	}
	// Check DefaultBlockedCIDRs blocks AWS IPv6 IMDS and Alibaba CGNAT IMDS
	se := NewScopeEngine(ScopePolicy{Name: "Default", AllowUnlistedHosts: true})
	for _, ipStr := range []string{"100.100.100.200", "fd00:ec2::254"} {
		ip := net.ParseIP(ipStr)
		if err := se.CheckDestination(context.Background(), TargetDestination{Original: ipStr, Host: ipStr, IP: ip, IsIP: true}); err == nil {
			t.Fatalf("expected DefaultBlockedCIDRs to block %s", ipStr)
		}
	}
}

func TestScopeEngine_DynamicCGNATOptIn(t *testing.T) {
	// Default must block 100.64.x.x (Tailscale/CGNAT)
	seDefault := NewScopeEngine(ScopePolicy{Name: "DefaultNoCGNAT", AllowUnlistedHosts: true})
	tailscaleIP := net.ParseIP("100.64.10.20")
	if err := seDefault.CheckDestination(context.Background(), TargetDestination{Original: "100.64.10.20", Host: "100.64.10.20", IP: tailscaleIP, IsIP: true}); err == nil {
		t.Fatalf("expected 100.64.10.20 blocked by default")
	}

	// Dynamic opt-in allows CGNAT lab IP while unconditionally blocking Alibaba IMDS 100.100.100.200
	t.Setenv("ARTEX_ALLOW_CGNAT_SCOPE", "1")
	seCGNAT := NewScopeEngine(ScopePolicy{Name: "CGNATOptIn", AllowUnlistedHosts: true})
	if err := seCGNAT.CheckDestination(context.Background(), TargetDestination{Original: "100.64.10.20", Host: "100.64.10.20", IP: tailscaleIP, IsIP: true}); err != nil {
		t.Fatalf("expected 100.64.10.20 allowed when ARTEX_ALLOW_CGNAT_SCOPE=1, got: %v", err)
	}
	imdsIP := net.ParseIP("100.100.100.200")
	if err := seCGNAT.CheckDestination(context.Background(), TargetDestination{Original: "100.100.100.200", Host: "100.100.100.200", IP: imdsIP, IsIP: true}); err == nil {
		t.Fatalf("expected 100.100.100.200 Alibaba IMDS to stay blocked even with ARTEX_ALLOW_CGNAT_SCOPE=1")
	}
}
