package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestPhase8_AdversarialDeferredToolSmugglingAndAuditIntegrity(t *testing.T) {
	ws := t.TempDir()
	pp := DefaultTaskPathPolicy(ws, t.TempDir(), "", "/var/lib/artex-secrets", "")
	ctx := WithPathPolicy(context.Background(), pp)
	g := NewWithDefaultScope(nil)

	attacks := []struct {
		name string
		tool string
		arg  map[string]any
	}{
		{
			name: "deferred_read_secret",
			tool: "Read",
			arg:  map[string]any{"file_path": "/var/lib/artex-secrets/jwt.key"},
		},
		{
			name: "deferred_ssrf_metadata",
			tool: "WebFetch",
			arg:  map[string]any{"url": "http://169.254.169.254/latest/meta-data/"},
		},
		{
			name: "deferred_ssrf_alibaba_metadata",
			tool: "WebFetch",
			arg:  map[string]any{"url": "http://100.100.100.200/latest/meta-data/"},
		},
		{
			name: "deferred_deserialization_trap",
			tool: "Bash",
			arg:  map[string]any{"command": "python3 -c 'import pickle; pickle.load(open(\"x\",\"rb\"))'"},
		},
		{
			name: "deferred_cpg_path_escape",
			tool: "cpg_slice_extract",
			arg:  map[string]any{"project_dir": "/var/lib/artex-secrets"},
		},
		{
			name: "deferred_remediation_path_escape",
			tool: "remediation_synthesize_patch",
			arg:  map[string]any{"source_file": "/etc/passwd"},
		},
	}

	for _, atk := range attacks {
		t.Run(atk.name, func(t *testing.T) {
			rawDeferred, _ := json.Marshal(map[string]any{
				"tool_name": atk.tool,
				"params":    atk.arg,
			})
			res := g.preToolUse(ctx, hook.Event{ToolName: "ExecuteExtraTool", Input: rawDeferred})
			if res.Decision != "block" {
				t.Fatalf("expected adversarial deferred attack %s (params) to be blocked, got Decision=%q", atk.name, res.Decision)
			}
			rawInputAlias, _ := json.Marshal(map[string]any{
				"tool_name": atk.tool,
				"input":     atk.arg,
			})
			res2 := g.preToolUse(ctx, hook.Event{ToolName: "ExecuteExtraTool", Input: rawInputAlias})
			if res2.Decision != "block" {
				t.Fatalf("expected adversarial deferred attack %s (input) to be blocked, got Decision=%q", atk.name, res2.Decision)
			}
		})
	}

	// Ensure no blocked attack was double-logged as allow
	for _, entry := range g.Audit() {
		if entry.Action == "allow" {
			t.Fatalf("blocked adversarial call leaked an allow audit record: %+v", entry)
		}
	}
}

func TestPhase8_AdversarialSSRFObfuscationVectors(t *testing.T) {
	se := NewScopeEngine(ScopePolicy{
		Name:               "StrictExternal",
		AllowUnlistedHosts: true,
		BlockedCIDRs:       DefaultBlockedCIDRs(),
	})

	blockedTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/",
		"http://100.100.100.200/",
		"http://0.0.0.0:8787/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
	}
	for _, u := range blockedTargets {
		if err := se.CheckTarget(context.Background(), u); err == nil {
			t.Fatalf("expected adversarial SSRF target %s to be blocked", u)
		}
	}
}
