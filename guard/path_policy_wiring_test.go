package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPathPolicyConfinement_ExtensionMobileAndUpstreamResolver(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "42")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pp := DefaultTaskPathPolicy(base, runDir, filepath.Join(base, "skills"), filepath.Join(base, "secrets"), filepath.Join(base, "config.json"))

	cases := []struct {
		tool    string
		payload map[string]any
	}{
		{"ext_acquire_and_audit", map[string]any{"source": "/etc/passwd"}},
		{"ext_acquire_and_audit", map[string]any{"out_dir": "../../outside"}},
		{"ext_dynamic_probe", map[string]any{"ext_dir": "/var/lib/artex-secrets"}},
		{"ext_craft_ipc_fuzz", map[string]any{"ext_dir": "../secrets"}},
		{"mobile_device_manage", map[string]any{"apk_path": "/etc/shadow"}},
		{"mobile_dynamic_crawl_and_fuzz", map[string]any{"apk_path": "/etc/passwd", "out_dir": "/tmp/evil_escape"}},
		{"patch_resolve_upstream_diff", map[string]any{"old_file": "../../secrets/jwt.key"}},
		{"patch_resolve_upstream_diff", map[string]any{"new_file": "/etc/hosts"}},
	}

	for _, tc := range cases {
		raw, _ := json.Marshal(tc.payload)
		reason, blocked := pp.ValidateToolCall(tc.tool, raw)
		if !blocked {
			t.Errorf("expected tool %q with payload %s to be blocked, got reason=%q", tc.tool, string(raw), reason)
		}
	}

	safeRaw, _ := json.Marshal(map[string]any{"source": "uploads/demo.crx", "out_dir": "extensions"})
	if reason, blocked := pp.ValidateToolCall("ext_acquire_and_audit", safeRaw); blocked {
		t.Fatalf("expected task-relative extension path to be allowed, blocked: %s", reason)
	}
}
