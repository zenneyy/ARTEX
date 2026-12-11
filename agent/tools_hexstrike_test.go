package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func findNamedTool(t *testing.T, ts *ToolSet, name string) (func(context.Context, json.RawMessage) (string, error)) {
	t.Helper()
	for _, tool := range ts.WorkerTools() {
		if tool.Name() == name {
			return func(ctx context.Context, raw json.RawMessage) (string, error) {
				res, err := tool.Call(ctx, raw, nil)
				if err != nil {
					return "", err
				}
				return res.Flatten(), nil
			}
		}
	}
	t.Fatalf("tool %q not found in WorkerTools", name)
	return nil
}

func TestHexStrikeStatus_LoopbackAndCatalog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "hexstrike-status-test")
	runStatus := findNamedTool(t, ts, "hexstrike_status")

	// Reject non-loopback probe URL
	out, err := runStatus(context.Background(), json.RawMessage(`{"probe_server":true,"server_url":"https://evil.example/health"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "127.0.0.1") {
		t.Errorf("expected loopback-only block, got: %s", out)
	}

	// Probe loopback test server cleanly
	payload, _ := json.Marshal(map[string]any{"probe_server": true, "server_url": srv.URL + "/health"})
	out2, err := runStatus(context.Background(), payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out2), &parsed); err != nil {
		t.Fatalf("invalid json response: %v (%s)", err, out2)
	}
	if parsed["status"] != "ready" {
		t.Errorf("expected ready status, got %v", parsed["status"])
	}
	probe, _ := parsed["server_probe"].(map[string]any)
	if reach, _ := probe["reachable"].(bool); !reach {
		t.Errorf("expected loopback probe reachable=true, got %+v", probe)
	}
}

func TestHexStrike_SafetyAndUnavailableFallback(t *testing.T) {
	dir := t.TempDir()
	pp := guard.DefaultTaskPathPolicy(dir, dir, "", "", "")
	ctx := guard.WithPathPolicy(context.Background(), pp)

	ts := NewToolSet(nil, "hexstrike-safety-test")
	ts.taskID = 9901
	ts.runDir = dir
	if _, serr := SetTaskBountyPolicy(ts.taskID, guard.BountyScopePolicy{
		ProgramName:     "hexstrike-lab",
		InScopeDomains:  []string{"127.0.0.1", "example.com"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}

	// 1. Dry-run must block hexstrike_active_web
	ts.dryRun = true
	runActive := findNamedTool(t, ts, "hexstrike_active_web")
	outDry, err := runActive(ctx, json.RawMessage(`{"tool":"dalfox","target":"https://example.com/search?q=1"}`))
	if err != nil || !strings.Contains(outDry, "Dry-Run") {
		t.Errorf("expected dry-run block on hexstrike_active_web, got err=%v out=%s", err, outDry)
	}
	ts.dryRun = false

	// 2. Sanitizer must reject dangerous extra_args / shell metacharacters
	runSurface := findNamedTool(t, ts, "hexstrike_web_surface")
	outArg, err := runSurface(ctx, json.RawMessage(`{"tool":"katana","target":"https://example.com","extra_args":["--eval","bad"]}`))
	if err != nil || !strings.Contains(outArg, "参数安全拦截") {
		t.Errorf("expected arg sanitizer block, got err=%v out=%s", err, outArg)
	}

	// 3. Out-of-scope target must be blocked
	outScope, err := runSurface(ctx, json.RawMessage(`{"tool":"katana","target":"https://unauthorized.invalid"}`))
	if err != nil || !strings.Contains(outScope, "范围安全拦截") {
		t.Errorf("expected scope block, got err=%v out=%s", err, outScope)
	}

	// 4. PathPolicy must block external local paths in hexstrike_binary_forensics and hexstrike_cloud_iac_trivy
	runBin := findNamedTool(t, ts, "hexstrike_binary_forensics")
	outPath, err := runBin(ctx, json.RawMessage(`{"tool":"checksec","binary_path":"/etc/passwd"}`))
	if err != nil || !strings.Contains(outPath, "路径安全拦截") {
		t.Errorf("expected PathPolicy block for /etc/passwd, got err=%v out=%s", err, outPath)
	}

	// 5. Confined path in PATH with missing binary returns structured "unavailable" fallback cleanly
	t.Setenv("PATH", filepath.Join(dir, "empty-bin"))
	confinedFile := filepath.Join(dir, "sample.bin")
	payloadMissing, _ := json.Marshal(map[string]any{"tool": "checksec", "binary_path": confinedFile})
	outUnavail, err := runBin(ctx, payloadMissing)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var parsed map[string]any
	if jerr := json.Unmarshal([]byte(outUnavail), &parsed); jerr != nil {
		t.Fatalf("expected JSON response, got: %s", outUnavail)
	}
	if parsed["status"] != "unavailable" || parsed["reason"] != "binary_not_installed" {
		t.Errorf("expected unavailable fallback, got: %+v", parsed)
	}
	alts, _ := parsed["native_alternatives"].([]any)
	if len(alts) == 0 {
		t.Errorf("expected native_alternatives on unavailable response, got: %+v", parsed)
	}
}
