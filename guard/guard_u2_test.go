package guard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestU2_PostToolUse_TracksAllScannersAndInspectsResultNotInput(t *testing.T) {
	g := New()
	var gotTool, gotClass, gotSample string
	g.SetOnPostTool(func(toolName, class, sample string) {
		gotTool = toolName
		gotClass = class
		gotSample = sample
	})

	// Previously untracked tool (validate_finding) with error message only in ev.Result (not ev.Input).
	ev := hook.Event{
		ToolName: "validate_finding",
		Input:    json.RawMessage(`{"url":"https://api.guard-u2.test/v1/items","vuln_class":"sqli"}`),
		Result:   []byte(`{"error":"HTTP 429 Too Many Requests from upstream edge"}`),
		IsError:  true,
	}
	g.postToolUse(context.Background(), ev)

	if gotTool != "validate_finding" || (gotClass != "blocked" && gotClass != "error") {
		t.Fatalf("expected validate_finding blocked/error tracked, got tool=%q class=%q", gotTool, gotClass)
	}
	if !strings.Contains(gotSample, "[HOST:api.guard-u2.test]") {
		t.Fatalf("expected extracted [HOST:api.guard-u2.test] prefix in sample, got %q", gotSample)
	}
	if !strings.Contains(gotSample, "Too Many Requests") {
		t.Fatalf("expected ev.Result content in sample (not ev.Input), got %q", gotSample)
	}

	// Negative control: normal 200 OK result (IsError=false) containing benign error text must NOT classify as blocked/error.
	gotTool, gotClass, gotSample = "", "", ""
	g.postToolUse(context.Background(), hook.Event{
		ToolName: "validate_finding",
		Input:    json.RawMessage(`{"url":"https://api.guard-u2.test/v1/items"}`),
		Result:   []byte(`{"status":"ok","error_count":0,"message":"HTTP 200 completed cleanly"}`),
		IsError:  false,
	})
	if gotClass == "blocked" || gotClass == "error" {
		t.Fatalf("clean IsError=false response must not be recorded as %q (%q)", gotClass, gotSample)
	}
}

func TestH3_WindowsPathPolicyAndSensitiveBackslashCommands(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	runDir := filepath.Join(workDir, "tasks", "9", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pp := DefaultTaskPathPolicy(workDir, runDir, "", filepath.Join(base, "secrets"), filepath.Join(base, "config.json"))

	// Reject partial-rooted / drive-relative prefixes
	for _, bad := range []string{`\Windows\win.ini`, `C:secret.txt`, `crs_checkpoint.json`, filepath.Join(runDir, "crs_checkpoint.json")} {
		if _, blocked := pp.ValidatePath(bad, runDir, true); !blocked {
			t.Fatalf("expected PathPolicy to block %q", bad)
		}
	}
	// Normal allowed write inside runDir must pass (negative control for crs_checkpoint basename matching)
	if reason, blocked := pp.ValidatePath("notes.txt", runDir, true); blocked {
		t.Fatalf("expected normal relative file inside runDir to pass, got blocked: %s", reason)
	}
	// Command text scanner must catch Windows backslash paths to denied secrets
	caPath := filepath.Join(workDir, "traffic", "_ca")
	winCmd := `type ` + strings.ReplaceAll(caPath, "/", `\`) + `\ca.key`
	if _, blocked := CheckSensitiveCommandText(winCmd, pp.DeniedPaths); !blocked {
		t.Fatalf("expected backslash sensitive command %q to be blocked", winCmd)
	}
}
