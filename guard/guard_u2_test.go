package guard

import (
	"context"
	"encoding/json"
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
}
