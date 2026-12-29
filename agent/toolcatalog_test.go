package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestBuiltinToolSeeds ensures the catalog builds from a nil-store ToolSet without
// panicking, has stable keys, unions agent bindings, and carries real descriptions.
func TestBuiltinToolSeeds(t *testing.T) {
	seeds := BuiltinToolSeeds()
	if len(seeds) == 0 {
		t.Fatal("no seeds")
	}
	byKey := map[string]ToolSeed{}
	for _, s := range seeds {
		if s.Key == "" || s.Desc == "" {
			t.Errorf("seed %q missing key/desc", s.Key)
		}
		byKey[s.Key] = s
	}
	// record_fact is bound to worker (also mainagent, which can log confirmed facts).
	rf, ok := byKey["record_fact"]
	hasWorker := false
	for _, a := range rf.Agents {
		if a == "worker" {
			hasWorker = true
		}
	}
	if !ok || !hasWorker {
		t.Errorf("record_fact agents = %v, want to include worker", rf.Agents)
	}
	// add_task_scope is bound to the planner (deliberate scope widening).
	if ts, ok := byKey["add_task_scope"]; !ok || len(ts.Agents) == 0 {
		t.Errorf("add_task_scope not seeded / has no agent binding: %v", ts.Agents)
	}
	// SDK generic tools (incl. sleep, now part of DefaultTools) are deliberately NOT
	// seeded — every agent owns them; they flow through ToolResolve untouched.
	for _, k := range []string{"Bash", "Read", "Write", "Edit", "Grep", "sleep"} {
		if _, ok := byKey[k]; ok {
			t.Errorf("SDK tool %q should not be seeded", k)
		}
	}

	// Specialist tool seeds must match SpecialistTools(role) so ToolResolve preserves them at runtime.
	rscanSeed, ok := byKey["web_rscan"]
	if !ok {
		t.Fatalf("web_rscan missing from BuiltinToolSeeds()")
	}
	wantRscanAgents := map[string]bool{"worker": false, "worker_recon": false, "worker_exploit_architect": false}
	for _, a := range rscanSeed.Agents {
		if _, exists := wantRscanAgents[a]; exists {
			wantRscanAgents[a] = true
		}
	}
	for a, got := range wantRscanAgents {
		if !got {
			t.Errorf("web_rscan seed missing expected agent binding %q (agents=%v)", a, rscanSeed.Agents)
		}
	}

	ts := NewToolSet(nil, "")
	domainMap := map[string]bool{}
	for _, dt := range ts.AllDomainTools() {
		domainMap[dt.Name()] = true
	}
	for agentKey, toolKeys := range SpecialistToolKeys() {
		for _, tk := range toolKeys {
			if _, seeded := byKey[tk]; !seeded {
				t.Errorf("specialist %s tool %q missing from BuiltinToolSeeds()", agentKey, tk)
			}
			if !domainMap[tk] {
				t.Errorf("specialist %s tool %q missing from AllDomainTools()", agentKey, tk)
			}
		}
	}
}

// TestDecorateToolInjectsDefaults verifies a schema "default" fills a missing param
// before the underlying handler runs, and an explicitly-provided value is kept.
func TestDecorateToolInjectsDefaults(t *testing.T) {
	var seen map[string]any
	base := actool.Build(actool.Spec{
		Name: "probe", Description: "orig",
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			_ = json.Unmarshal(in, &seen)
			return actool.Text("ok"), nil
		},
	})
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"limit": map[string]any{"type": "integer", "description": "n", "default": float64(3)},
		"q":     map[string]any{"type": "string", "description": "query"},
	}}
	dec := DecorateTool(base, "new desc", schema)
	if dec.Description() != "new desc" {
		t.Errorf("description = %q", dec.Description())
	}

	// limit omitted → default 3 injected; q kept.
	if _, err := dec.Call(context.Background(), json.RawMessage(`{"q":"x"}`), nil); err != nil {
		t.Fatal(err)
	}
	if seen["limit"] != float64(3) || seen["q"] != "x" {
		t.Errorf("injected = %v, want limit=3 q=x", seen)
	}

	// limit provided → default does NOT override.
	if _, err := dec.Call(context.Background(), json.RawMessage(`{"limit":9}`), nil); err != nil {
		t.Fatal(err)
	}
	if seen["limit"] != float64(9) {
		t.Errorf("limit = %v, want 9 (no override)", seen["limit"])
	}
}

func TestToolCapabilitiesMetadataAndBuildTool(t *testing.T) {
	built := BuildTool(ToolSpec{
		Spec: actool.Spec{
			Name:        "custom_probe_x",
			Description: "test probe",
			Schema:      obj(map[string]any{"q": str("q")}),
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		},
		Capabilities: ToolCapabilities{
			Category:        "web",
			Surfaces:        []string{"web", "api"},
			SupportsStealth: true,
			PinEssential:    true,
		},
	})
	caps := ToolCapabilitiesOf(built)
	if caps.Category != "web" || !caps.SupportsStealth || !caps.PinEssential || len(caps.Surfaces) != 2 {
		t.Fatalf("unexpected ToolCapabilitiesOf(built): %+v", caps)
	}
	dec := DecorateTool(built, "wrapped", nil)
	if !ToolCapabilitiesOf(dec).PinEssential {
		t.Fatalf("DecorateTool must preserve ToolCapabilitiesOf")
	}
	for _, s := range BuiltinToolSeeds() {
		if s.Key == "http_request" && !s.Capabilities.PinEssential {
			t.Fatalf("expected http_request ToolSeed to carry PinEssential=true: %+v", s.Capabilities)
		}
	}
}
