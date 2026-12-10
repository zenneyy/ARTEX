package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestN10_Blackboard6HopCompositionWithoutIncompletePoisoning(t *testing.T) {
	pg := NewPrimitiveGraph()

	// Seed an incomplete Pass 1 goal whose explicit Requires cannot be satisfied,
	// alongside a full 6-hop compositional chain across all domains.
	pg.Register(Primitive{
		ID:         "p_incomplete_blocker",
		Class:      ClassAuthBypass,
		Name:       "Unfulfilled Explicit Auth Goal",
		Confidence: "observed",
		Requires:   []Requirement{{Type: "CUSTOM", Key: "MISSING_TOKEN_99"}},
	})

	// 6-hop compositional chain:
	// InfoLeak -> CredentialReuse -> AuthBypass -> PrivEsc -> ArbitraryWrite -> CodeExecution
	pg.Register(Primitive{
		ID:         "hop1_leak",
		Class:      ClassInfoLeak,
		Name:       "AWS Secret Key Disclosure",
		Confidence: "confirmed",
		Yields:     []Capability{{Type: "AWS_SECRET", Key: "PROD_KEY", Value: "AKIA..."}},
	})
	pg.Register(Primitive{
		ID:         "hop2_cred",
		Class:      ClassCredentialReuse,
		Name:       "Reused AWS Token on Internal IAM",
		Confidence: "observed",
	})
	pg.Register(Primitive{
		ID:         "hop3_auth",
		Class:      ClassAuthBypass,
		Name:       "Admin Console Auth Bypass",
		Confidence: "firm",
	})
	pg.Register(Primitive{
		ID:         "hop4_privesc",
		Class:      ClassPrivEsc,
		Name:       "Kernel / Role Privilege Escalation",
		Confidence: "verified",
	})
	pg.Register(Primitive{
		ID:         "hop5_write",
		Class:      ClassArbitraryWrite,
		Name:       "Arbitrary Hook Overwrite",
		Confidence: "verified",
	})
	pg.Register(Primitive{
		ID:         "hop6_rce",
		Class:      ClassCodeExecution,
		Name:       "Server RCE via Overwritten Handler",
		Confidence: "verified",
	})

	tb := NewTaskBlackboard(91001)
	snap := tb.ComputeSnapshot(pg)

	found6Hop := false
	for _, ch := range snap.ReadyChains {
		if ch.GoalPrimitive.ID == "hop6_rce" && ch.TotalSteps == 6 {
			found6Hop = true
			if ch.Steps[0].ID != "hop1_leak" {
				t.Fatalf("expected 6-hop chain to start at hop1_leak, got %s", ch.Steps[0].ID)
			}
			break
		}
	}
	if !found6Hop {
		t.Fatalf("expected 6-hop compositional chain ending at hop6_rce (unpoisoned by Pass 1 incomplete goal), got chains: %+v", snap.ReadyChains)
	}
}

func TestN10_CLIIngestScanOutput_Formats(t *testing.T) {
	ts := NewToolSet(nil, "cli-ingest-test")
	ts.SetTaskID(91002)
	defer CloseTaskCRSRuntime(91002)

	tool := ts.cliIngestScanOutput()

	httpxInput, _ := json.Marshal(map[string]any{
		"tool":        "httpx",
		"output_text": `{"url":"https://app.example.com/api/v2/users","tech":["Nginx","Next.js"]}`,
	})
	res, err := tool.Call(context.Background(), httpxInput, nil)
	if err != nil || res.IsError {
		t.Fatalf("httpx ingest failed: res=%+v err=%v", res, err)
	}

	nucleiInput, _ := json.Marshal(map[string]any{
		"tool":        "nuclei",
		"output_text": `{"template-id":"cve-2024-ssrf","matched-at":"https://app.example.com/proxy","info":{"name":"Blind SSRF Probe","severity":"high","tags":["ssrf"]}}`,
	})
	res2, err := tool.Call(context.Background(), nucleiInput, nil)
	if err != nil || res2.IsError {
		t.Fatalf("nuclei ingest failed: res=%+v err=%v", res2, err)
	}
	var out2 map[string]any
	if err := json.Unmarshal([]byte(res2.Flatten()), &out2); err != nil {
		t.Fatalf("unmarshal nuclei output: %v", err)
	}
	if cnt, _ := out2["registered_primitives"].(float64); cnt < 1 {
		t.Fatalf("expected >=1 registered primitive from nuclei SSRF finding, got %v", out2)
	}

	pg := ts.PrimitiveGraph()
	if pg == nil || len(pg.List()) == 0 {
		t.Fatal("expected cli_ingest_scan_output to persist Primitive into PrimitiveGraph")
	}
}

func TestN10_ChainNextLateralUnlocked(t *testing.T) {
	nextDim, goal := chainNext(dimLateral)
	if nextDim != dimDataExport || goal == "" {
		t.Fatalf("expected dimLateral -> dimDataExport, got %q (%q)", nextDim, goal)
	}
}
