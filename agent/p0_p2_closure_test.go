package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/guard"
)

func TestP0P2_PostExBountyWithoutProgramProfileAndFailureClassFixes(t *testing.T) {
	// 1. ResolvePostExPosture enforces AllowPrivateLab=false even when programProfile == nil
	taskID := int64(99401)
	prevPol, _ := GetTaskBountySnapshot(taskID)
	t.Cleanup(func() { _, _ = SetTaskBountyPolicy(taskID, prevPol) })

	_, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "BugBountyDefault",
		InScopeDomains:  []string{"example.com"},
		AllowPrivateLab: false,
	})
	if err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(taskID)
	if got := ts.ResolvePostExPosture(); got != PostExBountySafeProof {
		t.Fatalf("expected PostExBountySafeProof when AllowPrivateLab=false & programProfile==nil, got %s", got)
	}

	_, err = SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "AuthorizedInternalLab",
		InScopeDomains:  []string{"*"},
		AllowPrivateLab: true,
	})
	if err != nil {
		t.Fatalf("SetTaskBountyPolicy lab: %v", err)
	}
	if got := ts.ResolvePostExPosture(); got != PostExFullAuthorized {
		t.Fatalf("expected PostExFullAuthorized when AllowPrivateLab=true, got %s", got)
	}

	// 2. ClassifyFailure must never conflate HTTP 502 target error with LLM FailProviderBackoff
	fc502 := ClassifyFailure(http.StatusBadGateway, nil, "upstream gateway timeout")
	if fc502.Class == FailProviderBackoff {
		t.Fatalf("expected HTTP 502 not to classify as FailProviderBackoff, got %+v", fc502)
	}

	// 3. ClassifyFailure must emit FailRedirectMethodDrop on 302 POST->GET method drop hint
	fc302 := ClassifyFailure(http.StatusFound, map[string]string{"Location": "/v2/login-step"}, "redirect dropped method POST->GET")
	if fc302.Class != FailRedirectMethodDrop && fc302.Class != FailRedirectAuthGate {
		t.Fatalf("expected redirect failure class, got %+v", fc302)
	}
	fcDrop := ClassifyFailure(http.StatusFound, map[string]string{"Location": "/v2/submit"}, "post->get")
	if fcDrop.Class != FailRedirectMethodDrop {
		t.Fatalf("expected FailRedirectMethodDrop, got %+v", fcDrop)
	}

	// 4. normalizeHexStrikeScopeURL must preserve file:// scheme instead of rewriting as https://file://
	if got := normalizeHexStrikeScopeURL("file:///tmp/sample.bin"); got != "file:///tmp/sample.bin" {
		t.Fatalf("expected file:// scheme preserved, got %q", got)
	}
}

func TestP0P2_BlackboardValidPrefixAndOpenWorldAndRollback(t *testing.T) {
	tb := NewTaskBlackboard(99402)
	pg := NewPrimitiveGraph()

	// Goal requires TOKEN_A, yielded only by p_short (1 step). Longer p_long1->p_long2 yields WRONG_KEY.
	_ = pg.Register(Primitive{
		ID: "p_goal", Class: ClassCodeExecution, Name: "Target RCE", AssetID: 1, SourceNode: 1,
		Requires: []Requirement{{Type: "CRED", Key: "TOKEN_A"}},
	})
	_ = pg.Register(Primitive{
		ID: "p_short", Class: ClassCredentialReuse, Name: "Token A Creds", AssetID: 1, SourceNode: 1,
		Yields: []Capability{{Type: "CRED", Key: "TOKEN_A", Value: "tok"}},
	})
	_ = pg.Register(Primitive{
		ID: "p_long2", Class: ClassAuthBypass, Name: "Auth Bypass", AssetID: 1, SourceNode: 1,
		Yields: []Capability{{Type: "OTHER", Key: "WRONG"}},
	})
	_ = pg.Register(Primitive{
		ID: "p_long1", Class: ClassInfoLeak, Name: "Leak", AssetID: 1, SourceNode: 1,
	})

	snap := tb.ComputeSnapshot(pg)
	foundValid := false
	for _, rc := range snap.ReadyChains {
		if rc.GoalPrimitive.ID == "p_goal" && rc.Ready {
			foundValid = true
			break
		}
	}
	if !foundValid {
		t.Fatalf("expected valid p_short->p_goal chain not to be shadowed by longer unsatisfied prefix; ready=%+v incomplete=%+v", snap.ReadyChains, snap.IncompleteChains)
	}

	// OpenWorld -> OpenWorld (non-Web3DeFi) chaining works, while RollbackAutoBreakthrough clears cooldown
	pg2 := NewPrimitiveGraph()
	_ = pg2.Register(Primitive{ID: "p_ow1", Class: "CUSTOM_GRAPH_LEAK", Name: "OW1", AssetID: 1, SourceNode: 1})
	_ = pg2.Register(Primitive{ID: "p_ow2", Class: "TENANT_ISOLATION_BREAK", Name: "OW2", AssetID: 1, SourceNode: 1, Confidence: "verified"})
	snap2 := tb.ComputeSnapshot(pg2)
	sawOW := false
	for _, rc := range snap2.ReadyChains {
		if rc.GoalPrimitive.ID == "p_ow2" && rc.TotalSteps >= 2 {
			sawOW = true
		}
	}
	if !sawOW {
		t.Fatalf("expected OpenWorld -> OpenWorld transition to synthesize chain, got %+v", snap2.ReadyChains)
	}

	strat, ok := tb.TryClaimAutoBreakthrough(nil, "pivot_to_api_fuzzbrain")
	if !ok || strat == "" {
		t.Fatalf("expected initial TryClaimAutoBreakthrough claim to succeed")
	}
	tb.RollbackAutoBreakthrough(strat)
	if _, ok2 := tb.TryClaimAutoBreakthrough(nil, "pivot_to_api_fuzzbrain"); !ok2 {
		t.Fatalf("expected TryClaimAutoBreakthrough to succeed after RollbackAutoBreakthrough")
	}
}

func TestP0P2_PatchDraftingNoPollution_CLIIngestFP_RunSQLiBaseline(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	ctx := context.Background()
	tmpDir := t.TempDir()
	pp := guard.DefaultTaskPathPolicy(tmpDir, tmpDir, "", "", "")
	ctxPP := guard.WithPathPolicy(ctx, pp)

	taskID := int64(99403)
	ts := NewToolSet(nil, "p0p2-test-worker")
	ts.runDir = tmpDir
	ts.SetTaskID(taskID)
	tb := GetTaskBlackboard(taskID)

	// 1. patch_draft_exploits must NOT record a FailNone / FailUnclassifiedBarrier block
	draftRes, err := ts.patchDraftExploits().Call(ctxPP, []byte(`{
		"target_base_url":"https://app.example.test",
		"findings":[{"finding_kind":"removed_guard","domain_kind":"git_repo","sink_class":"SQLI","route_or_entrypoint":"/api/item","symbol_name":"getItem"}]
	}`), nil)
	if err != nil || draftRes.IsError {
		t.Fatalf("patchDraftExploits failed: err=%v out=%s", err, draftRes.Flatten())
	}
	intel := tb.QueryHostIntelligence("app.example.test", "/api/item")
	if intel.ConsecutiveBlocks > 0 {
		t.Fatalf("patch_draft_exploits must not pollute host failure memory with ConsecutiveBlocks=%d", intel.ConsecutiveBlocks)
	}

	// 2. cli_ingest_scan_output resolves relative path inside runDir, rejects negative-count FPs, blocks traversal
	if err := os.WriteFile(filepath.Join(tmpDir, "clean_truffle.txt"), []byte("0 secrets found\nno leaks found\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cliRes, err := ts.cliIngestScanOutput().Call(ctxPP, []byte(`{"tool":"gitleaks","file_path":"clean_truffle.txt"}`), nil)
	if err != nil || cliRes.IsError {
		t.Fatalf("cliIngestScanOutput relative read failed: err=%v out=%s", err, cliRes.Flatten())
	}
	if !strings.Contains(cliRes.Flatten(), `"registered_primitives":0`) {
		t.Fatalf("expected 0 primitives on negative gitleaks summary, got: %s", cliRes.Flatten())
	}
	escRes, _ := ts.cliIngestScanOutput().Call(ctxPP, []byte(`{"tool":"gitleaks","file_path":"/etc/passwd"}`), nil)
	if !escRes.IsError {
		t.Fatalf("expected PathPolicy/confinement block on /etc/passwd, got: %s", escRes.Flatten())
	}

	// 3. RunSQLi handles target URL without baseline param via "1" baseline fallback cleanly
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("id")
		switch {
		case q == "":
			w.WriteHeader(http.StatusOK) // empty baseline
		case q == "1" || strings.Contains(q, "1=1"):
			_, _ = w.Write([]byte("User Profile Record Alice Bob Charlie Delta Echo Foxtrot Golf Hotel India Juliett"))
		default:
			_, _ = w.Write([]byte("Not found"))
		}
	}))
	defer srv.Close()

	resSQLi := validators.RunSQLi(ctx, srv.Client(), srv.URL+"/item", "id", "tok12345")
	if resSQLi == nil || resSQLi.Verdict != validators.VerdictPass {
		var outB, _ = json.Marshal(resSQLi)
		t.Fatalf("expected RunSQLi boolean differential to pass with '1' baseline fallback, got %s", string(outB))
	}
}
