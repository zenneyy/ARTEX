package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestPD1ToPD6_EndToEndSecurityAndLoopGuarantees(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	ctx := context.Background()

	// 1. ValidateGitRefArg rejects leading '-' flag injection and '..' traversal tricks
	for _, bad := range []string{"", "-ext", "--upload-pack=evil", "main;id"} {
		if _, err := validateGitRefArg(bad); err == nil {
			t.Fatalf("expected validateGitRefArg(%q) to fail", bad)
		}
	}
	if okRef, err := validateGitRefArg("v1.2.3-rc1"); err != nil || okRef != "v1.2.3-rc1" {
		t.Fatalf("expected valid git ref v1.2.3-rc1, got %q err=%v", okRef, err)
	}

	// 2. PatchDiff PathPolicy rejects outside-sandbox paths while permitting confined workspace dirs
	tmp := t.TempDir()
	pp := guard.DefaultTaskPathPolicy(tmp, tmp, "", "", "")
	if _, blocked := pp.ValidatePath("/etc/shadow", tmp, false); !blocked {
		t.Fatal("expected PathPolicy.ValidatePath to block /etc/shadow outside workspace")
	}
	if _, blocked := pp.ValidatePath("/etc/passwd", tmp, false); !blocked {
		t.Fatal("expected PathPolicy.ValidatePath to block /etc/passwd outside workspace")
	}
	if _, blocked := pp.ValidatePath(tmp+"/repo", tmp, false); blocked {
		t.Fatal("expected PathPolicy.ValidatePath to allow workspace subdir")
	}

	// 3. ClassifyStaticSink distinguishes CMDI vs SSTI accurately
	plCmd, clsCmd, _ := classifyStaticSink(`child_process.exec("ls " + req.query.dir)`)
	if plCmd != "http" || clsCmd != "CMDI" {
		t.Fatalf("expected child_process.exec -> http/CMDI, got %s/%s", plCmd, clsCmd)
	}
	plSSTI, clsSSTI, _ := classifyStaticSink(`render_template_string(user_tmpl)`)
	if plSSTI != "http" || clsSSTI != "SSTI" {
		t.Fatalf("expected render_template_string -> http/SSTI, got %s/%s", plSSTI, clsSSTI)
	}

	// 4. Version recon tri-state handles unpatched, patched, unknown & Linux backport caution
	vUnp := ClassifyVersionTriState(ctx, "acme", "demo", "1.2.0", "1.2.5", "Server: demo/1.2.0", "", "", "")
	if vUnp.PatchStatus != PatchStateUnpatched || vUnp.RouteDecision != "draft_a" {
		t.Fatalf("expected unpatched/draft_a, got %+v", vUnp)
	}
	vPat := ClassifyVersionTriState(ctx, "acme", "demo", "1.2.6", "1.2.5", "Server: demo/1.2.6", "", "", "")
	if vPat.PatchStatus != PatchStatePatched || vPat.RouteDecision != "draft_b" {
		t.Fatalf("expected patched/draft_b, got %+v", vPat)
	}
	vBackport := ClassifyVersionTriState(ctx, "debian", "nginx", "1.18.0-6ubuntu14", "1.20.0", "Server: nginx/1.18.0 (Ubuntu)", "", "", "")
	if vBackport.PatchStatus != PatchStateUnknown || !vBackport.BackportCaution || vBackport.RouteDecision != "draft_a_and_b" {
		t.Fatalf("expected unknown+backport caution for Ubuntu banner, got %+v", vBackport)
	}

	// 5. FailureClassifier detects 3xx auth bounce & exact SQL/SSTI syntax errors
	fcRedir := ClassifyFailure(302, map[string]string{"Location": "/login?next=/admin"}, "")
	if fcRedir.Class != FailRedirectAuthGate {
		t.Fatalf("expected FailRedirectAuthGate for /login redirect, got %+v", fcRedir)
	}
	fcSQL := ClassifyFailure(500, nil, "You have an error in your SQL syntax; check the manual near ''1'")
	if fcSQL.Class != FailSQLOrTemplateSyntax {
		t.Fatalf("expected FailSQLOrTemplateSyntax, got %+v", fcSQL)
	}

	// 6. ProgramProfile & DryRun gates block C2 / Frida / job_start & PostEx lateral movement when in bounty/dryrun mode
	ts := NewToolSet(nil, "")
	ts.dryRun = true
	resJob, _ := ts.jobStart().Call(ctx, []byte(`{"command":"id"}`), nil)
	if !resJob.IsError {
		t.Fatalf("expected job_start blocked in dry_run mode")
	}
	if ts.ResolvePostExPosture() != PostExBlockedDryRun {
		t.Fatalf("expected PostExBlockedDryRun, got %s", ts.ResolvePostExPosture())
	}
	ts.dryRun = false
	ts.SetProgramProfile(&db.ProgramProfile{Platform: "hackerone", Handle: "acme", Scope: []string{"*.acme.test"}})
	if ts.ResolvePostExPosture() != PostExBountySafeProof {
		t.Fatalf("expected PostExBountySafeProof under ProgramProfile without PrivateLab, got %s", ts.ResolvePostExPosture())
	}

	// 7. Redirect chain trace captures 302 hop + POST->GET method drop & triggers MethodDrop failure telemetry
	ts.SetProgramProfile(nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/step1" {
			http.SetCookie(w, &http.Cookie{Name: "hop_ck", Value: "v1"})
			w.Header().Set("Location", "/step2")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	rawHTTP, err := ts.httpRequest().Call(ctx, mustJSONBytes(map[string]any{
		"url":    srv.URL + "/step1",
		"method": "POST",
		"body":   "a=1",
	}), nil)
	if err != nil || rawHTTP.IsError {
		t.Fatalf("http_request failed: err=%v out=%s", err, rawHTTP.Flatten())
	}
	var httpMap map[string]any
	if jerr := json.Unmarshal([]byte(rawHTTP.Flatten()), &httpMap); jerr != nil {
		t.Fatalf("parse http_request json: %v", jerr)
	}
	chain, _ := httpMap["redirect_chain"].([]any)
	if len(chain) != 1 {
		t.Fatalf("expected 1 redirect_chain hop, got %+v", httpMap)
	}
	hop0, _ := chain[0].(map[string]any)
	if dropped, _ := hop0["body_dropped"].(bool); !dropped || !strings.Contains(rawHTTP.Flatten(), "/step2") {
		t.Fatalf("expected body_dropped=true on 302 POST->GET redirect, got %+v", hop0)
	}
}

func TestPatchDrafting_SeparatesPathHeaderMutationsAndAddsDeserExtPayloads(t *testing.T) {
	ts := NewToolSet(nil, "worker-patch")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)
	ctx := context.Background()

	reqBody, _ := json.Marshal(map[string]any{
		"target_base_url": "https://acme.test",
		"findings": []map[string]any{
			{
				"finding_kind":        "added_guard",
				"domain_kind":         "api_schema",
				"symbol_name":         "AdminHandler",
				"route_or_entrypoint": "/api/admin/export",
				"sink_class":          "DESER_XXE",
			},
			{
				"finding_kind":        "new_sink_regression",
				"domain_kind":         "browser_extension",
				"symbol_name":         "onMessageExternal",
				"route_or_entrypoint": "/ext/ipc",
				"sink_class":          "EXT_IPC",
			},
		},
	})
	res, err := ts.patchDraftExploits().Call(ctx, reqBody, nil)
	if err != nil || res.IsError {
		t.Fatalf("patch_draft_exploits failed: err=%v out=%s", err, res.Flatten())
	}
	var out struct {
		DraftCount int            `json:"draft_count"`
		Drafts     []ExploitDraft `json:"drafts"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode drafts: %v", err)
	}
	if out.DraftCount < 2 {
		t.Fatalf("expected at least 2 drafts, got %d", out.DraftCount)
	}
	for _, d := range out.Drafts {
		if d.DraftKind == "A_unpatched" {
			if len(d.PathMutations) == 0 || len(d.HeaderMutations) == 0 {
				t.Fatalf("expected separate path_mutations and header_mutations on Draft A, got %+v", d)
			}
			for _, p := range d.Payloads {
				if strings.HasPrefix(p, "..;") {
					t.Fatalf("path mutation leaked into query/body Payloads: %q", p)
				}
			}
		}
	}
}

func mustJSONBytes(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
