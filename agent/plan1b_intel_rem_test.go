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

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/vulnintel"
)

func TestPlan1B_OSVFallbackAndGhsaVersionAffected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/GHSA-1111-2222-3333" && r.URL.Path != "/v1/vulns/CVE-2025-4242" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "GHSA-1111-2222-3333",
			"aliases": ["CVE-2025-4242"],
			"summary": "Auth bypass in widget-lib",
			"affected": [{
				"package": {"ecosystem": "npm", "name": "widget-lib"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.4.0"}]}]
			}],
			"references": [{"url": "https://github.com/example/widget-lib/commit/abcdef1"}]
		}`))
	}))
	defer srv.Close()

	t.Cleanup(func() { config.ReloadSnapshot() })
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	t.Setenv("ARTEX_VULNINTEL_NO_LIVE", "")
	config.ReloadSnapshot()

	origOSV := config.Snapshot().Config.VulnIntel.OSVURL
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.VulnIntel.OSVURL = srv.URL
	})
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.VulnIntel.OSVURL = origOSV
		})
	})

	ts := NewToolSet(nil, "test")
	finding := lookupLiveOSVVulnWithToolSet(context.Background(), ts, "GHSA-1111-2222-3333")
	if finding == nil || finding.ID != "CVE-2025-4242" {
		t.Fatalf("expected OSV finding resolved, got %+v", finding)
	}
	resp := buildOSVVulnResponse(finding, "widget-lib", "2.3.1")
	checks, _ := resp["version_checks"].([]vulnintel.GhsaAffected)
	if len(checks) != 1 || !checks[0].Affected {
		t.Fatalf("expected version_checks Affected=true for 2.3.1, got %+v", resp)
	}

	inRng, notAff, fixedVer, reasons := classifyOSVPackages("widget-lib", "2.4.0", finding.Packages)
	if inRng || !notAff || fixedVer != "2.4.0" || len(reasons) == 0 {
		t.Fatalf("expected 2.4.0 unaffected with fixedVer=2.4.0, got in=%v notAff=%v fixed=%q reasons=%v", inRng, notAff, fixedVer, reasons)
	}

	pkg, ok := parseGHSACriteriaPackage("ghsa:npm/widget-lib >= 2.0.0, < 2.4.0")
	if !ok || pkg.Name != "widget-lib" || pkg.Ecosystem != "npm" {
		t.Fatalf("parseGHSACriteriaPackage failed: ok=%v pkg=%+v", ok, pkg)
	}
}

func TestPlan1B_RemediationVerifyDualCriteriaSchemaAndConfinement(t *testing.T) {
	ts := NewToolSet(nil, "test")
	workDir := t.TempDir()
	runDir := t.TempDir()
	ts.SetRunDir(runDir)

	tool := ts.remediationVerifyDualCriteria()
	schemaBytes, err := json.Marshal(tool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	schemaStr := string(schemaBytes)
	for _, field := range []string{
		"enable_diff_fuzz", "corpus_dir", "pov_seed", "diff_mode",
		"diff_cli_args_template", "diff_max_inputs", "crash_trace",
		"benchmark_iterations", "benchmark_cpu_threshold_pct", "benchmark_rss_threshold_pct",
	} {
		if !strings.Contains(schemaStr, `"`+field+`"`) {
			t.Errorf("remediation_verify_dual_criteria schema missing field %q", field)
		}
	}

	srcFile := filepath.Join(runDir, "src.c")
	povFile := filepath.Join(runDir, "pov.py")
	_ = os.WriteFile(srcFile, []byte("int main() { return 0; }\n"), 0o644)
	_ = os.WriteFile(povFile, []byte("import sys\nsys.exit(1)\n"), 0o644)

	outsidePath := filepath.Join(t.TempDir(), "outside_secret")
	_ = os.WriteFile(outsidePath, []byte("secret"), 0o600)

	pp := guard.DefaultTaskPathPolicy(workDir, runDir, "", config.SecretDir(), "")
	ctx := guard.WithPathPolicy(context.Background(), pp)
	for _, field := range []string{"corpus_dir", "pov_seed", "benchmark_input_file"} {
		payloadMap := map[string]any{
			"source_file": srcFile,
			"pov_script":  povFile,
			"vuln_class":  "heap-buffer-overflow",
			field:         outsidePath,
		}
		raw, _ := json.Marshal(payloadMap)
		res, callErr := tool.Call(ctx, raw, nil)
		if callErr != nil {
			t.Fatalf("unexpected callErr for %s: %v", field, callErr)
		}
		if !strings.Contains(strings.ToLower(res.Flatten()), "error") && !strings.Contains(strings.ToLower(res.Flatten()), "blocked") && !strings.Contains(strings.ToLower(res.Flatten()), "escapes") {
			t.Fatalf("expected PathPolicy confinement failure for %s=%q, got %s", field, outsidePath, res.Flatten())
		}
	}
}

func TestPlan1B_PatchExecuteLoopMutationsPrereqCriteriaAndExtension(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login-prereq":
			http.SetCookie(w, &http.Cookie{Name: "session_tok", Value: "prereq_ok"})
			_, _ = w.Write([]byte("prereq ready"))
		case "/api/admin":
			_, _ = w.Write([]byte("denied"))
		case "/api/admin/bypass":
			ck, _ := r.Cookie("session_tok")
			if ck != nil && ck.Value == "prereq_ok" && r.Header.Get("X-Bypass-Hdr") == "allow" && r.URL.Query().Get("cmd") == "trigger_marker" {
				_, _ = w.Write([]byte("CUSTOM_EXPLOIT_MARKER_77"))
				return
			}
			_, _ = w.Write([]byte("denied"))
		default:
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()

	t.Cleanup(func() { config.ReloadSnapshot() })
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	config.ReloadSnapshot()

	runDir := t.TempDir()
	extDir := filepath.Join(runDir, "sample_ext")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(extDir, "manifest.json"), []byte(`{"manifest_version":3,"name":"TestExt","version":"1.0.0","permissions":["tabs","<all_urls>"]}`), 0o644)
	_ = os.WriteFile(filepath.Join(extDir, "content.js"), []byte(`window.addEventListener("message", e => { eval(e.data); });`), 0o644)

	ts := NewToolSet(nil, "test")
	ts.SetTaskID(881122)
	ts.SetRunDir(runDir)
	ts.SetProgramProfile(&db.ProgramProfile{
		ExploitationMode: db.ExploitationModeMaximumDestructive,
		Scope:            []string{"127.0.0.1"},
	})
	defer CloseTaskCRSRuntime(881122)

	drafts := []ExploitDraft{
		{
			DraftID:         "dr_http_mut",
			DraftKind:       "A_unpatched",
			Domain:          "web",
			VulnClass:       "generic_invariant",
			TargetRoute:     srv.URL + "/api/admin",
			Method:          "GET",
			Param:           "cmd",
			ParamIn:         "query",
			Payloads:        []string{"trigger_marker"},
			PathMutations:   []string{"/api/admin/bypass"},
			HeaderMutations: map[string]string{"X-Bypass-Hdr": "allow"},
			PrereqSteps: []map[string]any{
				{"step": 1, "method": "GET", "url": "/login-prereq"},
			},
			SuccessCriteria: "CUSTOM_EXPLOIT_MARKER_77",
			SymbolName:      "adminHandler",
		},
		{
			DraftID:     "dr_ext_audit",
			DraftKind:   "B_regression",
			Domain:      "browser_extension",
			VulnClass:   "XSS",
			TargetRoute: extDir,
			SymbolName:  "content.js",
		},
	}

	inBytes, _ := json.Marshal(map[string]any{
		"target_url":   srv.URL,
		"patch_status": "unpatched",
		"drafts":       drafts,
	})
	pp := guard.DefaultTaskPathPolicy(runDir, runDir, "", config.SecretDir(), "")
	ctx := guard.WithPathPolicy(context.Background(), pp)
	res, err := ts.patchExecuteLoop().Call(ctx, inBytes, nil)
	if err != nil {
		t.Fatalf("patchExecuteLoop call error: %v", err)
	}
	var out struct {
		Status     string           `json:"status"`
		Executions []map[string]any `json:"executions"`
	}
	if jerr := json.Unmarshal([]byte(res.Flatten()), &out); jerr != nil {
		t.Fatalf("unmarshal patchExecuteLoop result: %v (%s)", jerr, res.Flatten())
	}
	if len(out.Executions) != 2 {
		t.Fatalf("expected 2 draft executions, got %+v", out)
	}
	if out.Executions[0]["verdict"] != "pass" {
		t.Fatalf("expected HTTP draft with prereq+path+header+success_criteria to pass, got %+v", out.Executions[0])
	}
	if out.Executions[1]["status"] != "executed_extension_audit" {
		t.Fatalf("expected browser_extension draft to execute ext_acquire_and_audit, got %+v", out.Executions[1])
	}
}

func TestPlan1B_UpstreamDiffContext3AndProjectDirDetection(t *testing.T) {
	oldLines := []string{"l1", "l2", "l3", "l4", "old5", "l6", "l7", "l8", "l9"}
	newLines := []string{"l1", "l2", "l3", "l4", "new5", "l6", "l7", "l8", "l9"}
	diff := buildCompactUnifiedDiff("pkg/a.go", strings.Join(oldLines, "\n")+"\n", strings.Join(newLines, "\n")+"\n")
	if !strings.Contains(diff, " l2\n l3\n l4\n-old5\n+new5\n l6\n l7\n l8\n") {
		t.Fatalf("expected 3-line before/after context in unified diff, got:\n%s", diff)
	}

	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/test\n"), 0o644)
	ts := NewToolSet(nil, "test")
	ts.SetRunDir(workDir)
	if got := resolveLocalProjectDirForPatchDiff(context.Background(), ts, "", "", ""); got != workDir {
		t.Fatalf("expected projectDir %q detected from go.mod, got %q", workDir, got)
	}
}
