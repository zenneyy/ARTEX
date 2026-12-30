package agent

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestFullDepth_CloudK8sAndMobileModeGates(t *testing.T) {
	ctx := context.Background()

	// k8s_surface_audit c2_session_id gate: blocked under dry_run & explicit non_destructive; allowed under maximum_destructive.
	tsDry := NewToolSet(nil, t.TempDir())
	tsDry.SetTaskID(8101)
	tsDry.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	res, err := tsDry.k8sSurfaceAudit().Call(ctx, json.RawMessage(`{"c2_session_id":7}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "dry-run") {
		t.Fatalf("expected dry_run block for k8s_surface_audit c2_session_id, got err=%v res=%q", err, res.Flatten())
	}

	tsNon := NewToolSet(nil, t.TempDir())
	tsNon.SetTaskID(8102)
	tsNon.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeNonDestructive})
	res, err = tsNon.k8sSurfaceAudit().Call(ctx, json.RawMessage(`{"c2_session_id":7}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "non_destructive") {
		t.Fatalf("expected non_destructive block for k8s_surface_audit c2_session_id, got err=%v res=%q", err, res.Flatten())
	}

	tsMax := NewToolSet(nil, t.TempDir())
	tsMax.SetTaskID(8103)
	tsMax.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeMaximumDestructive})
	res, err = tsMax.k8sSurfaceAudit().Call(ctx, json.RawMessage(`{"c2_session_id":7}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), "原生 C2 会话不可用") {
		t.Fatalf("expected maximum_destructive to clear RoE gate and hit nativeC2 nil check, got err=%v res=%q", err, res.Flatten())
	}

	// Read-only k8s_surface_audit introspection commands must be allowed under non_destructive,
	// blocked under dry_run, and mutating commands must remain blocked under non_destructive.
	res, err = tsDry.k8sSurfaceAudit().Call(ctx, json.RawMessage(`{"command":"id"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "dry-run") {
		t.Fatalf("expected dry_run block for k8s_surface_audit command, got err=%v res=%q", err, res.Flatten())
	}
	res, err = tsNon.k8sSurfaceAudit().Call(ctx, json.RawMessage(`{"command":"kubectl delete pod api-0"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "non_destructive") {
		t.Fatalf("expected non_destructive block for mutating kubectl delete, got err=%v res=%q", err, res.Flatten())
	}
	res, err = tsNon.k8sSurfaceAudit().Call(ctx, json.RawMessage(`{"command":"id"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("expected non_destructive to allow read-only k8s_surface_audit id, got err=%v res=%q", err, res.Flatten())
	}
	if _, ok := parseReadOnlyK8sIntrospection("kubectl auth can-i --list"); !ok {
		t.Fatal("expected kubectl auth can-i --list to be accepted as read-only introspection")
	}
	if _, ok := parseReadOnlyK8sIntrospection("kubectl get pods -n default"); !ok {
		t.Fatal("expected kubectl get pods to be accepted as read-only introspection")
	}
	if _, ok := parseReadOnlyK8sIntrospection("kubectl describe pod api-0"); !ok {
		t.Fatal("expected kubectl describe pod to be accepted as read-only introspection")
	}
	if _, ok := parseReadOnlyK8sIntrospection("cat /proc/self/status"); !ok {
		t.Fatal("expected cat /proc/self/status to be accepted as read-only introspection")
	}
	if _, ok := parseReadOnlyK8sIntrospection("kubectl exec -it api-0 -- sh"); ok {
		t.Fatal("expected kubectl exec to be rejected by read-only introspection parser")
	}

	// mobile_frida_hook remote attach gate: blocks dry_run & explicit non_destructive; clears under maximum_destructive.
	res, _ = tsNon.mobileFridaHook().Call(ctx, json.RawMessage(`{"package":"com.example.app","remote":"127.0.0.1:27042"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "non_destructive") {
		t.Fatalf("expected non_destructive block for remote frida hook, got %q", res.Flatten())
	}
	res, _ = tsDry.mobileAPKAudit().Call(ctx, json.RawMessage(`{"apk_path":"app.apk","run_adb":true}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "dry-run") {
		t.Fatalf("expected dry_run block for mobile_apk_audit --run-adb, got %q", res.Flatten())
	}

	// Verify recordAPKExportedPrimitives persists exported_components + deep_links into PrimitiveGraph.
	pg := NewPrimitiveGraph()
	tsMax.SetPrimitiveGraph(pg)
	nRecorded := recordAPKExportedPrimitives(tsMax, 42, "com.example.wallet", map[string]any{
		"exported_components": []any{
			map[string]any{"kind": "activity", "name": "com.example.wallet.WebViewActivity"},
			map[string]any{"kind": "provider", "authorities": "com.example.wallet.files"},
		},
		"deep_links": []any{"wallet://pay?to=1"},
	})
	if nRecorded != 3 || len(pg.List()) != 3 {
		t.Fatalf("expected 3 mobile IPC primitives recorded, got n=%d graph=%d", nRecorded, len(pg.List()))
	}
}

func TestFullDepth_PatchExecuteLoopModeGating(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// Helper test for read-only standalone CLI allowlist under non_destructive.
	if !isSafeStandaloneInspectCmd([]string{"adb", "shell", "content", "query", "--uri", "content://com.example/"}) {
		t.Fatal("expected read-only adb content query to be safe")
	}
	if !isSafeStandaloneInspectCmd([]string{"kubectl", "auth", "can-i", "--list"}) {
		t.Fatal("expected kubectl auth can-i to be safe")
	}
	if !isSafeStandaloneInspectCmd([]string{"aws", "sts", "get-caller-identity"}) {
		t.Fatal("expected aws sts get-caller-identity to be safe")
	}
	if isSafeStandaloneInspectCmd([]string{"adb", "shell", "am", "start", "-n", "com.example/.Main"}) {
		t.Fatal("expected adb shell am start to be treated as mutating/blocked under non_destructive")
	}
	if isSafeStandaloneInspectCmd([]string{"kubectl", "delete", "pod", "api-0"}) {
		t.Fatal("expected kubectl delete to be blocked under non_destructive")
	}

	// Verify next_actions helper emits orthogonal escalation guidance per FailureClass.
	if na := patchNextActionsForFailure(FailCSPOrSinkBlocked, srv.URL); len(na) == 0 || na[0]["tool"] != "web_rscan" {
		t.Fatalf("expected CSP/Sink next_actions routing to web_rscan, got %#v", na)
	}
	if na := patchNextActionsForFailure(FailSchemaReject, srv.URL); len(na) == 0 || na[0]["tool"] != "api_fuzz_start_daemon" {
		t.Fatalf("expected schema reject next_actions routing to api_fuzz_start_daemon, got %#v", na)
	}

	draftInput := map[string]any{
		"target_url":   srv.URL,
		"patch_status": "unknown",
		"drafts": []map[string]any{
			{
				"draft_id":       "dr_dest_1",
				"draft_kind":     "B_regression",
				"domain":         "api_schema",
				"vuln_class":     "auth",
				"target_route":   "/account/delete",
				"method":         "POST",
				"standalone_cmd": "kubectl delete pod target-0",
			},
		},
	}
	rawIn, _ := json.Marshal(draftInput)

	setupLoopTask := func(tid int64) *ToolSet {
		ts := NewToolSet(nil, t.TempDir())
		ts.SetTaskID(tid)
		if gov := getOrInitTaskBountyGovernor(tid); gov != nil {
			_ = gov.SetPolicy(guard.BountyScopePolicy{
				ProgramName:        "PatchLoopLab",
				InScopeDomains:     []string{"*"},
				DisallowPrivateIPs: false,
				AllowPrivateLab:    true,
			})
		}
		t.Cleanup(func() {
			RegisterTaskProgramProfile(tid, nil)
			ConfigureProgramRPS(tid, 0)
		})
		return ts
	}

	// 1) non_destructive: blocks /account/delete POST & kubectl delete standalone command cleanly.
	tsNon := setupLoopTask(88301)
	tsNon.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeNonDestructive})
	resNon, err := tsNon.patchExecuteLoop().Call(ctx, rawIn, nil)
	if err != nil || resNon.IsError {
		t.Fatalf("unexpected error in non_destructive patchExecuteLoop: err=%v out=%q", err, resNon.Flatten())
	}
	var outNon map[string]any
	if err := json.Unmarshal([]byte(resNon.Flatten()), &outNon); err != nil {
		t.Fatalf("decode non_destructive output: %v", err)
	}
	if outNon["exploitation_mode"] != db.ExploitationModeNonDestructive {
		t.Fatalf("expected non_destructive mode reported, got %v", outNon["exploitation_mode"])
	}
	execsNon, _ := outNon["executions"].([]any)
	if len(execsNon) != 1 || execsNon[0].(map[string]any)["status"] != "skipped_non_destructive" {
		t.Fatalf("expected skipped_non_destructive on /account/delete, got %#v", execsNon)
	}

	// 2) dry_run: skips unsafe POST cleanly.
	tsDry := setupLoopTask(88302)
	tsDry.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	resDry, err := tsDry.patchExecuteLoop().Call(ctx, rawIn, nil)
	if err != nil || resDry.IsError {
		t.Fatalf("unexpected error in dry_run patchExecuteLoop: err=%v out=%q", err, resDry.Flatten())
	}
	var outDry map[string]any
	_ = json.Unmarshal([]byte(resDry.Flatten()), &outDry)
	execsDry, _ := outDry["executions"].([]any)
	if len(execsDry) != 1 || execsDry[0].(map[string]any)["status"] != "skipped_dry_run" {
		t.Fatalf("expected skipped_dry_run, got %#v", execsDry)
	}

	// 3) maximum_destructive: executes mutating /account/delete draft cleanly (neither skipped_non_destructive nor skipped_dry_run).
	tsMax := setupLoopTask(88303)
	tsMax.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeMaximumDestructive})
	resMax, err := tsMax.patchExecuteLoop().Call(ctx, rawIn, nil)
	if err != nil || resMax.IsError {
		t.Fatalf("unexpected error in maximum_destructive patchExecuteLoop: err=%v out=%q", err, resMax.Flatten())
	}
	var outMax map[string]any
	_ = json.Unmarshal([]byte(resMax.Flatten()), &outMax)
	if outMax["exploitation_mode"] != db.ExploitationModeMaximumDestructive {
		t.Fatalf("expected maximum_destructive mode reported, got %v", outMax["exploitation_mode"])
	}
	execsMax, _ := outMax["executions"].([]any)
	if len(execsMax) != 1 || execsMax[0].(map[string]any)["status"] != nil {
		t.Fatalf("expected maximum_destructive draft to execute rather than skip, got %#v", execsMax)
	}
}

func TestFullDepth_PatchDraftsOODAAndAPITriageClosure(t *testing.T) {
	ctx := context.Background()
	ts := NewToolSet(nil, t.TempDir())
	ts.SetTaskID(8201)
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeNonDestructive})
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)

	rawDraftReq, _ := json.Marshal(map[string]any{
		"target_base_url": "https://api.example.com",
		"findings": []map[string]any{
			{
				"finding_kind":        "schema_drift",
				"domain_kind":         "api_schema",
				"symbol_name":         "PUT /v1/users/role",
				"route_or_entrypoint": "/v1/users/role",
				"sink_class":          "AUTHZ",
			},
			{
				"finding_kind":        "iam_widening",
				"domain_kind":         "cloud_iac",
				"symbol_name":         "aws_iam_role.admin",
				"route_or_entrypoint": "arn:aws:iam::123456789012:role/Admin",
				"sink_class":          "AUTHZ",
			},
		},
	})
	dRes, err := ts.patchDraftExploits().Call(ctx, rawDraftReq, nil)
	if err != nil || dRes.IsError {
		t.Fatalf("patch_draft_exploits failed: err=%v out=%q", err, dRes.Flatten())
	}
	var dOut map[string]any
	if err := json.Unmarshal([]byte(dRes.Flatten()), &dOut); err != nil {
		t.Fatalf("unmarshal draft output: %v", err)
	}
	if dOut["exploitation_mode"] != db.ExploitationModeNonDestructive {
		t.Fatalf("expected exploitation_mode in draft output, got %v", dOut["exploitation_mode"])
	}
	if len(pg.List()) < 2 {
		t.Fatalf("expected inferred PATCH_DRAFT primitives persisted to PrimitiveGraph, got %d", len(pg.List()))
	}
	draftsArr, _ := dOut["drafts"].([]any)
	if len(draftsArr) == 0 {
		t.Fatal("expected generated drafts")
	}
	firstDraft := draftsArr[0].(map[string]any)
	recTools, _ := firstDraft["recommended_tools"].([]any)
	if len(recTools) == 0 {
		t.Fatalf("expected domain-specific recommended_tools on draft, got %#v", firstDraft)
	}

	// Verify OODA non-idle guarantees for Mobile, Cloud, Patch Diff, and Unpatched SBOM states.
	taskID := int64(8202)
	rt := GetTaskCRSRuntime(taskID, nil)
	snap := BlackboardSnapshot{TotalPrimitives: 1}
	rt.QueueMobileTarget(CRSMobileTarget{Path: "/tmp/app.apk", Source: "test"})
	decMob := NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, snap, 0, 0, 0, 0)
	if decMob.CurrentState != StateAttackSurfaceDiscovery || !strings.Contains(decMob.SuggestedGoal, "mobile_apk_audit") {
		t.Fatalf("expected OODA pivot for pending mobile targets, got %#v", decMob)
	}
	rt.DrainMobileTargets(10)

	rt.QueueCloudSurface(CRSCloudSurface{Kind: "k8s", Target: "https://k8s.example.com:6443", Provider: "k8s"})
	decCloud := NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, snap, 0, 0, 0, 0)
	if decCloud.CurrentState != StateAttackSurfaceDiscovery || !strings.Contains(decCloud.SuggestedGoal, "cloud_audit_surface") {
		t.Fatalf("expected OODA pivot for pending cloud surfaces, got %#v", decCloud)
	}
	rt.DrainCloudSurfaces(10)

	decDiff := NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, snap, 0, 0, 2, 0)
	if decDiff.CurrentState != StateAttackSurfaceDiscovery || decDiff.TargetSpecialist != RoleExploitArchitect {
		t.Fatalf("expected OODA pivot to RoleExploitArchitect for pending patch diffs, got %#v", decDiff)
	}

	decSBOM := NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, snap, 0, 0, 0, 3)
	if decSBOM.CurrentState != StateAttackSurfaceDiscovery || decSBOM.TargetSpecialist != RoleStaticResearch {
		t.Fatalf("expected OODA pivot to RoleStaticResearch for unpatched SBOMs, got %#v", decSBOM)
	}

	// Verify api_fuzz_triage_anomaly blocks unsafe method replay under dry_run.
	tsAPIDry := NewToolSet(nil, t.TempDir())
	tsAPIDry.SetTaskID(8203)
	tsAPIDry.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	mgr := tsAPIDry.APIFuzzMgr()
	mgr.mu.Lock()
	mgr.sessions["s1"] = &managedAPIFuzzSession{
		sessionID: "s1",
		anomalies: []APIFuzzAnomaly{
			{ID: "a1", OracleType: "bfla_auth_bypass", Method: "POST", URL: "https://api.example.com/v1/admin", Status: 200},
		},
	}
	mgr.mu.Unlock()
	tRes, err := tsAPIDry.apiFuzzTriageAnomaly().Call(ctx, json.RawMessage(`{"session_id":"s1"}`), nil)
	if err != nil || tRes.IsError {
		t.Fatalf("unexpected error in apiFuzzTriageAnomaly dry_run: err=%v out=%q", err, tRes.Flatten())
	}
	var tOut map[string]any
	_ = json.Unmarshal([]byte(tRes.Flatten()), &tOut)
	triaged, _ := tOut["triaged"].([]any)
	if len(triaged) != 1 || triaged[0].(map[string]any)["skipped_reason"] != "skipped_dry_run_unsafe_method" {
		t.Fatalf("expected skipped_dry_run_unsafe_method on POST replay, got %#v", triaged)
	}
}

func TestPatchUpstreamResolver_ThreeTierAndVersionSignals(t *testing.T) {
	// 1. ExtractPageVersionSignals covers WP plugins, themes, JS bundles, OpenAPI specs, APK links.
	html := `
<html>
  <link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8.1">
  <script src="/wp-content/themes/custom-theme/app.js?ver=1.4.2"></script>
  <script src="/static/chunk-main.8af21.js?v=2.0.1"></script>
  <a href="/v3/api-docs">OpenAPI</a>
  <a href="https://app.example.com/downloads/mobile-v2.apk">Android App</a>
</html>`
	hdr := http.Header{}
	hdr.Set("X-Envoy-Upstream-Service-Time", "14")
	hdr.Set("Liferay-Portal", "Liferay Community Edition Portal 7.4.3.132 GA132")

	sigs := ExtractPageVersionSignals("https://app.example.com/", hdr, html)
	found := map[string]ExtractedTechSignal{}
	for _, s := range sigs {
		found[s.Ecosystem+":"+s.Product] = s
	}
	if s, ok := found["wp_plugin:contact-form-7"]; !ok || s.Version != "5.8.1" {
		t.Fatalf("expected wp_plugin contact-form-7 5.8.1, got %#v", sigs)
	}
	if _, ok := found["api_schema:openapi"]; !ok {
		t.Fatalf("expected api_schema:openapi signal, got %#v", sigs)
	}
	if _, ok := found["android_apk:mobile-v2.apk"]; !ok {
		t.Fatalf("expected android_apk signal, got %#v", sigs)
	}
	if _, ok := found["k8s:envoy"]; !ok {
		t.Fatalf("expected k8s:envoy header signal, got %#v", sigs)
	}

	// 2. Tier 1 URL normalization + host allowlist enforcement.
	pURL, kind, ok := normalizeUpstreamPatchURL("https://github.com/org/repo/commit/abcdef1234567")
	if !ok || pURL != "https://github.com/org/repo/commit/abcdef1234567.patch" || kind != "github_commit" {
		t.Fatalf("unexpected github normalization: ok=%v kind=%s url=%s", ok, kind, pURL)
	}
	pURL, _, ok = normalizeUpstreamPatchURL("https://plugins.trac.wordpress.org/changeset/3123456/")
	if !ok || !strings.Contains(pURL, "format=diff") {
		t.Fatalf("unexpected wp trac normalization: ok=%v url=%s", ok, pURL)
	}
	if _, _, ok = normalizeUpstreamPatchURL("http://github.com/org/repo/commit/abcdef1"); ok {
		t.Fatal("expected insecure http:// upstream URL to be rejected")
	}
	if _, _, ok = normalizeUpstreamPatchURL("https://evil.example.com/commit/abcdef1.patch"); ok {
		t.Fatal("expected non-allowlisted host to be rejected")
	}
	refs := ExtractPatchRefCandidates([]string{
		"https://nvd.nist.gov/vuln/detail/CVE-2025-1",
		"https://github.com/org/repo/pull/42",
		"https://github.com/org/repo/pull/42",
	})
	if len(refs) != 1 || refs[0] != "https://github.com/org/repo/pull/42.patch" {
		t.Fatalf("expected deduplicated github PR .patch candidate, got %#v", refs)
	}

	// 3. Tier 2 safe zip extraction blocks zip-slip and diffSourceTrees builds accurate diff.
	buildZip := func(files map[string]string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range files {
			fw, _ := zw.Create(name)
			_, _ = fw.Write([]byte(body))
		}
		_ = zw.Close()
		return buf.Bytes()
	}
	oldZip := buildZip(map[string]string{
		"my-plugin/handler.php": "<?php\n$id = $_GET['id'];\nquery($id);\n",
		"../../etc/passwd":      "root:x:0:0::/root:/bin/bash",
	})
	newZip := buildZip(map[string]string{
		"my-plugin/handler.php": "<?php\nif (!current_user_can('manage_options')) { wp_die('forbidden'); }\n$id = intval($_GET['id']);\nquery($id);\n",
	})
	tmpRoot := t.TempDir()
	oldDir := filepath.Join(tmpRoot, "old")
	newDir := filepath.Join(tmpRoot, "new")
	_ = os.MkdirAll(oldDir, 0o750)
	_ = os.MkdirAll(newDir, 0o750)
	if _, err := safeExtractZipBytes(oldZip, oldDir); err != nil {
		t.Fatalf("safeExtractZipBytes old failed: %v", err)
	}
	if _, err := safeExtractZipBytes(newZip, newDir); err != nil {
		t.Fatalf("safeExtractZipBytes new failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpRoot, "etc", "passwd")); err == nil {
		t.Fatal("zip-slip traversal path must NEVER be created")
	}
	diff := diffSourceTrees(oldDir, newDir, 64<<10)
	if !strings.Contains(diff, "--- a/handler.php") || !strings.Contains(diff, "+if (!current_user_can('manage_options'))") {
		t.Fatalf("expected clean unified diff across normalized plugin directories, got:\n%s", diff)
	}

	// 4. Tier 2 safe tar.gz extraction blocks tar-slip traversal while extracting clean JS files.
	var tgzBuf bytes.Buffer
	gzw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gzw)
	writeTarEntry := func(name, body string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	writeTarEntry("package/index.js", "module.exports = function() { return 1; };")
	writeTarEntry("../../etc/shadow", "root:*:0:0")
	_ = tw.Close()
	_ = gzw.Close()
	tgzDir := filepath.Join(tmpRoot, "tgz")
	_ = os.MkdirAll(tgzDir, 0o750)
	if n, err := safeExtractTarGzBytes(tgzBuf.Bytes(), tgzDir); err != nil || n != 1 {
		t.Fatalf("expected 1 safe JS file extracted from tar.gz, got n=%d err=%v", n, err)
	}
	if _, err := os.Stat(filepath.Join(tmpRoot, "etc", "shadow")); err == nil {
		t.Fatal("tar-slip traversal path must NEVER be created")
	}

	// 5. Tier 3 dual-APK old_file / new_file extraction & semantic_diff_engine.py execution.
	workDir := t.TempDir()
	runSub := filepath.Join(workDir, "i1")
	upSub := filepath.Join(workDir, "uploads")
	_ = os.MkdirAll(runSub, 0o750)
	_ = os.MkdirAll(upSub, 0o750)
	apkOld := filepath.Join(upSub, "app-v1.apk")
	apkNew := filepath.Join(upSub, "app-v2.apk")
	_ = os.WriteFile(apkOld, buildZip(map[string]string{
		"AndroidManifest.xml": `<manifest package="com.demo.app"><application><activity android:name=".DebugActivity" android:exported="false"/></application></manifest>`,
	}), 0o640)
	_ = os.WriteFile(apkNew, buildZip(map[string]string{
		"AndroidManifest.xml": `<manifest package="com.demo.app"><application><activity android:name=".DebugActivity" android:exported="true"/></application></manifest>`,
	}), 0o640)
	tsTier3 := NewToolSet(nil, "tier3-test")
	tsTier3.SetRunDir(runSub)
	tier3In, _ := json.Marshal(map[string]any{
		"product":  "com.demo.app",
		"old_file": apkOld,
		"new_file": apkNew,
	})
	t3Res, err := tsTier3.patchResolveUpstreamDiff().Call(context.Background(), tier3In, nil)
	if err != nil || t3Res.IsError {
		t.Fatalf("Tier 3 dual-APK patch_resolve_upstream_diff failed: err=%v out=%q", err, t3Res.Flatten())
	}
	var t3Out map[string]any
	if err := json.Unmarshal([]byte(t3Res.Flatten()), &t3Out); err != nil {
		t.Fatalf("decode Tier 3 output: %v", err)
	}
	if t3Out["status"] != "resolved" || t3Out["resolution_tier"] != "tier3_artifact_diff" || t3Out["domain_kind"] != "android_apk" {
		t.Fatalf("unexpected Tier 3 dual-APK resolution summary: %#v", t3Out)
	}
}

func TestFullDepth_PatchExecuteLoopStage4AdaptationLiveHTTP(t *testing.T) {
	ctx := context.Background()
	var sawCookieHeader, sawFormPivot bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth-check":
			if strings.Contains(r.Header.Get("Cookie"), "sid=live_cookie") {
				sawCookieHeader = true
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session expired"}`))
		case "/schema-check":
			if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
				sawFormPivot = true
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":true}`))
				return
			}
			w.WriteHeader(http.StatusUnsupportedMediaType)
			_, _ = w.Write([]byte(`{"error":"unsupported content-type"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tid := int64(88310)
	ts := NewToolSet(nil, t.TempDir())
	ts.SetTaskID(tid)
	if gov := getOrInitTaskBountyGovernor(tid); gov != nil {
		_ = gov.SetPolicy(guard.BountyScopePolicy{
			ProgramName:        "Stage4AdaptLab",
			InScopeDomains:     []string{"*"},
			DisallowPrivateIPs: false,
			AllowPrivateLab:    true,
		})
	}
	rt := GetTaskCRSRuntime(tid, nil)
	rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "cookie", Value: "sid=live_cookie"})
	t.Cleanup(func() {
		RegisterTaskProgramProfile(tid, nil)
		ConfigureProgramRPS(tid, 0)
	})
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeMaximumDestructive})

	rawIn, _ := json.Marshal(map[string]any{
		"target_url":   srv.URL,
		"patch_status": "unknown",
		"drafts": []map[string]any{
			{
				"draft_id":     "dr_auth_adapt",
				"draft_kind":   "B_regression",
				"domain":       "api_schema",
				"vuln_class":   "auth",
				"target_route": "/auth-check",
				"method":       "GET",
			},
			{
				"draft_id":     "dr_ct_adapt",
				"draft_kind":   "B_regression",
				"domain":       "api_schema",
				"vuln_class":   "auth",
				"target_route": "/schema-check",
				"method":       "POST",
				"param":        "role",
				"param_in":     "json",
			},
		},
	})
	res, err := ts.patchExecuteLoop().Call(ctx, rawIn, nil)
	if err != nil || res.IsError {
		t.Fatalf("Stage 4 adaptation loop failed: err=%v out=%q", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal Stage 4 output: %v", err)
	}
	execs, _ := out["executions"].([]any)
	if len(execs) != 2 {
		t.Fatalf("expected 2 draft executions, got %d", len(execs))
	}
	authAdapted := execs[0].(map[string]any)["adapted_stages"]
	ctAdapted := execs[1].(map[string]any)["adapted_stages"]
	authJSON, _ := json.Marshal(authAdapted)
	ctJSON, _ := json.Marshal(ctAdapted)
	if !strings.Contains(string(authJSON), "auth_refresh_in_loop") || !sawCookieHeader {
		t.Fatalf("expected FailAuthStale cookie refresh pivot (sawCookie=%v, stages=%s)", sawCookieHeader, string(authJSON))
	}
	if !strings.Contains(string(ctJSON), "content_type_schema_pivot") || !sawFormPivot {
		t.Fatalf("expected FailContentTypeReject form pivot (sawForm=%v, stages=%s)", sawFormPivot, string(ctJSON))
	}
}

func TestFullDepth_ConsumeMobileCloudAndOODAMetricsPreservation(t *testing.T) {
	tid := int64(88311)
	rt := GetTaskCRSRuntime(tid, nil)
	rt.QueueMobileTarget(CRSMobileTarget{URL: "https://example.com/builds/demo.apk", Package: "com.example.demo", Source: "test"})
	rt.QueueMobileTarget(CRSMobileTarget{URL: "https://example.com/builds/other.apk", Package: "com.example.other", Source: "test"})
	if removed := rt.ConsumeMobileTarget("/tmp/work/demo.apk", "com.example.demo"); removed != 1 {
		t.Fatalf("expected 1 mobile target consumed, got %d", removed)
	}
	remMobile := rt.PeekMobileTargets()
	if len(remMobile) != 1 || remMobile[0].Package != "com.example.other" {
		t.Fatalf("expected only com.example.other remaining in mobile queue, got %+v", remMobile)
	}

	rt.QueueCloudSurface(CRSCloudSurface{Kind: "k8s", Provider: "k8s", Target: "https://k8s.example.com:6443", Source: "test"})
	rt.QueueCloudSurface(CRSCloudSurface{Kind: "storage", Provider: "aws", Target: "https://bucket2.s3.amazonaws.com", Source: "test"})
	if removed := rt.ConsumeCloudSurface("k8s.example.com:6443", "https://k8s.example.com:6443"); removed != 1 {
		t.Fatalf("expected 1 cloud surface consumed, got %d", removed)
	}
	remCloud := rt.PeekCloudSurfaces()
	if len(remCloud) != 1 || remCloud[0].Target != "https://bucket2.s3.amazonaws.com" {
		t.Fatalf("expected only bucket2 remaining in cloud queue, got %+v", remCloud)
	}

	ts := NewToolSet(nil, "ooda-patch-preserve")
	tidOODA := int64(88312)
	ts.SetTaskID(tidOODA)
	ts.persistPrimitive(0, Primitive{
		Class:      ClassInfoLeak,
		Name:       "Already consumed primitive for OODA ExploitVerified transition",
		Confidence: "verified",
		State:      "consumed",
	}, false)
	overviewData := map[string]any{
		"frontier_open": 0,
		"running_count": 0,
		"patch_watch": map[string]any{
			"pending_patch_diffs":  2,
			"unpatched_sbom_count": 1,
		},
	}
	ts.recordPlanningRound(overviewData)
	dec, ok := overviewData["ooda"].(OODADecision)
	if !ok {
		t.Fatalf("expected OODADecision in overviewData[\"ooda\"], got %T", overviewData["ooda"])
	}
	if !strings.Contains(dec.SuggestedGoal, "patch_execute_loop") && !strings.Contains(dec.Reasoning, "patch diff") {
		t.Fatalf("expected recordPlanningRound to preserve pendingPatchDiffs in OODA decision, got %+v", dec)
	}
}
