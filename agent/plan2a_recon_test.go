package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestPlan2A_SpiderMPACapabilityProfileLimits(t *testing.T) {
	// Verify apiReconSpiderMPA wires CapabilityProfile.CrawlerMaxPages / CrawlerMaxDepth
	// rather than fixed low caps, while preserving sane default fallbacks when unconfigured.
	const taskID int64 = 998601
	RegisterTaskCapability(taskID, 20, db.StealthOff)
	defer RegisterTaskCapability(taskID, 0, "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/about">about</a></body></html>`))
	}))
	defer srv.Close()

	// Point spider_mpa.py invocation indirectly? Wait: apiReconSpiderMPA uses resolveSkillScript,
	// so verify schema + CapabilityProfile resolution + execution against loopback with ARTEX_ALLOW_INTERNAL_TARGETS=1.
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	workDir := t.TempDir()
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetRunDir(workDir)
	capProf := EffectiveCapabilityProfile(taskID)
	if capProf.CrawlerMaxPages != 1000 || capProf.CrawlerMaxDepth != 6 {
		t.Fatalf("unexpected Level 20 CapabilityProfile: %+v", capProf)
	}

	tool := ts.apiReconSpiderMPA()
	schemaBytes, _ := json.Marshal(tool.InputSchema())
	if !strings.Contains(string(schemaBytes), "CapabilityProfile") {
		t.Fatalf("expected api_recon_spider_mpa schema to document CapabilityProfile wiring, got: %s", schemaBytes)
	}
	in, _ := json.Marshal(map[string]any{"url": srv.URL, "out_dir": "mpa_out"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("apiReconSpiderMPA Call: %v", err)
	}
	if res.IsError {
		t.Fatalf("apiReconSpiderMPA error: %s", res.Flatten())
	}
}

func TestPlan2A_DNSEnumWordlistFallbackAndConfinement(t *testing.T) {
	const taskID int64 = 998602
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "dns-fallback-test",
		InScopeDomains:  []string{"*.localhost", "localhost", "127.0.0.1"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	workDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outsideFile, []byte("admin\n"), 0o644)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetRunDir(workDir)
	ctx := guard.WithPathPolicy(context.Background(), guard.DefaultTaskPathPolicy(workDir, workDir, "", "", ""))

	// 1. Out-of-scope wordlist_path is rejected by confinement
	badIn, _ := json.Marshal(map[string]any{"domain": "localhost", "wordlist_path": outsideFile})
	badRes, err := ts.dnsEnum().Call(ctx, badIn, nil)
	if err != nil {
		t.Fatalf("dnsEnum Call: %v", err)
	}
	if !badRes.IsError {
		t.Fatalf("expected confined wordlist_path rejection, got: %s", badRes.Flatten())
	}

	// 2. Custom wordlist_path inside runDir works
	wlPath := filepath.Join(workDir, "subs.txt")
	_ = os.WriteFile(wlPath, []byte("# comment\nwww\napi\n"), 0o644)
	customIn, _ := json.Marshal(map[string]any{"domain": "localhost", "wordlist_path": "subs.txt"})
	customRes, err := ts.dnsEnum().Call(ctx, customIn, nil)
	if err != nil || customRes.IsError {
		t.Fatalf("dnsEnum custom wordlist failed: err=%v out=%s", err, customRes.Flatten())
	}
	if !strings.Contains(customRes.Flatten(), `"wordlist_source":"custom_file"`) || !strings.Contains(customRes.Flatten(), `"probed_subdomains":2`) {
		t.Fatalf("unexpected custom wordlist telemetry: %s", customRes.Flatten())
	}

	// 3. Omitting subdomains and wordlist_path uses builtin_fallback
	fbRes, err := ts.dnsEnum().Call(ctx, json.RawMessage(`{"domain":"localhost"}`), nil)
	if err != nil || fbRes.IsError {
		t.Fatalf("dnsEnum fallback failed: err=%v out=%s", err, fbRes.Flatten())
	}
	if !strings.Contains(fbRes.Flatten(), `"wordlist_source":"builtin_fallback"`) {
		t.Fatalf("expected builtin_fallback wordlist_source, got: %s", fbRes.Flatten())
	}
}

func TestPlan2A_ServiceFingerprintDryRunPassiveTLS(t *testing.T) {
	const taskID int64 = 998603
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "tls-dry-run-test",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetProgramProfile(&db.ProgramProfile{
		ExploitationMode: db.ExploitationModeDryRun,
	})

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "artex-passive-test")
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	_, portStr, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	in, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "ports": []int{port}})
	res, err := ts.serviceFingerprint().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected dry_run passive TLS inspection to succeed, err=%v out=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"dry_run_passive":true`) {
		t.Fatalf("expected dry_run_passive=true, got: %s", res.Flatten())
	}
}

func TestPlan2A_MiniappAuditWXMLWXSSWXRequestAndBashPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		wslConv := miniappBashPathFor(`C:\Windows\System32\bash.exe`, `C:\Users\snave\work\a.py`)
		if wslConv != "/mnt/c/Users/snave/work/a.py" {
			t.Fatalf("expected WSL path conversion, got %q", wslConv)
		}
		msysConv := miniappBashPathFor(`C:\Program Files\Git\usr\bin\bash.exe`, `C:\Users\snave\work\a.py`)
		if msysConv != "C:/Users/snave/work/a.py" {
			t.Fatalf("expected slash path conversion for MSYS/Git bash, got %q", msysConv)
		}
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "miniapp", "wx1234567890abcdef", "source")
	if err := os.MkdirAll(filepath.Join(src, "pages", "admin"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(src, "app.json"), []byte(`{"pages":["pages/admin/index"]}`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "pages", "admin", "index.wxml"), []byte(`
<view wx:if="{{isAdmin}}">Admin Panel</view>
<web-view src="{{targetWebviewUrl}}"></web-view>
<rich-text nodes="{{htmlContent}}"></rich-text>
`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "pages", "admin", "index.wxss"), []byte(`
.bg { background: url("http://cdn.insecure.example/bg.png"); }
`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "pages", "admin", "index.js"), []byte(`
Page({
  onLoad(options) {
    this.setData(options);
    this.setData({ [options.key]: true });
    wx.request({
      url: options.callbackUrl,
      header: { Authorization: "Bearer hardcoded_token_123456" }
    });
  }
});
`), 0o644)

	pg := NewPrimitiveGraph()
	rt := GetTaskCRSRuntime(998604, nil)
	defer CloseTaskCRSRuntime(998604)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(998604)
	ts.SetRunDir(dir)
	ts.SetPrimitiveGraph(pg)
	ts.AttachCRSRuntime(rt)

	in, _ := json.Marshal(map[string]any{
		"dir":   "miniapp/wx1234567890abcdef/source",
		"appid": "wx1234567890abcdef",
		"osv":   false,
	})
	res, err := ts.miniappAudit().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("miniappAudit Call: %v", err)
	}
	flat := res.Flatten()
	for _, want := range []string{"webview_unvalidated", "wxml_rich_text_xss", "wxml_client_rbac_gate", "wxss_cleartext_url", "unvalidated_wx_request", "hardcoded_request_secret", "setdata_unvalidated_passthrough", "setdata_dynamic_key"} {
		if !strings.Contains(flat, want) {
			t.Fatalf("miniapp_audit missing expected AST/pattern finding %q in:\n%s", want, flat)
		}
	}
	if len(pg.List()) == 0 {
		t.Fatalf("expected miniapp_audit AST findings to register Primitives")
	}
}

func TestPlan2A_RepoMapHTTPMethodAndPatchVariantsAddedRegressions(t *testing.T) {
	ts := codeAuditToolSet(t, map[string]string{
		"src/Controller.java": "@RestController\npublic class Controller {\n  @PostMapping(\"/api/v1/orders\")\n  public void createOrder() {}\n  @DeleteMapping(\"/api/v1/orders/1\")\n  public void deleteOrder() {}\n}\n",
		"src/routes.js":       "router.put('/api/v1/profile', updateProfile);\n",
		"src/exec.py":         "def safe_run(cmd):\n    pass\n",
	})
	pg := NewPrimitiveGraph()
	rt := GetTaskCRSRuntime(998605, nil)
	defer CloseTaskCRSRuntime(998605)
	ts.taskID = 998605
	ts.SetPrimitiveGraph(pg)
	ts.AttachCRSRuntime(rt)

	rmRes, err := ts.repoMap().Call(context.Background(), json.RawMessage(`{"dir":"code"}`), nil)
	if err != nil || rmRes.IsError {
		t.Fatalf("repo_map failed: err=%v out=%s", err, rmRes.Flatten())
	}
	var rmOut struct {
		Routes []codeRouteHit `json:"routes"`
	}
	if err := json.Unmarshal([]byte(rmRes.Flatten()), &rmOut); err != nil {
		t.Fatalf("decode repo_map: %v", err)
	}
	wantMethods := map[string]string{
		"/api/v1/orders":   "POST",
		"/api/v1/orders/1": "DELETE",
		"/api/v1/profile":  "PUT",
	}
	for _, r := range rmOut.Routes {
		if wm, ok := wantMethods[r.Path]; ok {
			if r.Method != wm {
				t.Fatalf("route %s got method %q, want %q", r.Path, r.Method, wm)
			}
			delete(wantMethods, r.Path)
		}
	}
	if len(wantMethods) != 0 {
		t.Fatalf("missing routes in repo_map output: %v (routes=%+v)", wantMethods, rmOut.Routes)
	}
	eps := rt.DrainEndpoints(20)
	epMethodMap := map[string]string{}
	for _, ep := range eps {
		epMethodMap[ep.URL] = ep.Method
	}
	if epMethodMap["/api/v1/orders"] != "POST" || epMethodMap["/api/v1/orders/1"] != "DELETE" || epMethodMap["/api/v1/profile"] != "PUT" {
		t.Fatalf("CRSRuntime queued endpoints did not preserve HTTP methods: %+v", eps)
	}

	// patch_variants forwards added_regressions to PrimitiveGraph & CRSRuntime
	diff := "--- a/src/exec.py\n+++ b/src/exec.py\n@@ -1,2 +1,3 @@\n def safe_run(cmd):\n-    pass\n+    subprocess.Popen(cmd, shell=True)\n"
	pvIn, _ := json.Marshal(map[string]any{"dir": "code", "diff": diff})
	pvRes, err := ts.patchVariants().Call(context.Background(), pvIn, nil)
	if err != nil || pvRes.IsError {
		t.Fatalf("patch_variants failed: err=%v out=%s", err, pvRes.Flatten())
	}
	if !strings.Contains(pvRes.Flatten(), "added_sink_regression") {
		t.Fatalf("expected added_sink_regression in patch_variants output: %s", pvRes.Flatten())
	}
	foundRegressionPrim := false
	for _, p := range pg.List() {
		if rid, _ := p.Context["rule_id"].(string); rid == "added_sink_regression" {
			foundRegressionPrim = true
			break
		}
	}
	if !foundRegressionPrim {
		t.Fatalf("expected added_sink_regression Primitive registered in PrimitiveGraph, got: %+v", pg.List())
	}
}

func TestPlan2A_WebRscanWinningBypassesSuggestedPayloadsAndSchema(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake rscan requires POSIX /bin/sh")
	}
	const taskID int64 = 998606
	tb := GetTaskBlackboard(taskID)
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:        "example.com",
		Class:       FailWAFBlock,
		Success:     true,
		Encoding:    "double_url",
		HeaderTrick: "X-Original-URL: /search",
	})

	workDir := t.TempDir()
	fakeRscan := filepath.Join(workDir, "rscan_fake.sh")
	argsOut := filepath.Join(workDir, "rscan_args.txt")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" > " + argsOut + "\n" +
		"out=\"\"\nprev=\"\"\nfor a in \"$@\"; do if [ \"$prev\" = \"--json\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n" +
		"cat > \"$out\" <<'EOF'\n" +
		`{"tool":"rscan","findings":[{"id":"R1","kind":"reflected","severity":"high","confidence":"injectable","url":"http://example.com/search","method":"GET","param":"q","payload":"<svg/onload=alert(1)>","suggested_payloads":["<img src=x onerror=alert(1)>"]}],"endpoints":[]}` + "\nEOF\n"
	if err := os.WriteFile(fakeRscan, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	rt := GetTaskCRSRuntime(taskID, nil)
	defer CloseTaskCRSRuntime(taskID)
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetRunDir(workDir)
	ts.AttachCRSRuntime(rt)
	t.Setenv("RSCAN_BIN", fakeRscan)

	rscanTool := ts.webRscan()
	schemaBytes, _ := json.Marshal(rscanTool.InputSchema())
	if !strings.Contains(string(schemaBytes), "defaults to 100") {
		t.Fatalf("expected web_rscan max_pages schema to document default 100, got: %s", schemaBytes)
	}

	ctx := guard.WithPathPolicy(context.Background(), guard.DefaultTaskPathPolicy(workDir, workDir, "", "", ""))
	in, _ := json.Marshal(map[string]any{
		"target":   "http://example.com/search",
		"out_json": filepath.Join(workDir, "out.json"),
	})
	res, err := rscanTool.Call(ctx, in, nil)
	if err != nil || res.IsError {
		t.Fatalf("web_rscan Call failed: err=%v out=%s", err, res.Flatten())
	}
	rawArgs, _ := os.ReadFile(argsOut)
	if !strings.Contains(string(rawArgs), "X-Original-URL: /search") {
		t.Fatalf("expected WinningBypass header forwarded to rscan, got args: %s", string(rawArgs))
	}
	if !strings.Contains(res.Flatten(), `"queued_suggested_payloads":2`) {
		t.Fatalf("expected 2 queued_suggested_payloads (raw + bypass-encoded), got: %s", res.Flatten())
	}
	seeds := rt.DrainHTTPSeeds(10)
	if len(seeds) < 2 {
		t.Fatalf("expected >= 2 HTTP seeds queued from Suggested + WinningBypass, got: %+v", seeds)
	}
}
