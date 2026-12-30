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
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/listener"
)

func findNamedTool(t *testing.T, ts *ToolSet, name string) func(context.Context, json.RawMessage) (string, error) {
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

func TestHexStrike_Phase4DomainToolsBridgeAndAdaptiveParams(t *testing.T) {
	dir := t.TempDir()
	pp := guard.DefaultTaskPathPolicy(dir, dir, "", "", "")
	ctx := guard.WithPathPolicy(context.Background(), pp)

	ts := NewToolSet(nil, "hexstrike-phase4-test")
	ts.taskID = 9902
	ts.runDir = dir
	if _, serr := SetTaskBountyPolicy(ts.taskID, guard.BountyScopePolicy{
		ProgramName:     "hexstrike-p4-lab",
		InScopeDomains:  []string{"example.com", "127.0.0.1"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}

	// 1. Pipeline transform (anew, qsreplace, uro) pure-Go determinism
	runPipe := findNamedTool(t, ts, "hexstrike_pipeline_transform")
	outAnew, err := runPipe(ctx, json.RawMessage(`{"mode":"anew","lines":["https://example.com/a","https://example.com/a","https://example.com/b"]}`))
	if err != nil || !strings.Contains(outAnew, `"output_count": 2`) && !strings.Contains(outAnew, `"output_count":2`) {
		t.Fatalf("unexpected anew output: err=%v out=%s", err, outAnew)
	}
	outQS, err := runPipe(ctx, json.RawMessage(`{"mode":"qsreplace","lines":["https://example.com/item?id=1&name=a"],"payload":"FUZZ"}`))
	if err != nil || !strings.Contains(outQS, "id=FUZZ") || !strings.Contains(outQS, "name=FUZZ") {
		t.Fatalf("unexpected qsreplace output: err=%v out=%s", err, outQS)
	}

	// 2. Scoped loopback bridge blocks stubs, raw routes, non-loopback URLs, out-of-scope targets, and forwards allowed routes
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"endpoints":["https://example.com/api/v2/users"]}`))
	}))
	defer mockSrv.Close()

	runBridge := findNamedTool(t, ts, "hexstrike_remote_bridge")
	for _, badEP := range []string{"/api/command", "/api/files/read", "/api/python/exec", "/api/tools/burpsuite", "/api/intelligence/zero_day_research", "/api/vuln-intel/threat-feeds"} {
		outBad, _ := runBridge(ctx, json.RawMessage(`{"endpoint":"`+badEP+`","server_url":"`+mockSrv.URL+`"}`))
		if !strings.Contains(outBad, "HEXStrike") && !strings.Contains(outBad, "安全拦截") {
			t.Fatalf("expected bridge to block %s, got: %s", badEP, outBad)
		}
	}
	outEvilHost, _ := runBridge(ctx, json.RawMessage(`{"endpoint":"/api/tools/katana","server_url":"http://10.0.0.5:8888"}`))
	if !strings.Contains(outEvilHost, "127.0.0.1") {
		t.Fatalf("expected non-loopback bridge host block, got: %s", outEvilHost)
	}
	outOK, err := runBridge(ctx, json.RawMessage(`{"endpoint":"/api/tools/katana","server_url":"`+mockSrv.URL+`","payload":{"url":"https://example.com/app"}}`))
	if err != nil || !strings.Contains(outOK, `"http_status": 200`) && !strings.Contains(outOK, `"http_status":200`) {
		t.Fatalf("expected allowed bridge call to succeed, got err=%v out=%s", err, outOK)
	}

	// 3. MSF/C2 blocks when dryRun=true
	ts.dryRun = true
	runMSF := findNamedTool(t, ts, "hexstrike_c2_msf")
	outMSF, _ := runMSF(ctx, json.RawMessage(`{"tool":"msfvenom","payload":"linux/x64/exec"}`))
	if !strings.Contains(outMSF, "授权拦截") {
		t.Fatalf("expected dry-run block on hexstrike_c2_msf, got: %s", outMSF)
	}
	ts.dryRun = false

	// 4. Verify adaptive CLI planner tunes parameters on WAF hits
	tb := GetTaskBlackboard(ts.taskID)
	tb.RecordAttemptOutcome(AttemptOutcome{Host: "example.com", WAFVendor: "cloudflare", Class: FailWAFBlock, Success: false})
	plan := RecommendAdaptiveCLIParams("example.com", "https://example.com/login", tb)
	if !plan.WAFEvasive || plan.RateLimit > 10 || !strings.Contains(plan.ExtraTamper, "charencode") {
		t.Fatalf("expected Cloudflare-tuned adaptive CLI plan, got: %+v", plan)
	}
}

func TestWave2B_CLIArgsIngestUploadBridgeAndIsolation(t *testing.T) {
	// 1. sanitizeCLIExtraArgs blocks -t, -w, --file-write, --os-pwn, --os-bof, and '='
	for _, bad := range []string{"-t", "-w", "--file-write", "--os-pwn", "--os-bof", "--eval=1", "--tamper=bad"} {
		if _, err := sanitizeCLIExtraArgs([]string{bad}); err == nil {
			t.Fatalf("expected sanitizeCLIExtraArgs to reject %q", bad)
		}
	}

	// 2. previewToolOutput preserves valid UTF-8 on multi-byte truncation
	s := strings.Repeat("安全测试", 40)
	prev := previewToolOutput(s, 17)
	if !utf8.ValidString(prev) {
		t.Fatalf("expected UTF-8 valid preview, got invalid UTF-8: %q", prev)
	}

	// 3. checkov requires confined target_path (no fallback to target)
	dir := t.TempDir()
	ctx := guard.WithPathPolicy(context.Background(), guard.DefaultTaskPathPolicy(dir, dir, "", "", ""))
	ts := NewToolSet(nil, "wave2b-hex-test")
	ts.SetTaskID(9903)
	ts.SetRunDir(dir)
	if _, err := SetTaskBountyPolicy(ts.taskID, guard.BountyScopePolicy{
		ProgramName:     "wave2b-lab",
		InScopeDomains:  []string{"example.com", "127.0.0.1"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatal(err)
	}
	runIaC := findNamedTool(t, ts, "hexstrike_cloud_iac_trivy")
	outCheckov, err := runIaC(ctx, json.RawMessage(`{"tool":"checkov","target":"https://example.com"}`))
	if err != nil || !strings.Contains(outCheckov, "target_path") {
		t.Fatalf("expected checkov to require confined target_path, err=%v out=%s", err, outCheckov)
	}

	// 4. Bridge extracts rhost/cidr/callback/webhook/oob_url targets and rejects out-of-scope targets
	runBridge := findNamedTool(t, ts, "hexstrike_remote_bridge")
	outBridge, _ := runBridge(ctx, json.RawMessage(`{"endpoint":"/api/tools/nmap","payload":{"rhost":"169.254.169.254"}}`))
	if !strings.Contains(outBridge, "拦截") {
		t.Fatalf("expected bridge to block out-of-scope rhost, got: %s", outBridge)
	}
	outWebhook, _ := runBridge(ctx, json.RawMessage(`{"endpoint":"/api/tools/nuclei","payload":{"webhook_url":"https://evil.invalid/cb"}}`))
	if !strings.Contains(outWebhook, "拦截") {
		t.Fatalf("expected bridge to block out-of-scope webhook_url, got: %s", outWebhook)
	}

	// 5. CLI ingest handles multi-line JSON, relative paths, non-GET methods, medium severity, and OSINT tools
	defer CloseTaskCRSRuntime(ts.taskID)
	multiJSON := "{\n  \"url\": \"https://example.com/api/orders\",\n  \"method\": \"POST\"\n}"
	ing, err := ts.processCLIScanOutput(ctx, "httpx", multiJSON, 0)
	if err != nil || ing["ingested_endpoints"].(int) != 1 {
		t.Fatalf("expected multi-line JSON ingest=1, err=%v ing=%+v", err, ing)
	}
	medIng, err := ts.processCLIScanOutput(ctx, "nikto", "+ /admin [MEDIUM] Outdated admin endpoint\n", 0)
	if err != nil || medIng["registered_primitives"].(int) != 1 {
		t.Fatalf("expected medium severity primitive=1, err=%v ing=%+v", err, medIng)
	}
	relIng, err := ts.processCLIScanOutput(ctx, "gobuster", "/internal/metrics (Status: 200)\n", 0)
	if err != nil || relIng["ingested_endpoints"].(int) != 1 {
		t.Fatalf("expected relative path ingest=1, err=%v ing=%+v", err, relIng)
	}

	// 6. File upload probe rejects soft-reject 200 and verifies readback when canary served
	softSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":false,"error":"invalid file type"}`))
	}))
	defer softSrv.Close()
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	softRes, err := ts.runHexStrikeFileUploadProbes(ctx, softSrv.URL+"/upload", 0)
	if err != nil {
		t.Fatalf("soft upload probe error: %v", err)
	}
	if !strings.Contains(softRes.Flatten(), `"accepted_probes":0`) && !strings.Contains(softRes.Flatten(), `"accepted_probes": 0`) {
		t.Fatalf("expected soft-reject 200 to yield accepted_probes=0, got: %s", softRes.Flatten())
	}

	// 7. Domain suites dry_run rejects POST instead of silently downgrading to GET
	ts.dryRun = true
	bizTool := ts.businessInvariantFuzz()
	bizDry, err := bizTool.Call(ctx, json.RawMessage(`{"url":"https://example.com/pay","method":"POST"}`), nil)
	if err != nil || !strings.Contains(bizDry.Flatten(), "Dry-Run") {
		t.Fatalf("expected business_invariant_fuzz dry-run to block POST without downgrading to GET, err=%v out=%s", err, bizDry.Flatten())
	}
	ts.dryRun = false
	ts.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	payDry, err := ts.paymentSecurityAudit().Call(ctx, json.RawMessage(`{"checkout_url":"https://example.com/checkout"}`), nil)
	if err != nil || !strings.Contains(payDry.Flatten(), "Dry-Run") {
		t.Fatalf("expected payment_security_audit dry-run to block checkout POST, err=%v out=%s", err, payDry.Flatten())
	}
	ts.SetProgramProfile(nil)

	// 8. Listener task isolation prevents cross-task stop/get
	mgr := listener.NewManager()
	SetListenerManager(mgr)
	t.Cleanup(func() { SetListenerManager(nil) })
	tsOwner := NewToolSet(nil, "owner")
	tsOwner.SetTaskID(101)
	tsOther := NewToolSet(nil, "other")
	tsOther.SetTaskID(202)
	startRes, err := tsOwner.listenerStart().Call(ctx, json.RawMessage(`{"name":"task101-cb","port":0,"bind_host":"127.0.0.1"}`), nil)
	if err == nil && !strings.Contains(startRes.Flatten(), "1024-") {
		// port 0 is rejected by 1024..65535 validation
		t.Fatalf("expected port 0 rejection, got: %s", startRes.Flatten())
	}
	if l, lerr := mgr.StartWithOptions(listener.StartOptions{Name: "task101-iso", BindHost: "127.0.0.1", Port: 19444, TaskID: 101}); lerr == nil {
		defer func() { _, _ = mgr.Stop(l.Name) }()
		isoRes, _ := tsOther.listenerStop().Call(ctx, json.RawMessage(`{"name":"task101-iso"}`), nil)
		if !strings.Contains(isoRes.Flatten(), "其他任务") {
			t.Fatalf("expected cross-task listener_stop block, got: %s", isoRes.Flatten())
		}
	}
}

func TestSanitizeCLIExtraArgsForTool_PerToolSafeFlags(t *testing.T) {
	runDir := t.TempDir()
	localTpl := filepath.Join(runDir, "custom.yaml")
	if err := os.WriteFile(localTpl, []byte("id: test\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ctx := guard.WithPathPolicy(context.Background(), guard.DefaultTaskPathPolicy(runDir, runDir, "", "", ""))

	// Valid per-tool flags must be accepted.
	validCases := []struct {
		tool string
		args []string
	}{
		{"ffuf", []string{"-w", "/opt/SecLists/Discovery/Web-Content/common.txt", "-t", "20", "-mc", "200,302"}},
		{"subfinder", []string{"-t", "25", "-all", "-silent"}},
		{"gobuster", []string{"-t", "15", "-w", "/usr/share/wordlists/dirb/common.txt"}},
		{"sqlmap", []string{"--risk=3", "--level=5", "--tamper=space2comment,between", "--threads=4"}},
		{"nuclei", []string{"-t", "http/cves/2024/CVE-2024-0001.yaml", "-severity", "critical,high,low,info"}},
		{"nuclei", []string{"-t", localTpl}},
	}
	for _, tc := range validCases {
		got, err := sanitizeCLIExtraArgsForTool(ctx, tc.tool, runDir, tc.args)
		if err != nil {
			t.Fatalf("sanitizeCLIExtraArgsForTool(%s, %v) unexpected error: %v", tc.tool, tc.args, err)
		}
		if len(got) != len(tc.args) {
			t.Fatalf("sanitizeCLIExtraArgsForTool(%s) len=%d want=%d", tc.tool, len(got), len(tc.args))
		}
	}

	// Dangerous flags, traversal, out-of-bounds paths, and metacharacters must still be rejected.
	invalidCases := []struct {
		tool string
		args []string
	}{
		{"ffuf", []string{"-w", "/etc/passwd"}},
		{"ffuf", []string{"-w", "../secret.txt"}},
		{"nuclei", []string{"-t", "/etc/passwd"}},
		{"nuclei", []string{"-t", "../../etc/shadow"}},
		{"sqlmap", []string{"--tamper=../../evil"}},
		{"sqlmap", []string{"--risk=9"}},
		{"sqlmap", []string{"--os-shell"}},
		{"subfinder", []string{"-t", "20;id"}},
		{"gobuster", []string{"-t", "9999"}},
	}
	for _, tc := range invalidCases {
		if _, err := sanitizeCLIExtraArgsForTool(ctx, tc.tool, runDir, tc.args); err == nil {
			t.Fatalf("expected sanitizeCLIExtraArgsForTool(%s, %v) to reject unsafe args", tc.tool, tc.args)
		}
	}

	// hexstrike_subdomain_osint must forward toolName="subfinder" to per-tool flag rules.
	ts := NewToolSet(nil, "subfinder-args-test")
	ts.SetTaskID(9904)
	ts.SetRunDir(runDir)
	if _, err := SetTaskBountyPolicy(ts.taskID, guard.BountyScopePolicy{
		ProgramName:    "subfinder-args-test",
		InScopeDomains: []string{"scoped.invalid"},
	}); err == nil {
		t.Cleanup(func() { CleanupTaskBountyGovernor(ts.taskID) })
	}
	subTool := findNamedTool(t, ts, "hexstrike_subdomain_osint")
	subOut, subErr := subTool(ctx, json.RawMessage(`{"tool":"subfinder","target":"https://example.com","extra_args":["-t","25"]}`))
	if subErr != nil {
		t.Fatalf("hexstrike_subdomain_osint unexpected err: %v", subErr)
	}
	if strings.Contains(subOut, "参数安全拦截") {
		t.Fatalf("expected subfinder -t 25 in hexstrike_subdomain_osint to pass per-tool sanitization, got: %s", subOut)
	}
}
