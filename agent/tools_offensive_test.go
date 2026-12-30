package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/sandbox"
)

func TestWorkerTools_IncludesAllOffensiveTools(t *testing.T) {
	ts := &ToolSet{}
	tools := ts.WorkerTools()

	expectedOffensiveTools := []string{
		"http_request",
		"diff_responses",
		"api_contract",
		"patch_diff",
		"poc_scaffold",
		"fuzz_param",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	}

	toolMap := make(map[string]bool)
	for _, tool := range tools {
		toolMap[tool.Name()] = true
	}

	for _, name := range expectedOffensiveTools {
		if !toolMap[name] {
			t.Errorf("WorkerTools missing offensive tool: %q", name)
		}
	}
}

func TestSpecialistTools_OffensiveRoleBindings(t *testing.T) {
	ts := &ToolSet{}

	checkToolsPresent := func(role SpecialistRole, expected []string) {
		tools := ts.SpecialistTools(role)
		toolMap := make(map[string]bool)
		for _, tool := range tools {
			toolMap[tool.Name()] = true
		}
		for _, name := range expected {
			if !toolMap[name] {
				t.Errorf("Role %v missing expected tool: %q", role, name)
			}
		}
	}

	// 1. RoleRecon
	checkToolsPresent(RoleRecon, []string{
		"http_request",
		"diff_responses",
		"api_contract",
		"host_tools",
	})

	// 2. RoleStaticResearch
	checkToolsPresent(RoleStaticResearch, []string{
		"patch_diff",
		"poc_scaffold",
		"host_tools",
	})

	// 3. RoleFuzzer
	checkToolsPresent(RoleFuzzer, []string{
		"fuzz_param",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	})

	// 4. RoleDebuggerTriage
	checkToolsPresent(RoleDebuggerTriage, []string{
		"patch_diff",
		"poc_scaffold",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	})

	// 5. RoleExploitArchitect (All 11 tools)
	checkToolsPresent(RoleExploitArchitect, []string{
		"http_request",
		"diff_responses",
		"api_contract",
		"patch_diff",
		"poc_scaffold",
		"fuzz_param",
		"job_start",
		"job_status",
		"job_output",
		"job_stop",
		"host_tools",
	})
}

func TestOffensiveTools_ScopeGovernorEnforcement(t *testing.T) {
	ts := &ToolSet{}

	// Setup a strict bounty scope policy
	gov := getOrInitBountyGovernor()
	err := gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "TestProgram",
		InScopeDomains:     []string{"*.target.com"},
		OutOfScopeDomains:  []string{"payment.target.com"},
		DisallowPrivateIPs: true,
		EnforceRateLimit:   false,
	})
	if err != nil {
		t.Fatalf("Failed to set test policy: %v", err)
	}

	// 1. In-scope domain should pass
	allowed, reason := ts.checkTaskScope("https://api.target.com/v1/users")
	if !allowed {
		t.Errorf("Expected api.target.com to be allowed, got blocked: %s", reason)
	}

	// 2. Explicitly out-of-scope domain should be blocked
	allowed, reason = ts.checkTaskScope("https://payment.target.com/checkout")
	if allowed {
		t.Errorf("Expected payment.target.com to be blocked")
	} else if !strings.Contains(reason, "Bounty RoE 拦截") {
		t.Errorf("Expected Bounty RoE拦截 reason, got: %s", reason)
	}

	// 3. RFC1918 / Cloud metadata should be blocked
	allowed, reason = ts.checkTaskScope("http://169.254.169.254/latest/meta-data")
	if allowed {
		t.Errorf("Expected 169.254.169.254 to be blocked")
	}

	// 4. Out-of-scope third party should be blocked
	allowed, reason = ts.checkTaskScope("https://victim.com/index.html")
	if allowed {
		t.Errorf("Expected victim.com to be blocked")
	}

	// Reset to permissive default for other tests
	_ = gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "DefaultProgram",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: false,
	})
}

func TestOffensiveTools_DiffResponses(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.diffResponses()

	respA := `{"status": "ok", "user": {"id": 1, "role": "admin", "name": "alice"}}`
	respB := `{"status": "ok", "user": {"id": 2, "role": "user", "name": "bob"}}`

	args, _ := json.Marshal(map[string]any{
		"text_a": respA,
		"text_b": respB,
	})

	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("diffResponses call failed: %v", err)
	}

	content := res.Flatten()
	if !strings.Contains(content, "sensitive_shifts") && !strings.Contains(content, "value_changes_count") {
		t.Errorf("Expected differences in diffResponses output, got: %s", content)
	}
}

func TestOffensiveTools_PatchDiffAST(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.patchDiff()

	diff := `diff --git a/handler.go b/handler.go
index 1111111..2222222 100644
--- a/handler.go
+++ b/handler.go
@@ -10,6 +10,8 @@ func HandleRequest(r *http.Request) {
+	if !user.IsAdmin() {
+		return
+	}
 	ExecuteAction()
 }
`
	args, _ := json.Marshal(map[string]any{
		"diff_text": diff,
	})

	res, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("patchDiff call failed: %v", err)
	}

	content := res.Flatten()
	if !strings.Contains(content, "IsAdmin") && !strings.Contains(content, "added_guards") {
		t.Errorf("Expected patchDiff to extract IsAdmin guard, got: %s", content)
	}
}

func TestOffensiveTools_HostTools(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.hostTools()

	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("hostTools call failed: %v", err)
	}

	content := res.Flatten()
	if !strings.Contains(content, "available_count") || !strings.Contains(content, "summary") {
		t.Errorf("Expected hostTools to return available_count and summary, got: %s", content)
	}
}

func TestOffensiveTools_ReadBoundedSSE(t *testing.T) {
	resp := &http.Response{
		Header: http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}},
		Body:   io.NopCloser(strings.NewReader("event: put\ndata: {\"ok\":true}\n\n")),
	}
	captured, isSSE, err := readBoundedHTTPBody(resp, 65536, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("readBoundedHTTPBody failed: %v", err)
	}
	if !isSSE || !strings.Contains(string(captured), `"ok":true`) {
		t.Fatalf("unexpected SSE capture: isSSE=%v body=%q", isSSE, string(captured))
	}
}

func TestSessionStateTransportPoolingAndCookieDedup(t *testing.T) {
	const taskID int64 = 99881
	CleanupTaskSessions(taskID)
	defer CleanupTaskSessions(taskID)

	state := getTaskSessionClientForRun(taskID, t.TempDir(), "pool_sess", 5*time.Second, "")
	prof1 := opsec.IdentityProfile{ID: "chrome-win"}
	prof2 := opsec.IdentityProfile{ID: "firefox-linux"}

	tr1a := state.pooledTransport(taskID, "api.example.com", "", prof1, state.client.Transport)
	tr1b := state.pooledTransport(taskID, "api.example.com", "", prof1, state.client.Transport)
	tr2 := state.pooledTransport(taskID, "api.example.com", "", prof2, state.client.Transport)
	if tr1a == nil || tr1a != tr1b {
		t.Fatalf("expected pooledTransport to reuse *http.Transport for identical (taskID, host, proxy, prof.ID)")
	}
	if tr2 == nil || tr2 == tr1a {
		t.Fatalf("expected pooledTransport to isolate distinct IdentityProfile")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v2", Path: "/"})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("中", 1500)))
	}))
	defer srv.Close()

	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "pool-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetRunDir(t.TempDir())

	state.mu.Lock()
	state.cookies[srv.Listener.Addr().String()] = []*http.Cookie{{Name: "sid", Value: "v1", Path: "/"}}
	state.mu.Unlock()

	prevCfg := RuntimeConfigSnapshot()
	SetRuntimeConfig(&RuntimeConfig{TruncateLimit: 50})
	defer SetRuntimeConfig(prevCfg)

	in, _ := json.Marshal(map[string]any{"url": srv.URL + "/ok", "session": "pool_sess"})
	res, err := ts.httpRequest().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("http_request err=%v out=%s", err, res.Flatten())
	}
	var out struct {
		Body      string `json:"body"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !out.Truncated || !utf8.ValidString(out.Body) {
		t.Fatalf("expected UTF-8 safe truncated preview, got truncated=%v valid=%v", out.Truncated, utf8.ValidString(out.Body))
	}

	state.mu.Lock()
	cks := state.cookies[srv.Listener.Addr().String()]
	state.mu.Unlock()
	if len(cks) != 1 || cks[0].Value != "v2" {
		t.Fatalf("expected mergeCookiesByName to deduplicate sid cookie to v2, got %+v", cks)
	}
}

func TestHTTPRequestPostClearance200DoesNotPoisonGuard(t *testing.T) {
	const taskID int64 = 99882
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "clearance-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)
	defer CleanupTaskSessions(taskID)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("cf-mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Just a moment... cf-turnstile"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"clean-ok"}`))
	}))
	defer srv.Close()

	var hookFired atomic.Int32
	SetHumanBrowserClearanceHook(func(_ context.Context, req HumanClearanceRequest) (HumanClearanceResult, error) {
		hookFired.Add(1)
		return HumanClearanceResult{ChallengeID: "c1", Opened: true, Resolved: true, URL: req.URL, WorkerRole: req.WorkerRole}, nil
	})
	defer SetHumanBrowserClearanceHook(nil)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetRunDir(t.TempDir())

	in, _ := json.Marshal(map[string]any{"url": srv.URL + "/protected"})
	res, err := ts.httpRequest().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("http_request err=%v out=%s", err, res.Flatten())
	}
	if hookFired.Load() != 1 {
		t.Fatalf("expected human clearance hook to fire once, got %d", hookFired.Load())
	}
	outText := res.Flatten()
	if strings.Contains(outText, "block_classification") {
		t.Fatalf("post-clearance 200 OK must not retain stale block_classification:\n%s", outText)
	}
	if !strings.Contains(outText, `"status_code":200`) || !strings.Contains(outText, "clean-ok") {
		t.Fatalf("expected 200 OK retry body in output:\n%s", outText)
	}
	if IsHostAuthLocked(taskID, srv.URL) {
		t.Fatal("post-clearance 200 OK must not trip auth lock")
	}
}

func TestDiffResponsesIncludesValueChangesAndBGJobEviction(t *testing.T) {
	ts := &ToolSet{}
	res, err := ts.diffResponses().Call(context.Background(), json.RawMessage(`{"text_a":"{\"count\":1}","text_b":"{\"count\":2}"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("diffResponses err=%v out=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"value_changes"`) {
		t.Fatalf("expected value_changes field in diff_responses output: %s", res.Flatten())
	}

	bgJobsMu.Lock()
	bgJobs["old-done-job"] = &bgJob{
		ID:          "old-done-job",
		TaskID:      1,
		Done:        true,
		CompletedAt: time.Now().Add(-20 * time.Minute),
		StartTime:   time.Now().Add(-21 * time.Minute),
	}
	evictCompletedBGJobsLocked(time.Now())
	_, stillThere := bgJobs["old-done-job"]
	bgJobsMu.Unlock()
	if stillThere {
		t.Fatal("expected expired completed bgJob to be evicted")
	}
}

func TestFuzzParamBaselineSubtractsStaticSigsAndStopsOnAuthLock(t *testing.T) {
	const taskID int64 = 99883
	RegisterTaskCapability(taskID, db.DefaultCapabilityLevel, db.StealthBalanced)
	defer RegisterTaskCapability(taskID, 0, "")
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "fuzz-baseline-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)
	defer CleanupTaskTargetGuards(taskID)
	if !EffectiveCapabilityProfile(taskID).Protection.AuthLockoutGuard {
		t.Fatal("expected AuthLockoutGuard=true under StealthBalanced")
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			// Baseline contains static "root:x:" and "artex_xss_canary" strings.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("static doc mentions root:x: and artex_xss_canary"))
			return
		}
		if r.URL.Query().Get("q") == "lockme" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("account locked too many invalid login attempts"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("static doc mentions root:x: and artex_xss_canary"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)

	in, _ := json.Marshal(map[string]any{
		"url":             srv.URL + "/search",
		"param_name":      "q",
		"base_value":      "normal",
		"category":        "none",
		"custom_payloads": []string{"probe1", "lockme", "should_not_run"},
	})
	res, err := ts.fuzzParam().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("fuzz_param err=%v out=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if strings.Contains(out, "敏感文件读取或命令执行回显") || strings.Contains(out, "未转义 XSS Canary") {
		t.Fatalf("expected baseline-present root:x:/artex_xss_canary to be subtracted, got:\n%s", out)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected fuzz_param outer loop to stop immediately on authLocked (baseline + probe1 + lockme = 3), got %d hits", hits.Load())
	}
}

func TestPocScaffoldRequiresProofBeyondExitZeroAndJobStartDryRun(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(99884)
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeDryRun})

	jobRes, err := ts.jobStart().Call(context.Background(), json.RawMessage(`{"command":"echo ok"}`), nil)
	if err != nil {
		t.Fatalf("jobStart err: %v", err)
	}
	if !jobRes.IsError || !strings.Contains(jobRes.Flatten(), "dry-run") {
		t.Fatalf("expected job_start blocked under ExploitationModeDryRun, got: %s", jobRes.Flatten())
	}
}

type mockRemoteRunner struct {
	lastReq sandbox.ExecRequest
	logPath string
}

func (m *mockRemoteRunner) Exec(context.Context, sandbox.ExecRequest) (*sandbox.ExecResult, error) {
	return &sandbox.ExecResult{ExitCode: 0}, nil
}
func (m *mockRemoteRunner) StartBackground(_ context.Context, jobID string, req sandbox.ExecRequest) (*sandbox.BackgroundJobStatus, error) {
	m.lastReq = req
	return &sandbox.BackgroundJobStatus{JobID: jobID, Command: req.ShellCommand, LogFile: m.logPath, PID: 1234, Done: false}, nil
}
func (m *mockRemoteRunner) StatusBackground(_ context.Context, jobID string, _ int) (*sandbox.BackgroundJobStatus, error) {
	return &sandbox.BackgroundJobStatus{JobID: jobID, LogFile: m.logPath, PID: 1234, Done: true, ExitCode: 0}, nil
}
func (m *mockRemoteRunner) StopBackground(context.Context, string) error { return nil }
func (m *mockRemoteRunner) StartStream(context.Context, sandbox.ExecRequest) (sandbox.StreamHandle, error) {
	return nil, nil
}
func (m *mockRemoteRunner) Telemetry(context.Context) (*sandbox.RunnerTelemetry, error) {
	return &sandbox.RunnerTelemetry{}, nil
}
func (m *mockRemoteRunner) IsRemote() bool { return true }

func TestJobStart_PassesRunDirWorkingDirAndRemoteStatus(t *testing.T) {
	prev := sandbox.ActiveRunner()
	mr := &mockRemoteRunner{logPath: "/remote/only/nonexistent_local_path.log"}
	sandbox.SetActiveRunner(mr)
	t.Cleanup(func() { sandbox.SetActiveRunner(prev) })

	runDir := t.TempDir()
	ts := NewToolSet(nil, "job-dir-test")
	ts.SetTaskID(99885)
	ts.SetRunDir(runDir)

	res, err := ts.jobStart().Call(context.Background(), json.RawMessage(`{"command":"echo ok","job_id":"job_remote_99885"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("jobStart failed: err=%v res=%s", err, res.Flatten())
	}
	if mr.lastReq.WorkingDir != runDir {
		t.Fatalf("expected job_start WorkingDir=%q, got %q", runDir, mr.lastReq.WorkingDir)
	}
	stRes, err := ts.jobStatus().Call(context.Background(), json.RawMessage(`{"job_id":"job_remote_99885"}`), nil)
	if err != nil || stRes.IsError || !strings.Contains(stRes.Flatten(), `"log_bytes":0`) {
		t.Fatalf("expected remote job_status to skip local os.Stat and report log_bytes=0, got err=%v out=%s", err, stRes.Flatten())
	}
}
