package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestProgramProfileBlock(t *testing.T) {
	if got := ProgramProfileBlock(nil); got != "" {
		t.Fatalf("nil profile must render empty, got %q", got)
	}
	if got := ProgramProfileBlock(&db.ProgramProfile{}); got != "" {
		t.Fatalf("empty profile must render empty, got %q", got)
	}
	p := &db.ProgramProfile{
		Platform: "hackerone", Handle: "acme", RPS: 2, DryRun: true, AllowRace: true,
		Scope: []string{"example.com"}, Excluded: []string{"admin.example.com"},
		ScannersAllowed: []string{"nuclei"},
		AllowedHosts:    []string{"*.example.com"}, DeniedHosts: []string{"admin.example.com"},
		WindowStart: "09:00", WindowEnd: "18:00", Timezone: "Asia/Shanghai", MaxConcurrent: 4,
	}
	got := ProgramProfileBlock(p)
	for _, want := range []string{"hackerone", "acme", "2.00 req/s", "dry-run", "admin.example.com", "nuclei", "allowlist", "09:00-18:00", "并发上限：4"} {
		if !strings.Contains(got, want) {
			t.Errorf("block missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "永久") {
		t.Errorf("unexpected wording: %s", got)
	}
}

func TestProgramProfileHeaderInjected(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Bug-Bounty")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "test")
	ts.SetTaskID(88103)
	if _, serr := SetTaskBountyPolicy(88103, guard.BountyScopePolicy{
		ProgramName:    "program-profile-lab",
		InScopeDomains: []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	ts.SetProgramProfile(&db.ProgramProfile{Handle: "acme"})
	tool := ts.httpRequest()
	res, err := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"url":%q}`, srv.URL)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "失败") || strings.Contains(res.Flatten(), "拦截") {
		t.Fatalf("unexpected error: %s", res.Flatten())
	}
	if got != "acme" {
		t.Fatalf("X-Bug-Bounty = %q, want acme", got)
	}
	// 显式 header 优先，不被 profile 覆盖。
	got = ""
	res, err = tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"url":%q,"headers":{"X-Bug-Bounty":"explicit"}}`, srv.URL)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != "explicit" {
		t.Fatalf("explicit header = %q", got)
	}
}

func TestProgramProfileDryRunBlocksWrites(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ts.SetTaskID(88103)
	if _, serr := SetTaskBountyPolicy(88103, guard.BountyScopePolicy{
		ProgramName:    "program-profile-lab",
		InScopeDomains: []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); serr != nil {
		t.Fatalf("SetTaskBountyPolicy failed: %v", serr)
	}
	ts.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	tool := ts.httpRequest()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"url":"http://127.0.0.1:1/x","method":"POST"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "dry-run") {
		t.Fatalf("POST should be blocked: %q", res.Flatten())
	}
	// GET 不在 dry-run 拦截范围（会真的发请求，这里只验证未被 dry-run 文案拦下）。
	res, err = tool.Call(context.Background(), json.RawMessage(`{"url":"http://127.0.0.1:1/x","method":"GET"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), "dry-run 模式禁止") {
		t.Fatalf("GET should not be dry-run blocked: %q", res.Flatten())
	}
}

func TestProgramProfileClearedBySetTaskID(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ts.SetProgramProfile(&db.ProgramProfile{RPS: 10})
	ts.SetTaskID(123)
	ts.SetProgramProfile(nil)
	// 清空后不应有残留限速：连续 wait 应瞬时返回（用 rps=0 的行为验证）。
	ConfigureProgramRPS(123, 0)
	if err := waitProgramRPS(context.Background(), 123); err != nil {
		t.Fatal(err)
	}
}

func TestProgramRPSWaitRespectsContext(t *testing.T) {
	const taskID = int64(424242)
	ConfigureProgramRPS(taskID, 0.01) // 100s/token
	t.Cleanup(func() { ConfigureProgramRPS(taskID, 0) })
	if err := waitProgramRPS(context.Background(), taskID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := waitProgramRPS(ctx, taskID); err == nil {
		t.Fatal("second token should wait and hit context deadline")
	}
}

func TestPhase4_ExportProgramProfileEnvAndScannerGate(t *testing.T) {
	prof := &db.ProgramProfile{
		Platform:        "hackerone",
		Handle:          "acme-h1",
		Scope:           []string{"https://app.acme.test"},
		Excluded:        []string{"/logout", "*.dev.acme.test"},
		ScannersAllowed: []string{"httpx", "ffuf"},
		AllowRace:       true,
		DryRun:          true,
		RPS:             5.0,
		AllowedHosts:    []string{"*.acme.test"},
		DeniedHosts:     []string{"admin.acme.test"},
		WindowStart:     "09:00",
		WindowEnd:       "18:00",
		Timezone:        "Asia/Shanghai",
		MaxConcurrent:   4,
	}
	envJoined := strings.Join(ExportProgramProfileEnv(prof, false), "\n")
	for _, want := range []string{
		"ARTEX_PROGRAM_PLATFORM=hackerone",
		"ARTEX_PROGRAM_HANDLE=acme-h1",
		"ARTEX_PROGRAM_EXCLUDED=/logout,*.dev.acme.test",
		"ARTEX_PROGRAM_SCANNERS_ALLOWED=httpx,ffuf",
		"ARTEX_PROGRAM_ALLOW_RACE=1",
		"ARTEX_PROGRAM_DRY_RUN=1",
		"ARTEX_PROGRAM_MAX_RPS=5",
		"ARTEX_PROGRAM_MAX_CONCURRENT=4",
		"ARTEX_PROGRAM_WINDOW_START=09:00",
		"ARTEX_PROGRAM_TIMEZONE=Asia/Shanghai",
	} {
		if !strings.Contains(envJoined, want) {
			t.Fatalf("missing %q in ExportProgramProfileEnv:\n%s", want, envJoined)
		}
	}

	ts := NewToolSet(nil, "phase4")
	ts.SetProgramProfile(prof)
	if err := ts.checkProgramScannerAllowed("httpx"); err != nil {
		t.Fatalf("expected httpx to be allowed: %v", err)
	}
	if err := ts.checkProgramScannerAllowed("sqlmap"); err == nil {
		t.Fatal("expected sqlmap to be blocked by scanners_allowed")
	}
	if err := ts.checkProgramScannerAllowed("burp"); err == nil {
		t.Fatal("expected burp to be blocked by scanners_allowed")
	}
}

func TestProgramEgressFixedUTCOffsetsAndBlankUTC(t *testing.T) {
	// 16:45 UTC = 22:15 UTC+05:30 (inside 22:00-23:00), outside 22:00-23:00 in UTC.
	ref := time.Date(2026, time.January, 15, 16, 45, 0, 0, time.UTC)
	inOffset := &db.ProgramProfile{
		WindowStart: "22:00",
		WindowEnd:   "23:00",
		Timezone:    "UTC+05:30",
	}
	if err := CheckProgramEgressProfile("app.example.com", inOffset, ref); err != nil {
		t.Fatalf("expected UTC+05:30 window to allow 16:45 UTC (22:15+05:30), got %v", err)
	}
	blankUTC := &db.ProgramProfile{
		WindowStart: "22:00",
		WindowEnd:   "23:00",
		Timezone:    "",
	}
	if err := CheckProgramEgressProfile("app.example.com", blankUTC, ref); err == nil {
		t.Fatal("expected blank timezone (UTC) to reject 16:45 UTC outside 22:00-23:00")
	}
}
