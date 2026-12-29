package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

func TestBrowserGate_HooksScopeAndEnv(t *testing.T) {
	const tid int64 = 9801
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(tid)
		SetBrowserControlWaitHook(nil)
		SetBrowserActionObserver(nil)
		SetTaskBrowserEndpointResolver(nil)
	})

	pol := guard.BountyScopePolicy{
		ProgramName:       "hybrid-test",
		InScopeDomains:    []string{"app.allowed.test"},
		OutOfScopeDomains: []string{"evil.excluded.test"},
		AllowPrivateLab:   false,
		StrictDNS:         true,
		MaxRequestsPerSec: 12,
	}
	SetTaskBountyPolicy(tid, pol)

	if ok, _ := ValidateTaskTargetURL(tid, "https://app.allowed.test/login"); !ok {
		t.Fatal("expected in-scope allowed URL to pass")
	}
	if ok, _ := ValidateTaskTargetURL(tid, "https://evil.excluded.test/oauth"); ok {
		t.Fatal("expected excluded URL to be rejected")
	}
	if ok, _ := ValidateTaskTargetURL(tid, "http://169.254.169.254/latest/meta-data/"); ok {
		t.Fatal("expected IMDS IP to be rejected")
	}

	envJoined := strings.Join(TaskScopedPythonEnv(tid), "\n")
	for _, want := range []string{
		"ARTEX_STRICT_DNS=1",
		"ARTEX_PROGRAM_ALLOWED_HOSTS=app.allowed.test",
		"ARTEX_PROGRAM_DENIED_HOSTS=evil.excluded.test",
		"ARTEX_PROGRAM_MAX_RPS=12",
	} {
		if !strings.Contains(envJoined, want) {
			t.Fatalf("missing %q in TaskScopedPythonEnv:\n%s", want, envJoined)
		}
	}

	SetTaskBrowserEndpointResolver(func(_ context.Context, got int64) string {
		if got == tid {
			return "http://127.0.0.1:44444"
		}
		return ""
	})
	if ep := ResolveTaskBrowserEndpoint(context.Background(), tid); ep != "http://127.0.0.1:44444" {
		t.Fatalf("unexpected endpoint: %q", ep)
	}

	var observed string
	SetBrowserActionObserver(func(got int64, toolName, phase, summary string) {
		if got == tid {
			observed = toolName + ":" + phase + ":" + summary
		}
	})
	NotifyBrowserAction(tid, "browser_click", "start", "submit")
	if observed != "browser_click:start:submit" {
		t.Fatalf("unexpected observed hook payload: %q", observed)
	}

	// Verify browserGatedTool preserves CoreTool.Call err for both phase="error" and return value.
	var phases []string
	SetBrowserActionObserver(func(got int64, toolName, phase, summary string) {
		if got == tid {
			phases = append(phases, phase)
		}
	})
	SetBrowserControlWaitHook(func(_ context.Context, _ int64) error { return nil })
	wantErr := errors.New("boom")
	failingTool := actool.Build(actool.Spec{
		Name: "browser_fail",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Result{}, wantErr
		},
	})
	gated := WrapTaskBrowserTool(tid, "playwright", failingTool)
	_, gotErr := gated.Call(context.Background(), json.RawMessage(`{}`), nil)
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("expected CoreTool error %v preserved, got %v", wantErr, gotErr)
	}
	if len(phases) != 2 || phases[0] != "start" || phases[1] != "error" {
		t.Fatalf("expected [start error] observer phases, got %v", phases)
	}

	// Verify recentChallengeSeen stays bounded at maxRecentChallengeSeen.
	recentChallengeMu.Lock()
	recentChallengeSeen = map[string]time.Time{}
	recentChallengeMu.Unlock()
	SetHumanBrowserClearanceHook(func(_ context.Context, req HumanClearanceRequest) (HumanClearanceResult, error) {
		return HumanClearanceResult{Opened: true, URL: req.URL}, nil
	})
	t.Cleanup(func() { SetHumanBrowserClearanceHook(nil) })
	for i := 0; i < maxRecentChallengeSeen+25; i++ {
		MaybeTriggerHumanClearanceForTask(
			context.Background(),
			tid,
			"worker",
			0,
			fmt.Sprintf("https://host-%d.example.com/login", i),
			403,
			FailureClassification{Class: FailHumanChallenge},
			false,
		)
	}
	recentChallengeMu.Lock()
	sz := len(recentChallengeSeen)
	recentChallengeSeen = map[string]time.Time{}
	recentChallengeMu.Unlock()
	if sz > maxRecentChallengeSeen {
		t.Fatalf("recentChallengeSeen exceeded cap: %d > %d", sz, maxRecentChallengeSeen)
	}
}
