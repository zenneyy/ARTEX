package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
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
}
