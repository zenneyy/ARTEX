package agent

import (
	"testing"
)

func TestU2_ClassifyFailure_NonListCatchAllAndSeparation(t *testing.T) {
	// 1. Target timeout must NOT misclassify as LLM FailProviderBackoff.
	fcTimeout := ClassifyFailure(0, nil, "[command timed out after 30s]")
	if fcTimeout.Class != FailNetworkTimeout {
		t.Fatalf("expected FailNetworkTimeout, got %q", fcTimeout.Class)
	}

	// 2. gRPC RESOURCE_EXHAUSTED must NOT trip LLM FailProviderQuota.
	fcGRPC := ClassifyFailure(0, nil, "rpc error: code = ResourceExhausted desc = grpc rate exceeded")
	if fcGRPC.Class != FailRateLimited {
		t.Fatalf("expected FailRateLimited for gRPC resource_exhausted, got %q", fcGRPC.Class)
	}

	// 3. HTTP 200 bot interstitial must classify as FailFingerprintBlock.
	fcSoft := ClassifyFailure(200, map[string]string{"Content-Type": "text/html"}, "<html>Please enable JavaScript — DataDome challenge</html>")
	if fcSoft.Class != FailFingerprintBlock {
		t.Fatalf("expected FailFingerprintBlock for 200 DataDome interstitial, got %q", fcSoft.Class)
	}

	// 4. Unrecognized error must NEVER drop to FailNone under ClassifyFailureCatchAll.
	fcUnknown := ClassifyFailureCatchAll(418, map[string]string{"X-Custom-Gate": "1"}, "custom vendor policy 0x99 rejected request", true)
	if fcUnknown.Class != FailUnclassifiedBarrier || fcUnknown.DiagnosticFingerprint == "" {
		t.Fatalf("expected FailUnclassifiedBarrier with fingerprint, got %+v", fcUnknown)
	}
}

func TestU2_FailureMemory_NeverDropsFailNoneAndTracksActiveBypassPolicy(t *testing.T) {
	tb := NewTaskBlackboard(98201)

	// Unclassified non-success outcome must be stored under FailUnclassifiedBarrier, not dropped.
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:        "api.u2.test",
		ToolName:    "http_request",
		Class:       FailNone,
		Success:     false,
		ErrorSample: "mysterious 499 custom middleware reject",
	})
	sum := tb.QueryHostIntelligence("api.u2.test", "")
	if sum.ConsecutiveBlocks < 1 {
		t.Fatalf("expected ConsecutiveBlocks >= 1 for unclassified error, got %+v", sum)
	}

	// Record an AuthStale failure, then a breakthrough — must credit AuthStale and populate ActiveBypassPolicy.
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:        "auth.u2.test",
		ToolName:    "http_request",
		Class:       FailAuthStale,
		Success:     false,
		ErrorSample: "401 jwt expired",
	})
	if latest := tb.LatestFailureClassForHost("auth.u2.test"); latest != FailAuthStale {
		t.Fatalf("expected LatestFailureClassForHost=FailAuthStale, got %q", latest)
	}
	tb.RecordBreakthrough("auth.u2.test", "", "/v1/me", "http_request", "bearer_refresh", "utf8", "application/json", "X-Forwarded-For", "", "chrome-131")
	pol := tb.ActiveBypassPolicyForHost("auth.u2.test")
	if pol == nil || pol.ContentType != "application/json" || pol.Encoding != "utf8" {
		t.Fatalf("expected ActiveBypassPolicy populated, got %+v", pol)
	}
	cliPlan := RecommendAdaptiveCLIParams("auth.u2.test", "/v1/me", tb)
	if cliPlan.ExtraTamper != "utf8" {
		t.Fatalf("expected RecommendAdaptiveCLIParams to inherit winning encoding, got %+v", cliPlan)
	}
}

func TestU2_TaskBlackboard_ComputeSnapshotConcurrentRecordFailureNoDeadlock(t *testing.T) {
	tb := NewTaskBlackboard(98202)
	pg := NewPrimitiveGraph()
	pg.Register(Primitive{Class: ClassInfoLeak, Name: "leak", Confidence: "verified"})
	pg.Register(Primitive{Class: ClassAuthBypass, Name: "auth", Confidence: "verified"})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			tb.RecordFailure(FailureClassification{Class: FailUnclassifiedBarrier, Directive: "rotate"})
		}
	}()
	for i := 0; i < 200; i++ {
		_ = tb.ComputeSnapshot(pg)
	}
	<-done
}
