package llmpool

import (
	"context"
	"errors"
	"iter"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type stubCompleteProv struct {
	fn func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (s *stubCompleteProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return s.fn(ctx, req)
}

func (s *stubCompleteProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, _, usage, err := s.fn(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		_ = msg
		_ = usage
		yield(llm.StreamEvent{}, nil)
	}
}

func TestPacer_ConcurrencyAIMDAndRetryAfterParsing(t *testing.T) {
	p := NewPacer(PacerConfig{
		Enabled:           true,
		MaxConcurrent:     3,
		MinIntervalMs:     0,
		RateCooldownSec:   2,
		JitterPct:         0,
		SingleFlightProbe: true,
	})
	var active atomic.Int32
	var maxObserved atomic.Int32

	prov := WrapWithPacer(p, 101, &stubCompleteProv{
		fn: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			cur := active.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			active.Add(-1)
			return llm.Message{}, "stop", llm.Usage{}, nil
		},
	})

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()

	if maxObserved.Load() > 3 || maxObserved.Load() < 1 {
		t.Fatalf("expected concurrent calls bounded 1..3, observed %d", maxObserved.Load())
	}

	// Verify Retry-After parser
	if d := ParseRetryAfterFromError(errors.New("provider returned status 429: please try again in 4.5s")); d != 4500*time.Millisecond {
		t.Fatalf("expected 4.5s parsed retry delay, got %v", d)
	}
	if d := ParseRetryAfterFromError(errors.New("status 429 retry-after 500ms")); d != 500*time.Millisecond {
		t.Fatalf("expected 500ms parsed retry delay, got %v", d)
	}

	// Verify AIMD rate step-down sets backoff window
	p.OnError(101, errors.New("http status 429: rate limit exceeded, try again in 3s"))
	if p.BackoffUntil(101).IsZero() {
		t.Fatal("expected non-zero backoff deadline after 429 OnError")
	}
}

func TestRegistry_SingleFlightHalfOpenProbe(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetSingleFlightProbe(true)

	rel1, ok1 := reg.AcquireHalfOpenProbe(7)
	if !ok1 || rel1 == nil {
		t.Fatal("expected first half-open probe acquisition to succeed")
	}
	if _, ok2 := reg.AcquireHalfOpenProbe(7); ok2 {
		t.Fatal("expected concurrent half-open probe on same profile to be rejected while in flight")
	}
	rel1()
	rel3, ok3 := reg.AcquireHalfOpenProbe(7)
	if !ok3 || rel3 == nil {
		t.Fatal("expected half-open probe acquisition after release to succeed")
	}
	rel3()
}
