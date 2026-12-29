package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

type slowStreamProv struct {
	delay      time.Duration
	text       string
	err        error
	calls      atomic.Int32
	canceled   atomic.Int32
	completeFn func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (s *slowStreamProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	s.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if s.delay > 0 {
			t := time.NewTimer(s.delay)
			select {
			case <-ctx.Done():
				t.Stop()
				s.canceled.Add(1)
				yield(llm.StreamEvent{}, ctx.Err())
				return
			case <-t.C:
			}
		}
		if s.err != nil {
			yield(llm.StreamEvent{}, s.err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: s.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s *slowStreamProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if s.completeFn != nil {
		return s.completeFn(ctx, req)
	}
	s.calls.Add(1)
	if s.delay > 0 {
		t := time.NewTimer(s.delay)
		select {
		case <-ctx.Done():
			t.Stop()
			s.canceled.Add(1)
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		case <-t.C:
		}
	}
	if s.err != nil {
		return llm.Message{}, "", llm.Usage{}, s.err
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock(s.text)},
	}, "stop", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
}

func TestHedgedStreamDispatchesOnTTFTStallAndCancelsLoser(t *testing.T) {
	primary := &slowStreamProv{delay: 250 * time.Millisecond, text: "slow-primary"}
	backup := &slowStreamProv{delay: 5 * time.Millisecond, text: "fast-backup"}

	reg := NewRegistry(nil, nil)
	p := NewWithConfig([]*Member{
		member(1, "primary", RankActive, primary),
		member(2, "backup", 5, backup),
	}, reg, PoolConfig{HedgeDelay: 25 * time.Millisecond})

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("expected hedged failover to succeed, got %v", err)
	}
	if got != "fast-backup" {
		t.Fatalf("got %q, want %q (single winner output only)", got, "fast-backup")
	}
	// Give primary goroutine a brief moment to observe context cancellation.
	deadline := time.Now().Add(200 * time.Millisecond)
	for primary.canceled.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if primary.canceled.Load() == 0 {
		t.Fatal("expected stalled primary context to be canceled once backup won")
	}
}

func TestHedgedStreamDoesNotLaunchBackupWhenPrimaryFast(t *testing.T) {
	primary := &slowStreamProv{delay: 2 * time.Millisecond, text: "fast-primary"}
	backup := &slowStreamProv{delay: 2 * time.Millisecond, text: "backup"}

	p := NewWithConfig([]*Member{
		member(1, "primary", RankActive, primary),
		member(2, "backup", 5, backup),
	}, NewRegistry(nil, nil), PoolConfig{HedgeDelay: 80 * time.Millisecond})

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "fast-primary" {
		t.Fatalf("got %q / %v, want fast-primary / nil", got, err)
	}
	if backup.calls.Load() != 0 {
		t.Fatalf("backup should not be called when primary responded before HedgeDelay, got calls=%d", backup.calls.Load())
	}
}

func TestHedgedStreamSkipsOpenBackupForHedge(t *testing.T) {
	primary := &slowStreamProv{delay: 250 * time.Millisecond, text: "slow"}
	openBackup := &slowStreamProv{delay: 1 * time.Millisecond, text: "open-backup"}
	healthyBackup := &slowStreamProv{delay: 5 * time.Millisecond, text: "healthy-backup"}

	reg := NewRegistry(nil, nil)
	reg.Trip(2, "402", true) // openBackup is cooling down

	p := NewWithConfig([]*Member{
		member(1, "primary", RankActive, primary),
		member(2, "openBackup", 10, openBackup),
		member(3, "healthyBackup", 5, healthyBackup),
	}, reg, PoolConfig{HedgeDelay: 20 * time.Millisecond})

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "healthy-backup" {
		t.Fatalf("got %q / %v, want healthy-backup / nil", got, err)
	}
	if openBackup.calls.Load() != 0 {
		t.Fatalf("hedging dispatched to an open breaker member (calls=%d)", openBackup.calls.Load())
	}
}

func TestHedgedCompleteDispatchesOnStall(t *testing.T) {
	primary := &slowStreamProv{delay: 250 * time.Millisecond, text: "slow"}
	backup := &slowStreamProv{delay: 5 * time.Millisecond, text: "fast"}

	p := NewWithConfig([]*Member{
		member(1, "primary", RankActive, primary),
		member(2, "backup", 5, backup),
	}, NewRegistry(nil, nil), PoolConfig{HedgeDelay: 20 * time.Millisecond})

	msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil || msg.Text() != "fast" {
		t.Fatalf("Complete got %q / %v, want fast / nil", msg.Text(), err)
	}
}

func TestHedgedStreamConcurrentRace(t *testing.T) {
	primary := &slowStreamProv{delay: 30 * time.Millisecond, text: "p"}
	backup := &slowStreamProv{delay: 5 * time.Millisecond, text: "b"}
	p := NewWithConfig([]*Member{
		member(1, "primary", RankActive, primary),
		member(2, "backup", 5, backup),
	}, NewRegistry(nil, nil), PoolConfig{HedgeDelay: 10 * time.Millisecond})

	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			if err != nil || (got != "p" && got != "b") {
				t.Errorf("unexpected hedged stream result: got=%q err=%v", got, err)
			}
		}()
	}
	wg.Wait()
}

func TestAllOpenMultiProfileHalfOpenFallback(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetSingleFlightProbe(true)
	reg.Trip(1, "402", true)
	reg.Trip(2, "402", true)

	headStarted := make(chan struct{})
	releaseHead := make(chan struct{})
	head := &slowStreamProv{
		completeFn: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			close(headStarted)
			<-releaseHead
			return llm.Message{}, "", llm.Usage{}, errors.New("status 503: still down")
		},
	}
	backup := &slowStreamProv{text: "backup-recovered"}

	p := New([]*Member{
		member(1, "head", RankActive, head),
		member(2, "backup", 5, backup),
	}, reg)

	// Worker 1 holds the single-flight half-open probe on member 1.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _, _ = p.Complete(context.Background(), llm.CompletionRequest{})
	}()
	<-headStarted

	// Worker 2 arrives while all breakers are open and head probe is busy:
	// instead of pinning members[:1] and failing, it must fall back to member 2.
	msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	close(releaseHead)
	wg.Wait()

	if err != nil || msg.Text() != "backup-recovered" {
		t.Fatalf("expected multi-profile half-open fallback to member 2, got %q / %v", msg.Text(), err)
	}
}

func TestConfigurable400FailoverSubstrings(t *testing.T) {
	for _, body := range []string{"content_filter triggered", "violates policy", "safety system"} {
		err := fmt.Errorf("openai: status 400: %s", body)
		if !shouldFailover(context.Background(), err) {
			t.Fatalf("default 400 filter should fail over on %q", body)
		}
	}

	p1 := &fakeProv{name: "p1", errs: []error{errors.New("openai: status 400: custom_upstream_block")}}
	p2 := okProv("p2", "ok")
	pool := NewWithConfig([]*Member{
		member(1, "p1", RankActive, p1),
		member(2, "p2", 5, p2),
	}, NewRegistry(nil, nil), PoolConfig{
		Failover400Substrings: []string{"custom_upstream_block"},
	})

	got, err := drain(pool.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "ok" {
		t.Fatalf("custom 400 substring should trigger failover, got %q / %v", got, err)
	}

	// ReplaceDefault400=true removes default substrings such as content_filter.
	pool.SetFailover400Substrings([]string{"only_this_400"}, true)
	if pool.shouldFailover(context.Background(), errors.New("status 400: content_filter")) {
		t.Fatal("ReplaceDefault400=true should exclude default substrings")
	}
	if !pool.shouldFailover(context.Background(), errors.New("status 400: ONLY_THIS_400")) {
		t.Fatal("custom replacement substring should match case-insensitively")
	}
}

func TestEstimateTokensUsesSerializedToolSchemaAndMaxTokens(t *testing.T) {
	// Nested properties with only 3 top-level keys ("type", "properties", "required")
	// previously underestimated as 3*120 = 360 chars (~102 tokens).
	bigProps := make(map[string]any, 40)
	for i := range 40 {
		bigProps[fmt.Sprintf("field_%02d", i)] = map[string]any{
			"type":        "string",
			"description": strings.Repeat("parameter description text ", 6),
		}
	}
	tool := llm.ToolSchema{
		Name:        "complex_tool",
		Description: "runs complex operations",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": bigProps,
			"required":   []string{"field_00", "field_01"},
		},
	}

	req := llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText("hi")},
		Tools:     []llm.ToolSchema{tool},
		MaxTokens: 1000,
	}
	est := estimateTokens(req)
	if est < 2500 {
		t.Fatalf("estimateTokens=%d, expected serialized tool schema + MaxTokens to exceed 2500 tokens", est)
	}

	// Verify MaxTokens budget alone pushes a borderline request to the larger window member.
	small := okProv("small", "s")
	big := okProv("big", "b")
	ms := member(1, "small", RankActive, small)
	ms.WindowTokens = 2000
	mb := member(2, "big", 5, big)
	mb.WindowTokens = 64000
	p := New([]*Member{ms, mb}, NewRegistry(nil, nil))

	got, err := drain(p.Stream(context.Background(), req))
	if err != nil || got != "b" || small.calls != 0 {
		t.Fatalf("got=%q err=%v small.calls=%d, want big member to serve", got, err, small.calls)
	}

	// Concurrent cache lookups under -race.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := estimateTokens(req); got != est {
				t.Errorf("cached estimateTokens mismatch: %d vs %d", got, est)
			}
		}()
	}
	wg.Wait()
}

func TestTrimErrUTF8RuneSafe(t *testing.T) {
	// 350 multi-byte Chinese runes (1050 bytes): slicing at byte 300 would split a rune.
	longErr := errors.New(strings.Repeat("错", 350))
	trimmed := trimErr(longErr)
	if !utf8.ValidString(trimmed) {
		t.Fatalf("trimErr produced invalid UTF-8: %q", trimmed)
	}
	if runes := utf8.RuneCountInString(trimmed); runes != 301 {
		t.Fatalf("expected 300 runes + ellipsis (301), got %d", runes)
	}

	// Invalid UTF-8 bytes in input are also sanitized.
	bad := errors.New("prefix \xff\xfe suffix")
	if !utf8.ValidString(trimErr(bad)) {
		t.Fatal("trimErr failed to sanitize invalid UTF-8 bytes")
	}
}

func TestHealthAdaptiveRetryAfterAndErrorClasses(t *testing.T) {
	reg := NewRegistry(nil, nil)

	// 429 with explicit Retry-After=5s should NOT force a 1-minute cooldown.
	for i := range 3 {
		tripped := reg.Trip(1, "openai: status 429: Retry-After: 5s", false)
		if (i < 2 && tripped) || (i == 2 && !tripped) {
			t.Fatalf("step %d tripped=%v", i, tripped)
		}
	}
	d := time.Until(reg.Get(1).OpenUntil)
	if d < 3*time.Second || d > 7*time.Second {
		t.Fatalf("429 Retry-After 5s cooldown=%v, want ~5s", d)
	}

	// 429 with explicit Retry-After=120s should honor 120s (not capped at 1m).
	reg.Reset(1)
	reg.TripError(1, errors.New("status 429: try again in 120s"), true)
	d = time.Until(reg.Get(1).OpenUntil)
	if d < 110*time.Second || d > 125*time.Second {
		t.Fatalf("429 Retry-After 120s cooldown=%v, want ~120s", d)
	}

	// Network errors recover faster (~15s on 1st trip) than hard 401/402 (1m).
	reg.Reset(2)
	for range 3 {
		reg.Trip(2, "dial tcp 127.0.0.1:443: connection reset by peer", false)
	}
	netD := time.Until(reg.Get(2).OpenUntil)
	if netD < 10*time.Second || netD > 20*time.Second {
		t.Fatalf("network first-trip cooldown=%v, want ~15s", netD)
	}

	// Adaptive softTripAfter tightens after prior trips on a flapping rate-limited profile.
	reg.Reset(3)
	reg.Restore(3, State{Trips: 3, LastAt: time.Now()})
	if !reg.Trip(3, "status 429: too many requests", false) {
		t.Fatal("expected flapping profile (Trips>=3) to trip on 1st 429")
	}

	// Per-profile policy override isolates profile 10 from profile 11.
	reg.SetProfilePolicy(10, 1, 12*time.Second)
	if !reg.Trip(10, "status 500: boom", false) {
		t.Fatal("expected per-profile softTrip=1 to trip immediately")
	}
	if d := time.Until(reg.Get(10).OpenUntil); d < 10*time.Second || d > 13*time.Second {
		t.Fatalf("per-profile cooldown=%v, want ~12s", d)
	}
	if reg.Trip(11, "status 500: boom", false) {
		t.Fatal("profile 11 should not inherit profile 10 override")
	}
}

func TestHealth64ShardsConcurrentRace(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetSingleFlightProbe(true)

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(base int64) {
			defer wg.Done()
			for i := range 20 {
				id := base*100 + int64(i)
				reg.Trip(id, "status 429: Retry-After: 2s", false)
				_ = reg.IsOpen(id)
				if rel, ok := reg.AcquireHalfOpenProbe(id); ok {
					rel()
				}
				if i%3 == 0 {
					reg.Pass(id)
				}
			}
			_ = reg.EarliestOpenUntil()
			_ = reg.Snapshot()
		}(int64(g))
	}
	wg.Wait()
}

func TestPacer64ShardFIFOIntervalFloorBypassAndEarlyExit(t *testing.T) {
	// 1. Sub-50ms MinIntervalMs is honored (no hardcoded 50ms floor).
	p := NewPacer(PacerConfig{
		Enabled:       true,
		MaxConcurrent: 1,
		MinIntervalMs: 5,
		JitterPct:     0,
	})
	start := time.Now()
	for range 4 {
		rel, err := p.Acquire(context.Background(), 7)
		if err != nil {
			t.Fatalf("Acquire failed: %v", err)
		}
		rel()
	}
	if elapsed := time.Since(start); elapsed >= 45*time.Millisecond {
		t.Fatalf("4 acquires with MinIntervalMs=5 took %v — old 50ms floor still active?", elapsed)
	}

	// 2. StealthOff + !Enabled fast-path bypass returns immediately.
	pBypass := NewPacer(PacerConfig{
		Enabled:       false,
		StealthOff:    true,
		MaxConcurrent: 1,
		MinIntervalMs: 5000,
	})
	t0 := time.Now()
	rel1, err := pBypass.Acquire(context.Background(), 1)
	if err != nil {
		t.Fatalf("bypass Acquire err: %v", err)
	}
	rel2, err := pBypass.Acquire(context.Background(), 1)
	if err != nil {
		t.Fatalf("second bypass Acquire err: %v", err)
	}
	rel1()
	rel2()
	if time.Since(t0) > 20*time.Millisecond {
		t.Fatal("StealthOff + !Enabled should bypass immediately")
	}

	// 3. FIFO waiter ordering (no thundering herd / barging).
	pFIFO := NewPacer(PacerConfig{
		Enabled:       true,
		MaxConcurrent: 1,
		MinIntervalMs: 0,
	})
	holdRel, err := pFIFO.Acquire(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	var orderMu sync.Mutex
	var acquiredOrder []int
	enqueued := make([]chan struct{}, 5)
	var wg sync.WaitGroup
	for i := range 5 {
		enqueued[i] = make(chan struct{})
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Signal right before blocking in Acquire, serialized sequentially below so
			// goroutine enqueue order is deterministic.
			close(enqueued[idx])
			rel, err := pFIFO.Acquire(context.Background(), 42)
			if err != nil {
				t.Errorf("Acquire(%d): %v", idx, err)
				return
			}
			orderMu.Lock()
			acquiredOrder = append(acquiredOrder, idx)
			orderMu.Unlock()
			rel()
		}(i)
		<-enqueued[i]
		// Wait until waiter idx is actually parked in sh.profiles[42].waiters.
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			sh := pFIFO.shard(42)
			sh.mu.Lock()
			n := len(sh.profiles[42].waiters)
			sh.mu.Unlock()
			if n == i+1 {
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
	holdRel()
	wg.Wait()
	for i, got := range acquiredOrder {
		if got != i {
			t.Fatalf("FIFO order violated: got %v, want [0 1 2 3 4]", acquiredOrder)
		}
	}

	// 4. OnError jitter strictly in [10%, 25%] of cooldown.
	pJit := NewPacer(PacerConfig{
		Enabled:         true,
		MaxConcurrent:   4,
		RateCooldownSec: 10,
	})
	for range 10 {
		sh := pJit.shard(99)
		sh.mu.Lock()
		delete(sh.profiles, 99)
		sh.mu.Unlock()
		pJit.OnError(99, errors.New("status 429: too many requests"))
		rem := time.Until(pJit.BackoffUntil(99))
		if rem < 10900*time.Millisecond || rem > 12600*time.Millisecond {
			t.Fatalf("OnError jitter out of [10%%, 25%%] window for 10s base: got %v", rem)
		}
	}

	// 5. Early-exit stream and cancelled stream must NOT call OnSuccess.
	pStream := NewPacer(PacerConfig{
		Enabled:       true,
		MaxConcurrent: 4,
	})
	// Drop aimdLimit from 4 -> 2 first via OnError.
	pStream.OnError(55, errors.New("status 429"))
	sh55 := pStream.shard(55)
	sh55.mu.Lock()
	sh55.profiles[55].backoffUntil = time.Time{} // clear backoff so Stream runs immediately
	sh55.profiles[55].consecutiveOK = 3
	sh55.mu.Unlock()

	multiEventProv := &fakeProv{
		name: "multi",
		events: [][]llm.StreamEvent{{
			{Type: llm.SETextDelta, Text: "one"},
			{Type: llm.SETextDelta, Text: "two"},
		}},
	}
	paced := WrapWithPacer(pStream, 55, multiEventProv)
	// Consumer breaks after first event (early exit).
	for range paced.Stream(context.Background(), llm.CompletionRequest{}) {
		break
	}
	sh55.mu.Lock()
	if sh55.profiles[55].aimdLimit != 2 || sh55.profiles[55].consecutiveOK != 3 {
		sh55.mu.Unlock()
		t.Fatalf("early-exit stream falsely triggered OnSuccess: limit=%d ok=%d",
			sh55.profiles[55].aimdLimit, sh55.profiles[55].consecutiveOK)
	}
	sh55.mu.Unlock()

	// Provider exits cleanly on canceled context without yielding an error -> still no OnSuccess.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range paced.Stream(ctx, llm.CompletionRequest{}) {
	}
	sh55.mu.Lock()
	if sh55.profiles[55].aimdLimit != 2 || sh55.profiles[55].consecutiveOK != 3 {
		sh55.mu.Unlock()
		t.Fatalf("canceled stream falsely triggered OnSuccess: limit=%d ok=%d",
			sh55.profiles[55].aimdLimit, sh55.profiles[55].consecutiveOK)
	}
	sh55.mu.Unlock()
}

func TestPacer64ShardsHighConcurrencyRace(t *testing.T) {
	p := NewPacer(PacerConfig{
		Enabled:         true,
		MaxConcurrent:   4,
		MinIntervalMs:   1,
		RateCooldownSec: 1,
		JitterPct:       20,
	})
	var wg sync.WaitGroup
	for g := range 24 {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			for i := range 15 {
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				rel, err := p.Acquire(ctx, id)
				cancel()
				if err == nil {
					if i%5 == 0 {
						p.OnError(id, errors.New("status 503"))
					} else {
						p.OnSuccess(id)
					}
					rel()
				}
				if i == 7 {
					p.SetConfig(PacerConfig{
						Enabled:         true,
						MaxConcurrent:   6,
						MinIntervalMs:   0,
						RateCooldownSec: 1,
					})
				}
			}
			_ = p.EarliestBackoff()
		}(int64(g % 12))
	}
	wg.Wait()
}
