package llmrec

import (
	"context"
	"fmt"
	"io"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestWriterMultiRowBatchAndTimerFlush(t *testing.T) {
	var mu sync.Mutex
	var usageBatches [][]db.LLMUsage
	var recordBatches [][]db.LLMRecord

	w := NewWriter(nil, WriterConfig{
		QueueSize:     64,
		BatchSize:     4,
		FlushInterval: 30 * time.Millisecond,
	})
	w.usageBatchFn = func(batch []*db.LLMUsage) error {
		cp := make([]db.LLMUsage, len(batch))
		for i, u := range batch {
			cp[i] = *u
		}
		mu.Lock()
		usageBatches = append(usageBatches, cp)
		mu.Unlock()
		return nil
	}
	w.recordBatchFn = func(batch []*db.LLMRecord) error {
		cp := make([]db.LLMRecord, len(batch))
		for i, r := range batch {
			cp[i] = *r
		}
		mu.Lock()
		recordBatches = append(recordBatches, cp)
		mu.Unlock()
		return nil
	}
	defer w.Close()

	// Enqueue 5 usage rows: 4 should flush immediately as one batch, 1 after timer.
	for i := range 5 {
		if !w.EnqueueUsage(&db.LLMUsage{Model: fmt.Sprintf("m%d", i), InputTokens: i + 1, Status: "ok"}) {
			t.Fatalf("EnqueueUsage(%d) returned false", i)
		}
	}
	// Enqueue 2 record rows (< BatchSize): timer should flush them automatically.
	for i := range 2 {
		if !w.EnqueueRecord(&db.LLMRecord{Model: fmt.Sprintf("r%d", i), Status: "ok"}) {
			t.Fatalf("EnqueueRecord(%d) returned false", i)
		}
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		uTotal, rTotal := 0, 0
		for _, b := range usageBatches {
			uTotal += len(b)
		}
		for _, b := range recordBatches {
			rTotal += len(b)
		}
		mu.Unlock()
		if uTotal == 5 && rTotal == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(usageBatches) != 2 || len(usageBatches[0]) != 4 || len(usageBatches[1]) != 1 {
		t.Fatalf("expected usage batches [4, 1], got %v", func() []int {
			var lens []int
			for _, b := range usageBatches {
				lens = append(lens, len(b))
			}
			return lens
		}())
	}
	if len(recordBatches) != 1 || len(recordBatches[0]) != 2 {
		t.Fatalf("expected timer-flushed record batch of 2, got %d batches", len(recordBatches))
	}
}

func TestWriterBoundedQueueDropsWithoutBlocking(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	w := NewWriter(nil, WriterConfig{
		QueueSize:     2,
		BatchSize:     1,
		FlushInterval: time.Second,
	})
	w.usageBatchFn = func(batch []*db.LLMUsage) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return nil
	}
	w.recordBatchFn = func(batch []*db.LLMRecord) error { return nil }

	// 1st item blocks the consumer inside usageBatchFn.
	w.EnqueueUsage(&db.LLMUsage{Model: "m0", Status: "ok"})
	<-started

	// Fill QueueSize=2, then overflow without blocking.
	for i := 1; i <= 10; i++ {
		w.EnqueueUsage(&db.LLMUsage{Model: fmt.Sprintf("m%d", i), Status: "ok"})
	}
	if w.Dropped() == 0 {
		t.Fatal("expected bounded queue overflow to drop items without blocking")
	}

	close(release)
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Enqueue after Close returns false cleanly without panic.
	if w.EnqueueUsage(&db.LLMUsage{Model: "after-close", Status: "ok"}) {
		t.Fatal("EnqueueUsage after Close should return false")
	}
}

func TestWriterConcurrentMPSCFlushAndCloseRace(t *testing.T) {
	var totalUsage atomic.Int64
	var totalRecs atomic.Int64

	w := NewWriter(nil, WriterConfig{
		QueueSize:     1024,
		BatchSize:     8,
		FlushInterval: 10 * time.Millisecond,
	})
	w.usageBatchFn = func(batch []*db.LLMUsage) error {
		totalUsage.Add(int64(len(batch)))
		return nil
	}
	w.recordBatchFn = func(batch []*db.LLMRecord) error {
		totalRecs.Add(int64(len(batch)))
		return nil
	}

	var wg sync.WaitGroup
	for p := range 16 {
		wg.Add(1)
		go func(pid int) {
			defer wg.Done()
			for i := range 25 {
				w.EnqueueUsage(&db.LLMUsage{Model: "m", Worker: fmt.Sprintf("w%d", pid), InputTokens: i + 1, Status: "ok"})
				w.EnqueueRecord(&db.LLMRecord{Model: "m", SessionID: "exp1-worker", Status: "ok"})
				if i == 12 {
					_ = w.Flush(context.Background())
				}
			}
		}(p)
	}
	wg.Wait()
	if err := w.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if got := totalUsage.Load(); got != 16*25 {
		t.Fatalf("usage rows=%d, want %d", got, 16*25)
	}
	if got := totalRecs.Load(); got != 16*25 {
		t.Fatalf("record rows=%d, want %d", got, 16*25)
	}
}

type twoDeltaStreamProvider struct{}

func (twoDeltaStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 15}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "part1"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 7}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (twoDeltaStreamProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}},
		"stop", llm.Usage{InputTokens: 11, OutputTokens: 4}, nil
}

func TestRecorderEarlyExitWithoutCancelMarksStatusError(t *testing.T) {
	var mu sync.Mutex
	var usages []db.LLMUsage
	var records []db.LLMRecord

	w := NewWriter(nil, WriterConfig{QueueSize: 32, BatchSize: 8, FlushInterval: 20 * time.Millisecond})
	w.usageBatchFn = func(batch []*db.LLMUsage) error {
		mu.Lock()
		for _, u := range batch {
			usages = append(usages, *u)
		}
		mu.Unlock()
		return nil
	}
	w.recordBatchFn = func(batch []*db.LLMRecord) error {
		mu.Lock()
		for _, r := range batch {
			records = append(records, *r)
		}
		mu.Unlock()
		return nil
	}

	rec := Wrap(twoDeltaStreamProvider{}, nil, "claude-test", "prof", "", "", func() bool { return true }).
		SetWriter(w)

	ctx := transcript.WithSessionID(context.Background(), "exp7-worker-i1")
	// Break early WITHOUT canceling ctx.
	for ev, err := range rec.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			break
		}
	}
	// Normal completion for comparison.
	for _, err := range rec.Stream(ctx, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	// Atomic Complete call as well.
	if _, _, _, err := rec.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(usages) != 3 || len(records) != 3 {
		t.Fatalf("expected 3 usages and 3 records, got %d / %d", len(usages), len(records))
	}
	if usages[0].Status != "error" || records[0].Status != "error" {
		t.Fatalf("early-exit stream recorded status=(%q,%q), want (\"error\",\"error\")", usages[0].Status, records[0].Status)
	}
	if records[0].Error == "" {
		t.Fatal("expected non-empty error message on early-exit record")
	}
	if usages[1].Status != "ok" || records[1].Status != "ok" {
		t.Fatalf("completed stream status=(%q,%q), want ok", usages[1].Status, records[1].Status)
	}
	if usages[2].Status != "ok" || records[2].Status != "ok" {
		t.Fatalf("Complete status=(%q,%q), want ok", usages[2].Status, records[2].Status)
	}
}

func TestCaptureConcurrentStreamsAndAttemptsRace(t *testing.T) {
	_, c := NewCapture(context.Background())
	c.SetRequest(`{"model":"test"}`)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := strings.Repeat(fmt.Sprintf("chunk-%d\n", idx), 50)
			body := c.TeeResponse(200, io.NopCloser(strings.NewReader(payload)))
			buf := make([]byte, 17)
			var out strings.Builder
			for {
				n, err := body.Read(buf)
				if n > 0 {
					out.Write(buf[:n])
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("Read error: %v", err)
					return
				}
			}
			_ = body.Close()
			if out.String() != payload {
				t.Errorf("stream %d altered", idx)
			}
		}(i)
	}
	wg.Wait()
	c.Finish()

	attempts := c.Attempts()
	if len(attempts) != 8 {
		t.Fatalf("expected 8 captured attempts, got %d", len(attempts))
	}
	if raw := c.RawResponse(); !strings.Contains(raw, "attempt 8/8 — HTTP 200") {
		t.Fatalf("expected 8 delimited attempts in RawResponse, got len=%d", len(raw))
	}
}
