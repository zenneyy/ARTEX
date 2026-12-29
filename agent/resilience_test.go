package agent

import (
	"context"
	"errors"
	"iter"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type stubLLMProvider struct {
	streamFn   func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
	completeFn func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (s *stubLLMProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return s.streamFn(ctx, req)
}

func (s *stubLLMProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if s.completeFn != nil {
		return s.completeFn(ctx, req)
	}
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestModelContextWindowInferenceAnd1024KCap(t *testing.T) {
	cases := []struct {
		model string
		cfgK  int
		want  int
	}{
		{"deepseek-v4.1-flash", 0, 1024 * 1000},
		{"deepseek-v4.1-flash", 1024, 1024 * 1000},
		{"gemini-2.5-pro", 0, 1024 * 1000},
		{"deepseek-chat", 0, 128 * 1000},
		{"claude-sonnet-4", 0, 200 * 1000},
		{"custom-2m", 2048, 2048 * 1000},
		{"custom-over", 5000, 2048 * 1000},
	}
	for _, tc := range cases {
		cfg := Config{Model: tc.model, ContextWindowK: tc.cfgK}
		if got := cfg.CompactionWindow(); got != tc.want {
			t.Fatalf("CompactionWindow(model=%q, k=%d) = %d, want %d", tc.model, tc.cfgK, got, tc.want)
		}
	}
}

func TestConfigNewProviderDoesNotRecurse(t *testing.T) {
	cfg := Config{
		Format:          llm.FormatOpenAI,
		BaseURL:         "https://example.invalid/v1",
		APIKey:          "sk-test-no-recurse",
		Model:           "deepseek-v4.1-flash",
		ThinkingType:    "enabled",
		ReasoningEffort: "high",
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider failed: %v", err)
	}
	if _, ok := prov.(*ResilientProvider); !ok {
		t.Fatalf("expected ResilientProvider wrapper, got %T", prov)
	}
}

func TestResilientProvider_StreamIdleWatchdogAbortsHungStream(t *testing.T) {
	var cancelled atomic.Bool
	hung := &stubLLMProvider{
		streamFn: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
					return
				}
				<-ctx.Done()
				cancelled.Store(true)
			}
		},
	}

	rp := NewResilientProvider(hung, nil, WithStreamIdleWatchdog(60*time.Millisecond, 100*time.Millisecond))
	start := time.Now()
	var gotErr error
	for _, err := range rp.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, ErrStreamIdleTimeout) {
		t.Fatalf("expected ErrStreamIdleTimeout, got %v", gotErr)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("watchdog took too long: %v", time.Since(start))
	}
	if !cancelled.Load() {
		// Give tiny grace for producer goroutine cleanup
		time.Sleep(50 * time.Millisecond)
		if !cancelled.Load() {
			t.Fatalf("expected stalled upstream context to be cancelled")
		}
	}
}

func TestResilientProvider_ThinkingFallbackStreamAndComplete(t *testing.T) {
	var primaryCalls, fallbackCalls atomic.Int32
	primary := &stubLLMProvider{
		streamFn: func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				primaryCalls.Add(1)
				yield(llm.StreamEvent{}, errors.New(`HTTP 400: unsupported_parameter: thinking.type="enabled" is not allowed`))
			}
		},
		completeFn: func(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			primaryCalls.Add(1)
			return llm.Message{}, "", llm.Usage{}, errors.New(`status 422: unknown field "reasoning_effort"`)
		},
	}
	fallback := &stubLLMProvider{
		streamFn: func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				fallbackCalls.Add(1)
				if req.Thinking != "" {
					yield(llm.StreamEvent{}, errors.New("expected fallback req.Thinking omitted, got "+req.Thinking))
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "fallback-ok"}, nil) {
					return
				}
				yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
			}
		},
		completeFn: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			fallbackCalls.Add(1)
			if req.Thinking != "" {
				return llm.Message{}, "", llm.Usage{}, errors.New("expected empty req.Thinking on Complete fallback")
			}
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("complete-ok")}}, "stop", llm.Usage{}, nil
		},
	}

	rp := NewResilientProvider(primary, fallback, WithStreamIdleWatchdog(time.Second, time.Second))

	var text strings.Builder
	for ev, err := range rp.Stream(context.Background(), llm.CompletionRequest{Thinking: "enabled"}) {
		if err != nil {
			t.Fatalf("unexpected fallback stream err: %v", err)
		}
		text.WriteString(ev.Text)
	}
	if text.String() != "fallback-ok" {
		t.Fatalf("unexpected fallback stream text: %q", text.String())
	}

	msg, _, _, err := rp.Complete(context.Background(), llm.CompletionRequest{Thinking: "enabled"})
	if err != nil {
		t.Fatalf("unexpected fallback complete err: %v", err)
	}
	if msg.Text() != "complete-ok" {
		t.Fatalf("unexpected complete text: %q", msg.Text())
	}
	if primaryCalls.Load() != 2 || fallbackCalls.Load() != 2 {
		t.Fatalf("call counts mismatch primary=%d fallback=%d", primaryCalls.Load(), fallbackCalls.Load())
	}
}

func TestStripThinkingForFallback_SanitizesBlocksAndCoalesces(t *testing.T) {
	origMsgs := []llm.Message{
		llm.UserText("step 1"),
		{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{
				{Type: llm.BlockThinking, Thinking: "secret chain", Signature: "sig-a"},
			},
		},
		llm.UserText("step 2"),
		{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{
				{Type: llm.BlockThinking, Thinking: "more thinking", Signature: "sig-b"},
				{Type: llm.BlockToolUse, ID: "call_1", Name: "Bash", Input: []byte(`{"cmd":"id"}`), ThoughtSignature: "gem-sig-1"},
			},
		},
	}
	req := llm.CompletionRequest{Thinking: "enabled", Messages: origMsgs}
	sanitized := stripThinkingForFallback(req)

	if sanitized.Thinking != "" {
		t.Fatalf("expected sanitized req.Thinking empty, got %q", sanitized.Thinking)
	}
	// Empty thinking-only assistant turn was dropped, leaving adjacent user turns coalesced cleanly.
	if len(sanitized.Messages) != 2 {
		t.Fatalf("expected 2 merged messages (user, assistant), got %d: %+v", len(sanitized.Messages), sanitized.Messages)
	}
	if sanitized.Messages[0].Role != llm.RoleUser || len(sanitized.Messages[0].Content) != 2 {
		t.Fatalf("expected coalesced user message with 2 blocks, got %+v", sanitized.Messages[0])
	}
	asst := sanitized.Messages[1]
	if asst.Role != llm.RoleAssistant || len(asst.Content) != 1 || asst.Content[0].Type != llm.BlockToolUse {
		t.Fatalf("expected assistant tool_use preserved without thinking blocks, got %+v", asst)
	}
	if asst.Content[0].ThoughtSignature != "" || asst.Content[0].Signature != "" {
		t.Fatalf("expected signatures stripped on replay, got %+v", asst.Content[0])
	}
	// Caller-owned original slice must remain untouched.
	if origMsgs[3].Content[1].ThoughtSignature != "gem-sig-1" || len(origMsgs[1].Content) != 1 {
		t.Fatalf("caller message slice was mutated in place")
	}
}

func TestResilientProvider_FirstByteTimeoutAndNoGoroutineLeak(t *testing.T) {
	exited := make(chan struct{})
	stalled := &stubLLMProvider{
		streamFn: func(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				defer close(exited)
				<-ctx.Done()
			}
		},
	}

	baselineGoroutines := runtime.NumGoroutine()
	rp := NewResilientProvider(stalled, nil, WithStreamIdleWatchdog(500*time.Millisecond, 50*time.Millisecond))

	var gotErr error
	for _, err := range rp.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, ErrStreamIdleTimeout) {
		t.Fatalf("expected ErrStreamIdleTimeout on first-byte stall, got %v", gotErr)
	}
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatalf("upstream producer goroutine leaked instead of exiting on cancel")
	}
	// Allow pump goroutine scheduler settle, verify no growth.
	deadline := time.Now().Add(500 * time.Millisecond)
	for runtime.NumGoroutine() > baselineGoroutines+1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baselineGoroutines+2 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baselineGoroutines, after)
	}
}

func TestIsThinkingRejectedError_Tightened2013(t *testing.T) {
	if IsThinkingRejectedError(errors.New("Copyright (2013) gateway timeout")) {
		t.Fatal("bare year (2013) must not match IsThinkingRejectedError")
	}
	if IsThinkingRejectedError(errors.New("upstream error (12013)")) {
		t.Fatal("unrelated code (12013) must not match IsThinkingRejectedError")
	}
	if !IsThinkingRejectedError(errors.New("invalid params (2013): thinking not supported")) {
		t.Fatal("expected thinking + (2013) to match IsThinkingRejectedError")
	}
	if !IsThinkingRejectedError(errors.New("thinking.type is not allowed (2013)")) {
		t.Fatal("expected is not allowed (2013) to match IsThinkingRejectedError")
	}
}
