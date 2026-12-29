package agent

import (
	"context"
	"errors"
	"iter"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	// DefaultFirstByteTimeout bounds how long a streaming LLM request may sit idle
	// waiting for the first SSE event (covers long reasoning prefill).
	DefaultFirstByteTimeout = 180 * time.Second
	// DefaultStreamIdleTimeout bounds inter-chunk gaps on an open LLM SSE stream
	// before aborting a hung TCP connection as ErrStreamIdleTimeout.
	DefaultStreamIdleTimeout = 120 * time.Second
)

// ErrStreamIdleTimeout is returned when an LLM SSE stream stalls without yielding
// events within the configured idle or first-byte deadline.
var ErrStreamIdleTimeout = errors.New("llm stream stalled: idle watchdog timeout exceeded")

// StreamWatchdogConfig configures per-attempt stream stall detection.
type StreamWatchdogConfig struct {
	FirstByteTimeout time.Duration
	IdleTimeout      time.Duration
}

// ProviderOption customizes ResilientProvider behavior (primarily for runtime tuning and tests).
type ProviderOption func(*ResilientProvider)

// WithStreamIdleWatchdog overrides the first-byte and inter-chunk idle timeouts
// enforced around streaming LLM completions. Values <= 0 disable the corresponding timer.
func WithStreamIdleWatchdog(idleTimeout, firstByteTimeout time.Duration) ProviderOption {
	return func(rp *ResilientProvider) {
		rp.watchdog = StreamWatchdogConfig{
			IdleTimeout:      idleTimeout,
			FirstByteTimeout: firstByteTimeout,
		}
	}
}

// DefaultStreamWatchdogConfig reads optional runtime overrides from environment
// variables, falling back to DefaultFirstByteTimeout and DefaultStreamIdleTimeout.
func DefaultStreamWatchdogConfig() StreamWatchdogConfig {
	return StreamWatchdogConfig{
		FirstByteTimeout: parseEnvDuration("ARTEX_LLM_FIRST_BYTE_TIMEOUT", DefaultFirstByteTimeout),
		IdleTimeout:      parseEnvDuration("ARTEX_LLM_STREAM_IDLE_TIMEOUT", DefaultStreamIdleTimeout),
	}
}

func parseEnvDuration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if d, err := time.ParseDuration(raw); err == nil {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		return time.Duration(secs) * time.Second
	}
	return fallback
}

// ResilientProvider decorates a norma llm.Provider with:
//   - a streaming idle / first-byte watchdog cancelling stalled SSE connections, and
//   - automatic thinking_fallback retrying without thinking/reasoning fields when a
//     provider/gateway rejects thinking parameters with 400/422 before output commits.
type ResilientProvider struct {
	primary  llm.Provider
	fallback llm.Provider
	watchdog StreamWatchdogConfig
}

// NewResilientProvider wraps primary (and an optional no-thinking fallback provider)
// with stream idle monitoring and thinking-rejection downgrade support.
func NewResilientProvider(primary, fallback llm.Provider, opts ...ProviderOption) *ResilientProvider {
	rp := &ResilientProvider{
		primary:  primary,
		fallback: fallback,
		watchdog: DefaultStreamWatchdogConfig(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(rp)
		}
	}
	return rp
}

// Stream streams events from primary under idle-watchdog protection. If primary
// rejects thinking/reasoning fields before emitting any events and fallback is set,
// it transparently replays the request using fallback (thinking/reasoning omitted).
func (rp *ResilientProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		emittedAny := false
		var firstErr error
		consumerStopped := false

		for ev, err := range rp.streamWithWatchdog(ctx, rp.primary, req) {
			if err != nil {
				firstErr = err
				break
			}
			emittedAny = true
			if !yield(ev, nil) {
				consumerStopped = true
				return
			}
		}
		if consumerStopped {
			return
		}
		if firstErr == nil {
			return
		}

		if !emittedAny && ctx.Err() == nil && rp.fallback != nil && IsThinkingRejectedError(firstErr) {
			log.Printf("[llm-resilience] thinking/reasoning field rejected by upstream (%v); retrying via thinking_fallback with thinking fields omitted", firstErr)
			fallbackReq := stripThinkingForFallback(req)
			for ev, err := range rp.streamWithWatchdog(ctx, rp.fallback, fallbackReq) {
				if err != nil {
					yield(llm.StreamEvent{}, err)
					return
				}
				if !yield(ev, nil) {
					return
				}
			}
			return
		}

		yield(llm.StreamEvent{}, firstErr)
	}
}

// Complete runs primary.Complete, falling back once to the stripped no-thinking
// provider if upstream rejects thinking/reasoning fields.
func (rp *ResilientProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, sr, usage, err := rp.primary.Complete(ctx, req)
	if err != nil && ctx.Err() == nil && rp.fallback != nil && IsThinkingRejectedError(err) {
		log.Printf("[llm-resilience] non-streaming thinking/reasoning rejected (%v); retrying via thinking_fallback with fields omitted", err)
		return rp.fallback.Complete(ctx, stripThinkingForFallback(req))
	}
	return msg, sr, usage, err
}

func stripThinkingForFallback(req llm.CompletionRequest) llm.CompletionRequest {
	req.Thinking = ""
	if len(req.Messages) > 0 {
		req.Messages = sanitizeMessagesForNoThinkingFallback(req.Messages)
	}
	return req
}

// sanitizeMessagesForNoThinkingFallback strips BlockThinking blocks, Signature,
// and ThoughtSignature tokens on replay when downgrading to a non-thinking
// endpoint, drops emptied messages, and merges adjacent same-role turns cleanly
// without mutating caller-owned message slices.
func sanitizeMessagesForNoThinkingFallback(msgs []llm.Message) []llm.Message {
	cleaned := make([]llm.Message, 0, len(msgs))
	for _, m := range msgs {
		var kept []llm.ContentBlock
		changed := false
		for i, b := range m.Content {
			if b.Type == llm.BlockThinking {
				if !changed {
					kept = make([]llm.ContentBlock, i, len(m.Content))
					copy(kept, m.Content[:i])
					changed = true
				}
				continue
			}
			if b.Signature != "" || b.ThoughtSignature != "" {
				if !changed {
					kept = make([]llm.ContentBlock, i, len(m.Content))
					copy(kept, m.Content[:i])
					changed = true
				}
				b.Signature = ""
				b.ThoughtSignature = ""
			}
			if changed {
				kept = append(kept, b)
			}
		}
		if !changed {
			cleaned = append(cleaned, m)
			continue
		}
		if len(kept) == 0 {
			continue
		}
		cleaned = append(cleaned, llm.Message{Role: m.Role, Content: kept})
	}
	if len(cleaned) <= 1 {
		return cleaned
	}
	merged := make([]llm.Message, 0, len(cleaned))
	for _, m := range cleaned {
		if n := len(merged); n > 0 && merged[n-1].Role == m.Role {
			comb := make([]llm.ContentBlock, len(merged[n-1].Content)+len(m.Content))
			copy(comb, merged[n-1].Content)
			copy(comb[len(merged[n-1].Content):], m.Content)
			merged[n-1] = llm.Message{Role: m.Role, Content: comb}
			continue
		}
		merged = append(merged, m)
	}
	return merged
}

// IsThinkingRejectedError reports whether err looks like an HTTP 400/422 rejection
// caused by unsupported thinking or reasoning_effort request parameters.
func IsThinkingRejectedError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	// Direct upstream thinking/adaptive-thinking rejection signatures (e.g. error 2013)
	for _, exact := range []string{
		"requires adaptive thinking",
		"is not allowed (2013)",
		"invalid params (2013)",
	} {
		if strings.Contains(s, exact) {
			return true
		}
	}
	if strings.Contains(s, "(2013)") {
		for _, kw := range []string{"thinking", "reasoning", "budget_tokens", "adaptive", "invalid params", "not allowed", "unsupported"} {
			if strings.Contains(s, kw) {
				return true
			}
		}
	}
	// Match client parameter rejections cleanly (HTTP 400/422 or bad request text)
	isParamReject := strings.Contains(s, "400") ||
		strings.Contains(s, "422") ||
		strings.Contains(s, "invalid_request") ||
		strings.Contains(s, "unsupported_parameter") ||
		strings.Contains(s, "unknown field") ||
		strings.Contains(s, "unrecognized") ||
		strings.Contains(s, "not supported") ||
		strings.Contains(s, "not allowed")
	if !isParamReject {
		return false
	}
	for _, kw := range []string{"thinking", "reasoning_effort", "reasoning", "budget_tokens", "adaptive"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

type streamItem struct {
	ev  llm.StreamEvent
	err error
}

func (rp *ResilientProvider) streamWithWatchdog(ctx context.Context, p llm.Provider, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if rp.watchdog.IdleTimeout <= 0 && rp.watchdog.FirstByteTimeout <= 0 {
			for ev, err := range p.Stream(ctx, req) {
				if !yield(ev, err) {
					return
				}
				if err != nil {
					return
				}
			}
			return
		}

		attemptCtx, cancel := context.WithCancelCause(ctx)
		var cancelOnce sync.Once
		stop := func(cause error) {
			cancelOnce.Do(func() {
				cancel(cause)
			})
		}
		defer stop(context.Canceled)

		ch := make(chan streamItem, 16)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer close(ch)
			for ev, err := range p.Stream(attemptCtx, req) {
				select {
				case ch <- streamItem{ev: ev, err: err}:
				case <-attemptCtx.Done():
					return
				}
				if err != nil {
					return
				}
			}
		}()

		initialTimeout := rp.watchdog.FirstByteTimeout
		if initialTimeout <= 0 {
			initialTimeout = rp.watchdog.IdleTimeout
		}
		timer := time.NewTimer(initialTimeout)
		defer timer.Stop()

		idleTimeout := rp.watchdog.IdleTimeout
		for {
			select {
			case item, ok := <-ch:
				if !ok {
					return
				}
				if item.err != nil {
					if errors.Is(context.Cause(attemptCtx), ErrStreamIdleTimeout) {
						yield(llm.StreamEvent{}, ErrStreamIdleTimeout)
					} else {
						yield(llm.StreamEvent{}, item.err)
					}
					return
				}
				if !yield(item.ev, nil) {
					stop(context.Canceled)
					return
				}
				if idleTimeout > 0 {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(idleTimeout)
				}
			case <-timer.C:
				stop(ErrStreamIdleTimeout)
				// Allow a brief grace for producer goroutine cleanup, never blocking caller on hung I/O.
				grace := time.NewTimer(250 * time.Millisecond)
				select {
				case <-done:
				case <-grace.C:
				}
				grace.Stop()
				yield(llm.StreamEvent{}, ErrStreamIdleTimeout)
				return
			case <-ctx.Done():
				stop(context.Cause(ctx))
				return
			}
		}
	}
}
