package llmrec

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
)

type captureContextKey struct{}

// Capture collects the untouched wire bodies of one logical LLM call. The
// Recorder creates it and puts it on the context; the HTTP transport that norma
// dials through (agent.quotaAwareTransport) finds it there and fills it in.
//
// This exists because everything the Recorder itself sees is already normalized:
// llm.CompletionRequest is re-serialized rather than the body buildBody() sent,
// and the response arrives as decoded StreamEvents, not the SSE frames. For
// debugging a live provider, the bytes on the wire are the only ground truth.
//
// norma's doStream retries the request-establishment phase, so one Stream can
// issue several HTTP attempts. Each attempt is kept: the discarded ones (see
// norma/llm/retry.go, which closes non-final bodies unread) are exactly what
// makes rate-limit and gateway failures diagnosable.
//
// During streaming, teeBody buffers into stream-owned memory with zero lock
// contention and snapshots once into the attempt on EOF/Close.
type Capture struct {
	mu       sync.Mutex
	request  string
	attempts []*attempt
}

type attempt struct {
	status int
	mu     sync.Mutex
	body   string
}

// NewCapture returns a context carrying a fresh Capture, plus the Capture itself.
func NewCapture(ctx context.Context) (context.Context, *Capture) {
	c := &Capture{}
	return context.WithValue(ctx, captureContextKey{}, c), c
}

// CaptureFrom returns the Capture attached to ctx, or nil when raw capture is
// off. Callers must tolerate nil — recording is a toggle, and non-recorded
// providers dial through the same transport.
func CaptureFrom(ctx context.Context) *Capture {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(captureContextKey{}).(*Capture)
	return c
}

// SetRequest stores the outgoing request body. Retries re-send identical bytes,
// so only the first attempt's body is kept.
func (c *Capture) SetRequest(body string) {
	if c == nil || body == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.request == "" {
		c.request = body
	}
}

// TeeResponse opens a new attempt and wraps rc so everything read from it is
// buffered locally and snapshotted once on EOF/Close. It tees rather than reads
// because a successful response is an SSE stream that must keep streaming to the caller.
func (c *Capture) TeeResponse(status int, rc io.ReadCloser) io.ReadCloser {
	if c == nil || rc == nil {
		return rc
	}
	a := &attempt{status: status}
	c.mu.Lock()
	c.attempts = append(c.attempts, a)
	c.mu.Unlock()
	return &teeBody{rc: rc, a: a, committedLen: -1}
}

// Finish is a lifecycle hook invoked when a logical LLM call completes.
// Individual attempt teeBodies already snapshot on EOF/Close without per-chunk locking.
func (c *Capture) Finish() {}

// RawRequest returns the request body as sent, or "" if nothing was captured.
func (c *Capture) RawRequest() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.request
}

func (a *attempt) readBody() string {
	a.mu.Lock()
	s := a.body
	a.mu.Unlock()
	return s
}

// RawResponse returns the response bytes as received. A single attempt yields
// the untouched original (copy-pasteable straight into a replay); multiple
// attempts are concatenated behind per-attempt header lines so a retry sequence
// stays readable.
func (c *Capture) RawResponse() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	attempts := append([]*attempt(nil), c.attempts...)
	c.mu.Unlock()

	switch len(attempts) {
	case 0:
		return ""
	case 1:
		return attempts[0].readBody()
	}
	var b strings.Builder
	for i, a := range attempts {
		fmt.Fprintf(&b, "===== attempt %d/%d — HTTP %d =====\n", i+1, len(attempts), a.status)
		body := a.readBody()
		b.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Attempt is one HTTP round trip's status code and response bytes.
type Attempt struct {
	Status int
	Body   string
}

// Attempts returns every round trip in order. Unlike RawResponse — which drops
// the header line for a lone attempt so the bytes stay replayable — this always
// carries the status code, for callers that must report "HTTP 401 + body".
func (c *Capture) Attempts() []Attempt {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	attempts := append([]*attempt(nil), c.attempts...)
	c.mu.Unlock()

	out := make([]Attempt, 0, len(attempts))
	for _, a := range attempts {
		out = append(out, Attempt{Status: a.status, Body: a.readBody()})
	}
	return out
}

// teeBody buffers stream reads in stream-owned storage with zero mutex locks
// during chunk delivery, then snapshots once into attempt on EOF or Close.
type teeBody struct {
	rc           io.ReadCloser
	a            *attempt
	buf          strings.Builder
	committedLen int
}

func (t *teeBody) snapshot() {
	curLen := t.buf.Len()
	if t.committedLen == curLen {
		return
	}
	s := t.buf.String()
	t.a.mu.Lock()
	t.a.body = s
	t.a.mu.Unlock()
	t.committedLen = curLen
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.buf.Write(p[:n])
	}
	if err != nil {
		t.snapshot()
	}
	return n, err
}

func (t *teeBody) Close() error {
	t.snapshot()
	return t.rc.Close()
}
