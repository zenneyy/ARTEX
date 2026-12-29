// Package llmrec implements a recording decorator for llm.Provider. It intercepts
// every Stream call, captures the full request and accumulated response, and
// persists them to PostgreSQL for later inspection.
package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"iter"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

const (
	defaultQueueSize     = 2048
	defaultBatchSize     = 64
	defaultFlushInterval = 200 * time.Millisecond
)

var (
	errStreamAborted        = errors.New("stream consumer exited early")
	defaultSyncModeForTests bool
)

func isTestProcess() bool {
	return defaultSyncModeForTests || flag.Lookup("test.v") != nil
}

type taskIDContextKey struct{}
type workerContextKey struct{}

// WithTaskID attaches the owning task registry id to an LLM call. Session ids
// are based on exploration ids, which are not interchangeable with task ids.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

// TaskIDFrom returns the explicit task registry id attached by the task runtime.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskIDContextKey{}).(string)
	return strings.TrimSpace(taskID)
}

// WithWorker overrides the agent-lane ("worker") label for an LLM call. The lane
// is normally parsed from the transcript session id (exp<N>-<role>); calls made
// outside the engine's worker/planner sessions — e.g. the intercept fallback judge
// — carry no such session, so they attach their lane explicitly here. This lets the
// usage ledger single out that spend (worker='judge') for the config page.
func WithWorker(ctx context.Context, worker string) context.Context {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, worker)
}

// workerFrom returns the explicit lane override, or "" when none is set.
func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, _ := ctx.Value(workerContextKey{}).(string)
	return strings.TrimSpace(worker)
}

// WriterConfig configures the bounded MPSC batch writer for llm_usage and llm_records.
type WriterConfig struct {
	QueueSize     int
	BatchSize     int
	FlushInterval time.Duration
	Sync          bool
}

type writerItem struct {
	usage   *db.LLMUsage
	record  *db.LLMRecord
	flushCh chan error
}

// Writer is a bounded multi-producer single-consumer async batch writer that
// coalesces llm_usage and llm_records rows into multi-row PostgreSQL inserts.
type Writer struct {
	pg            *db.DB
	cfg           WriterConfig
	ch            chan writerItem
	mu            sync.RWMutex
	closed        bool
	done          chan struct{}
	dropped       atomic.Uint64
	lastDropLogNs atomic.Int64

	usageBatchFn  func([]*db.LLMUsage) error
	recordBatchFn func([]*db.LLMRecord) error
}

// NewWriter constructs and starts a bounded MPSC batch writer against pg.
func NewWriter(pg *db.DB, cfg WriterConfig) *Writer {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultQueueSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = defaultBatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaultFlushInterval
	}
	w := &Writer{
		pg:   pg,
		cfg:  cfg,
		done: make(chan struct{}),
	}
	w.usageBatchFn = w.execUsageBatch
	w.recordBatchFn = w.execRecordBatch

	if cfg.Sync {
		close(w.done)
		return w
	}
	w.ch = make(chan writerItem, cfg.QueueSize)
	go w.loop()
	return w
}

// Dropped returns the number of items dropped due to a full bounded queue.
func (w *Writer) Dropped() uint64 {
	if w == nil {
		return 0
	}
	return w.dropped.Load()
}

func (w *Writer) noteDropped() {
	n := w.dropped.Add(1)
	now := time.Now().UnixNano()
	prev := w.lastDropLogNs.Load()
	if now-prev >= int64(5*time.Second) && w.lastDropLogNs.CompareAndSwap(prev, now) {
		log.Printf("[llmrec] async writer queue full (total dropped=%d)", n)
	}
}

// EnqueueUsage enqueues an LLM usage row (or inserts synchronously in Sync mode).
func (w *Writer) EnqueueUsage(u *db.LLMUsage) bool {
	if w == nil || u == nil {
		return false
	}
	if w.cfg.Sync {
		if err := w.usageBatchFn([]*db.LLMUsage{u}); err != nil {
			log.Printf("[llmusage] insert: %v", err)
			return false
		}
		return true
	}
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		return false
	}
	select {
	case w.ch <- writerItem{usage: u}:
		w.mu.RUnlock()
		return true
	default:
		w.mu.RUnlock()
		w.noteDropped()
		return false
	}
}

// EnqueueRecord enqueues a full LLM record row (or inserts synchronously in Sync mode).
func (w *Writer) EnqueueRecord(r *db.LLMRecord) bool {
	if w == nil || r == nil {
		return false
	}
	if w.cfg.Sync {
		if err := w.recordBatchFn([]*db.LLMRecord{r}); err != nil {
			log.Printf("[llmrec] insert: %v", err)
			return false
		}
		return true
	}
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		return false
	}
	select {
	case w.ch <- writerItem{record: r}:
		w.mu.RUnlock()
		return true
	default:
		w.mu.RUnlock()
		w.noteDropped()
		return false
	}
}

// Flush blocks until all rows enqueued prior to Flush have been written to PG.
func (w *Writer) Flush(ctx context.Context) error {
	if w == nil || w.cfg.Sync {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan error, 1)
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		select {
		case <-w.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case w.ch <- writerItem{flushCh: done}:
		w.mu.RUnlock()
	case <-ctx.Done():
		w.mu.RUnlock()
		return ctx.Err()
	}

	select {
	case err := <-done:
		return err
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close gracefully drains the queue, flushes all pending batches, and stops the writer.
func (w *Writer) Close() error {
	return w.CloseContext(context.Background())
}

// CloseContext gracefully drains and flushes up to ctx deadline.
func (w *Writer) CloseContext(ctx context.Context) error {
	if w == nil || w.cfg.Sync {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.ch)
	}
	w.mu.Unlock()

	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Writer) loop() {
	defer close(w.done)
	usageBuf := make([]*db.LLMUsage, 0, w.cfg.BatchSize)
	recordBuf := make([]*db.LLMRecord, 0, w.cfg.BatchSize)

	var timer *time.Timer
	var timerCh <-chan time.Time
	armTimer := func() {
		if timer != nil {
			return
		}
		timer = time.NewTimer(w.cfg.FlushInterval)
		timerCh = timer.C
	}
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer = nil
		timerCh = nil
	}

	flushUsage := func() error {
		if len(usageBuf) == 0 {
			return nil
		}
		err := w.usageBatchFn(usageBuf)
		if err != nil {
			log.Printf("[llmusage] batch insert (%d rows): %v", len(usageBuf), err)
		}
		clear(usageBuf)
		usageBuf = usageBuf[:0]
		return err
	}
	flushRecords := func() error {
		if len(recordBuf) == 0 {
			return nil
		}
		err := w.recordBatchFn(recordBuf)
		if err != nil {
			log.Printf("[llmrec] batch insert (%d rows): %v", len(recordBuf), err)
		}
		clear(recordBuf)
		recordBuf = recordBuf[:0]
		return err
	}
	flushAll := func() error {
		stopTimer()
		err1 := flushUsage()
		err2 := flushRecords()
		if err1 != nil {
			return err1
		}
		return err2
	}

	for {
		select {
		case item, ok := <-w.ch:
			if !ok {
				_ = flushAll()
				return
			}
			if item.usage != nil {
				usageBuf = append(usageBuf, item.usage)
				if len(usageBuf) >= w.cfg.BatchSize {
					_ = flushUsage()
					if len(recordBuf) == 0 {
						stopTimer()
					}
				} else {
					armTimer()
				}
			}
			if item.record != nil {
				recordBuf = append(recordBuf, item.record)
				if len(recordBuf) >= w.cfg.BatchSize {
					_ = flushRecords()
					if len(usageBuf) == 0 {
						stopTimer()
					}
				} else {
					armTimer()
				}
			}
			if item.flushCh != nil {
				err := flushAll()
				item.flushCh <- err
				close(item.flushCh)
			}
		case <-timerCh:
			timer = nil
			timerCh = nil
			_ = flushUsage()
			_ = flushRecords()
		}
	}
}

func cleanUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return cleanUTF8(s)
}

func (w *Writer) execUsageBatch(batch []*db.LLMUsage) error {
	if w.pg == nil || len(batch) == 0 {
		return nil
	}
	if len(batch) == 1 {
		return w.pg.InsertLLMUsage(batch[0])
	}

	const cols = 11
	var qb strings.Builder
	qb.Grow(128 + len(batch)*40)
	qb.WriteString(`INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status) VALUES `)

	args := make([]any, 0, len(batch)*cols)
	for i, u := range batch {
		if i > 0 {
			qb.WriteByte(',')
		}
		base := i * cols
		fmt.Fprintf(&qb, `(NULLIF($%d,''),$%d,NULLIF($%d,''),NULLIF($%d,''),NULLIF($%d,''),$%d,$%d,$%d,$%d,$%d,$%d)`,
			base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8, base+9, base+10, base+11)
		var expID any
		if u.ExplorationID > 0 {
			expID = u.ExplorationID
		}
		args = append(args,
			cleanUTF8(u.TaskID), expID, cleanUTF8(u.Worker), cleanUTF8(u.Model), cleanUTF8(u.ProfileName),
			u.LatencyMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, cleanUTF8(u.Status),
		)
	}
	if _, err := w.pg.Exec(qb.String(), args...); err != nil {
		// Isolate bad rows instead of dropping the whole batch.
		var firstErr error
		for _, u := range batch {
			if rerr := w.pg.InsertLLMUsage(u); rerr != nil && firstErr == nil {
				firstErr = rerr
			}
		}
		return firstErr
	}
	return nil
}

func (w *Writer) execRecordBatch(batch []*db.LLMRecord) error {
	if w.pg == nil || len(batch) == 0 {
		return nil
	}
	if len(batch) == 1 {
		return w.pg.InsertLLMRecord(batch[0])
	}

	const cols = 16
	var qb strings.Builder
	qb.Grow(192 + len(batch)*56)
	qb.WriteString(`INSERT INTO llm_records(model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response) VALUES `)

	args := make([]any, 0, len(batch)*cols)
	for i, r := range batch {
		if i > 0 {
			qb.WriteByte(',')
		}
		base := i * cols
		fmt.Fprintf(&qb, `($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)`,
			base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8,
			base+9, base+10, base+11, base+12, base+13, base+14, base+15, base+16)
		args = append(args,
			cleanUTF8(r.Model), nullableStr(r.ProfileName), cleanUTF8(r.SessionID), nullableStr(r.TaskID), nullableStr(r.Worker),
			r.LatencyMs, r.InputTokens, r.OutputTokens, r.CacheRead, r.CacheWrite,
			cleanUTF8(r.Status), nullableStr(r.Error), nullableStr(r.RequestBody), nullableStr(r.ResponseBody),
			nullableStr(r.RawRequest), nullableStr(r.RawResponse),
		)
	}
	if _, err := w.pg.Exec(qb.String(), args...); err != nil {
		// Isolate bad rows instead of dropping the whole batch.
		var firstErr error
		for _, r := range batch {
			if rerr := w.pg.InsertLLMRecord(r); rerr != nil && firstErr == nil {
				firstErr = rerr
			}
		}
		return firstErr
	}
	return nil
}

var (
	sharedWritersMu sync.Mutex
	sharedWriters   = map[*db.DB]*Writer{}
)

func sharedWriterForDB(pg *db.DB) *Writer {
	if pg == nil {
		return nil
	}
	sharedWritersMu.Lock()
	defer sharedWritersMu.Unlock()
	if w := sharedWriters[pg]; w != nil {
		return w
	}
	w := NewWriter(pg, WriterConfig{})
	sharedWriters[pg] = w
	return w
}

// FlushAll flushes all shared DB writers currently open in the process.
func FlushAll(ctx context.Context) error {
	sharedWritersMu.Lock()
	ws := make([]*Writer, 0, len(sharedWriters))
	for _, w := range sharedWriters {
		ws = append(ws, w)
	}
	sharedWritersMu.Unlock()

	var firstErr error
	for _, w := range ws {
		if err := w.Flush(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CloseAll gracefully drains and shuts down all shared DB writers.
func CloseAll(ctx context.Context) error {
	sharedWritersMu.Lock()
	ws := make([]*Writer, 0, len(sharedWriters))
	for pg, w := range sharedWriters {
		ws = append(ws, w)
		delete(sharedWriters, pg)
	}
	sharedWritersMu.Unlock()

	var firstErr error
	for _, w := range ws {
		if err := w.CloseContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Recorder wraps an llm.Provider and records every completion call.
type Recorder struct {
	inner llm.Provider
	pg    *db.DB
	model string // model name (from config, not in CompletionRequest)
	prof  string // LLM profile name (from llm_profiles)
	// thinkingType / reasoningEffort 是配置级思考参数(思考开关 / 思考强度)。它们在
	// norma 的 buildBody() 里从 provider 配置注入真正的 HTTP body,不出现在
	// CompletionRequest 上,故 Recorder 需在此单独带一份,序列化时写进录制。
	thinkingType    string
	reasoningEffort string
	enabled         func() bool   // reports whether recording is currently on; nil = always record
	bodyMode        func() string // optional: "off" | "errors" | "full"

	syncMode atomic.Bool
	writerMu sync.RWMutex
	writer   *Writer
}

// Wrap returns a Provider that records calls to pg when enabled() reports true.
// profName is the LLM profile name (e.g. "default"); may be empty. thinkingType /
// reasoningEffort are the config-level thinking params actually sent to the API
// (empty = not sent). A nil enabled predicate records unconditionally.
//
// In production, writes go through a bounded MPSC async batch writer; under `go test`
// Wrap defaults to synchronous writes so tests querying PG immediately after Stream()
// keep working unless SetSync(false) or SetWriter is used.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled func() bool) *Recorder {
	r := &Recorder{
		inner: inner, pg: pg, model: model, prof: profName,
		thinkingType: thinkingType, reasoningEffort: reasoningEffort, enabled: enabled,
	}
	r.syncMode.Store(isTestProcess())
	return r
}

// SetBodyMode configures the persisted request/response body mode ("off", "errors", "full").
func (r *Recorder) SetBodyMode(fn func() string) *Recorder {
	if r != nil {
		r.bodyMode = fn
	}
	return r
}

// SetSync toggles synchronous vs async MPSC batch writing on this Recorder.
func (r *Recorder) SetSync(sync bool) *Recorder {
	if r != nil {
		r.syncMode.Store(sync)
	}
	return r
}

// SetWriter attaches an explicit async MPSC Writer to this Recorder and enables async mode.
func (r *Recorder) SetWriter(w *Writer) *Recorder {
	if r == nil {
		return r
	}
	r.writerMu.Lock()
	r.writer = w
	r.writerMu.Unlock()
	if w != nil {
		r.syncMode.Store(w.cfg.Sync)
	}
	return r
}

func (r *Recorder) activeWriter() *Writer {
	if r == nil {
		return nil
	}
	r.writerMu.RLock()
	w := r.writer
	r.writerMu.RUnlock()
	if w != nil {
		return w
	}
	return sharedWriterForDB(r.pg)
}

// Flush flushes any buffered async records for this Recorder's writer.
func (r *Recorder) Flush() error {
	return r.FlushContext(context.Background())
}

// FlushContext flushes pending async records up to ctx deadline.
func (r *Recorder) FlushContext(ctx context.Context) error {
	if r == nil || r.syncMode.Load() {
		return nil
	}
	r.writerMu.RLock()
	w := r.writer
	r.writerMu.RUnlock()
	if w == nil && r.pg != nil {
		sharedWritersMu.Lock()
		w = sharedWriters[r.pg]
		sharedWritersMu.Unlock()
	}
	if w == nil {
		return nil
	}
	return w.Flush(ctx)
}

// Close flushes pending async writes (and closes a dedicated writer if attached).
func (r *Recorder) Close() error {
	if r == nil || r.syncMode.Load() {
		return nil
	}
	r.writerMu.RLock()
	w := r.writer
	r.writerMu.RUnlock()
	if w != nil {
		return w.Close()
	}
	return r.Flush()
}

func (r *Recorder) resolvedBodyMode() string {
	if r.enabled != nil && !r.enabled() {
		return "off"
	}
	if r.bodyMode != nil {
		switch strings.ToLower(strings.TrimSpace(r.bodyMode())) {
		case "off":
			return "off"
		case "errors":
			return "errors"
		case "full":
			return "full"
		}
	}
	return "full"
}

// parseSession extracts task id and worker role from session strings like
// "exp1-worker-i3" → ("1", "worker") or "exp2-planner" → ("2", "planner").
func parseSession(s string) (taskID, worker string) {
	// format: exp<N>-<role>[-suffix]
	if !strings.HasPrefix(s, "exp") {
		return "", ""
	}
	rest := s[3:] // after "exp"
	// split task number
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, ""
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	// worker role is up to the next '-' (e.g. "worker" from "worker-i3")
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
	} else {
		worker = rest
	}
	return taskID, worker
}

// Stream implements llm.Provider. It delegates to the inner provider, accumulates
// the streamed events to reconstruct the response, and records the full exchange.
//
// The session identifier (e.g. "exp1-worker-i3") is carried on ctx by the norma
// harness via transcript.WithSessionID; reading it per-call is race-free even when
// planner and multiple workers share one Recorder instance.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	// Body recording (the heavy debug trace: full request/response) is gated by the
	// llm_record setting. Lightweight usage metering always runs — it powers token
	// stats and must be complete even for interrupted/failed runs, so it is NOT
	// gated. Only body serialization + response accumulation are skipped when off.
	mode := r.resolvedBodyMode()
	recordBodies := mode != "off"
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		// Backward compatibility for non-task callers. For task calls, the task
		// runtime always supplies the registry id explicitly.
		taskID = parsedID
	}

	// Serialize the request only when storing bodies (this is the expensive part).
	// Alongside it, attach a Capture so the HTTP transport can hand back the
	// untouched wire bodies — the normalized view below cannot reconstruct them
	// (tool schemas are dropped, tool_use blocks never reach this layer, and the
	// SSE framing is already decoded). See capture.go.
	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequest(req)
		ctx, capt = NewCapture(ctx)
	}

	return func(yield func(llm.StreamEvent, error) bool) {
		var (
			textBuf         strings.Builder
			thinkingBuf     strings.Builder
			usage           llm.Usage
			stopReason      string
			streamErr       error
			consumerStopped bool
		)

		finished := false
		finish := func(err error) {
			if finished {
				return
			}
			finished = true
			if capt != nil {
				capt.Finish()
			}
			status := "ok"
			if err != nil {
				status = "error"
			}
			// Lightweight metering row — always written.
			r.recordUsage(taskID, expID, worker, usage, int(time.Since(start).Milliseconds()), status)
			// Heavy trace row — obey body mode ("off" | "errors" | "full").
			if recordBodies && (mode == "full" || (mode == "errors" && err != nil)) {
				r.record(session, taskID, worker, reqBody, capt, start, textBuf.String(), thinkingBuf.String(), usage, stopReason, err)
			}
		}
		defer func() {
			err := streamErr
			if err == nil {
				err = ctx.Err()
			}
			if err == nil && consumerStopped {
				err = errStreamAborted
			}
			finish(err)
		}()

		for ev, err := range r.inner.Stream(ctx, req) {
			if err != nil {
				streamErr = err
				finish(streamErr)
				if !yield(ev, err) {
					consumerStopped = true
					return
				}
				return
			}
			// Always track usage (cheap); accumulate text/thinking only for bodies.
			// Anthropic (and the other providers) split token usage across events:
			// message_start carries ONLY the input side (input + cache), message_delta
			// ONLY the output. They must be FOLDED with Add — overwriting on delta
			// would zero out the input already counted at start (mirrors the SDK's own
			// llm.Accumulator; see norma/llm/accumulate.go).
			switch ev.Type {
			case llm.SETextDelta:
				if recordBodies {
					textBuf.WriteString(ev.Text)
				}
			case llm.SEThinkingDelta:
				if recordBodies {
					thinkingBuf.WriteString(ev.Text)
				}
			case llm.SEMessageStart:
				usage.Add(ev.Usage)
			case llm.SEMessageDelta:
				if ev.StopReason != "" {
					stopReason = ev.StopReason
				}
				usage.Add(ev.Usage)
			}
			if !yield(ev, err) {
				consumerStopped = true
				return
			}
		}

		// Stream completed normally (check ctx.Err() in case inner exited cleanly on cancel).
		if streamErr == nil {
			streamErr = ctx.Err()
		}
		finish(streamErr)
	}
}

// Complete implements the atomic completion path while preserving the same
// usage metering, normalized body recording and raw wire capture as Stream.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	mode := r.resolvedBodyMode()
	recordBodies := mode != "off"
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedID
	}

	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequest(req)
		ctx, capt = NewCapture(ctx)
	}

	msg, stopReason, usage, err := r.inner.Complete(ctx, req)
	if capt != nil {
		capt.Finish()
	}
	status := "ok"
	if err != nil {
		status = "error"
	}
	r.recordUsage(taskID, expID, worker, usage, int(time.Since(start).Milliseconds()), status)
	if recordBodies && (mode == "full" || (mode == "errors" && err != nil)) {
		r.record(session, taskID, worker, reqBody, capt, start, msg.Text(), thinkingText(msg), usage, stopReason, err)
	}
	return msg, stopReason, usage, err
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

// recordUsage appends one lightweight metering row to llm_usage (no bodies). Skips
// zero-token calls with no model, which carry nothing worth metering.
func (r *Recorder) recordUsage(taskID string, expID int64, worker string, usage llm.Usage, latencyMs int, status string) {
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	u := &db.LLMUsage{
		TaskID:        taskID,
		ExplorationID: expID,
		Worker:        worker,
		Model:         r.model,
		ProfileName:   r.prof,
		LatencyMs:     latencyMs,
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		CacheRead:     usage.CacheReadTokens,
		CacheWrite:    usage.CacheWriteTokens,
		Status:        status,
	}
	if r.syncMode.Load() {
		if r.pg == nil {
			return
		}
		if err := r.pg.InsertLLMUsage(u); err != nil {
			log.Printf("[llmusage] insert: %v", err)
		}
		return
	}
	if w := r.activeWriter(); w != nil {
		w.EnqueueUsage(u)
	}
}

// record persists one LLM call to PostgreSQL (via the async MPSC batch writer
// in production, or synchronously in sync test mode).
func (r *Recorder) record(session, taskID, worker, reqBody string, capt *Capture, start time.Time, text, thinking string, usage llm.Usage, stopReason string, streamErr error) {
	latency := int(time.Since(start).Milliseconds())
	status := "ok"
	errMsg := ""
	if streamErr != nil {
		status = "error"
		errMsg = streamErr.Error()
	}

	// Build response body JSON.
	resp := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = thinking
	}
	respBody, _ := json.Marshal(resp)

	rec := &db.LLMRecord{
		SessionID:    session,
		TaskID:       taskID,
		Worker:       worker,
		Model:        r.model,
		ProfileName:  r.prof,
		LatencyMs:    latency,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        errMsg,
		RequestBody:  reqBody,
		ResponseBody: string(respBody),
		// Raw wire bodies; empty when the transport did not fill the Capture
		// (e.g. a provider dialing through a client without the capture hook, or
		// a call that failed before any HTTP request went out).
		RawRequest:  capt.RawRequest(),
		RawResponse: capt.RawResponse(),
	}

	if r.syncMode.Load() {
		if r.pg == nil {
			return
		}
		if err := r.pg.InsertLLMRecord(rec); err != nil {
			log.Printf("[llmrec] insert: %v", err)
		}
		return
	}
	if w := r.activeWriter(); w != nil {
		w.EnqueueRecord(rec)
	}
}

// serializeRequest builds a JSON representation of the completion request.
func (r *Recorder) serializeRequest(req llm.CompletionRequest) string {
	m := map[string]any{
		"system":     req.System,
		"messages":   req.Messages,
		"max_tokens": req.MaxTokens,
	}
	// 记录本次调用实际发出的思考参数。type 采用「有效值」：每请求覆盖 req.Thinking
	// 优先于配置级 thinkingType(与 norma buildBody 的判定一致，如 compaction 摘要会
	// 强制 disabled)；effort 无每请求覆盖，直接取配置值。两者皆空则不写 thinking 字段。
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		// Store tool names only (full schemas are huge).
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, _ := json.Marshal(m)
	return string(b)
}
