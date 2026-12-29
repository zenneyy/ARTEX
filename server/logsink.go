package server

import (
	"context"
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu    sync.Mutex
	ring  []LogLine
	head  int
	count int
	cap   int
	seq   int64
	subs  map[chan LogLine]struct{}
	out   io.Writer // passthrough (stderr)

	dbOnce    sync.Once
	dbCh      chan dbWriteReq // buffered async channel; nil until SetDB is called
	dropped   atomic.Int64
	dbDropped atomic.Int64
}

// DroppedLogs reports the number of dropped log entries for diagnostics.
func (s *logSinkT) DroppedLogs() int64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

var logSink = &logSinkT{cap: 3000, ring: make([]LogLine, 3000), subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

func (s *logSinkT) ensureRingLocked() {
	if s.cap <= 0 {
		s.cap = 3000
	}
	if len(s.ring) != s.cap {
		s.ring = make([]LogLine, s.cap)
		s.head = 0
		s.count = 0
	}
}

func (s *logSinkT) pushLocked(l LogLine) {
	s.ensureRingLocked()
	if s.count < s.cap {
		s.ring[(s.head+s.count)%s.cap] = l
		s.count++
		return
	}
	s.ring[s.head] = l
	s.head = (s.head + 1) % s.cap
}

// SetDB wires a postgres DB into the sink once (idempotent). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Starts an async goroutine that persists every subsequent log line to DB.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan dbWriteReq, 2000)
		s.mu.Lock()
		s.dbCh = ch
		s.mu.Unlock()

		// Restore last 100 rows from DB → prepend to ring as history context.
		if logs, err := pg.RecentLogs(100); err == nil && len(logs) > 0 {
			s.mu.Lock()
			s.ensureRingLocked()
			existing := make([]LogLine, 0, s.count)
			for i := 0; i < s.count; i++ {
				existing = append(existing, s.ring[(s.head+i)%s.cap])
			}
			s.head, s.count = 0, 0
			for _, l := range logs {
				s.seq++
				s.pushLocked(LogLine{
					Seq:   s.seq,
					DBID:  l.ID,
					TS:    l.CreatedAt.Format(time.RFC3339),
					Level: l.Level,
					Tag:   l.Tag,
					Text:  l.Text,
				})
			}
			for _, l := range existing {
				s.pushLocked(l)
			}
			s.mu.Unlock()
		}

		// Async writer: picks from channel and inserts into server_logs.
		// Uses os.Stderr directly to report errors and avoids recursive log calls.
		go func() {
			for {
				select {
				case req, ok := <-ch:
					if !ok {
						return
					}
					id, err := pg.InsertLog(req.ll.Level, req.ll.Tag, req.ll.Text)
					if err != nil {
						_, _ = os.Stderr.Write([]byte("[logsink] db write: " + err.Error() + "\n"))
						continue
					}
					// Stamp DBID back into the circular ring slot (scan backwards from newest; O(1) in common case).
					s.mu.Lock()
					for i := s.count - 1; i >= 0; i-- {
						idx := (s.head + i) % s.cap
						if s.ring[idx].Seq == req.seq {
							s.ring[idx].DBID = id
							break
						}
					}
					s.mu.Unlock()
				case <-ctx.Done():
					return
				}
			}
		}()
	})
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	redacted := config.RedactSecrets(string(p))
	_, _ = s.out.Write([]byte(redacted)) // keep terminal output scrubbed
	line := strings.TrimRight(redacted, "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	s.seq++
	l.Seq = s.seq
	s.pushLocked(l)
	ch := s.dbCh
	subs := make([]chan LogLine, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()

	// Async DB write (non-blocking; drops if channel is full under extreme load).
	if ch != nil {
		select {
		case ch <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
			s.dbDropped.Add(1)
		}
	}

	for _, sub := range subs {
		select {
		case sub <- l:
		default:
		}
	}
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	if s.count == 0 {
		return nil, cursor
	}
	for i := 0; i < s.count; i++ {
		l := s.ring[(s.head+i)%s.cap]
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, cursor
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339).
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

var reZeroFailureCount = regexp.MustCompile(`(?:失败|failed|errors?)[\s:=：]*0(?:$|[\s,，;；)）\]])|\b0\s+(?:failed|errors?)\b`)

func levelOf(msg string) string {
	low := reZeroFailureCount.ReplaceAllString(strings.ToLower(msg), " ")
	for _, k := range []string{"fatal", "panic", "error", "err:", "失败", "丢弃", "拒绝", "✕", "不可达"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "禁用", "skip", "stopped", "⚠", "重试"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	return "info"
}
