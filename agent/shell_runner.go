package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const maxRunnerShellSessions = 64

type runnerShellSession struct {
	id         string
	command    string
	mode       string
	stream     sandbox.StreamHandle
	promptRe   *regexp.Regexp
	createdAt  time.Time
	mu         sync.Mutex
	buf        bytes.Buffer
	offset     int64
	done       bool
	lastOutput time.Time
	notifyCh   chan struct{}
	notifyOnce sync.Once
}

var (
	shellSessionsMu sync.Mutex
	shellSessions   = map[string]*runnerShellSession{}
)

func newRunnerSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "sh_" + hex.EncodeToString(b[:])
}

func (s *runnerShellSession) closeNotify() {
	s.notifyOnce.Do(func() {
		close(s.notifyCh)
	})
}

func (s *runnerShellSession) readLoop() {
	rdr := s.stream.StdoutReader()
	if rdr == nil {
		s.mu.Lock()
		s.done = true
		s.closeNotify()
		s.mu.Unlock()
		return
	}
	tmp := make([]byte, 4096)
	for {
		n, err := rdr.Read(tmp)
		if n > 0 {
			s.mu.Lock()
			s.buf.Write(tmp[:n])
			// Keep at most 2 MiB in ring buffer per interactive shell session, dropping on rune boundary when feasible.
			if s.buf.Len() > 2<<20 {
				excess := s.buf.Len() - (2 << 20)
				raw := s.buf.Bytes()
				for excess < len(raw) && !utf8.RuneStart(raw[excess]) {
					excess++
				}
				_ = s.buf.Next(excess)
				s.offset += int64(excess)
			}
			s.lastOutput = time.Now()
			s.mu.Unlock()
		}
		if err != nil {
			s.mu.Lock()
			s.done = true
			s.closeNotify()
			s.mu.Unlock()
			return
		}
	}
}

func trimTrailingIncompleteUTF8(b []byte) []byte {
	n := len(b)
	if n == 0 {
		return b
	}
	// Walk back up to 3 bytes to see if the tail ends with a valid but incomplete UTF-8 sequence.
	start := n - 1
	for start > 0 && n-start < 4 && !utf8.RuneStart(b[start]) {
		start--
	}
	if utf8.RuneStart(b[start]) && !utf8.FullRune(b[start:]) {
		return b[:start]
	}
	return b
}

func (s *runnerShellSession) readSince(cursor int64, maxBytes int) (string, int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxBytes <= 0 || maxBytes > 128<<10 {
		maxBytes = 32 << 10
	}
	data := s.buf.Bytes()
	start := cursor - s.offset
	if start < 0 {
		start = 0
	}
	if start > int64(len(data)) {
		start = int64(len(data))
	}
	slice := data[start:]
	truncated := false
	if len(slice) > maxBytes {
		slice = slice[:maxBytes]
		truncated = true
	}
	if truncated || !s.done {
		slice = trimTrailingIncompleteUTF8(slice)
	}
	nextCursor := s.offset + start + int64(len(slice))
	return string(slice), nextCursor, !s.done
}

func utf8Tail(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func (s *runnerShellSession) waitUntilQuietOrMatch(ctx context.Context, quiet, maxWait time.Duration, promptRe *regexp.Regexp) string {
	if quiet <= 0 {
		quiet = 3 * time.Second
	}
	if maxWait <= 0 {
		maxWait = 60 * time.Second
	}
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		s.mu.Lock()
		done := s.done
		last := s.lastOutput
		var tail string
		if promptRe != nil {
			tail = utf8Tail(s.buf.String(), 4096)
		}
		s.mu.Unlock()

		if done {
			return "eof"
		}
		if promptRe != nil && tail != "" && promptRe.MatchString(tail) {
			return "prompt"
		}
		if time.Since(last) >= quiet {
			return "quiet"
		}
		select {
		case <-s.notifyCh:
			return "eof"
		case <-ctx.Done():
			return "cancelled"
		case <-deadline.C:
			return "timeout"
		case <-ticker.C:
		}
	}
}

func keyNameToBytes(k string) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "enter", "return":
		return []byte("\n"), true
	case "tab":
		return []byte("\t"), true
	case "esc", "escape":
		return []byte{0x1b}, true
	case "ctrl+c":
		return []byte{0x03}, true
	case "ctrl+d":
		return []byte{0x04}, true
	case "ctrl+z":
		return []byte{0x1a}, true
	case "ctrl+l":
		return []byte{0x0c}, true
	case "up":
		return []byte("\x1b[A"), true
	case "down":
		return []byte("\x1b[B"), true
	case "right":
		return []byte("\x1b[C"), true
	case "left":
		return []byte("\x1b[D"), true
	default:
		return nil, false
	}
}

func runnerShellTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var in struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(input, &in)
			for _, re := range catastrophicBashSafetyFloor {
				if re.MatchString(in.Command) {
					return permission.Denied("denied: command appears irreversibly destructive and is blocked by the safety floor")
				}
			}
			return permission.Allowed()
		},
		Run: run,
	})
}

// NewHardenedShellSessionTools returns runner-backed interactive shell session tools
// (shell_open, shell_send, shell_read, shell_close, shell_list) routed through
// sandbox.ActiveRunner().StartStream so interactive tools execute inside artex-runner / bwrap.
func NewHardenedShellSessionTools() []actool.CoreTool {
	return []actool.CoreTool{
		newRunnerShellOpen(),
		newRunnerShellSend(),
		newRunnerShellRead(),
		newRunnerShellClose(),
		newRunnerShellList(),
	}
}

func newRunnerShellOpen() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command":          map[string]any{"type": "string", "description": "要运行的交互程序，如 'msfconsole -q' / 'ssh user@host' / 'python3'"},
			"mode":             map[string]any{"type": "string", "description": "interactive | hands-free(默认) | dispatch | monitor"},
			"prompt_regex":     map[string]any{"type": "string", "description": "可选：提示符完成判定正则"},
			"quiet_ms":         map[string]any{"type": "integer", "description": "可选：静默判定毫秒(默认 3000)"},
			"startup_grace_ms": map[string]any{"type": "integer", "description": "可选：启动等待上限毫秒(默认 15000)"},
		},
		"required": []any{"command"},
	}
	return runnerShellTool("shell_open", "在隔离沙箱 runner 内开启交互式流式 shell 会话(msfconsole/ssh/psql/python3 REPL/nc)，返回 session_id。用完务必 shell_close。", schema, false,
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			if actool.InteractiveShellDisabled() {
				return actool.Errorf("交互式 shell 已被全局停用"), nil
			}
			var a struct {
				Command        string `json:"command"`
				Mode           string `json:"mode"`
				PromptRegex    string `json:"prompt_regex"`
				QuietMs        int    `json:"quiet_ms"`
				StartupGraceMs int    `json:"startup_grace_ms"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Command) == "" {
				return actool.Errorf("command 必填"), nil
			}
			mode := strings.TrimSpace(a.Mode)
			if mode == "" {
				mode = "hands-free"
			}
			var pr *regexp.Regexp
			if a.PromptRegex != "" {
				re, err := regexp.Compile(a.PromptRegex)
				if err != nil {
					return actool.Errorf("prompt_regex 无效: " + err.Error()), nil
				}
				pr = re
			}
			var workDir string
			var cleanEnv []string
			if tc != nil {
				workDir = tc.WorkingDir
				cleanEnv = sandbox.ScrubEnvironment(tc.Env)
			} else {
				cleanEnv = sandbox.ScrubEnvironment(nil)
			}
			if err := ctx.Err(); err != nil {
				return actool.Errorf("上下文已取消: " + err.Error()), nil
			}
			// Run via interactive shell wrapper in runner/bwrap namespace; session outlives shell_open call.
			sh, err := sandbox.ActiveRunner().StartStream(context.Background(), sandbox.ExecRequest{
				ShellCommand: a.Command,
				WorkingDir:   workDir,
				Env:          cleanEnv,
			})
			if err != nil {
				return actool.Errorf("开启隔离交互会话失败: " + err.Error()), nil
			}
			sess := &runnerShellSession{
				id:         newRunnerSessionID(),
				command:    a.Command,
				mode:       mode,
				stream:     sh,
				promptRe:   pr,
				createdAt:  time.Now(),
				lastOutput: time.Now(),
				notifyCh:   make(chan struct{}),
			}
			go sess.readLoop()

			shellSessionsMu.Lock()
			if len(shellSessions) >= maxRunnerShellSessions {
				var evictID string
				var evictSess *runnerShellSession
				for id, s := range shellSessions {
					s.mu.Lock()
					isDone := s.done
					created := s.createdAt
					s.mu.Unlock()
					if isDone && (evictSess == nil || created.Before(evictSess.createdAt)) {
						evictID = id
						evictSess = s
					}
				}
				if evictID != "" {
					delete(shellSessions, evictID)
				}
			}
			shellSessions[sess.id] = sess
			shellSessionsMu.Unlock()

			if mode == "interactive" {
				quiet := time.Duration(a.QuietMs) * time.Millisecond
				if quiet <= 0 {
					quiet = 3 * time.Second
				}
				grace := time.Duration(a.StartupGraceMs) * time.Millisecond
				if grace <= 0 {
					grace = 15 * time.Second
				}
				by := sess.waitUntilQuietOrMatch(ctx, quiet, grace, pr)
				out, cur, running := sess.readSince(0, 64<<10)
				return jsonResult(map[string]any{"session_id": sess.id, "state": "running", "done_by": by, "output": out, "cursor": cur, "running": running})
			}
			return jsonResult(map[string]any{"session_id": sess.id, "state": "running", "pid": sh.PID()})
		})
}

func newRunnerShellSend() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id":   map[string]any{"type": "string", "description": "会话 id(shell_open 返回)"},
			"text":         map[string]any{"type": "string", "description": "要输入的文本"},
			"submit":       map[string]any{"type": "boolean", "description": "是否自动追加回车"},
			"keys":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "具名键: ctrl+c/ctrl+d/tab/enter/esc/up/down/left/right"},
			"hex":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "原始十六进制字节"},
			"paste":        map[string]any{"type": "string", "description": "粘贴文本"},
			"wait":         map[string]any{"type": "boolean", "description": "是否等待输出静默(默认 true)"},
			"prompt_regex": map[string]any{"type": "string", "description": "完成判定正则"},
			"quiet_ms":     map[string]any{"type": "integer", "description": "静默毫秒(默认 2000)"},
			"timeout_ms":   map[string]any{"type": "integer", "description": "等待上限毫秒(默认 60000)"},
		},
		"required": []any{"session_id"},
	}
	return runnerShellTool("shell_send", "向隔离交互会话发送输入并可选等待输出。", schema, false,
		func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID   string   `json:"session_id"`
				Text        string   `json:"text"`
				Paste       string   `json:"paste"`
				PromptRegex string   `json:"prompt_regex"`
				Submit      bool     `json:"submit"`
				Keys        []string `json:"keys"`
				Hex         []string `json:"hex"`
				Wait        *bool    `json:"wait"`
				QuietMs     int      `json:"quiet_ms"`
				TimeoutMs   int      `json:"timeout_ms"`
			}
			_ = json.Unmarshal(in, &a)
			shellSessionsMu.Lock()
			sess, ok := shellSessions[a.SessionID]
			shellSessionsMu.Unlock()
			if !ok {
				return actool.Errorf("会话不存在: " + a.SessionID), nil
			}
			var payload []byte
			if a.Text != "" {
				payload = append(payload, a.Text...)
			}
			if a.Submit {
				payload = append(payload, '\n')
			}
			for _, k := range a.Keys {
				b, ok := keyNameToBytes(k)
				if !ok {
					return actool.Errorf("未知按键: " + k), nil
				}
				payload = append(payload, b...)
			}
			for _, h := range a.Hex {
				clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x")
				val, err := strconv.ParseUint(clean, 16, 8)
				if err != nil {
					return actool.Errorf("无效 hex 字节: " + h), nil
				}
				payload = append(payload, byte(val))
			}
			if a.Paste != "" {
				payload = append(payload, a.Paste...)
			}
			sess.mu.Lock()
			before := sess.offset + int64(sess.buf.Len())
			sess.mu.Unlock()
			if len(payload) > 0 {
				if err := sess.stream.StdinWrite(payload); err != nil {
					return actool.Errorf("写入交互会话失败: " + err.Error()), nil
				}
			}
			wait := true
			if a.Wait != nil {
				wait = *a.Wait
			}
			if !wait {
				return jsonResult(map[string]any{"session_id": sess.id, "sent_bytes": len(payload), "cursor": before})
			}
			pr := sess.promptRe
			if a.PromptRegex != "" {
				if compiled, err := regexp.Compile(a.PromptRegex); err == nil {
					pr = compiled
				}
			}
			quiet := time.Duration(a.QuietMs) * time.Millisecond
			if quiet <= 0 {
				quiet = 2 * time.Second
			}
			maxWait := time.Duration(a.TimeoutMs) * time.Millisecond
			if maxWait <= 0 {
				maxWait = 60 * time.Second
			}
			by := sess.waitUntilQuietOrMatch(ctx, quiet, maxWait, pr)
			out, cur, running := sess.readSince(before, 64<<10)
			return jsonResult(map[string]any{"session_id": sess.id, "done_by": by, "output": out, "cursor": cur, "running": running})
		})
}

func newRunnerShellRead() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id": map[string]any{"type": "string"},
			"cursor":     map[string]any{"type": "integer"},
			"max_bytes":  map[string]any{"type": "integer"},
		},
		"required": []any{"session_id"},
	}
	return runnerShellTool("shell_read", "增量读取隔离交互会话输出。", schema, true,
		func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID string `json:"session_id"`
				Cursor    int64  `json:"cursor"`
				MaxBytes  int    `json:"max_bytes"`
			}
			_ = json.Unmarshal(in, &a)
			shellSessionsMu.Lock()
			sess, ok := shellSessions[a.SessionID]
			shellSessionsMu.Unlock()
			if !ok {
				return actool.Errorf("会话不存在: " + a.SessionID), nil
			}
			out, cur, running := sess.readSince(a.Cursor, a.MaxBytes)
			return jsonResult(map[string]any{"session_id": sess.id, "output": out, "cursor": cur, "running": running})
		})
}

func newRunnerShellClose() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id": map[string]any{"type": "string"},
		},
		"required": []any{"session_id"},
	}
	return runnerShellTool("shell_close", "关闭并清理隔离交互会话。", schema, false,
		func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				SessionID string `json:"session_id"`
			}
			_ = json.Unmarshal(in, &a)
			shellSessionsMu.Lock()
			sess, ok := shellSessions[a.SessionID]
			if ok {
				delete(shellSessions, a.SessionID)
			}
			shellSessionsMu.Unlock()
			if !ok {
				return actool.Errorf("会话不存在: " + a.SessionID), nil
			}
			_ = sess.stream.Close()
			select {
			case <-sess.notifyCh:
			case <-time.After(500 * time.Millisecond):
			}
			return jsonResult(map[string]any{"session_id": a.SessionID, "closed": true})
		})
}

func newRunnerShellList() actool.CoreTool {
	return runnerShellTool("shell_list", "列出当前活跃的隔离交互会话。", map[string]any{"type": "object", "properties": map[string]any{}}, true,
		func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			shellSessionsMu.Lock()
			defer shellSessionsMu.Unlock()
			items := make([]map[string]any, 0, len(shellSessions))
			for _, s := range shellSessions {
				s.mu.Lock()
				items = append(items, map[string]any{
					"session_id": s.id,
					"command":    s.command,
					"mode":       s.mode,
					"running":    !s.done,
					"created_at": s.createdAt.Format(time.RFC3339),
				})
				s.mu.Unlock()
			}
			return jsonResult(map[string]any{"sessions": items})
		})
}
