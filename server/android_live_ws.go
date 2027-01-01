package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/gorilla/websocket"
)

type androidWSInbound struct {
	Cmd     string `json:"cmd"` // set_mode | tap | swipe | text | keyevent | set_fps | stream | logcat_start | logcat_stop | ping
	Mode    string `json:"mode"`
	X       int    `json:"x"`
	Y       int    `json:"y"`
	X2      int    `json:"x2"`
	Y2      int    `json:"y2"`
	DurMs   int    `json:"dur_ms"`
	Text    string `json:"text"`
	KeyCode string `json:"key_code"`
	FPS     int    `json:"fps"`
	Enabled *bool  `json:"enabled"`
	Package string `json:"package"`
}

var allowedAndroidKeyEvents = map[string]string{
	"BACK":       "KEYCODE_BACK",
	"HOME":       "KEYCODE_HOME",
	"APP_SWITCH": "KEYCODE_APP_SWITCH",
	"RECENTS":    "KEYCODE_APP_SWITCH",
	"ENTER":      "KEYCODE_ENTER",
	"DEL":        "KEYCODE_DEL",
	"TAB":        "KEYCODE_TAB",
	"POWER":      "KEYCODE_POWER",
	"WAKEUP":     "KEYCODE_WAKEUP",
	"MENU":       "KEYCODE_MENU",
}

var reAndroidDisplaySize = regexp.MustCompile(`(\d{3,4})x(\d{3,4})`)

// GET /api/android-lab/ws streams live AVD screen PNG frames, learning timeline events,
// Frida/logcat lines, and relays Take Control touch/swipe/key inputs.
func (s *Server) androidLabWS(w http.ResponseWriter, r *http.Request) {
	var taskID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		tid, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || tid <= 0 {
			writeErr(w, 400, "invalid task_id")
			return
		}
		if s != nil && s.m != nil && s.m.pg != nil {
			t, err := s.m.pg.GetTask(tid)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			if t == nil {
				writeErr(w, 404, "task not found")
				return
			}
		}
		taskID = tid
	}
	s.serveAndroidLabWS(w, r, taskID)
}

// GET /api/tasks/{id}/android-lab/ws is the task-scoped Live Android Testing stream.
func (s *Server) taskAndroidLabWS(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	s.serveAndroidLabWS(w, r, taskID)
}

func (s *Server) serveAndroidLabWS(w http.ResponseWriter, r *http.Request, taskID int64) {
	upgrader := s.computerWSUpgrader()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(64 * 1024)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var writeMu sync.Mutex
	sendJSON := func(payload any) error {
		b, mErr := json.Marshal(payload)
		if mErr != nil {
			return mErr
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		return conn.WriteMessage(websocket.TextMessage, b)
	}
	sendBinary := func(frame []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
		return conn.WriteMessage(websocket.BinaryMessage, frame)
	}

	var stateMu sync.Mutex
	mode := "watch"
	streaming := true
	fps := 2
	refreshScreenCh := make(chan struct{}, 1)
	triggerScreenRefresh := func() {
		select {
		case refreshScreenCh <- struct{}{}:
		default:
		}
	}
	var logcatCancel context.CancelFunc

	stopLogcat := func() {
		stateMu.Lock()
		c := logcatCancel
		logcatCancel = nil
		stateMu.Unlock()
		if c != nil {
			c()
		}
	}
	defer stopLogcat()

	startLogcat := func(pkg string) {
		stopLogcat()
		lctx, lcancel := context.WithCancel(ctx)
		stateMu.Lock()
		logcatCancel = lcancel
		stateMu.Unlock()

		go func() {
			cfg := agent.CurrentAndroidLabConfig()
			args := []string{}
			if cfg.Serial != "" {
				args = append(args, "-s", cfg.Serial)
			}
			pid := ""
			if agent.IsValidAndroidPackageName(pkg) {
				if pOut, pErr := s.runAndroidLabADB(lctx, cfg, 3*time.Second, "shell", "pidof", "-s", pkg); pErr == nil {
					pid = strings.TrimSpace(string(pOut))
				}
			}
			args = append(args, "logcat", "-v", "time", "-T", "25")
			if pid != "" {
				args = append(args, "--pid="+pid)
			}
			runner := sandbox.ActiveRunner()
			if runner == nil {
				return
			}
			stream, sErr := runner.StartStream(lctx, sandbox.ExecRequest{
				Program: "adb",
				Args:    args,
				Env:     agent.AndroidLabExecEnv(cfg),
			})
			if sErr != nil {
				return
			}
			defer func() { _ = stream.Close() }()
			sc := bufio.NewScanner(stream.StdoutReader())
			sc.Buffer(make([]byte, 0, 16*1024), 128*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				low := strings.ToLower(line)
				st := "info"
				if strings.Contains(low, "fatal signal") || strings.Contains(low, "sigsegv") || strings.Contains(low, "sigabrt") || strings.Contains(low, "androidruntime") {
					st = "crash"
				} else if strings.Contains(low, "bearer ") || strings.Contains(low, "token") || strings.Contains(low, "secret") || strings.Contains(low, "password") || strings.Contains(low, "apikey") {
					st = "vuln_signal"
				}
				_ = sendJSON(map[string]any{
					"type":   "logcat",
					"line":   line,
					"status": st,
					"ts":     time.Now().Unix(),
				})
			}
		}()
	}

	// Probe initial AVD display dimensions
	dispW, dispH := 1080, 2400
	cfgInit := agent.CurrentAndroidLabConfig()
	if szOut, szErr := s.runAndroidLabADB(ctx, cfgInit, 4*time.Second, "shell", "wm", "size"); szErr == nil {
		if m := reAndroidDisplaySize.FindStringSubmatch(string(szOut)); len(m) == 3 {
			if wv, err1 := strconv.Atoi(m[1]); err1 == nil && wv > 0 {
				dispW = wv
			}
			if hv, err2 := strconv.Atoi(m[2]); err2 == nil && hv > 0 {
				dispH = hv
			}
		}
	}

	// Initial state hydration
	_ = sendJSON(map[string]any{
		"type":    "state",
		"mode":    mode,
		"width":   dispW,
		"height":  dispH,
		"config":  cfgInit,
		"events":  agent.ListAndroidLiveEvents(taskID, 200),
		"surface": agent.GetAndroidSurfaceSnapshot(taskID),
	})

	// Subscribe to real-time AndroidLiveEvents
	evCh, unsub := agent.SubscribeAndroidLive(taskID)
	defer unsub()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-evCh:
				if !ok {
					return
				}
				if wErr := sendJSON(map[string]any{"type": "event", "event": ev}); wErr != nil {
					cancel()
					return
				}
				if ev.Kind == "surface_update" {
					_ = sendJSON(map[string]any{"type": "surface", "surface": agent.GetAndroidSurfaceSnapshot(taskID)})
				}
			}
		}
	}()

	// Live screen capture loop (on-demand, skips duplicate frames, pauses cleanly when hidden)
	go func() {
		var lastHash [32]byte
		var lastErrMsg string
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			stateMu.Lock()
			doStream := streaming
			curFPS := fps
			stateMu.Unlock()
			if curFPS < 1 {
				curFPS = 1
			} else if curFPS > 15 {
				curFPS = 15
			}
			interval := time.Second / time.Duration(curFPS)
			if !doStream {
				select {
				case <-ctx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
				continue
			}

			cfg := agent.CurrentAndroidLabConfig()
			frameOut, fErr := s.runAndroidLabADBBinary(ctx, cfg, 5*time.Second, "exec-out", "screencap", "-p")
			if pngIdx := bytes.Index(frameOut, []byte("\x89PNG\r\n\x1a\n")); pngIdx > 0 {
				frameOut = frameOut[pngIdx:]
			}
			if fErr != nil || len(frameOut) < 64 || !bytes.HasPrefix(frameOut, []byte("\x89PNG")) {
				msg := "Android device screen unavailable (check ADB / run Sync in Android Lab Settings)"
				if fErr != nil {
					msg = fErr.Error()
				}
				if msg != lastErrMsg {
					lastErrMsg = msg
					_ = sendJSON(map[string]any{"type": "screen_status", "connected": false, "error": msg})
				}
				select {
				case <-ctx.Done():
					return
				case <-refreshScreenCh:
				case <-time.After(2 * time.Second):
				}
				continue
			}
			if lastErrMsg != "" {
				lastErrMsg = ""
				_ = sendJSON(map[string]any{"type": "screen_status", "connected": true})
			}
			sum := sha256.Sum256(frameOut)
			if sum != lastHash {
				lastHash = sum
				if wErr := sendBinary(frameOut); wErr != nil {
					cancel()
					return
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-refreshScreenCh:
			case <-time.After(interval):
			}
		}
	}()

	// Heartbeat ping
	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				pErr := conn.WriteMessage(websocket.PingMessage, nil)
				writeMu.Unlock()
				if pErr != nil {
					cancel()
					return
				}
			}
		}
	}()

	// Inbound WebSocket command reader
	for {
		_, raw, rErr := conn.ReadMessage()
		if rErr != nil {
			cancel()
			return
		}
		var in androidWSInbound
		if err := json.Unmarshal(raw, &in); err != nil {
			continue
		}
		cmd := strings.ToLower(strings.TrimSpace(in.Cmd))
		switch cmd {
		case "ping", "":
			continue
		case "set_mode":
			m := strings.ToLower(strings.TrimSpace(in.Mode))
			if m != "watch" && m != "control" {
				m = "watch"
			}
			stateMu.Lock()
			mode = m
			stateMu.Unlock()
			_ = sendJSON(map[string]any{"type": "mode", "mode": m})
		case "set_fps":
			f := in.FPS
			if f < 1 {
				f = 1
			} else if f > 15 {
				f = 15
			}
			stateMu.Lock()
			fps = f
			stateMu.Unlock()
		case "stream":
			if in.Enabled != nil {
				stateMu.Lock()
				streaming = *in.Enabled
				stateMu.Unlock()
				if *in.Enabled {
					triggerScreenRefresh()
				}
			}
		case "logcat_start":
			startLogcat(strings.TrimSpace(in.Package))
		case "logcat_stop":
			stopLogcat()
		case "tap", "swipe", "text", "keyevent":
			stateMu.Lock()
			curMode := mode
			stateMu.Unlock()
			if curMode != "control" {
				_ = sendJSON(map[string]any{"type": "error", "error": "switch to Take Control mode before interacting with the Android device"})
				continue
			}
			cfg := agent.CurrentAndroidLabConfig()
			clampCoord := func(v, maxVal int) int {
				if v < 0 {
					return 0
				}
				if maxVal > 0 && v > maxVal {
					return maxVal
				}
				if v > 10000 {
					return 10000
				}
				return v
			}
			stateMu.Lock()
			maxW, maxH := dispW, dispH
			stateMu.Unlock()
			var inputErr error
			switch cmd {
			case "tap":
				x := clampCoord(in.X, maxW)
				y := clampCoord(in.Y, maxH)
				inputErr = s.runAndroidInputCmd(ctx, cfg, "tap", strconv.Itoa(x), strconv.Itoa(y))
			case "swipe":
				dur := in.DurMs
				if dur < 50 || dur > 2000 {
					dur = 300
				}
				x1 := clampCoord(in.X, maxW)
				y1 := clampCoord(in.Y, maxH)
				x2 := clampCoord(in.X2, maxW)
				y2 := clampCoord(in.Y2, maxH)
				inputErr = s.runAndroidInputCmd(ctx, cfg, "swipe",
					strconv.Itoa(x1), strconv.Itoa(y1), strconv.Itoa(x2), strconv.Itoa(y2), strconv.Itoa(dur))
			case "keyevent":
				kc, ok := allowedAndroidKeyEvents[strings.ToUpper(strings.TrimSpace(in.KeyCode))]
				if ok {
					inputErr = s.runAndroidInputCmd(ctx, cfg, "keyevent", kc)
				}
			case "text":
				txt := strings.TrimSpace(in.Text)
				if txt != "" && len(txt) <= 256 && !strings.ContainsAny(txt, "\r\n\x00'`\";|&$()<>\\*?[]~{}#!") {
					escaped := strings.ReplaceAll(txt, " ", "%s")
					inputErr = s.runAndroidInputCmd(ctx, cfg, "text", escaped)
				}
			}
			if inputErr != nil {
				_ = sendJSON(map[string]any{"type": "error", "error": inputErr.Error()})
			} else {
				triggerScreenRefresh()
			}
		}
	}
}

func (s *Server) runAndroidInputCmd(ctx context.Context, cfg agent.AndroidLabConfig, inputArgs ...string) error {
	adbArgs := append([]string{"shell", "input"}, inputArgs...)
	out, err := s.runAndroidLabADB(ctx, cfg, 4*time.Second, adbArgs...)
	txt := strings.TrimSpace(string(out))
	isPermDenied := strings.Contains(txt, "SecurityException") ||
		strings.Contains(txt, "Permission denial") ||
		strings.Contains(txt, "INJECT_EVENTS")
	if err == nil && !isPermDenied {
		return nil
	}
	quotedArgs := make([]string, 0, len(inputArgs)+1)
	quotedArgs = append(quotedArgs, "input")
	for _, a := range inputArgs {
		quotedArgs = append(quotedArgs, quotePOSIXSingleArg(a))
	}
	suCmd := fmt.Sprintf("su -c %s", quotePOSIXSingleArg(strings.Join(quotedArgs, " ")))
	suOut, suErr := s.runAndroidLabADB(ctx, cfg, 4*time.Second, "shell", suCmd)
	suTxt := strings.TrimSpace(string(suOut))
	if suErr == nil && !strings.Contains(suTxt, "SecurityException") && !strings.Contains(suTxt, "Permission denial") {
		return nil
	}
	if isPermDenied {
		return fmt.Errorf("input %s blocked by OEM INJECT_EVENTS policy (enable 'Disable permission monitoring' in Developer Options or verify Magisk root)", strings.Join(inputArgs, " "))
	}
	if suErr != nil {
		return fmt.Errorf("input %s failed: %s (%v)", strings.Join(inputArgs, " "), suTxt, suErr)
	}
	return fmt.Errorf("input %s failed: %s (%v)", strings.Join(inputArgs, " "), txt, err)
}
