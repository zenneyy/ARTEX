package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"math"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/gorilla/websocket"
)

const (
	defaultAndroidStreamFPS = 60
	maxAndroidStreamFPS     = 60
	streamScaledMaxWidth    = 540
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

var (
	reAndroidDisplaySize   = regexp.MustCompile(`(\d{3,4})x(\d{3,4})`)
	reAndroidRefreshRateHz = regexp.MustCompile(`(?i)(?:fps|renderFrameRate|refreshRate)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)`)
)

func parseAndroidRefreshHz(raw string) int {
	for _, m := range reAndroidRefreshRateHz.FindAllStringSubmatch(raw, -1) {
		if len(m) < 2 {
			continue
		}
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v >= 20 && v <= 240 {
			return int(math.Round(v))
		}
	}
	return 60
}

// readNextJPEGFrame extracts one complete JPEG frame (SOI 0xFF 0xD8 ... EOI 0xFF 0xD9)
// from an ffmpeg image2pipe MJPEG stream, properly skipping length-prefixed header segments
// before SOS (0xDA) and byte-stuffed 0xFF 0x00 sequences inside entropy-coded scan data.
func readNextJPEGFrame(r *bufio.Reader) ([]byte, error) {
	if r == nil {
		return nil, io.EOF
	}
	var buf bytes.Buffer
	buf.Grow(48 * 1024)

findSOI:
	for {
		buf.Reset()
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != 0xFF {
			continue
		}
		b2, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		for b2 == 0xFF {
			b2, err = r.ReadByte()
			if err != nil {
				return nil, err
			}
		}
		if b2 == 0xD8 {
			buf.WriteByte(0xFF)
			buf.WriteByte(0xD8)
			break
		}
	}

	// Marker loop until SOS (0xDA) or EOI (0xD9)
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != 0xFF {
			goto findSOI
		}
		m, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		for m == 0xFF {
			m, err = r.ReadByte()
			if err != nil {
				return nil, err
			}
		}
		buf.WriteByte(0xFF)
		buf.WriteByte(m)

		if m == 0xD9 {
			return buf.Bytes(), nil
		}
		if m == 0x00 || m == 0x01 || (m >= 0xD0 && m <= 0xD8) {
			continue
		}
		var lenBytes [2]byte
		if _, err := io.ReadFull(r, lenBytes[:]); err != nil {
			return nil, err
		}
		buf.Write(lenBytes[:])
		segLen := int(lenBytes[0])<<8 | int(lenBytes[1])
		if segLen < 2 || segLen > 4*1024*1024 {
			goto findSOI
		}
		if segLen > 2 {
			payload := make([]byte, segLen-2)
			if _, err := io.ReadFull(r, payload); err != nil {
				return nil, err
			}
			buf.Write(payload)
		}
		if m == 0xDA { // SOS -> entropy-coded scan until unstuffed 0xFF 0xD9
			break
		}
	}

	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		buf.WriteByte(b)
		if b != 0xFF {
			continue
		}
		m, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		for m == 0xFF {
			buf.WriteByte(0xFF)
			m, err = r.ReadByte()
			if err != nil {
				return nil, err
			}
		}
		buf.WriteByte(m)
		if m == 0xD9 {
			return buf.Bytes(), nil
		}
		if m == 0x00 || (m >= 0xD0 && m <= 0xD7) {
			continue
		}
		// Unexpected non-entropy marker (e.g. truncated frame followed by new SOI)
		goto findSOI
	}
}

// parseRawScreencapHeader validates Android raw `screencap` (RGBA_8888) header fields
// and returns (width, height, headerBytes, pixelBytes, ok).
func parseRawScreencapHeader(raw []byte) (int, int, int, int, bool) {
	if len(raw) < 16 {
		return 0, 0, 0, 0, false
	}
	w := int(binary.LittleEndian.Uint32(raw[0:4]))
	h := int(binary.LittleEndian.Uint32(raw[4:8]))
	pixFmt := int(binary.LittleEndian.Uint32(raw[8:12]))
	if w <= 0 || h <= 0 || w > 8192 || h > 8192 || pixFmt != 1 {
		return 0, 0, 0, 0, false
	}
	pixBytes := w * h * 4
	hdrLen := len(raw) - pixBytes
	if hdrLen != 12 && hdrLen != 16 {
		return 0, 0, 0, 0, false
	}
	return w, h, hdrLen, pixBytes, true
}

// encodeRawScreencapToJPEG converts raw Android RGBA_8888 framebuffer pixels (downscaled to
// at most maxWidth) into a compact JPEG payload.
func encodeRawScreencapToJPEG(pix []byte, w, h, maxWidth, quality int) ([]byte, error) {
	if w <= 0 || h <= 0 || len(pix) < w*h*4 {
		return nil, fmt.Errorf("invalid raw screencap buffer")
	}
	outW, outH := w, h
	if maxWidth > 0 && w > maxWidth {
		outW = maxWidth
		outH = max(1, (h*maxWidth)/w)
	}
	if quality <= 0 || quality > 95 {
		quality = 75
	}
	img := image.NewRGBA(image.Rect(0, 0, outW, outH))
	dst := img.Pix
	if outW == w && outH == h {
		copy(dst, pix[:w*h*4])
		for i := 3; i < len(dst); i += 4 {
			dst[i] = 255
		}
	} else {
		rowStride := w * 4
		for y := 0; y < outH; y++ {
			srcRowOff := ((y * h) / outH) * rowStride
			dstRowOff := y * img.Stride
			for x := 0; x < outW; x++ {
				sx := (x * w) / outW
				s := srcRowOff + sx*4
				d := dstRowOff + x*4
				dst[d] = pix[s]
				dst[d+1] = pix[s+1]
				dst[d+2] = pix[s+2]
				dst[d+3] = 255
			}
		}
	}
	var out bytes.Buffer
	out.Grow(outW * outH / 6)
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// GET /api/android-lab/ws streams live Android screen frames, learning timeline events,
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
	fps := defaultAndroidStreamFPS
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

	// Probe initial display dimensions & hardware refresh rate.
	dispW, dispH := 1080, 2400
	refreshHz := 60
	cfgInit := agent.CurrentAndroidLabConfig()
	if szOut, szErr := s.runAndroidLabADB(ctx, cfgInit, 4*time.Second, "shell", "wm size; dumpsys display 2>/dev/null | grep -m2 -E 'fps=|renderFrameRate|refreshRate'"); szErr == nil {
		rawDisp := string(szOut)
		if m := reAndroidDisplaySize.FindStringSubmatch(rawDisp); len(m) == 3 {
			if wv, err1 := strconv.Atoi(m[1]); err1 == nil && wv > 0 {
				dispW = wv
			}
			if hv, err2 := strconv.Atoi(m[2]); err2 == nil && hv > 0 {
				dispH = hv
			}
		}
		refreshHz = parseAndroidRefreshHz(rawDisp)
	}

	ffmpegPath, ffmpegErr := exec.LookPath("ffmpeg")
	hasFFmpeg := ffmpegErr == nil && ffmpegPath != ""
	initStreamMode := "Raw Stream"
	if hasFFmpeg {
		initStreamMode = "H.264 Low-Latency"
	}

	// Initial state hydration
	_ = sendJSON(map[string]any{
		"type":        "state",
		"mode":        mode,
		"width":       dispW,
		"height":      dispH,
		"fps":         fps,
		"max_fps":     maxAndroidStreamFPS,
		"refresh_hz":  refreshHz,
		"stream_mode": initStreamMode,
		"config":      cfgInit,
		"events":      agent.ListAndroidLiveEvents(taskID, 200),
		"surface":     agent.GetAndroidSurfaceSnapshot(taskID),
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

	// Non-blocking worker queue for Take Control input commands so ADB latency never stalls WebSocket reads.
	inputCh := make(chan []string, 24)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case args := <-inputCh:
				cfg := agent.CurrentAndroidLabConfig()
				if err := s.runAndroidInputCmd(ctx, cfg, args...); err != nil {
					_ = sendJSON(map[string]any{"type": "error", "error": err.Error()})
				} else {
					triggerScreenRefresh()
				}
			}
		}
	}()

	// Low-latency live screen capture supervisor:
	// Tier 1: Hardware H.264 `screenrecord --output-format=h264` via persistent runner stream -> ffmpeg MJPEG pipe (up to 60 FPS).
	// Tier 2: Persistent raw `screencap` stream -> Go JPEG encoder (zero PNG overhead, no per-frame process spawn).
	// Tier 3: Per-frame `screencap -p` PNG fallback if both streams are unavailable.
	go func() {
		var lastHash [32]byte
		var lastErrMsg string
		var activeMode string

		emitFrame := func(frame []byte, modeLabel string) bool {
			if len(frame) < 64 {
				return false
			}
			if lastErrMsg != "" || activeMode != modeLabel {
				lastErrMsg = ""
				activeMode = modeLabel
				_ = sendJSON(map[string]any{
					"type":        "screen_status",
					"connected":   true,
					"stream_mode": modeLabel,
					"refresh_hz":  refreshHz,
				})
			}
			sum := sha256.Sum256(frame)
			if sum == lastHash {
				return true
			}
			lastHash = sum
			if wErr := sendBinary(frame); wErr != nil {
				cancel()
				return false
			}
			return true
		}

		markUnavailable := func(msg string) {
			if msg == "" {
				msg = "Android device screen unavailable (check ADB / run Sync in Android Lab Settings)"
			}
			if msg != lastErrMsg {
				lastErrMsg = msg
				_ = sendJSON(map[string]any{"type": "screen_status", "connected": false, "error": msg})
			}
		}

		captureFastStill := func(cfg agent.AndroidLabConfig) ([]byte, error) {
			if rawOut, rErr := s.runAndroidLabADBBinary(ctx, cfg, 4*time.Second, "exec-out", "screencap"); rErr == nil {
				if w, h, hdrLen, pixBytes, ok := parseRawScreencapHeader(rawOut); ok {
					if jpg, jErr := encodeRawScreencapToJPEG(rawOut[hdrLen:hdrLen+pixBytes], w, h, streamScaledMaxWidth, 78); jErr == nil {
						return jpg, nil
					}
				}
			}
			frameOut, fErr := s.runAndroidLabADBBinary(ctx, cfg, 5*time.Second, "exec-out", "screencap", "-p")
			if pngIdx := bytes.Index(frameOut, []byte("\x89PNG\r\n\x1a\n")); pngIdx > 0 {
				frameOut = frameOut[pngIdx:]
			}
			if fErr != nil || len(frameOut) < 64 || !bytes.HasPrefix(frameOut, []byte("\x89PNG")) {
				if fErr != nil {
					return nil, fErr
				}
				return nil, fmt.Errorf("screencap returned invalid image data")
			}
			return frameOut, nil
		}

		getState := func() (bool, int) {
			stateMu.Lock()
			defer stateMu.Unlock()
			f := fps
			if f < 1 {
				f = 1
			} else if f > maxAndroidStreamFPS {
				f = maxAndroidStreamFPS
			}
			return streaming, f
		}

		runH264FFmpegStream := func(cfg agent.AndroidLabConfig) (emittedFrames int, err error) {
			runner := sandbox.ActiveRunner()
			if runner == nil {
				return 0, fmt.Errorf("runner unavailable")
			}
			sCtx, sCancel := context.WithCancel(ctx)
			defer sCancel()

			// Watch for stream pause or device switch while streaming.
			baseTarget := cfg.Serial + "|" + cfg.ADBSocket
			go func() {
				tk := time.NewTicker(450 * time.Millisecond)
				defer tk.Stop()
				for {
					select {
					case <-sCtx.Done():
						return
					case <-tk.C:
						doStream, _ := getState()
						curCfg := agent.CurrentAndroidLabConfig()
						if !doStream || (curCfg.Serial+"|"+curCfg.ADBSocket) != baseTarget {
							sCancel()
							return
						}
					}
				}
			}()

			adbArgs := make([]string, 0, 4)
			if cfg.Serial != "" {
				adbArgs = append(adbArgs, "-s", cfg.Serial)
			}
			// screenrecord exits every 180s max; loop seamlessly re-emits SPS/PPS + IDR.
			adbArgs = append(adbArgs, "exec-out", "while true; do screenrecord --output-format=h264 --bit-rate 4000000 --time-limit 180 - 2>/dev/null || exit 1; done")
			adbStream, aErr := runner.StartStream(sCtx, sandbox.ExecRequest{
				Program: "adb",
				Args:    adbArgs,
				Env:     agent.AndroidLabExecEnv(cfg),
			})
			if aErr != nil {
				return 0, aErr
			}
			defer func() { _ = adbStream.Close() }()

			ffCmd := exec.CommandContext(
				sCtx,
				ffmpegPath,
				"-hide_banner", "-loglevel", "error",
				"-fflags", "nobuffer",
				"-flags", "low_delay",
				"-probesize", "4096",
				"-analyzeduration", "100000",
				"-f", "h264", "-i", "pipe:0",
				"-vf", fmt.Sprintf("scale='min(%d,iw)':-2", streamScaledMaxWidth),
				"-fps_mode", "passthrough",
				"-f", "image2pipe", "-vcodec", "mjpeg", "-q:v", "6",
				"pipe:1",
			)
			ffIn, err := ffCmd.StdinPipe()
			if err != nil {
				return 0, err
			}
			ffOut, err := ffCmd.StdoutPipe()
			if err != nil {
				_ = ffIn.Close()
				return 0, err
			}
			if err := ffCmd.Start(); err != nil {
				_ = ffIn.Close()
				_ = ffOut.Close()
				return 0, err
			}

			// Fail fast if screenrecord produces zero bytes within 4s (unsupported ROM/AVD).
			gotBytes := make(chan struct{})
			var gotOnce sync.Once
			go func() {
				buf := make([]byte, 32*1024)
				for {
					n, rErr := adbStream.StdoutReader().Read(buf)
					if n > 0 {
						gotOnce.Do(func() { close(gotBytes) })
						if _, wErr := ffIn.Write(buf[:n]); wErr != nil {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				_ = ffIn.Close()
			}()

			go func() {
				select {
				case <-gotBytes:
				case <-sCtx.Done():
				case <-time.After(4 * time.Second):
					sCancel()
				}
			}()

			reader := bufio.NewReaderSize(ffOut, 64*1024)
			var lastSent time.Time
			for {
				jpg, jErr := readNextJPEGFrame(reader)
				if jErr != nil {
					break
				}
				emittedFrames++
				_, curFPS := getState()
				if curFPS < maxAndroidStreamFPS {
					minDelta := time.Second / time.Duration(curFPS)
					if !lastSent.IsZero() && time.Since(lastSent) < minDelta {
						continue // Keep draining ffmpeg pipe cleanly without latency backlog.
					}
				}
				if emitFrame(jpg, fmt.Sprintf("%d FPS H.264", curFPS)) {
					lastSent = time.Now()
				}
			}

			_ = ffCmd.Wait()
			if emittedFrames == 0 {
				return 0, fmt.Errorf("h264 screenrecord stream produced no frames")
			}
			return emittedFrames, nil
		}

		runRawScreencapStream := func(cfg agent.AndroidLabConfig) (emittedFrames int, err error) {
			runner := sandbox.ActiveRunner()
			if runner == nil {
				return 0, fmt.Errorf("runner unavailable")
			}
			// Probe exact raw screencap header size (12 or 16 bytes) once.
			probeRaw, pErr := s.runAndroidLabADBBinary(ctx, cfg, 4*time.Second, "exec-out", "screencap")
			if pErr != nil {
				return 0, pErr
			}
			w, h, hdrLen, pixBytes, ok := parseRawScreencapHeader(probeRaw)
			if !ok {
				return 0, fmt.Errorf("unsupported raw screencap header")
			}
			if jpg, jErr := encodeRawScreencapToJPEG(probeRaw[hdrLen:hdrLen+pixBytes], w, h, streamScaledMaxWidth, 75); jErr == nil {
				if emitFrame(jpg, "Raw Stream") {
					emittedFrames++
				}
			}

			sCtx, sCancel := context.WithCancel(ctx)
			defer sCancel()
			baseTarget := cfg.Serial + "|" + cfg.ADBSocket
			go func() {
				tk := time.NewTicker(450 * time.Millisecond)
				defer tk.Stop()
				for {
					select {
					case <-sCtx.Done():
						return
					case <-tk.C:
						doStream, _ := getState()
						curCfg := agent.CurrentAndroidLabConfig()
						if !doStream || (curCfg.Serial+"|"+curCfg.ADBSocket) != baseTarget {
							sCancel()
							return
						}
					}
				}
			}()

			adbArgs := make([]string, 0, 4)
			if cfg.Serial != "" {
				adbArgs = append(adbArgs, "-s", cfg.Serial)
			}
			adbArgs = append(adbArgs, "exec-out", "while true; do screencap 2>/dev/null || exit 1; done")
			adbStream, aErr := runner.StartStream(sCtx, sandbox.ExecRequest{
				Program: "adb",
				Args:    adbArgs,
				Env:     agent.AndroidLabExecEnv(cfg),
			})
			if aErr != nil {
				return emittedFrames, aErr
			}
			defer func() { _ = adbStream.Close() }()

			frameSize := hdrLen + pixBytes
			rawBuf := make([]byte, frameSize)
			r := bufio.NewReaderSize(adbStream.StdoutReader(), 256*1024)
			var lastSent time.Time

			for {
				if _, rErr := io.ReadFull(r, rawBuf); rErr != nil {
					break
				}
				fw, fh, fHdrLen, fPixBytes, fOK := parseRawScreencapHeader(rawBuf)
				if !fOK || fw != w || fh != h || fHdrLen != hdrLen || fPixBytes != pixBytes {
					break
				}
				_, curFPS := getState()
				if curFPS < maxAndroidStreamFPS && !lastSent.IsZero() {
					minDelta := time.Second / time.Duration(curFPS)
					if elapsed := time.Since(lastSent); elapsed < minDelta {
						select {
						case <-sCtx.Done():
							return emittedFrames, nil
						case <-refreshScreenCh:
						case <-time.After(minDelta - elapsed):
						}
					}
				}
				jpg, jErr := encodeRawScreencapToJPEG(rawBuf[hdrLen:frameSize], w, h, streamScaledMaxWidth, 75)
				if jErr != nil {
					continue
				}
				if emitFrame(jpg, "Raw Stream") {
					emittedFrames++
					lastSent = time.Now()
				}
			}
			return emittedFrames, nil
		}

		h264CooldownUntil := time.Time{}
		for {
			doStream, curFPS := getState()
			if !doStream {
				select {
				case <-ctx.Done():
					return
				case <-refreshScreenCh:
				case <-time.After(350 * time.Millisecond):
				}
				continue
			}

			cfg := agent.CurrentAndroidLabConfig()

			// Push an immediate still frame first so the screen renders in <300ms even when idle.
			if still, sErr := captureFastStill(cfg); sErr == nil {
				emitFrame(still, activeMode)
			} else if !hasFFmpeg {
				markUnavailable(sErr.Error())
				select {
				case <-ctx.Done():
					return
				case <-refreshScreenCh:
				case <-time.After(1500 * time.Millisecond):
				}
				continue
			}

			if hasFFmpeg && time.Now().After(h264CooldownUntil) {
				n, hErr := runH264FFmpegStream(cfg)
				if ctx.Err() != nil {
					return
				}
				if doStillStream, _ := getState(); !doStillStream {
					continue
				}
				if n == 0 && hErr != nil {
					// Back off H.264 retries for 30s if the ROM/AVD lacks working screenrecord H.264.
					h264CooldownUntil = time.Now().Add(30 * time.Second)
				} else {
					// H.264 stream exited cleanly (e.g. USB reconnect); retry shortly.
					select {
					case <-ctx.Done():
						return
					case <-time.After(500 * time.Millisecond):
					}
					continue
				}
			}

			if n, rErr := runRawScreencapStream(cfg); ctx.Err() != nil {
				return
			} else if n > 0 || rErr == nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(400 * time.Millisecond):
				}
				continue
			}

			// Tier 3 final fallback: per-frame screencap -p PNG
			frameOut, fErr := s.runAndroidLabADBBinary(ctx, cfg, 5*time.Second, "exec-out", "screencap", "-p")
			if pngIdx := bytes.Index(frameOut, []byte("\x89PNG\r\n\x1a\n")); pngIdx > 0 {
				frameOut = frameOut[pngIdx:]
			}
			if fErr != nil || len(frameOut) < 64 || !bytes.HasPrefix(frameOut, []byte("\x89PNG")) {
				errMsg := "Android device screen unavailable (check ADB / run Sync in Android Lab Settings)"
				if fErr != nil {
					errMsg = fErr.Error()
				}
				markUnavailable(errMsg)
				select {
				case <-ctx.Done():
					return
				case <-refreshScreenCh:
				case <-time.After(1500 * time.Millisecond):
				}
				continue
			}
			emitFrame(frameOut, "PNG Fallback")
			interval := time.Second / time.Duration(curFPS)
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
			} else if f > maxAndroidStreamFPS {
				f = maxAndroidStreamFPS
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
			var args []string
			switch cmd {
			case "tap":
				x := clampCoord(in.X, maxW)
				y := clampCoord(in.Y, maxH)
				args = []string{"tap", strconv.Itoa(x), strconv.Itoa(y)}
			case "swipe":
				dur := in.DurMs
				if dur < 50 || dur > 2000 {
					dur = 300
				}
				x1 := clampCoord(in.X, maxW)
				y1 := clampCoord(in.Y, maxH)
				x2 := clampCoord(in.X2, maxW)
				y2 := clampCoord(in.Y2, maxH)
				args = []string{"swipe", strconv.Itoa(x1), strconv.Itoa(y1), strconv.Itoa(x2), strconv.Itoa(y2), strconv.Itoa(dur)}
			case "keyevent":
				kc, ok := allowedAndroidKeyEvents[strings.ToUpper(strings.TrimSpace(in.KeyCode))]
				if ok {
					args = []string{"keyevent", kc}
				}
			case "text":
				txt := strings.TrimSpace(in.Text)
				if txt != "" && len(txt) <= 256 && !strings.ContainsAny(txt, "\r\n\x00'`\";|&$()<>\\*?[]~{}#!") {
					escaped := strings.ReplaceAll(txt, " ", "%s")
					args = []string{"text", escaped}
				}
			}
			if len(args) > 0 {
				select {
				case inputCh <- args:
				default:
					// Drop oldest queued tap/swipe only if channel is completely saturated.
					select {
					case <-inputCh:
					default:
					}
					select {
					case inputCh <- args:
					default:
					}
				}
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
