package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/gorilla/websocket"
)

func (s *Server) computerWSUpgrader() websocket.Upgrader {
	return websocket.Upgrader{
		ReadBufferSize:  8192,
		WriteBufferSize: 65536,
		CheckOrigin: func(r *http.Request) bool {
			orig := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
			if orig == "" {
				return true // non-browser clients / CLI tests with valid JWT
			}
			ou, err := url.Parse(orig)
			if err != nil {
				return false
			}
			if strings.EqualFold(ou.Host, r.Host) {
				return true
			}
			return allowedCORSOrigins()[orig]
		},
	}
}

type computerWSInbound struct {
	Cmd        string  `json:"cmd"`
	X          float64 `json:"x"`
	Y          float64 `json:"y"`
	Button     string  `json:"button"`
	Buttons    int64   `json:"buttons"`
	ClickCount int64   `json:"click_count"`
	Modifiers  int64   `json:"modifiers"`
	DeltaX     float64 `json:"delta_x"`
	DeltaY     float64 `json:"delta_y"`
	Key        string  `json:"key"`
	Code       string  `json:"code"`
	Text       string  `json:"text"`
	KeyCode    int64   `json:"key_code"`
	URL        string  `json:"url"`
	TargetID   string  `json:"target_id"`
}

// GET /api/tasks/{id}/computer/ws upgrades to a binary+JSON WebSocket streaming
// on-demand CDP Page.screencastFrame JPEGs and relaying Take control inputs.
func (s *Server) taskComputerWS(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	sess, err := s.ensureTaskBrowser(r.Context(), taskID, "")
	if err != nil {
		writeErr(w, 503, "task browser unavailable: "+err.Error())
		return
	}

	upgrader := s.computerWSUpgrader()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	sub := sess.subscribe()
	defer sess.unsubscribe(sub.id)

	// Push immediate initial state snapshot.
	if initBytes, mErr := json.Marshal(map[string]any{"type": "state", "state": sess.DTO()}); mErr == nil {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = conn.WriteMessage(websocket.TextMessage, initBytes)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn.SetReadLimit(1 << 20)
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		conn.SetPongHandler(func(string) error {
			return conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		})
		for {
			msgType, data, rErr := conn.ReadMessage()
			if rErr != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			if msgType != websocket.TextMessage {
				continue
			}
			var in computerWSInbound
			if json.Unmarshal(data, &in) != nil {
				continue
			}
			if replyErr := s.handleComputerWSCommand(r, sess, in); replyErr != "" {
				errMsg, _ := json.Marshal(map[string]any{"type": "error", "error": replyErr})
				sub.sendEvent(errMsg)
			}
		}
	}()

	pingTicker := time.NewTicker(25 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-done:
			return
		case <-sess.ctx.Done():
			return
		case frame, okFrame := <-sub.frameCh:
			if !okFrame {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if wErr := conn.WriteMessage(websocket.BinaryMessage, frame); wErr != nil {
				return
			}
		case evt, okEvt := <-sub.eventCh:
			if !okEvt {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if wErr := conn.WriteMessage(websocket.TextMessage, evt); wErr != nil {
				return
			}
		case <-pingTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if pErr := conn.WriteMessage(websocket.PingMessage, nil); pErr != nil {
				return
			}
		}
	}
}

func mapCDPButton(btn string) (input.MouseButton, int64) {
	switch strings.ToLower(strings.TrimSpace(btn)) {
	case "right":
		return input.MouseButton("right"), 2
	case "middle":
		return input.MouseButton("middle"), 4
	case "none":
		return input.MouseButtonNone, 0
	default:
		return input.MouseButton("left"), 1
	}
}

func (s *Server) handleComputerWSCommand(r *http.Request, sess *taskBrowserSession, in computerWSInbound) string {
	cmd := strings.ToLower(strings.TrimSpace(in.Cmd))
	if cmd == "ping" || cmd == "" {
		return ""
	}
	// Enforce ModeHumanControl strictly for every interactive mouse/keyboard/nav/tab event.
	if !sess.touchHumanInput() {
		return "input rejected: switch to Take control before interacting"
	}
	if cmd == "switch_tab" {
		tid := strings.TrimSpace(in.TargetID)
		if tid == "" {
			return "target_id is required"
		}
		if err := sess.selectTab(target.ID(tid)); err != nil {
			return err.Error()
		}
		return ""
	}
	tCtx, _ := sess.activeTargetContext()
	if tCtx == nil {
		return "no active browser tab"
	}

	switch cmd {
	case "mouse_down", "mouse_up", "mouse_move", "mouse_wheel":
		btn, btns := mapCDPButton(in.Button)
		var evType input.DispatchMouseEventType
		switch cmd {
		case "mouse_down":
			evType = input.DispatchMouseEventTypeMousePressed
		case "mouse_up":
			evType = input.DispatchMouseEventType("mouseReleased")
		case "mouse_move":
			evType = input.DispatchMouseEventType("mouseMoved")
			btn = input.MouseButtonNone
			btns = in.Buttons
		case "mouse_wheel":
			evType = input.DispatchMouseEventType("mouseWheel")
			btn = input.MouseButtonNone
			btns = 0
		}
		clickCnt := in.ClickCount
		if clickCnt <= 0 && (evType == input.DispatchMouseEventTypeMousePressed || evType == input.DispatchMouseEventType("mouseReleased")) {
			clickCnt = 1
		}
		callCtx, callCancel := context.WithTimeout(tCtx, 8*time.Second)
		defer callCancel()
		_, err := chromedp.Call(callCtx, input.DispatchMouseEvent, input.DispatchMouseEventParams{
			Type:       evType,
			X:          in.X,
			Y:          in.Y,
			Modifiers:  in.Modifiers,
			Button:     btn,
			Buttons:    btns,
			ClickCount: clickCnt,
			DeltaX:     in.DeltaX,
			DeltaY:     in.DeltaY,
		})
		if err != nil {
			return err.Error()
		}
	case "key_down", "key_up":
		evType := input.DispatchKeyEventTypeKeyDown
		if cmd == "key_up" {
			evType = input.DispatchKeyEventType("keyUp")
		}
		callCtx, callCancel := context.WithTimeout(tCtx, 8*time.Second)
		defer callCancel()
		_, err := chromedp.Call(callCtx, input.DispatchKeyEvent, input.DispatchKeyEventParams{
			Type:                  evType,
			Modifiers:             in.Modifiers,
			Key:                   in.Key,
			Code:                  in.Code,
			Text:                  in.Text,
			WindowsVirtualKeyCode: in.KeyCode,
			NativeVirtualKeyCode:  in.KeyCode,
		})
		if err != nil {
			return err.Error()
		}
	case "insert_text", "type":
		if in.Text == "" {
			return ""
		}
		callCtx, callCancel := context.WithTimeout(tCtx, 8*time.Second)
		defer callCancel()
		if _, err := chromedp.Call(callCtx, input.InsertText, input.InsertTextParams{Text: in.Text}); err != nil {
			return err.Error()
		}
	case "goto":
		if err := sess.navigate(r.Context(), in.URL, true); err != nil {
			return err.Error()
		}
	case "back":
		if err := sess.historyNav(-1); err != nil {
			return err.Error()
		}
	case "forward":
		if err := sess.historyNav(1); err != nil {
			return err.Error()
		}
	case "reload":
		if err := sess.historyNav(0); err != nil {
			return err.Error()
		}
	default:
		return "unsupported command: " + cmd
	}
	return ""
}
