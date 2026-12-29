package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	c2native "github.com/Autumn-27/artex/c2/native"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/listener"
)

// 原生 C2 管理面。公网 beacon 端点在监听器自己的端口上，不经过 requireAuth；
// 这里全部是管理员 JWT 接口（挂在 /api 下的 requireAuth 链）。
//
// 公开版审批边界：植入体注册是 pending，管理员通过
// POST /api/c2n/sessions/{id}/approve 批准/拒绝；拒绝置终态并写事件。

func c2RandHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func (s *Server) c2ListListeners(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	rows, err := s.m.pg.ListC2Listeners(taskID)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"listeners": rows})
}

func (s *Server) c2CreateListener(w http.ResponseWriter, r *http.Request) {
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "原生 C2 未初始化")
		return
	}
	var req struct {
		TaskID         int64             `json:"task_id"`
		Name           string            `json:"name"`
		Kind           string            `json:"kind"`
		BindHost       string            `json:"bind_host"`
		Port           int               `json:"port"`
		BaseURL        string            `json:"base_url"`
		Config         json.RawMessage   `json:"config"`
		PollSeconds    int               `json:"poll_seconds"`
		JitterPct      int               `json:"jitter_pct"`
		TasksPerPoll   int               `json:"tasks_per_poll"`
		MaxOutputBytes int               `json:"max_output_bytes"`
		RegisterURI    string            `json:"register_uri"`
		PollURI        string            `json:"poll_uri"`
		ResultURI      string            `json:"result_uri"`
		Headers        map[string]string `json:"headers"`
		SignHeader     string            `json:"sign_header"`
		SessionCookie  string            `json:"session_cookie"`
		EnvelopeField  string            `json:"envelope_field"`
		ProxyURL       string            `json:"proxy_url"`
		InsecureTLS    bool              `json:"insecure_tls"`
		TLSCertPEM     string            `json:"tls_cert_pem"`
		TLSKeyPEM      string            `json:"tls_key_pem"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	cfgBytes := mergeC2ListenerConfigJSON(req.Config, c2native.ListenerConfig{
		PollSeconds:    req.PollSeconds,
		JitterPct:      req.JitterPct,
		TasksPerPoll:   req.TasksPerPoll,
		MaxOutputBytes: req.MaxOutputBytes,
		RegisterURI:    req.RegisterURI,
		PollURI:        req.PollURI,
		ResultURI:      req.ResultURI,
		Headers:        req.Headers,
		SignHeader:     req.SignHeader,
		SessionCookie:  req.SessionCookie,
		EnvelopeField:  req.EnvelopeField,
		ProxyURL:       req.ProxyURL,
		InsecureTLS:    req.InsecureTLS,
		TLSCertPEM:     req.TLSCertPEM,
		TLSKeyPEM:      req.TLSKeyPEM,
	})
	row, err := s.createC2ListenerWithConfig(r.Context(), req.TaskID, req.Name, req.BindHost, req.BaseURL, req.Kind, req.Port, cfgBytes)
	if err != nil {
		if strings.Contains(err.Error(), "启动失败") {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	row.Status = "running"
	writeJSON(w, 200, map[string]any{"listener": row})
}

func (s *Server) c2StartListener(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "原生 C2 未初始化")
		return
	}
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if l == nil {
		writeErr(w, http.StatusNotFound, "监听器不存在")
		return
	}
	if err := s.startC2ListenerRow(r.Context(), l); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) c2StopListener(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "原生 C2 未初始化")
		return
	}
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if l == nil {
		writeErr(w, http.StatusNotFound, "监听器不存在")
		return
	}
	if err := s.stopC2ListenerRow(r.Context(), l); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) c2DeleteListener(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if l == nil {
		writeErr(w, http.StatusNotFound, "监听器不存在")
		return
	}
	if strings.EqualFold(l.Kind, "tcp") {
		if s.listeners != nil {
			_, _ = s.listeners.Stop(c2TCPListenerName(l.ID, l.Name))
		}
	} else if s.c2native != nil {
		_ = s.c2native.StopHTTP(r.Context(), id)
	}
	stopRelayTunnel(c2RelayTunnelName(id))
	if err := s.m.pg.RevokeC2Payloads(id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if err := s.m.pg.DeleteC2Listener(id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// c2GeneratePayload creates a fresh bootstrap secret (vault-encrypted), records
// its hash and returns the rendered script once. Neither secret nor token is
// stored in plaintext or returned again.
func (s *Server) c2GeneratePayload(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, http.StatusServiceUnavailable, "凭据保险库未初始化，无法生成载荷")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil || l == nil {
		writeErr(w, http.StatusNotFound, "监听器不存在")
		return
	}
	var req struct {
		OS          string `json:"os"`
		Format      string `json:"format"`
		TTLMinutes  int    `json:"ttl_minutes"`
		PollSeconds int    `json:"poll_seconds"`
		JitterPct   *int   `json:"jitter_pct"`
	}
	if err := decode(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	out, err := s.generateC2PayloadWithOpts(r.Context(), l, req.OS, req.Format, req.TTLMinutes, req.PollSeconds, req.JitterPct, "admin")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func mergeC2ListenerConfigJSON(raw json.RawMessage, over c2native.ListenerConfig) json.RawMessage {
	merged := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &merged)
	}
	setIfPos := func(k string, v int) {
		if v > 0 {
			merged[k] = v
		}
	}
	setIfStr := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			merged[k] = strings.TrimSpace(v)
		}
	}
	setIfPos("poll_seconds", over.PollSeconds)
	if over.JitterPct > 0 {
		merged["jitter_pct"] = over.JitterPct
	}
	setIfPos("tasks_per_poll", over.TasksPerPoll)
	setIfPos("max_output_bytes", over.MaxOutputBytes)
	setIfStr("register_uri", over.RegisterURI)
	setIfStr("poll_uri", over.PollURI)
	setIfStr("result_uri", over.ResultURI)
	if len(over.Headers) > 0 {
		merged["headers"] = over.Headers
	}
	setIfStr("sign_header", over.SignHeader)
	setIfStr("session_cookie", over.SessionCookie)
	setIfStr("envelope_field", over.EnvelopeField)
	setIfStr("proxy_url", over.ProxyURL)
	if over.InsecureTLS {
		merged["insecure_tls"] = true
	}
	setIfStr("tls_cert_pem", over.TLSCertPEM)
	setIfStr("tls_key_pem", over.TLSKeyPEM)
	b, err := json.Marshal(merged)
	if err != nil || len(b) == 0 {
		return json.RawMessage("{}")
	}
	return b
}

func c2TCPListenerName(id int64, name string) string {
	_ = name
	return fmt.Sprintf("c2n-tcp-%d", id)
}

func c2RelayTunnelName(id int64) string {
	return fmt.Sprintf("c2-%d", id)
}

// Keep unused listener import satisfied when compiling independently.
var _ = listener.MinPort

func (s *Server) c2ListSessions(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	listenerID, _ := strconv.ParseInt(r.URL.Query().Get("listener_id"), 10, 64)
	rows, err := s.m.pg.ListC2Sessions(taskID, listenerID)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"sessions": rows})
}

// c2SessionApprove 批准/拒绝一条待审批的植入体会话（公开版审批边界）。
// 拒绝置终态 rejected 并丢弃会话密钥，不留假回执；两者都写 approval 事件。
func (s *Server) c2SessionApprove(w http.ResponseWriter, r *http.Request) {
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "原生 C2 未初始化")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Approve bool `json:"approve"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	sess, err := s.m.pg.GetC2Session(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if sess == nil {
		writeErr(w, http.StatusNotFound, "C2 会话不存在")
		return
	}
	if !req.Approve {
		if err := s.c2native.RejectSession(r.Context(), id); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "status": "rejected"})
		return
	}
	if err := s.c2native.ApproveSession(r.Context(), id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if l, lerr := s.m.pg.GetC2Listener(sess.ListenerID); lerr == nil && l != nil && l.TaskID > 0 {
		s.triggerApprovedC2Chain(l.TaskID, sess)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": "online"})
}

func (s *Server) c2SessionTasks(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if r.Method == http.MethodPost {
		if s.c2native == nil {
			writeErr(w, http.StatusServiceUnavailable, "原生 C2 未初始化")
			return
		}
		var req struct {
			Command         string `json:"command"`
			RequireApproval bool   `json:"require_approval"`
		}
		if err := decode(r, &req); err != nil || strings.TrimSpace(req.Command) == "" {
			writeErr(w, 400, "command 必填")
			return
		}
		approval := "approved"
		if req.RequireApproval {
			approval = "required"
		}
		sess, err := s.m.pg.GetC2Session(id)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
		if sess == nil {
			writeErr(w, http.StatusNotFound, "C2 会话不存在")
			return
		}
		taskID, err := s.c2native.EnqueueTask(r.Context(), id, req.Command, approval)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"task_id": taskID, "approval_status": approval})
		return
	}
	rows, err := s.m.pg.ListC2Tasks(id, 100)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"tasks": rows})
}

func (s *Server) c2TaskApprove(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Approve bool `json:"approve"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	exists, existsErr := s.m.pg.C2TaskExists(id)
	if existsErr != nil {
		writeInternalError(w, "api", existsErr)
		return
	}
	if !exists {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !req.Approve {
		// 拒绝必须把任务推出 pending：beacon 只取 pending+approved，留着 pending
		// 会让它永远挂在待办列表里，也等于默认可被再次批准。置终态并写事件留痕。
		sessID, listenerID, err := s.m.pg.RejectC2Task(id)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusConflict, "任务已不在待审批状态")
			return
		}
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
		_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessID,
			Level: "warn", Category: "approval", Message: fmt.Sprintf("任务 #%d 已被拒绝", id)})
		writeJSON(w, 200, map[string]any{"ok": true, "approval_status": "rejected", "status": "cancelled"})
		return
	}
	sessID, listenerID, err := s.m.pg.ApproveC2TaskRefs(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusConflict, "任务已不在待审批状态")
		return
	}
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	// 与拒绝分支对称：批准也写 approval 事件。
	_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessID,
		Level: "info", Category: "approval", Message: fmt.Sprintf("任务 #%d 已批准", id)})
	writeJSON(w, 200, map[string]any{"ok": true, "approval_status": "approved"})
}

func (s *Server) c2TaskCancel(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	exists, err := s.m.pg.C2TaskExists(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if !exists {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if err := s.m.pg.CancelC2Task(id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) c2ListEvents(w http.ResponseWriter, r *http.Request) {
	listenerID, _ := strconv.ParseInt(r.URL.Query().Get("listener_id"), 10, 64)
	rows, err := s.m.pg.ListC2Events(listenerID, 200)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": rows})
}

// c2SecretResolver lets the native manager read bootstrap secrets from the
// vault by credential id (task_id=-1 is the admin full-read path).
func (s *Server) c2SecretResolver(ctx context.Context, credID int64) (string, error) {
	if s.vault == nil {
		return "", context.Canceled
	}
	it, err := s.vault.Get(ctx, credID, -1)
	if err != nil || it == nil {
		return "", err
	}
	return it.Secret, nil
}
