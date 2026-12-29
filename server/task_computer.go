package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/chromedp/cdproto/target"
)

// GET /api/tasks/{id}/computer/state returns the current hybrid browser state, tabs,
// mode (watching|take_control), viewer count, and redacted endpoint/auth telemetry.
func (s *Server) taskComputerState(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess == nil || sess.isClosed() {
		var upstream string
		var chained bool
		if s.m != nil && s.m.traffic != nil {
			if up := s.m.traffic.UpstreamProxy(); up != "" {
				upstream = maskProxyURL(up)
				chained = s.m.TrafficEnabled()
			}
		}
		curURL := ""
		if t != nil {
			curURL = strings.TrimSpace(t.Description)
		}
		writeJSON(w, 200, TaskBrowserStateDTO{
			TaskID:          taskID,
			Running:         false,
			Mode:            BrowserModeWatching,
			AutoReleaseSec:  defaultBrowserAutoReleaseSec,
			ProxyChained:    chained,
			UpstreamProxy:   upstream,
			Tabs:            []BrowserTabInfo{},
			RecentActions:   []TaskBrowserAction{},
			RecentEndpoints: []TaskBrowserEndpointEvent{},
			RecentAuth:      []TaskBrowserAuthEvent{},
			CurrentURL:      "",
			Title:           curURL,
		})
		return
	}
	writeJSON(w, 200, sess.DTO())
}

// POST /api/tasks/{id}/computer/open lazily starts the shared task CDP browser (if not running)
// and navigates cleanly within Task RoE scope.
func (s *Server) taskComputerOpen(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		URL string `json:"url"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	sess, err := s.ensureTaskBrowser(r.Context(), taskID, strings.TrimSpace(in.URL))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, sess.DTO())
}

// POST /api/tasks/{id}/computer/control toggles Watching <-> Take control without
// halting non-browser vulnerability scanners.
func (s *Server) taskComputerControl(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		Mode           string `json:"mode"`
		AutoReleaseSec int    `json:"auto_release_sec"`
		InitialURL     string `json:"url"`
		Role           string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode != BrowserModeWatching && mode != BrowserModeHumanControl {
		writeErr(w, 400, "mode must be 'watching' or 'take_control'")
		return
	}
	sess, err := s.ensureTaskBrowser(r.Context(), taskID, strings.TrimSpace(in.InitialURL))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(in.Role) != "" {
		sess.SetAuthRole(in.Role)
	}
	state := sess.SetMode(r.Context(), mode, in.AutoReleaseSec)
	if s.engine != nil && t != nil {
		summary := "Computer 视图切换为 Watching（Agent 恢复接管浏览器）"
		if mode == BrowserModeHumanControl {
			summary = "Computer 视图切换为 Take control（仅暂停浏览器 MCP，人工接管验证码/登录中）"
		}
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: summary,
		})
	}
	writeJSON(w, 200, state)
}

// POST /api/tasks/{id}/computer/sync exports live browser cookies/storage into task
// auth artifacts and reopens any IntentBlockedAuthStale intents immediately.
func (s *Server) taskComputerSync(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess == nil || sess.isClosed() {
		writeErr(w, 404, "task browser is not active")
		return
	}
	role := strings.TrimSpace(r.URL.Query().Get("role"))
	if r.Body != nil {
		var in struct {
			Role string `json:"role"`
		}
		if json.NewDecoder(r.Body).Decode(&in) == nil && strings.TrimSpace(in.Role) != "" {
			role = strings.TrimSpace(in.Role)
		}
	}
	if err := sess.syncAuthWithRole(r.Context(), role); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, sess.DTO())
}

// POST /api/tasks/{id}/computer/tab activates a specific target tab (including OAuth popups).
func (s *Server) taskComputerSelectTab(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		TargetID string `json:"target_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.TargetID) == "" {
		writeErr(w, 400, "target_id is required")
		return
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess == nil || sess.isClosed() {
		writeErr(w, 404, "task browser is not active")
		return
	}
	if !sess.touchHumanInput() {
		writeErr(w, 409, "switch to Take control before switching tabs")
		return
	}
	if err := sess.selectTab(target.ID(strings.TrimSpace(in.TargetID))); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, sess.DTO())
}

// POST /api/tasks/{id}/computer/burp-chain configures MITM upstream chaining toward
// host Burp Suite Pro (:8080) with optional Burp CA PEM trust while enforcing SSRF/loop guards.
func (s *Server) taskComputerBurpChain(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		Enabled  bool   `json:"enabled"`
		ProxyURL string `json:"proxy_url"`
		CACert   string `json:"ca_cert"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}
	if s.m == nil || s.m.traffic == nil {
		writeErr(w, 400, "traffic recorder proxy is disabled")
		return
	}
	if !in.Enabled {
		_ = s.m.traffic.SetUpstreamProxy(s.m.globalProxy)
		_, _ = applyUpstreamBurpCA(s.m.pg, s.m.traffic, s.m.dir, "")
		if s.m.pg != nil {
			_ = s.m.pg.SetSetting(settingBurpChainProxy, "")
			_ = s.m.pg.SetBool(settingBurpAutoChain, false)
		}
		writeJSON(w, 200, map[string]any{"ok": true, "proxy_chained": false})
		return
	}
	proxyURL := strings.TrimSpace(in.ProxyURL)
	if proxyURL == "" {
		proxyURL = agent.DefaultBurpProxyURL()
	}
	if _, err := applyUpstreamBurpCA(s.m.pg, s.m.traffic, s.m.dir, strings.TrimSpace(in.CACert)); err != nil {
		guard.RecordSecurityEvent("ssrf", "high", "rejected upstream Burp CA cert: "+err.Error())
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.traffic.SetUpstreamProxy(proxyURL); err != nil {
		guard.RecordSecurityEvent("ssrf", "high", "rejected upstream Burp proxy: "+err.Error())
		writeErr(w, 400, err.Error())
		return
	}
	if s.m.pg != nil {
		_ = s.m.pg.SetSetting(settingBurpChainProxy, proxyURL)
		_ = s.m.pg.SetBool(settingBurpAutoChain, true)
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess != nil {
		sess.broadcastState()
	}
	writeJSON(w, 200, map[string]any{
		"ok":             true,
		"proxy_chained":  s.m.TrafficEnabled(),
		"upstream_proxy": maskProxyURL(proxyURL),
	})
}

// POST /api/tasks/{id}/computer/challenge/resolve signals that the operator completed (or skipped)
// an interactive CAPTCHA/MFA/login gate in Computer Use, syncs cookies/JWT, and resumes the waiting worker.
func (s *Server) taskComputerResolveChallenge(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Action      string `json:"action"` // "solved" (default) | "skipped"
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess == nil || sess.isClosed() {
		writeErr(w, 404, "task browser is not active")
		return
	}
	resolved, err := sess.resolvePendingChallenge(r.Context(), in.Action, strings.TrimSpace(in.ChallengeID))
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if s.engine != nil && t != nil {
		actLabel := "已人工完成验证并同步会话，恢复执行"
		if strings.EqualFold(in.Action, "skipped") {
			actLabel = "操作员选择跳过当前验证并恢复"
		}
		worker := resolved.WorkerRole
		if worker == "" {
			worker = "worker"
		}
		s.engine.emitActivity(t, db.Activity{
			Worker:  worker,
			Kind:    "text",
			Summary: actLabel + " (" + worker + ")",
		})
	}
	writeJSON(w, 200, sess.DTO())
}
