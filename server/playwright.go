package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
)

func pwAllowInternalTargets() bool {
	return config.AllowInternalTargets() ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" ||
		strings.TrimSpace(os.Getenv("ARTEX_ALLOW_PRIVATE_LAB")) == "1"
}

var (
	pwNameRe         = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	pwSchemePrefixRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
	pwJWTRe          = regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}`)

	pwMgrMu sync.Mutex
	pwMgrs  = map[*Server]*pwManager{}
)

type pwManager struct {
	mu       sync.Mutex
	sessions map[string]*pwSession
}

type pwActionEntry struct {
	Seq        int    `json:"seq"`
	TS         string `json:"ts"`
	Cmd        string `json:"cmd"`
	Detail     string `json:"detail"`
	URL        string `json:"url"`
	DurationMs int64  `json:"duration_ms"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
}

type pwSession struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	TargetURL   string          `json:"target_url"`
	CurrentURL  string          `json:"current_url"`
	Title       string          `json:"title"`
	Headless    bool            `json:"headless"`
	Proxy       string          `json:"proxy,omitempty"`
	StartedAt   time.Time       `json:"started_at"`
	LastActive  time.Time       `json:"last_active"`
	CookieCount int             `json:"cookie_count"`
	JWTCount    int             `json:"jwt_count"`
	Actions     []pwActionEntry `json:"actions"`

	mu        sync.Mutex
	actionSeq int
	stream    sandbox.StreamHandle
	reader    *bufio.Reader
	linesCh   chan pwLineResult
	doneCh    chan struct{}
	cancel    context.CancelFunc
	closed    bool
}

type pwLineResult struct {
	line string
	err  error
}

func (sess *pwSession) startReaderLoop() {
	if sess.reader == nil || sess.linesCh != nil {
		return
	}
	sess.linesCh = make(chan pwLineResult, 8)
	sess.doneCh = make(chan struct{})
	go func() {
		defer close(sess.doneCh)
		for {
			line, err := sess.reader.ReadString('\n')
			select {
			case sess.linesCh <- pwLineResult{line: line, err: err}:
			case <-sess.doneCh:
				return
			}
			if err != nil {
				return
			}
		}
	}()
}

type pwBridgeResponse struct {
	OK             bool           `json:"ok"`
	Ready          bool           `json:"ready,omitempty"`
	Cmd            string         `json:"cmd,omitempty"`
	Error          string         `json:"error,omitempty"`
	URL            string         `json:"url,omitempty"`
	Title          string         `json:"title,omitempty"`
	Width          int            `json:"width,omitempty"`
	Height         int            `json:"height,omitempty"`
	Cookies        []pwCookie     `json:"cookies,omitempty"`
	CookieHeader   string         `json:"cookie_header,omitempty"`
	LocalStorage   map[string]any `json:"local_storage,omitempty"`
	SessionStorage map[string]any `json:"session_storage,omitempty"`
	JWTs           []string       `json:"jwts,omitempty"`
	Screenshot     string         `json:"screenshot,omitempty"`
	OutPath        string         `json:"out_path,omitempty"`
	CookiesCount   int            `json:"cookies_count,omitempty"`
	OriginsCount   int            `json:"origins_count,omitempty"`
	Closed         bool           `json:"closed,omitempty"`
}

type pwCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires,omitempty"`
	HTTPOnly bool    `json:"httpOnly,omitempty"`
	Secure   bool    `json:"secure,omitempty"`
	SameSite string  `json:"sameSite,omitempty"`
}

type pwOriginEntry struct {
	Origin       string `json:"origin"`
	LocalStorage []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"localStorage"`
}

type pwStorageState struct {
	Cookies []pwCookie      `json:"cookies"`
	Origins []pwOriginEntry `json:"origins"`
}

type pwSavedStateMeta struct {
	Name          string   `json:"name"`
	Path          string   `json:"path"`
	RelPath       string   `json:"rel_path"`
	CookieCount   int      `json:"cookie_count"`
	OriginCount   int      `json:"origin_count"`
	Domains       []string `json:"domains"`
	JWTs          []string `json:"jwts"`
	CookieHeader  string   `json:"cookie_header"`
	UpdatedAt     int64    `json:"updated_at"`
	UpdatedAtText string   `json:"updated_at_text"`
}

func (s *Server) pwManager() *pwManager {
	pwMgrMu.Lock()
	defer pwMgrMu.Unlock()
	m, ok := pwMgrs[s]
	if !ok {
		m = &pwManager{sessions: make(map[string]*pwSession)}
		pwMgrs[s] = m
	}
	return m
}

func randomPWID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "pw-" + hex.EncodeToString(b[:])
}

func sanitizePWProfileName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	name = strings.TrimSuffix(name, ".json")
	if name == "" || !pwNameRe.MatchString(name) {
		return "", false
	}
	return name, true
}

func (s *Server) pwSessionsDir() string {
	dir := filepath.Join(s.m.dir, "playwright_sessions")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func (s *Server) pwStatePath(name string) (string, bool) {
	clean, ok := sanitizePWProfileName(name)
	if !ok {
		return "", false
	}
	_ = s.pwSessionsDir()
	return s.wsResolve(filepath.Join("playwright_sessions", clean+".json"))
}

func (s *Server) resolvePlaywrightBridgeScript() (string, error) {
	candidates := []string{
		filepath.Join(s.skillDir, "web-hunter", "scripts", "playwright_session_bridge.py"),
		filepath.Join("skills", "web-hunter", "scripts", "playwright_session_bridge.py"),
		filepath.Join("..", "skills", "web-hunter", "scripts", "playwright_session_bridge.py"),
		"/app/skills/web-hunter/scripts/playwright_session_bridge.py",
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("playwright_session_bridge.py not found under skills/web-hunter/scripts")
}

func resolvePWPythonBin() string {
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	for _, p := range []string{"/usr/bin/python3", "/usr/local/bin/python3", "/usr/bin/python"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return "python3"
}

func (sess *pwSession) call(payload map[string]any, timeout time.Duration) (*pwBridgeResponse, error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return nil, fmt.Errorf("session is closed")
	}

	if sess.linesCh == nil {
		sess.startReaderLoop()
	}
	for {
		select {
		case <-sess.linesCh:
		default:
			goto readyToSend
		}
	}
readyToSend:

	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := sess.stream.StdinWrite(append(b, '\n')); err != nil {
		return nil, fmt.Errorf("bridge write failed: %w", err)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case r := <-sess.linesCh:
		if r.err != nil {
			return nil, fmt.Errorf("bridge read failed: %w", r.err)
		}
		var resp pwBridgeResponse
		if err := json.Unmarshal([]byte(strings.TrimSpace(r.line)), &resp); err != nil {
			return nil, fmt.Errorf("invalid bridge JSON response: %w", err)
		}
		if resp.URL != "" {
			sess.CurrentURL = resp.URL
		}
		if resp.Title != "" {
			sess.Title = resp.Title
		}
		if resp.Cookies != nil {
			sess.CookieCount = len(resp.Cookies)
		}
		if resp.JWTs != nil {
			sess.JWTCount = len(resp.JWTs)
		}
		sess.LastActive = time.Now()
		return &resp, nil
	case <-sess.doneCh:
		return nil, fmt.Errorf("bridge reader closed")
	case <-timer.C:
		return nil, fmt.Errorf("playwright bridge action timed out after %s", timeout)
	}
}

func (sess *pwSession) close() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	st := sess.stream
	sess.mu.Unlock()

	if st != nil {
		_ = st.StdinWrite([]byte(`{"cmd":"close"}` + "\n"))
		_ = st.Close()
	}
	if sess.cancel != nil {
		sess.cancel()
	}
}

func summarizeStorageStateFile(name, absPath, relPath string, mod time.Time) pwSavedStateMeta {
	meta := pwSavedStateMeta{
		Name:          name,
		Path:          absPath,
		RelPath:       relPath,
		UpdatedAt:     mod.UnixMilli(),
		UpdatedAtText: mod.Format("2006-01-02 15:04:05"),
		Domains:       []string{},
		JWTs:          []string{},
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return meta
	}
	var st pwStorageState
	if err := json.Unmarshal(raw, &st); err != nil {
		return meta
	}
	meta.CookieCount = len(st.Cookies)
	meta.OriginCount = len(st.Origins)

	domSet := map[string]bool{}
	jwtSet := map[string]bool{}
	var cookiePairs []string
	for _, c := range st.Cookies {
		if c.Domain != "" {
			domSet[strings.TrimPrefix(c.Domain, ".")] = true
		}
		if c.Name != "" {
			cookiePairs = append(cookiePairs, c.Name+"="+c.Value)
		}
		for _, tok := range pwJWTRe.FindAllString(c.Value, -1) {
			jwtSet[tok] = true
		}
	}
	for _, o := range st.Origins {
		if o.Origin != "" {
			if u, err := url.Parse(o.Origin); err == nil && u.Hostname() != "" {
				domSet[u.Hostname()] = true
			}
		}
		for _, kv := range o.LocalStorage {
			for _, tok := range pwJWTRe.FindAllString(kv.Value, -1) {
				jwtSet[tok] = true
			}
		}
	}
	for d := range domSet {
		meta.Domains = append(meta.Domains, d)
	}
	sort.Strings(meta.Domains)
	for j := range jwtSet {
		meta.JWTs = append(meta.JWTs, j)
	}
	sort.Strings(meta.JWTs)
	meta.CookieHeader = strings.Join(cookiePairs, "; ")
	return meta
}

func (s *Server) listSavedPWStates() []pwSavedStateMeta {
	dir := s.pwSessionsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []pwSavedStateMeta{}
	}
	out := make([]pwSavedStateMeta, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		abs := filepath.Join(dir, e.Name())
		out = append(out, summarizeStorageStateFile(name, abs, s.wsRel(abs), info.ModTime()))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	return out
}

// copyStateToBuildCache mirrors the saved storageState under .artex_build/auth_states/<name>.json
// so worker tools invoking from either workDir or repo root can reference it by name or path.
func mirrorStateToBuildCache(name string, data []byte) {
	mirrorStateToBuildCacheIn("", name, data)
}

func mirrorStateToBuildCacheIn(baseDir, name string, data []byte) {
	cacheDir := filepath.Join(".artex_build", "auth_states")
	if strings.TrimSpace(baseDir) != "" {
		cacheDir = filepath.Join(baseDir, ".artex_build", "auth_states")
	}
	if err := os.MkdirAll(cacheDir, 0o755); err == nil {
		_ = os.WriteFile(filepath.Join(cacheDir, name+".json"), data, 0o600)
	}
}

// GET /api/playwright/sessions
func (s *Server) pwListSessions(w http.ResponseWriter, _ *http.Request) {
	mgr := s.pwManager()
	mgr.mu.Lock()
	active := make([]pwSessionDTO, 0, len(mgr.sessions))
	for _, sess := range mgr.sessions {
		active = append(active, sess.dto())
	}
	mgr.mu.Unlock()

	sort.Slice(active, func(i, j int) bool {
		return active[i].StartedAt.After(active[j].StartedAt)
	})

	writeJSON(w, 200, map[string]any{
		"sessions":     active,
		"saved_states": s.listSavedPWStates(),
	})
}

// POST /api/playwright/sessions
func (s *Server) pwCreateSession(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL               string `json:"url"`
		Name              string `json:"name"`
		Headless          *bool  `json:"headless"`
		Proxy             string `json:"proxy"`
		StorageStateName  string `json:"storage_state_name"`
		IgnoreHTTPSErrors *bool  `json:"ignore_https_errors"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}

	targetURL := strings.TrimSpace(in.URL)
	if targetURL == "" {
		targetURL = "about:blank"
	} else if !pwSchemePrefixRe.MatchString(targetURL) {
		targetURL = "https://" + targetURL
	}
	allowInternal := pwAllowInternalTargets()
	if err := sandbox.ValidateExternalURL(r.Context(), targetURL, true, !allowInternal, s.activeControlPorts()...); err != nil {
		guard.RecordSecurityEvent("playwright", "high", fmt.Sprintf("blocked Playwright initial URL %q: %v", targetURL, err))
		writeErr(w, 400, "Playwright URL rejected: "+err.Error())
		return
	}

	headless := true
	if in.Headless != nil {
		headless = *in.Headless
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		if u, err := url.Parse(targetURL); err == nil && u.Hostname() != "" {
			name = u.Hostname()
		} else {
			name = "session"
		}
	}

	scriptPath, err := s.resolvePlaywrightBridgeScript()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	args := []string{scriptPath, "--url", targetURL}
	if allowInternal {
		args = append(args, "--allow-internal-targets")
	}
	if sd := s.pwSessionsDir(); sd != "" {
		args = append(args, "--state-dir", sd)
	}
	if headless {
		args = append(args, "--headless")
	} else {
		args = append(args, "--headed")
	}
	if proxy := strings.TrimSpace(in.Proxy); proxy != "" {
		pu, perr := url.Parse(proxy)
		if perr != nil || pu.Hostname() == "" {
			writeErr(w, 400, "无效的 proxy URL")
			return
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https", "socks5":
		default:
			writeErr(w, 400, "proxy 仅支持 http/https/socks5 协议")
			return
		}
		port := 8080
		if pu.Port() != "" {
			p, err := strconv.Atoi(pu.Port())
			if err != nil || p <= 0 || p > 65535 {
				writeErr(w, 400, "无效的 proxy 端口")
				return
			}
			port = p
		} else if strings.EqualFold(pu.Scheme, "https") {
			port = 443
		} else if strings.EqualFold(pu.Scheme, "socks5") {
			port = 1080
		}
		if err := sandbox.CheckHostPortSSRF(r.Context(), pu.Host, port, !allowInternal, s.activeControlPorts()...); err != nil {
			guard.RecordSecurityEvent("ssrf", "high", fmt.Sprintf("blocked playwright proxy=%q err=%v", proxy, err))
			writeErr(w, 400, "proxy 目标被安全策略拦截: "+err.Error())
			return
		}
		args = append(args, "--proxy", proxy)
	}
	ignoreHTTPS := true
	if in.IgnoreHTTPSErrors != nil {
		ignoreHTTPS = *in.IgnoreHTTPSErrors
	}
	if ignoreHTTPS || os.Getenv("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1" {
		args = append(args, "--ignore-https-errors")
	}
	if in.StorageStateName != "" {
		if statePath, ok := s.pwStatePath(in.StorageStateName); ok {
			if _, err := os.Stat(statePath); err == nil {
				args = append(args, "--storage-state", statePath)
			}
		}
	}

	pwWorkDir := filepath.Join(s.m.dir, "tasks")
	_ = os.MkdirAll(pwWorkDir, 0o755)
	ctx, cancel := context.WithCancel(s.ctx)
	pyBin := sandbox.RunnerPythonBin()
	if !sandbox.ActiveRunner().IsRemote() {
		pyBin = resolvePWPythonBin()
	}
	stream, err := sandbox.ActiveRunner().StartStream(ctx, sandbox.ExecRequest{
		Program:    pyBin,
		Args:       args,
		WorkingDir: pwWorkDir,
	})
	if err != nil {
		cancel()
		writeErr(w, 500, fmt.Sprintf("failed to launch playwright bridge: %v", err))
		return
	}

	reader := bufio.NewReader(stream.StdoutReader())
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			errCh <- rerr
			return
		}
		readyCh <- line
	}()

	var readyLine string
	select {
	case readyLine = <-readyCh:
	case rerr := <-errCh:
		cancel()
		_ = stream.Close()
		writeErr(w, 500, fmt.Sprintf("playwright bridge exited during startup: %v", rerr))
		return
	case <-time.After(35 * time.Second):
		cancel()
		_ = stream.Close()
		writeErr(w, 504, "playwright browser startup timed out")
		return
	}

	var initial pwBridgeResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(readyLine)), &initial); err != nil {
		cancel()
		_ = stream.Close()
		writeErr(w, 500, fmt.Sprintf("invalid startup output from playwright bridge: %v", err))
		return
	}
	if !initial.OK {
		cancel()
		_ = stream.Close()
		writeErr(w, 500, initial.Error)
		return
	}

	now := time.Now()
	sess := &pwSession{
		ID:          randomPWID(),
		Name:        name,
		TargetURL:   targetURL,
		CurrentURL:  initial.URL,
		Title:       initial.Title,
		Headless:    headless,
		Proxy:       strings.TrimSpace(in.Proxy),
		StartedAt:   now,
		LastActive:  now,
		CookieCount: len(initial.Cookies),
		JWTCount:    len(initial.JWTs),
		stream:      stream,
		reader:      reader,
		cancel:      cancel,
	}

	sess.mu.Lock()
	sess.recordActionLocked("launch", targetURL, initial.URL, 0, true, "")
	sess.mu.Unlock()

	mgr := s.pwManager()
	mgr.mu.Lock()
	mgr.sessions[sess.ID] = sess
	mgr.mu.Unlock()

	writeJSON(w, 200, map[string]any{
		"session":  sess.dto(),
		"snapshot": initial,
	})
}

const maxPWActions = 200

func formatPWActionDetail(req map[string]any) string {
	cmd, _ := req["cmd"].(string)
	switch cmd {
	case "goto":
		u, _ := req["url"].(string)
		return u
	case "click":
		return fmt.Sprintf("click (%v, %v)", req["x"], req["y"])
	case "wheel":
		return fmt.Sprintf("scroll (%v, %v)", req["delta_x"], req["delta_y"])
	case "type":
		txt, _ := req["text"].(string)
		return fmt.Sprintf("[typed %d chars]", len([]rune(txt)))
	case "press":
		k, _ := req["key"].(string)
		return "key " + k
	case "save_state":
		n, _ := req["name"].(string)
		return "save profile " + n
	default:
		return cmd
	}
}

func (sess *pwSession) recordActionLocked(cmd, detail, pageURL string, dur time.Duration, ok bool, errMsg string) {
	sess.actionSeq++
	entry := pwActionEntry{
		Seq:        sess.actionSeq,
		TS:         time.Now().Format("15:04:05"),
		Cmd:        cmd,
		Detail:     detail,
		URL:        pageURL,
		DurationMs: dur.Milliseconds(),
		OK:         ok,
		Error:      errMsg,
	}
	sess.Actions = append(sess.Actions, entry)
	if len(sess.Actions) > maxPWActions {
		sess.Actions = sess.Actions[len(sess.Actions)-maxPWActions:]
	}
}

type pwSessionDTO struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	TargetURL   string          `json:"target_url"`
	CurrentURL  string          `json:"current_url"`
	Title       string          `json:"title"`
	Headless    bool            `json:"headless"`
	Proxy       string          `json:"proxy,omitempty"`
	StartedAt   time.Time       `json:"started_at"`
	LastActive  time.Time       `json:"last_active"`
	CookieCount int             `json:"cookie_count"`
	JWTCount    int             `json:"jwt_count"`
	Actions     []pwActionEntry `json:"actions"`
}

func (sess *pwSession) dto() pwSessionDTO {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return pwSessionDTO{
		ID:          sess.ID,
		Name:        sess.Name,
		TargetURL:   sess.TargetURL,
		CurrentURL:  sess.CurrentURL,
		Title:       sess.Title,
		Headless:    sess.Headless,
		Proxy:       sess.Proxy,
		StartedAt:   sess.StartedAt,
		LastActive:  sess.LastActive,
		CookieCount: sess.CookieCount,
		JWTCount:    sess.JWTCount,
		Actions:     append([]pwActionEntry(nil), sess.Actions...),
	}
}

func (s *Server) findPWSession(id string) (*pwSession, bool) {
	mgr := s.pwManager()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	sess, ok := mgr.sessions[id]
	return sess, ok
}

// GET /api/playwright/sessions/{id}/snapshot
func (s *Server) pwSnapshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, ok := s.findPWSession(id)
	if !ok {
		writeErr(w, 404, "playwright session not found")
		return
	}
	resp, err := sess.call(map[string]any{"cmd": "snapshot"}, 20*time.Second)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"session": sess.dto(), "snapshot": resp})
}

// POST /api/playwright/sessions/{id}/action
func (s *Server) pwAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, ok := s.findPWSession(id)
	if !ok {
		writeErr(w, 404, "playwright session not found")
		return
	}

	var req map[string]any
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}
	cmdName, _ := req["cmd"].(string)
	switch cmdName {
	case "goto", "back", "forward", "reload", "click", "wheel", "type", "press", "snapshot":
	default:
		writeErr(w, 400, "unsupported browser action: "+cmdName)
		return
	}
	if cmdName == "goto" {
		gotoURL, _ := req["url"].(string)
		gotoURL = strings.TrimSpace(gotoURL)
		if gotoURL != "" && !pwSchemePrefixRe.MatchString(gotoURL) {
			gotoURL = "https://" + gotoURL
		}
		if gotoURL != "" {
			allowInternal := pwAllowInternalTargets()
			if err := sandbox.ValidateExternalURL(r.Context(), gotoURL, true, !allowInternal, s.activeControlPorts()...); err != nil {
				guard.RecordSecurityEvent("playwright", "high", fmt.Sprintf("blocked Playwright goto URL %q: %v", gotoURL, err))
				writeErr(w, 400, "Playwright goto URL rejected: "+err.Error())
				return
			}
			req["url"] = gotoURL
		}
	}

	start := time.Now()
	resp, err := sess.call(req, 30*time.Second)
	dur := time.Since(start)
	if err != nil {
		if cmdName != "snapshot" {
			sess.mu.Lock()
			sess.recordActionLocked(cmdName, formatPWActionDetail(req), sess.CurrentURL, dur, false, err.Error())
			sess.mu.Unlock()
		}
		writeErr(w, 500, err.Error())
		return
	}
	if cmdName != "snapshot" {
		sess.mu.Lock()
		sess.recordActionLocked(cmdName, formatPWActionDetail(req), resp.URL, dur, resp.OK, resp.Error)
		sess.mu.Unlock()
	}
	writeJSON(w, 200, map[string]any{"session": sess.dto(), "snapshot": resp})
}

// DELETE /api/playwright/sessions/{id}/actions
func (s *Server) pwClearActions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, ok := s.findPWSession(id)
	if !ok {
		writeErr(w, 404, "playwright session not found")
		return
	}
	sess.mu.Lock()
	sess.Actions = nil
	sess.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true, "session": sess.dto()})
}

// POST /api/playwright/sessions/{id}/save
func (s *Server) pwSaveSessionState(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess, ok := s.findPWSession(id)
	if !ok {
		writeErr(w, 404, "playwright session not found")
		return
	}

	var in struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	name := in.Name
	if strings.TrimSpace(name) == "" {
		name = sess.Name
	}
	cleanName, valid := sanitizePWProfileName(name)
	if !valid {
		cleanName = "auth_" + sess.ID
	}

	statePath, ok := s.pwStatePath(cleanName)
	if !ok {
		writeErr(w, 400, "invalid auth state profile name")
		return
	}

	resp, err := sess.call(map[string]any{
		"cmd":      "save_state",
		"out_path": statePath,
	}, 15*time.Second)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !resp.OK {
		writeErr(w, 500, resp.Error)
		return
	}

	if data, err := os.ReadFile(statePath); err == nil {
		mirrorStateToBuildCacheIn(s.dataDir, cleanName, data)
	}

	meta := summarizeStorageStateFile(cleanName, statePath, s.wsRel(statePath), time.Now())
	sess.mu.Lock()
	sess.recordActionLocked("save_state", "saved "+cleanName, sess.CurrentURL, 0, true, "")
	sess.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"state":   meta,
		"session": sess.dto(),
	})
}

// DELETE /api/playwright/sessions/{id}
func (s *Server) pwCloseSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	mgr := s.pwManager()
	mgr.mu.Lock()
	sess, ok := mgr.sessions[id]
	if ok {
		delete(mgr.sessions, id)
	}
	mgr.mu.Unlock()
	if !ok {
		writeErr(w, 404, "playwright session not found")
		return
	}
	sess.close()
	writeJSON(w, 200, map[string]any{"ok": true, "closed": id})
}

// GET /api/playwright/states/{name}
func (s *Server) pwGetState(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	abs, ok := s.pwStatePath(name)
	if !ok {
		writeErr(w, 400, "invalid profile name")
		return
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 404, "saved auth profile not found")
		return
	}
	clean, _ := sanitizePWProfileName(name)
	fi, _ := os.Stat(abs)
	mod := time.Now()
	if fi != nil {
		mod = fi.ModTime()
	}
	meta := summarizeStorageStateFile(clean, abs, s.wsRel(abs), mod)
	writeJSON(w, 200, map[string]any{
		"meta": meta,
		"raw":  string(raw),
	})
}

// POST /api/playwright/states
func (s *Server) pwImportState(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name         string `json:"name"`
		URL          string `json:"url"`
		CookieHeader string `json:"cookie_header"`
		StorageState string `json:"storage_state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}
	cleanName, ok := sanitizePWProfileName(in.Name)
	if !ok {
		writeErr(w, 400, "profile name must match ^[a-zA-Z0-9._-]{1,64}$")
		return
	}
	abs, ok := s.pwStatePath(cleanName)
	if !ok {
		writeErr(w, 400, "invalid profile path")
		return
	}

	var outBytes []byte
	if strings.TrimSpace(in.StorageState) != "" {
		var parsed pwStorageState
		if err := json.Unmarshal([]byte(in.StorageState), &parsed); err != nil {
			writeErr(w, 400, "invalid storageState JSON: "+err.Error())
			return
		}
		outBytes, _ = json.MarshalIndent(parsed, "", "  ")
	} else if strings.TrimSpace(in.CookieHeader) != "" {
		u, err := url.Parse(strings.TrimSpace(in.URL))
		if err != nil || u.Hostname() == "" {
			writeErr(w, 400, "valid target URL required when importing a Cookie header")
			return
		}
		domain := u.Hostname()
		secure := u.Scheme == "https"
		var cookies []pwCookie
		for _, part := range strings.Split(in.CookieHeader, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, hasEq := strings.Cut(part, "=")
			if !hasEq {
				continue
			}
			cookies = append(cookies, pwCookie{
				Name:   strings.TrimSpace(k),
				Value:  strings.TrimSpace(v),
				Domain: domain,
				Path:   "/",
				Secure: secure,
			})
		}
		if len(cookies) == 0 {
			writeErr(w, 400, "no valid key=value cookies parsed from cookie_header")
			return
		}
		state := pwStorageState{Cookies: cookies, Origins: []pwOriginEntry{}}
		outBytes, _ = json.MarshalIndent(state, "", "  ")
	} else {
		writeErr(w, 400, "provide either storage_state JSON or cookie_header + url")
		return
	}

	if err := os.WriteFile(abs, outBytes, 0o600); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mirrorStateToBuildCacheIn(s.dataDir, cleanName, outBytes)
	meta := summarizeStorageStateFile(cleanName, abs, s.wsRel(abs), time.Now())
	writeJSON(w, 200, map[string]any{"ok": true, "state": meta})
}

// DELETE /api/playwright/states/{name}
func (s *Server) pwDeleteState(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	abs, ok := s.pwStatePath(name)
	if !ok {
		writeErr(w, 400, "invalid profile name")
		return
	}
	if err := os.Remove(abs); err != nil && !os.IsNotExist(err) {
		writeErr(w, 500, err.Error())
		return
	}
	if clean, ok := sanitizePWProfileName(name); ok {
		_ = os.Remove(filepath.Join(s.dataDir, ".artex_build", "auth_states", clean+".json"))
		_ = os.Remove(filepath.Join(".artex_build", "auth_states", clean+".json"))
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
