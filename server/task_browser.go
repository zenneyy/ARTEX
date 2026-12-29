package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/vault"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

const (
	BrowserModeWatching          = "watching"
	BrowserModeHumanControl      = "take_control"
	defaultBrowserAutoReleaseSec = 300
	maxBrowserTelemetryHistory   = 120
	maxBrowserHarvestSeenEntries = 4096
)

var (
	reBrowserJWT    = regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}`)
	staticAssetExts = map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
		".svg": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
		".css": true, ".map": true, ".mp4": true, ".mp3": true, ".webm": true, ".avi": true,
	}
)

// BrowserTabInfo describes a single open Chromium page/popup target.
type BrowserTabInfo struct {
	TargetID string `json:"target_id"`
	URL      string `json:"url"`
	Title    string `json:"title"`
	Active   bool   `json:"active"`
	OpenerID string `json:"opener_id,omitempty"`
}

// TaskBrowserAction represents a recent agent or human browser action.
type TaskBrowserAction struct {
	TS     string `json:"ts"`
	Actor  string `json:"actor"` // "agent" | "human" | "system"
	Action string `json:"action"`
	Detail string `json:"detail,omitempty"`
	URL    string `json:"url,omitempty"`
}

// TaskBrowserEndpointEvent represents an auto-harvested in-scope endpoint/form.
type TaskBrowserEndpointEvent struct {
	TS            string   `json:"ts"`
	Method        string   `json:"method"`
	URL           string   `json:"url"`
	ContentType   string   `json:"content_type,omitempty"`
	Params        []string `json:"params,omitempty"`
	Source        string   `json:"source"`
	AssetUpserted bool     `json:"asset_upserted"`
	QueuedCRS     bool     `json:"queued_crs"`
	ForwardedFuzz int      `json:"forwarded_fuzz"`
}

// TaskBrowserAuthEvent summarizes an extracted authentication credential without leaking secrets.
type TaskBrowserAuthEvent struct {
	TS            string `json:"ts"`
	Kind          string `json:"kind"`
	Header        string `json:"header"`
	MaskedPreview string `json:"masked_preview"`
	OriginURL     string `json:"origin_url,omitempty"`
}

// TaskBrowserPendingChallenge describes an active human-in-the-loop gate
// (CAPTCHA, MFA, or interactive login) waiting in Computer Use before resuming a worker.
type TaskBrowserPendingChallenge struct {
	ChallengeID   string `json:"challenge_id"`
	TaskID        int64  `json:"task_id"`
	URL           string `json:"url"`
	ChallengeType string `json:"challenge_type"`
	WorkerRole    string `json:"worker_role,omitempty"`
	IntentID      int64  `json:"intent_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
	StatusCode    int    `json:"status_code,omitempty"`
	CreatedAt     string `json:"created_at"`
}

// TaskBrowserStateDTO is the UI-facing snapshot of a task's hybrid Chromium Computer tab.
type TaskBrowserStateDTO struct {
	TaskID                   int64                        `json:"task_id"`
	Running                  bool                         `json:"running"`
	Mode                     string                       `json:"mode"`
	CDPEndpoint              string                       `json:"cdp_endpoint,omitempty"`
	CurrentURL               string                       `json:"current_url,omitempty"`
	Title                    string                       `json:"title,omitempty"`
	ActiveTargetID           string                       `json:"active_target_id,omitempty"`
	Tabs                     []BrowserTabInfo             `json:"tabs"`
	ViewerCount              int                          `json:"viewer_count"`
	ScreencastActive         bool                         `json:"screencast_active"`
	AutoReleaseSec           int                          `json:"auto_release_sec"`
	AutoReleaseRemainingSec  int                          `json:"auto_release_remaining_sec"`
	CookieCount              int                          `json:"cookie_count"`
	JWTCount                 int                          `json:"jwt_count"`
	DiscoveredEndpointsCount int                          `json:"discovered_endpoints_count"`
	ProxyChained             bool                         `json:"proxy_chained"`
	UpstreamProxy            string                       `json:"upstream_proxy,omitempty"`
	PendingChallenge         *TaskBrowserPendingChallenge `json:"pending_challenge,omitempty"`
	RecentActions            []TaskBrowserAction          `json:"recent_actions"`
	RecentEndpoints          []TaskBrowserEndpointEvent   `json:"recent_endpoints"`
	RecentAuth               []TaskBrowserAuthEvent       `json:"recent_auth"`
}

type taskBrowserTarget struct {
	id         target.ID
	openerID   target.ID
	url        string
	title      string
	ctx        context.Context
	cancel     context.CancelFunc
	attached   chan struct{}
	attachErr  error
	screencast bool
}

func (t *taskBrowserTarget) waitAttached(ctx context.Context) bool {
	if t == nil || t.ctx == nil {
		return false
	}
	if t.attached != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		select {
		case <-t.attached:
		case <-ctx.Done():
			return false
		}
	}
	return t.attachErr == nil
}

type browserFrameSubscriber struct {
	id      int64
	mu      sync.Mutex
	closed  bool
	frameCh chan []byte
	eventCh chan []byte
}

func (sub *browserFrameSubscriber) close() {
	if sub == nil {
		return
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return
	}
	sub.closed = true
	close(sub.frameCh)
	close(sub.eventCh)
}

func (sub *browserFrameSubscriber) sendFrame(frame []byte) {
	if sub == nil {
		return
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return
	}
	select {
	case sub.frameCh <- frame:
	default:
		// Drop oldest queued frame to keep latency low for slow clients.
		select {
		case <-sub.frameCh:
		default:
		}
		select {
		case sub.frameCh <- frame:
		default:
		}
	}
}

func (sub *browserFrameSubscriber) sendEvent(payload []byte) {
	if sub == nil {
		return
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return
	}
	select {
	case sub.eventCh <- payload:
	default:
	}
}

type taskBrowserSession struct {
	s      *Server
	taskID int64

	ctx     context.Context
	cancel  context.CancelFunc
	cdpPort int
	cdpURL  string
	wsURL   string
	profDir string

	// Process bridge keeping persistent Chromium alive across all agent & viewer lifetimes.
	stream sandbox.StreamHandle
	reader *bufio.Reader

	// Browser-level CDP allocator + context shared concurrently with @playwright/mcp.
	allocCancel context.CancelFunc
	browserCtx  context.Context
	browserCxl  context.CancelFunc

	mu                 sync.Mutex
	closed             bool
	mode               string
	authRole           string
	waitCh             chan struct{}
	autoReleaseSec     int
	autoReleaseUntil   time.Time
	autoReleaseTimer   *time.Timer
	targets            map[target.ID]*taskBrowserTarget
	activeTargetID     target.ID
	screencastTargetID target.ID
	viewers            map[int64]*browserFrameSubscriber
	nextViewerID       int64
	cookieCount        int
	jwtCount           int
	endpointCount      int
	harvestSeen        map[string]bool
	vaultSavedTokens   map[string]bool
	actions            []TaskBrowserAction
	endpoints          []TaskBrowserEndpointEvent
	authEvents         []TaskBrowserAuthEvent
	lastPlannerWake    time.Time
	pendingChallenge   *TaskBrowserPendingChallenge
	pendingChallengeCh chan string
}

type taskBrowserManager struct {
	mu       sync.Mutex
	sessions map[int64]*taskBrowserSession
}

func (s *Server) taskBrowsers() *taskBrowserManager {
	s.tbOnce.Do(func() {
		s.tbMgr = &taskBrowserManager{sessions: make(map[int64]*taskBrowserSession)}
	})
	return s.tbMgr
}

func (s *Server) wireTaskBrowserHooks() {
	agent.SetBrowserControlWaitHook(s.waitForTaskBrowserControl)
	agent.SetBrowserActionObserver(s.observeTaskBrowserAction)
	agent.SetTaskBrowserEndpointResolver(s.resolveTaskBrowserCDPEndpoint)
	agent.SetHumanBrowserClearanceHook(s.requestHumanBrowserClearance)
}

func (s *Server) stopAllTaskBrowsers() {
	if s == nil || s.tbMgr == nil {
		return
	}
	mgr := s.tbMgr
	mgr.mu.Lock()
	list := make([]*taskBrowserSession, 0, len(mgr.sessions))
	for id, sess := range mgr.sessions {
		list = append(list, sess)
		delete(mgr.sessions, id)
	}
	mgr.mu.Unlock()
	for _, sess := range list {
		sess.close()
	}
}

func (s *Server) stopTaskBrowser(taskID int64) {
	if s == nil || s.tbMgr == nil || taskID <= 0 {
		return
	}
	mgr := s.tbMgr
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	delete(mgr.sessions, taskID)
	mgr.mu.Unlock()
	if sess != nil {
		sess.close()
	}
}

func (s *Server) waitForTaskBrowserControl(ctx context.Context, taskID int64) error {
	if s == nil || s.tbMgr == nil || taskID <= 0 {
		return nil
	}
	mgr := s.tbMgr
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess == nil {
		return nil
	}
	return sess.waitIfHumanControlled(ctx)
}

func (s *Server) observeTaskBrowserAction(taskID int64, toolName, phase, summary string) {
	if s == nil || s.tbMgr == nil || taskID <= 0 {
		return
	}
	mgr := s.tbMgr
	mgr.mu.Lock()
	sess := mgr.sessions[taskID]
	mgr.mu.Unlock()
	if sess == nil {
		return
	}
	safeSummary := config.RedactSecrets(summary)
	curURL := ""
	sess.mu.Lock()
	if t, ok := sess.targets[sess.activeTargetID]; ok && t != nil {
		curURL = t.url
	}
	sess.appendActionLocked("agent", toolName+" ("+phase+")", safeSummary, curURL)
	sess.mu.Unlock()
	sess.broadcastState()
}

func (s *Server) resolveTaskBrowserCDPEndpoint(ctx context.Context, taskID int64) string {
	if s == nil || taskID <= 0 {
		return ""
	}
	sess, err := s.ensureTaskBrowser(ctx, taskID, "")
	if err != nil || sess == nil {
		return ""
	}
	return sess.cdpURL
}

// fetchBrowserWSURL queries Chromium's loopback /json/version endpoint to obtain
// the browser-level webSocketDebuggerUrl so chromedp shares the browser alongside
// @playwright/mcp without evicting page-level sessions.
func fetchBrowserWSURL(ctx context.Context, cdpPort int) (string, error) {
	if cdpPort <= 0 || cdpPort > 65535 {
		return "", fmt.Errorf("invalid cdp port %d", cdpPort)
	}
	u := fmt.Sprintf("http://127.0.0.1:%d/json/version", cdpPort)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cdp /json/version returned HTTP %d", resp.StatusCode)
	}
	var doc struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", err
	}
	ws := strings.TrimSpace(doc.WebSocketDebuggerURL)
	if ws == "" {
		return "", fmt.Errorf("cdp /json/version missing webSocketDebuggerUrl")
	}
	pu, err := url.Parse(ws)
	if err != nil || (pu.Scheme != "ws" && pu.Scheme != "wss") || pu.Hostname() != "127.0.0.1" {
		return "", fmt.Errorf("untrusted webSocketDebuggerUrl %q", ws)
	}
	return ws, nil
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, fmt.Errorf("failed to resolve ephemeral TCP port")
	}
	return addr.Port, nil
}

func (s *Server) ensureTaskBrowser(ctx context.Context, taskID int64, initialURL string) (*taskBrowserSession, error) {
	if s == nil || taskID <= 0 {
		return nil, fmt.Errorf("taskID required")
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	if existing, ok := mgr.sessions[taskID]; ok && existing != nil && !existing.isClosed() {
		mgr.mu.Unlock()
		if strings.TrimSpace(initialURL) != "" {
			if navErr := existing.navigate(ctx, initialURL, false); navErr != nil {
				return existing, navErr
			}
		}
		return existing, nil
	}
	mgr.mu.Unlock()

	s.hydrateTaskCRSSettings(taskID)
	scriptPath, err := s.resolvePlaywrightBridgeScript()
	if err != nil {
		return nil, err
	}

	targetURL := strings.TrimSpace(initialURL)
	if targetURL == "" {
		targetURL = "about:blank"
	} else {
		if !pwSchemePrefixRe.MatchString(targetURL) {
			targetURL = "https://" + targetURL
		}
		lowTarget := strings.ToLower(targetURL)
		isExtPage := strings.HasPrefix(lowTarget, "chrome-extension://") || strings.HasPrefix(lowTarget, "chrome://extensions")
		hasLoadedExt := false
		if isExtPage {
			if rt := agent.GetTaskCRSRuntime(taskID, s.m.PrimitiveStore()); rt != nil && len(rt.PeekExtensionTargets()) > 0 {
				hasLoadedExt = true
			}
		}
		if !isExtPage || !hasLoadedExt {
			pol := agent.TaskScopedBountyPolicy(taskID)
			if err := sandbox.ValidateExternalURL(ctx, targetURL, false, !pol.AllowPrivateLab, s.activeControlPorts()...); err != nil {
				guard.RecordSecurityEvent("playwright", "high", fmt.Sprintf("blocked task browser URL %q: %v", targetURL, err))
				return nil, fmt.Errorf("target URL blocked by scope/SSRF policy: %w", err)
			}
			if ok, reason := agent.ValidateTaskTargetURL(taskID, targetURL); !ok {
				return nil, fmt.Errorf("target URL out of task RoE scope: %s", reason)
			}
		}
	}

	cdpPort, err := pickFreeLoopbackPort()
	if err != nil {
		return nil, err
	}
	profDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "browser_profile")
	_ = os.MkdirAll(profDir, 0o700)

	args := []string{
		scriptPath,
		"--url", targetURL,
		"--headless",
		"--cdp-port", strconv.Itoa(cdpPort),
		"--user-data-dir", profDir,
		"--no-initial-screenshot",
	}
	if rt := agent.GetTaskCRSRuntime(taskID, s.m.PrimitiveStore()); rt != nil {
		var extDirs []string
		for _, et := range rt.PeekExtensionTargets() {
			p := strings.TrimSpace(et.Path)
			if p == "" {
				continue
			}
			if _, mfErr := os.Stat(filepath.Join(p, "manifest.json")); mfErr == nil {
				extDirs = append(extDirs, p)
			}
		}
		if len(extDirs) > 0 {
			args = append(args, "--load-extension", strings.Join(extDirs, ","))
		}
	}
	if sd := s.pwSessionsDir(); sd != "" {
		args = append(args, "--state-dir", sd)
	}
	pol := agent.TaskScopedBountyPolicy(taskID)
	if pol.AllowPrivateLab || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" {
		args = append(args, "--allow-internal-targets")
	}
	hasProxyMITMCA := strings.TrimSpace(s.m.ProxyCACert()) != ""
	if !hasProxyMITMCA && s.m != nil && s.m.pg != nil {
		if rawCA, ok, _ := s.m.pg.GetSetting(settingBurpChainCA); ok && strings.TrimSpace(rawCA) != "" {
			hasProxyMITMCA = true
		} else if chainProxy, ok, _ := s.m.pg.GetSetting(settingBurpChainProxy); ok && strings.TrimSpace(chainProxy) != "" {
			hasProxyMITMCA = true
		} else if s.m.pg.GetBool(settingBurpAutoChain, false) {
			hasProxyMITMCA = true
		}
	}
	if proxy := strings.TrimSpace(s.m.AuthenticatedProxyAddrForTask(taskID)); proxy != "" {
		args = append(args, "--proxy", proxy)
		if hasProxyMITMCA || os.Getenv("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1" {
			args = append(args, "--ignore-https-errors")
		}
	} else if os.Getenv("ARTEX_PW_IGNORE_HTTPS_ERRORS") == "1" {
		args = append(args, "--ignore-https-errors")
	}
	if stPath := agent.GetTaskPlaywrightProfile(taskID); stPath != "" {
		if _, stErr := os.Stat(stPath); stErr == nil {
			args = append(args, "--storage-state", stPath)
		}
	}

	sessCtx, sessCancel := context.WithCancel(s.ctx)
	pyBin := sandbox.RunnerPythonBin()
	if !sandbox.ActiveRunner().IsRemote() {
		pyBin = resolvePWPythonBin()
	}
	env := agent.TaskScopedPythonEnv(taskID)
	if ca := s.m.ProxyCACert(); ca != "" {
		env = append(env, "NODE_EXTRA_CA_CERTS="+ca, "SSL_CERT_FILE="+ca)
	}
	env = append(env, "PYTHONDONTWRITEBYTECODE=1")

	stream, err := sandbox.ActiveRunner().StartStream(sessCtx, sandbox.ExecRequest{
		Program:    pyBin,
		Args:       args,
		WorkingDir: filepath.Join(s.m.dir, "tasks"),
		Env:        env,
	})
	if err != nil {
		sessCancel()
		return nil, fmt.Errorf("failed to launch task CDP browser: %w", err)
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
		sessCancel()
		_ = stream.Close()
		return nil, fmt.Errorf("task CDP browser exited on startup: %w", rerr)
	case <-time.After(35 * time.Second):
		sessCancel()
		_ = stream.Close()
		return nil, fmt.Errorf("task CDP browser startup timed out")
	}

	var initial struct {
		OK           bool   `json:"ok"`
		Error        string `json:"error"`
		BrowserWSURL string `json:"browser_ws_url"`
		URL          string `json:"url"`
		Title        string `json:"title"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(readyLine)), &initial); err != nil {
		sessCancel()
		_ = stream.Close()
		return nil, fmt.Errorf("invalid startup JSON from task browser: %w", err)
	}
	if !initial.OK {
		sessCancel()
		_ = stream.Close()
		return nil, fmt.Errorf("task browser failed: %s", initial.Error)
	}

	wsURL := strings.TrimSpace(initial.BrowserWSURL)
	if wsURL == "" {
		wsURL, err = fetchBrowserWSURL(ctx, cdpPort)
		if err != nil {
			sessCancel()
			_ = stream.Close()
			return nil, fmt.Errorf("fetchBrowserWSURL(%d): %w", cdpPort, err)
		}
	}

	sess := &taskBrowserSession{
		s:              s,
		taskID:         taskID,
		ctx:            sessCtx,
		cancel:         sessCancel,
		cdpPort:        cdpPort,
		cdpURL:         fmt.Sprintf("http://127.0.0.1:%d", cdpPort),
		wsURL:          wsURL,
		profDir:        profDir,
		stream:         stream,
		reader:         reader,
		mode:           BrowserModeWatching,
		autoReleaseSec: defaultBrowserAutoReleaseSec,
		targets:        make(map[target.ID]*taskBrowserTarget),
		viewers:        make(map[int64]*browserFrameSubscriber),
		harvestSeen:    make(map[string]bool),
	}
	if err := sess.attachBrowserCDP(); err != nil {
		sess.close()
		return nil, err
	}
	sess.mu.Lock()
	sess.appendActionLocked("system", "browser_ready", fmt.Sprintf("CDP %s attached", sess.cdpURL), initial.URL)
	sess.mu.Unlock()

	mgr.mu.Lock()
	if prev, exists := mgr.sessions[taskID]; exists && prev != nil && !prev.isClosed() {
		mgr.mu.Unlock()
		sess.close()
		return prev, nil
	}
	mgr.sessions[taskID] = sess
	mgr.mu.Unlock()

	go sess.monitorExit()
	return sess, nil
}

func (sess *taskBrowserSession) monitorExit() {
	if sess.reader == nil {
		return
	}
	for {
		if _, err := sess.reader.ReadString('\n'); err != nil {
			break
		}
	}
	sess.s.stopTaskBrowser(sess.taskID)
}

func (sess *taskBrowserSession) isClosed() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.closed
}

func (sess *taskBrowserSession) close() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	if sess.autoReleaseTimer != nil {
		sess.autoReleaseTimer.Stop()
		sess.autoReleaseTimer = nil
	}
	if sess.waitCh != nil {
		close(sess.waitCh)
		sess.waitCh = nil
	}
	if sess.pendingChallengeCh != nil {
		select {
		case sess.pendingChallengeCh <- "closed":
		default:
		}
		close(sess.pendingChallengeCh)
		sess.pendingChallengeCh = nil
	}
	sess.pendingChallenge = nil
	for id, sub := range sess.viewers {
		sub.close()
		delete(sess.viewers, id)
	}
	for _, tgt := range sess.targets {
		if tgt.cancel != nil {
			tgt.cancel()
		}
	}
	sess.targets = map[target.ID]*taskBrowserTarget{}
	bCxl := sess.browserCxl
	aCxl := sess.allocCancel
	st := sess.stream
	cancel := sess.cancel
	sess.mu.Unlock()

	if bCxl != nil {
		bCxl()
	}
	if aCxl != nil {
		aCxl()
	}
	if st != nil {
		_ = st.StdinWrite([]byte(`{"cmd":"close"}` + "\n"))
		_ = st.Close()
	}
	if cancel != nil {
		cancel()
	}
}

func (sess *taskBrowserSession) attachBrowserCDP() error {
	allocCtx, allocCancel := remote.NewAllocator(sess.ctx, sess.wsURL, remote.NoModifyURL)
	bCtx, bCancel := chromedp.NewContext(allocCtx, remote.WithKeepOpen())
	infos, err := chromedp.Targets(bCtx)
	if err != nil {
		bCancel()
		allocCancel()
		return fmt.Errorf("attach browser-level CDP %s: %w", sess.wsURL, err)
	}

	sess.mu.Lock()
	sess.allocCancel = allocCancel
	sess.browserCtx = bCtx
	sess.browserCxl = bCancel
	sess.mu.Unlock()

	_ = chromedp.ListenBrowser(bCtx, func(ev any) {
		switch e := ev.(type) {
		case *target.EventTargetCreated:
			if e.TargetInfo != nil {
				sess.onTargetCreated(e.TargetInfo)
			}
		case *target.EventTargetInfoChanged:
			if e.TargetInfo != nil {
				sess.onTargetChanged(e.TargetInfo)
			}
		case *target.EventTargetDestroyed:
			sess.onTargetDestroyed(e.TargetID)
		}
	})

	if _, err := chromedp.CallBrowser(bCtx, target.SetDiscoverTargets, target.SetDiscoverTargetsParams{Discover: true}); err != nil {
		log.Printf("[task-browser] SetDiscoverTargets task=%d failed: %v", sess.taskID, err)
	}
	for _, info := range infos {
		if info != nil && info.Type == "page" {
			sess.onTargetCreated(info)
		}
	}
	if laterInfos, err := chromedp.Targets(bCtx); err == nil {
		for _, info := range laterInfos {
			if info != nil && info.Type == "page" {
				sess.onTargetCreated(info)
			}
		}
	}
	return nil
}

func (sess *taskBrowserSession) onTargetCreated(info *target.Info) {
	if info == nil || info.Type != "page" || info.TargetID == "" {
		return
	}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if _, exists := sess.targets[info.TargetID]; exists {
		sess.mu.Unlock()
		return
	}

	var (
		tCtx    context.Context
		tCancel context.CancelFunc
	)
	if sess.browserCtx != nil {
		tCtx, tCancel = chromedp.NewContext(sess.browserCtx, chromedp.WithTargetID(info.TargetID), chromedp.WithDetachOnCancel(), remote.WithKeepOpen())
	}
	entry := &taskBrowserTarget{
		id:       info.TargetID,
		openerID: info.OpenerID,
		url:      info.URL,
		title:    info.Title,
		ctx:      tCtx,
		cancel:   tCancel,
		attached: make(chan struct{}),
	}
	sess.targets[info.TargetID] = entry

	shouldAutoFocus := sess.activeTargetID == "" || (info.OpenerID != "" && info.OpenerID != info.TargetID)
	prevActive := sess.activeTargetID
	if shouldAutoFocus {
		sess.activeTargetID = info.TargetID
		if info.OpenerID != "" {
			sess.appendActionLocked("system", "popup_switch", fmt.Sprintf("auto-focused popup tab %s (opener=%s)", info.TargetID, info.OpenerID), info.URL)
		}
	}
	sess.mu.Unlock()

	// Initialize target listeners (network harvesting + DOM form scrape + screencast frame forwarding).
	go sess.attachTargetListeners(entry)

	if shouldAutoFocus && prevActive != info.TargetID {
		sess.reconcileScreencastTarget()
		sess.broadcastState()
	}
}

func (sess *taskBrowserSession) onTargetChanged(info *target.Info) {
	if info == nil || info.Type != "page" || info.TargetID == "" {
		return
	}
	var changedActive bool
	sess.mu.Lock()
	if tgt, ok := sess.targets[info.TargetID]; ok {
		if info.URL != "" {
			tgt.url = info.URL
		}
		if info.Title != "" {
			tgt.title = info.Title
		}
		changedActive = sess.activeTargetID == info.TargetID
	}
	sess.mu.Unlock()
	if changedActive {
		sess.broadcastState()
	}
}

func (sess *taskBrowserSession) onTargetDestroyed(tid target.ID) {
	if tid == "" {
		return
	}
	var needReconcile bool
	var nextFocus target.ID
	sess.mu.Lock()
	dead, ok := sess.targets[tid]
	if !ok {
		sess.mu.Unlock()
		return
	}
	delete(sess.targets, tid)
	if dead.cancel != nil {
		dead.cancel()
	}
	if sess.screencastTargetID == tid {
		sess.screencastTargetID = ""
	}
	if sess.activeTargetID == tid {
		needReconcile = true
		if dead.openerID != "" {
			if _, ok := sess.targets[dead.openerID]; ok {
				nextFocus = dead.openerID
			}
		}
		if nextFocus == "" {
			for candidate := range sess.targets {
				nextFocus = candidate
				break
			}
		}
		sess.activeTargetID = nextFocus
		if nextFocus != "" {
			sess.appendActionLocked("system", "popup_closed", fmt.Sprintf("restored focus to %s", nextFocus), sess.targets[nextFocus].url)
		}
	}
	sess.mu.Unlock()

	if needReconcile {
		if nextFocus != "" && sess.browserCtx != nil {
			_, _ = chromedp.CallBrowser(sess.browserCtx, target.ActivateTarget, target.ActivateTargetParams{TargetID: nextFocus})
		}
		sess.reconcileScreencastTarget()
		sess.broadcastState()
	}
}

func (sess *taskBrowserSession) attachTargetListeners(entry *taskBrowserTarget) {
	markReady := func(err error) {
		if entry == nil || entry.attached == nil {
			return
		}
		if err != nil {
			entry.attachErr = err
		}
		select {
		case <-entry.attached:
		default:
			close(entry.attached)
		}
	}
	if entry == nil || entry.ctx == nil {
		markReady(nil)
		return
	}
	_ = chromedp.Listen(entry.ctx, func(ev any) {
		switch e := ev.(type) {
		case *page.EventScreencastFrame:
			sess.handleScreencastFrame(entry, e)
		case *network.EventRequestWillBeSent:
			sess.handleNetworkRequest(e)
		case *page.EventLoadEventFired:
			go sess.harvestDOMForms(entry)
		case *page.EventNavigatedWithinDocument:
			if e.URL != "" {
				sess.harvestObservedURL("GET", e.URL, "", nil, "spa_nav")
			}
			go sess.harvestDOMForms(entry)
		}
	})
	if err := chromedp.Do(entry.ctx); err != nil {
		markReady(err)
		return
	}
	_, _ = chromedp.Call(entry.ctx, page.Enable, page.EnableParams{})
	_, _ = chromedp.Call(entry.ctx, network.Enable, network.EnableParams{})
	markReady(nil)

	// If a viewer subscribed right while this target appeared (e.g., popup), ensure screencast starts cleanly.
	sess.reconcileScreencastTarget()
}

func (sess *taskBrowserSession) handleScreencastFrame(entry *taskBrowserTarget, ev *page.EventScreencastFrame) {
	if ev == nil || len(ev.Data) == 0 {
		return
	}
	// Ack asynchronously so Chromium pipeline never stalls on viewer network latency.
	go func(ctx context.Context, sid int64) {
		_, _ = chromedp.Call(ctx, page.ScreencastFrameAck, page.ScreencastFrameAckParams{SessionID: sid})
	}(entry.ctx, ev.SessionID)

	sess.mu.Lock()
	if sess.activeTargetID != entry.id || len(sess.viewers) == 0 {
		sess.mu.Unlock()
		return
	}
	frameCopy := append([]byte(nil), ev.Data...)
	subs := make([]*browserFrameSubscriber, 0, len(sess.viewers))
	for _, sub := range sess.viewers {
		subs = append(subs, sub)
	}
	sess.mu.Unlock()

	for _, sub := range subs {
		sub.sendFrame(frameCopy)
	}
}

// reconcileScreencastTarget guarantees 0 screencast frames when viewerCount == 0
// and seamless screencast migration across OAuth/SSO popup switches.
func (sess *taskBrowserSession) reconcileScreencastTarget() {
	var stopTarget *taskBrowserTarget
	var startTarget *taskBrowserTarget

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	wantID := target.ID("")
	if len(sess.viewers) > 0 {
		wantID = sess.activeTargetID
	}
	if sess.screencastTargetID != "" && sess.screencastTargetID != wantID {
		if prev := sess.targets[sess.screencastTargetID]; prev != nil && prev.screencast {
			prev.screencast = false
			stopTarget = prev
		}
		sess.screencastTargetID = ""
	}
	if wantID != "" {
		if cur := sess.targets[wantID]; cur != nil && !cur.screencast {
			cur.screencast = true
			sess.screencastTargetID = wantID
			startTarget = cur
		}
	}
	sess.mu.Unlock()

	if stopTarget != nil && stopTarget.waitAttached(sess.ctx) {
		_, _ = chromedp.Call(stopTarget.ctx, page.StopScreencast, cdp.Empty{})
	}
	if startTarget != nil && startTarget.waitAttached(sess.ctx) {
		q := int64(75)
		sendLast := true
		_, _ = chromedp.Call(startTarget.ctx, page.StartScreencast, page.StartScreencastParams{
			Format:            page.StartScreencastFormatJpeg,
			Quality:           &q,
			MaxWidth:          1440,
			MaxHeight:         900,
			EveryNthFrame:     1,
			MaxFramesInFlight: 2,
			SendLastFrame:     &sendLast,
		})
	}
}

func (sess *taskBrowserSession) waitIfHumanControlled(ctx context.Context) error {
	for {
		sess.mu.Lock()
		if sess.closed || sess.mode != BrowserModeHumanControl || sess.waitCh == nil {
			sess.mu.Unlock()
			return nil
		}
		ch := sess.waitCh
		sess.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// SetMode switches between BrowserModeWatching (agent runs) and BrowserModeHumanControl
// (browser MCP pauses while human completes CAPTCHA/MFA/account steps).
func (sess *taskBrowserSession) SetMode(ctx context.Context, mode string, autoReleaseSec int) TaskBrowserStateDTO {
	if mode != BrowserModeHumanControl {
		mode = BrowserModeWatching
	}
	if autoReleaseSec <= 0 {
		autoReleaseSec = defaultBrowserAutoReleaseSec
	}

	var syncNeeded bool
	sess.mu.Lock()
	prev := sess.mode
	sess.mode = mode
	if mode == BrowserModeHumanControl {
		sess.autoReleaseSec = autoReleaseSec
		sess.autoReleaseUntil = time.Now().Add(time.Duration(autoReleaseSec) * time.Second)
		if sess.waitCh == nil {
			sess.waitCh = make(chan struct{})
		}
		sess.resetAutoReleaseTimerLocked()
		if prev != mode {
			sess.appendActionLocked("human", "take_control", fmt.Sprintf("paused agent browser MCP (%ds idle timeout)", autoReleaseSec), "")
		}
	} else {
		if sess.autoReleaseTimer != nil {
			sess.autoReleaseTimer.Stop()
			sess.autoReleaseTimer = nil
		}
		sess.autoReleaseUntil = time.Time{}
		if sess.waitCh != nil {
			close(sess.waitCh)
			sess.waitCh = nil
		}
		if prev == BrowserModeHumanControl {
			syncNeeded = true
			sess.appendActionLocked("human", "watching", "resumed agent browser control", "")
		}
	}
	sess.mu.Unlock()

	if syncNeeded {
		_ = sess.syncAuth(ctx)
	}
	sess.broadcastState()
	return sess.DTO()
}

func (sess *taskBrowserSession) resetAutoReleaseTimerLocked() {
	if sess.autoReleaseTimer != nil {
		sess.autoReleaseTimer.Stop()
	}
	sec := sess.autoReleaseSec
	if sec <= 0 {
		sec = defaultBrowserAutoReleaseSec
	}
	sess.autoReleaseTimer = time.AfterFunc(time.Duration(sec)*time.Second, func() {
		sess.mu.Lock()
		expired := !sess.closed && sess.mode == BrowserModeHumanControl && !sess.autoReleaseUntil.IsZero() && !time.Now().Before(sess.autoReleaseUntil)
		sess.mu.Unlock()
		if expired {
			log.Printf("[task-browser] task=%d Take control idle timeout reached (%ds); returning control to Watching", sess.taskID, sec)
			sess.SetMode(sess.ctx, BrowserModeWatching, sec)
		}
	})
}

func (sess *taskBrowserSession) touchHumanInput() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed || sess.mode != BrowserModeHumanControl {
		return false
	}
	sec := sess.autoReleaseSec
	if sec <= 0 {
		sec = defaultBrowserAutoReleaseSec
	}
	sess.autoReleaseUntil = time.Now().Add(time.Duration(sec) * time.Second)
	sess.resetAutoReleaseTimerLocked()
	return true
}

func (sess *taskBrowserSession) activeTargetContext() (context.Context, target.ID) {
	sess.mu.Lock()
	tgt := sess.targets[sess.activeTargetID]
	if tgt == nil {
		for id, cand := range sess.targets {
			if cand != nil {
				sess.activeTargetID = id
				tgt = cand
				break
			}
		}
	}
	sCtx := sess.ctx
	sess.mu.Unlock()
	if tgt != nil && tgt.waitAttached(sCtx) {
		return tgt.ctx, tgt.id
	}
	return nil, ""
}

func (sess *taskBrowserSession) selectTab(tid target.ID) error {
	sess.mu.Lock()
	tgt, ok := sess.targets[tid]
	if !ok || tgt == nil {
		sess.mu.Unlock()
		return fmt.Errorf("target tab %q not found", tid)
	}
	sess.activeTargetID = tid
	sess.appendActionLocked("human", "switch_tab", string(tid), tgt.url)
	sess.mu.Unlock()

	if sess.browserCtx != nil {
		_, _ = chromedp.CallBrowser(sess.browserCtx, target.ActivateTarget, target.ActivateTargetParams{TargetID: tid})
	}
	go sess.reconcileScreencastTarget()
	sess.broadcastState()
	return nil
}

func (sess *taskBrowserSession) navigate(ctx context.Context, rawURL string, requireHumanMode bool) error {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return fmt.Errorf("url is required")
	}
	if !pwSchemePrefixRe.MatchString(u) {
		u = "https://" + u
	}
	lowU := strings.ToLower(u)
	isExtPage := strings.HasPrefix(lowU, "chrome-extension://") || strings.HasPrefix(lowU, "chrome://extensions")
	hasLoadedExt := false
	if isExtPage {
		if rt := agent.GetTaskCRSRuntime(sess.taskID, sess.s.m.PrimitiveStore()); rt != nil && len(rt.PeekExtensionTargets()) > 0 {
			hasLoadedExt = true
		}
	}
	if !isExtPage || !hasLoadedExt {
		pol := agent.TaskScopedBountyPolicy(sess.taskID)
		if err := sandbox.ValidateExternalURL(ctx, u, false, !pol.AllowPrivateLab, sess.s.activeControlPorts()...); err != nil {
			guard.RecordSecurityEvent("playwright", "high", fmt.Sprintf("blocked task browser navigate %q: %v", u, err))
			return err
		}
		if ok, reason := agent.ValidateTaskTargetURL(sess.taskID, u); !ok {
			return fmt.Errorf("target URL outside task RoE scope: %s", reason)
		}
	}
	if requireHumanMode {
		sess.mu.Lock()
		isHuman := sess.mode == BrowserModeHumanControl
		sess.mu.Unlock()
		if !isHuman {
			return fmt.Errorf("take control mode required for manual navigation")
		}
	}
	tCtx, _ := sess.activeTargetContext()
	if tCtx == nil {
		return fmt.Errorf("no active browser page target")
	}
	_, err := chromedp.Call(tCtx, page.Navigate, page.NavigateParams{URL: u})
	if err == nil {
		sess.mu.Lock()
		sess.appendActionLocked("human", "goto", u, u)
		sess.mu.Unlock()
		sess.broadcastState()
	}
	return err
}

func (sess *taskBrowserSession) historyNav(delta int) error {
	sess.mu.Lock()
	isHuman := sess.mode == BrowserModeHumanControl
	sess.mu.Unlock()
	if !isHuman {
		return fmt.Errorf("take control mode required")
	}
	tCtx, _ := sess.activeTargetContext()
	if tCtx == nil {
		return fmt.Errorf("no active browser page target")
	}
	if delta == 0 {
		_, err := chromedp.Call(tCtx, page.Reload, page.ReloadParams{})
		return err
	}
	hist, err := chromedp.Call(tCtx, page.GetNavigationHistory, cdp.Empty{})
	if err != nil {
		return err
	}
	nextIdx := int(hist.CurrentIndex) + delta
	if nextIdx < 0 || nextIdx >= len(hist.Entries) {
		return nil
	}
	_, err = chromedp.Call(tCtx, page.NavigateToHistoryEntry, page.NavigateToHistoryEntryParams{EntryID: hist.Entries[nextIdx].ID})
	return err
}

func shouldHarvestBrowserURL(rawURL, resourceType string) bool {
	u := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(resourceType)) {
	case "image", "stylesheet", "font", "media", "manifest", "texttrack":
		return false
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(parsed.Path))
	return !staticAssetExts[ext]
}

func (sess *taskBrowserSession) handleNetworkRequest(ev *network.EventRequestWillBeSent) {
	if ev == nil || ev.Request == nil {
		return
	}
	req := ev.Request
	// Extract any live Bearer/CSRF tokens observed on in-scope requests for immediate scanner parity.
	if ok, _ := agent.ValidateTaskTargetURL(sess.taskID, req.URL); ok && len(req.Headers) > 0 {
		for k, val := range req.Headers {
			strVal, _ := val.(string)
			strVal = strings.TrimSpace(strVal)
			if strVal == "" {
				continue
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl == "authorization" && strings.HasPrefix(strings.ToLower(strVal), "bearer ") {
				sess.recordExtractedHeaderToken("bearer", "Authorization", strVal, req.URL)
			} else if kl == "x-csrf-token" || kl == "x-xsrf-token" || kl == "x-api-key" {
				sess.recordExtractedHeaderToken("header", k, strVal, req.URL)
			}
		}
	}
	if !shouldHarvestBrowserURL(req.URL, string(ev.Type)) {
		return
	}
	var bodyFields []string
	ct := ""
	for k, v := range req.Headers {
		if strings.EqualFold(k, "content-type") {
			ct, _ = v.(string)
			break
		}
	}
	if len(req.PostDataEntries) > 0 {
		var joined strings.Builder
		for _, ent := range req.PostDataEntries {
			if ent != nil && len(ent.Bytes) > 0 {
				joined.Write(ent.Bytes)
			}
		}
		rawBody := joined.String()
		if rawBody != "" {
			var obj map[string]any
			if json.Unmarshal([]byte(rawBody), &obj) == nil {
				for key := range obj {
					bodyFields = append(bodyFields, key)
				}
			} else if vals, perr := url.ParseQuery(rawBody); perr == nil {
				for key := range vals {
					bodyFields = append(bodyFields, key)
				}
			}
		}
	}
	sess.harvestObservedURL(req.Method, req.URL, ct, bodyFields, "browser_cdp_net")
}

func (sess *taskBrowserSession) harvestDOMForms(entry *taskBrowserTarget) {
	if !entry.waitAttached(sess.ctx) {
		return
	}
	retTrue := true
	res, err := chromedp.Call(entry.ctx, runtime.Evaluate, runtime.EvaluateParams{
		Expression: `(() => {
			try {
				const forms = [];
				for (const f of Array.from(document.querySelectorAll('form')).slice(0, 40)) {
					const action = f.action || window.location.href;
					const method = (f.method || 'GET').toUpperCase();
					const params = [];
					for (const el of Array.from(f.querySelectorAll('input[name],select[name],textarea[name]')).slice(0, 40)) {
						if (el.name) params.push(el.name);
					}
					forms.push({ action, method, params });
				}
				return JSON.stringify(forms);
			} catch (e) { return '[]'; }
		})()`,
		ReturnByValue: &retTrue,
	})
	if err != nil || res.Result == nil || len(res.Result.Value) == 0 {
		return
	}
	var rawStr string
	if json.Unmarshal(res.Result.Value, &rawStr) != nil || rawStr == "" || rawStr == "[]" {
		return
	}
	var forms []struct {
		Action string   `json:"action"`
		Method string   `json:"method"`
		Params []string `json:"params"`
	}
	if json.Unmarshal([]byte(rawStr), &forms) != nil {
		return
	}
	for _, f := range forms {
		sess.harvestObservedURL(f.Method, f.Action, "application/x-www-form-urlencoded", f.Params, "browser_dom_form")
	}
}

func (sess *taskBrowserSession) harvestObservedURL(method, rawURL, contentType string, bodyFields []string, source string) {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	u := strings.TrimSpace(rawURL)
	if !shouldHarvestBrowserURL(u, "") {
		return
	}
	if ok, _ := agent.ValidateTaskTargetURL(sess.taskID, u); !ok {
		return
	}
	pol := agent.TaskScopedBountyPolicy(sess.taskID)
	var controlPorts []int
	if sess.s != nil {
		controlPorts = sess.s.activeControlPorts()
	}
	if err := sandbox.ValidateExternalURL(sess.ctx, u, false, !pol.AllowPrivateLab, controlPorts...); err != nil {
		return
	}

	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return
	}
	var paramNames []string
	paramSeen := map[string]bool{}
	for qk := range parsed.Query() {
		if qk != "" && !paramSeen[qk] {
			paramSeen[qk] = true
			paramNames = append(paramNames, qk)
		}
	}
	for _, bf := range bodyFields {
		if bf != "" && !paramSeen[bf] {
			paramSeen[bf] = true
			paramNames = append(paramNames, bf)
		}
	}

	sort.Strings(paramNames)
	dedupKey := m + "|" + parsed.Scheme + "://" + parsed.Host + parsed.Path + "|" + strings.Join(paramNames, ",")
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if sess.harvestSeen[dedupKey] {
		sess.mu.Unlock()
		return
	}
	if len(sess.harvestSeen) >= maxBrowserHarvestSeenEntries {
		sess.harvestSeen = make(map[string]bool)
	}
	sess.harvestSeen[dedupKey] = true
	sess.mu.Unlock()

	ts := agent.NewToolSet(nil, "computer_browser")
	ts.SetTaskID(sess.taskID)
	if sess.s != nil && sess.s.m != nil {
		if sess.s.m.assets != nil {
			ts.SetAssetStore(sess.s.m.assets, sess.s.m.assets.Companies())
		}
		if sess.s.m.pg != nil {
			if p, found, err := sess.s.m.pg.GetTaskProgramProfile(strconv.FormatInt(sess.taskID, 10)); err == nil && found && p != nil {
				ts.SetProgramProfile(p)
			}
		}
		if ps := sess.s.m.PrimitiveStore(); ps != nil {
			ts.SetPrimitiveStore(ps)
			ts.AttachCRSRuntime(agent.GetTaskCRSRuntime(sess.taskID, ps))
		} else {
			ts.AttachCRSRuntime(agent.GetTaskCRSRuntime(sess.taskID, nil))
		}
	}
	var seedMeta agent.CRSSeedEndpoint
	if contentType != "" {
		seedMeta.ContentTypes = []string{contentType}
	}
	if len(bodyFields) > 0 {
		seedMeta.BodyFields = append([]string(nil), bodyFields...)
	}
	assetUpserted, queuedCRS, forwardedFuzz := ts.IngestDiscoveredEndpoint(sess.ctx, u, m, source, paramNames, true, "", seedMeta)

	ev := TaskBrowserEndpointEvent{
		TS:            time.Now().Format("15:04:05"),
		Method:        m,
		URL:           config.RedactSecrets(parsed.Scheme + "://" + parsed.Host + parsed.Path),
		ContentType:   contentType,
		Params:        paramNames,
		Source:        source,
		AssetUpserted: assetUpserted,
		QueuedCRS:     queuedCRS,
		ForwardedFuzz: forwardedFuzz,
	}

	var shouldWake bool
	sess.mu.Lock()
	sess.endpointCount++
	sess.endpoints = append(sess.endpoints, ev)
	if len(sess.endpoints) > maxBrowserTelemetryHistory {
		sess.endpoints = sess.endpoints[len(sess.endpoints)-maxBrowserTelemetryHistory:]
	}
	if (queuedCRS || assetUpserted) && time.Since(sess.lastPlannerWake) >= 15*time.Second {
		sess.lastPlannerWake = time.Now()
		shouldWake = true
	}
	sess.mu.Unlock()

	if shouldWake {
		sess.wakePlanner()
	}
	sess.broadcastState()
}

func maskSecretPreview(val string) string {
	s := strings.TrimSpace(val)
	if len(s) <= 10 {
		return "***"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func (sess *taskBrowserSession) currentAuthRole() string {
	sess.mu.Lock()
	role := strings.TrimSpace(sess.authRole)
	sess.mu.Unlock()
	if role == "" {
		return "user_a"
	}
	return role
}

func (sess *taskBrowserSession) SetAuthRole(role string) {
	r := strings.TrimSpace(role)
	if r == "" {
		return
	}
	sess.mu.Lock()
	sess.authRole = r
	sess.mu.Unlock()
}

func (sess *taskBrowserSession) recordExtractedHeaderToken(kind, header, val, originURL string) {
	config.RegisterSecret(val)
	rt := agent.GetTaskCRSRuntime(sess.taskID, nil)
	if rt == nil {
		return
	}
	role := sess.currentAuthRole()
	added := rt.RecordAuthArtifact(agent.CRSAuthArtifact{
		Kind:          kind,
		PrincipalTier: role,
		Header:        header,
		Value:         val,
		OriginURL:     originURL,
	})
	if !added {
		return
	}
	agent.UpdateTaskSessionAuth(sess.taskID, role, map[string]string{header: val}, nil)
	sess.mu.Lock()
	sess.jwtCount++
	sess.authEvents = append(sess.authEvents, TaskBrowserAuthEvent{
		TS:            time.Now().Format("15:04:05"),
		Kind:          kind,
		Header:        header,
		MaskedPreview: maskSecretPreview(val),
		OriginURL:     originURL,
	})
	if len(sess.authEvents) > maxBrowserTelemetryHistory {
		sess.authEvents = sess.authEvents[len(sess.authEvents)-maxBrowserTelemetryHistory:]
	}
	sess.mu.Unlock()
	sess.broadcastState()
}

// syncAuth exports live CDP cookies + storage into StorageState, updates TaskSessionAuth,
// CRSRuntime.RecordAuthArtifact, Vault, and reopens any IntentBlockedAuthStale intents.
func (sess *taskBrowserSession) syncAuth(ctx context.Context) error {
	return sess.syncAuthWithRole(ctx, "")
}

func (sess *taskBrowserSession) syncAuthWithRole(ctx context.Context, roleOverride string) error {
	role := strings.TrimSpace(roleOverride)
	if role == "" {
		role = sess.currentAuthRole()
	} else {
		sess.SetAuthRole(role)
	}

	sess.mu.Lock()
	sCtx := sess.ctx
	activeID := sess.activeTargetID
	snap := make([]*taskBrowserTarget, 0, len(sess.targets))
	if activeTgt := sess.targets[activeID]; activeTgt != nil {
		snap = append(snap, activeTgt)
	}
	var rest []*taskBrowserTarget
	for id, tgt := range sess.targets {
		if tgt == nil || id == activeID {
			continue
		}
		rest = append(rest, tgt)
	}
	sess.mu.Unlock()
	sort.Slice(rest, func(i, j int) bool { return rest[i].id < rest[j].id })
	snap = append(snap, rest...)

	var attachedTargets []*taskBrowserTarget
	for _, tgt := range snap {
		if tgt.waitAttached(sCtx) && tgt.ctx != nil {
			attachedTargets = append(attachedTargets, tgt)
		}
	}
	if len(attachedTargets) == 0 {
		return fmt.Errorf("no active browser page target")
	}

	var pwCookies []pwCookie
	var httpCookies []*http.Cookie
	var cookieParts []string
	var jwts []string
	cookieSeen := map[string]bool{}
	jwtSeen := map[string]bool{}
	originStorage := map[string]map[string]string{}
	var originOrder []string
	hdrs := map[string]string{}
	var curURL string
	var gotAnyCookies bool
	var lastCookieErr error

	for _, tgt := range attachedTargets {
		if curURL == "" && tgt.url != "" {
			curURL = tgt.url
		}
		cookieRes, err := chromedp.Call(tgt.ctx, storage.GetCookies, storage.GetCookiesParams{})
		if err != nil {
			lastCookieErr = err
		} else {
			gotAnyCookies = true
			for _, c := range cookieRes.Cookies {
				if c == nil || c.Name == "" {
					continue
				}
				cKey := c.Name + "|" + c.Domain + "|" + c.Path
				if cookieSeen[cKey] {
					continue
				}
				cookieSeen[cKey] = true
				if c.Value != "" {
					config.RegisterSecret(c.Value)
					cookieParts = append(cookieParts, c.Name+"="+c.Value)
					for _, tok := range reBrowserJWT.FindAllString(c.Value, -1) {
						if !jwtSeen[tok] {
							jwtSeen[tok] = true
							jwts = append(jwts, tok)
						}
					}
				}
				pwCookies = append(pwCookies, pwCookie{
					Name:     c.Name,
					Value:    c.Value,
					Domain:   c.Domain,
					Path:     c.Path,
					Expires:  c.Expires,
					HTTPOnly: c.HTTPOnly,
					Secure:   c.Secure,
					SameSite: string(c.SameSite),
				})
				hc := &http.Cookie{
					Name:     c.Name,
					Value:    c.Value,
					Domain:   c.Domain,
					Path:     c.Path,
					HttpOnly: c.HTTPOnly,
					Secure:   c.Secure,
				}
				if c.Expires > 0 {
					sec := int64(c.Expires)
					nsec := int64((c.Expires - float64(sec)) * 1e9)
					hc.Expires = time.Unix(sec, nsec).UTC()
				}
				switch strings.ToLower(string(c.SameSite)) {
				case "strict":
					hc.SameSite = http.SameSiteStrictMode
				case "lax":
					hc.SameSite = http.SameSiteLaxMode
				case "none":
					hc.SameSite = http.SameSiteNoneMode
				}
				httpCookies = append(httpCookies, hc)
			}
		}

		// Capture localStorage & sessionStorage from each target origin.
		retByVal := true
		evalRes, evalErr := chromedp.Call(tgt.ctx, runtime.Evaluate, runtime.EvaluateParams{
			Expression: `(() => {
				try {
					const out = { origin: window.location.origin || '', url: window.location.href || '', local: [], session: [] };
					for (let i = 0; i < (window.localStorage?.length || 0) && i < 80; i++) {
						const k = window.localStorage.key(i);
						out.local.push({ name: k, value: String(window.localStorage.getItem(k) || '') });
					}
					for (let i = 0; i < (window.sessionStorage?.length || 0) && i < 80; i++) {
						const k = window.sessionStorage.key(i);
						out.session.push({ name: k, value: String(window.sessionStorage.getItem(k) || '') });
					}
					return JSON.stringify(out);
				} catch (e) { return '{}'; }
			})()`,
			ReturnByValue: &retByVal,
		})
		if evalErr == nil && evalRes.Result != nil && len(evalRes.Result.Value) > 0 {
			var rawStr string
			if json.Unmarshal(evalRes.Result.Value, &rawStr) == nil && rawStr != "" {
				var parsed struct {
					Origin string `json:"origin"`
					URL    string `json:"url"`
					Local  []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"local"`
					Session []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"session"`
				}
				if json.Unmarshal([]byte(rawStr), &parsed) == nil {
					if tgt.id == activeID && parsed.URL != "" {
						curURL = parsed.URL
					} else if curURL == "" && parsed.URL != "" {
						curURL = parsed.URL
					}
					if parsed.Origin != "" && parsed.Origin != "null" && len(parsed.Local) > 0 {
						kvMap, exists := originStorage[parsed.Origin]
						if !exists {
							kvMap = map[string]string{}
							originStorage[parsed.Origin] = kvMap
							originOrder = append(originOrder, parsed.Origin)
						}
						for _, item := range parsed.Local {
							kvMap[item.Name] = item.Value
						}
					}
					var nonJWTTokens []struct{ key, val string }
					for _, kv := range append(parsed.Local, parsed.Session...) {
						matchedJWT := false
						for _, tok := range reBrowserJWT.FindAllString(kv.Value, -1) {
							matchedJWT = true
							if !jwtSeen[tok] {
								jwtSeen[tok] = true
								jwts = append(jwts, tok)
							}
						}
						if !matchedJWT {
							lk := strings.ToLower(strings.TrimSpace(kv.Name))
							val := strings.TrimSpace(kv.Value)
							if len(val) >= 12 && len(val) <= 512 && !strings.ContainsAny(val, "\r\n") &&
								(strings.Contains(lk, "token") || strings.Contains(lk, "csrf") || strings.Contains(lk, "xsrf") || strings.Contains(lk, "auth") || strings.Contains(lk, "api_key") || strings.Contains(lk, "apikey")) {
								nonJWTTokens = append(nonJWTTokens, struct{ key, val string }{key: lk, val: val})
							}
						}
					}
					for _, nt := range nonJWTTokens {
						if strings.Contains(nt.key, "csrf") || strings.Contains(nt.key, "xsrf") {
							config.RegisterSecret(nt.val)
							if hdrs["X-CSRF-Token"] == "" {
								hdrs["X-CSRF-Token"] = nt.val
							}
						} else if !jwtSeen[nt.val] && (strings.Contains(nt.key, "access_token") || strings.Contains(nt.key, "auth_token") || nt.key == "token") {
							config.RegisterSecret(nt.val)
							jwtSeen[nt.val] = true
							jwts = append(jwts, nt.val)
						}
					}
				}
			}
		}
	}
	if !gotAnyCookies && lastCookieErr != nil {
		return fmt.Errorf("cdp storage.getCookies: %w", lastCookieErr)
	}

	var origins []pwOriginEntry
	for _, orig := range originOrder {
		kvMap := originStorage[orig]
		keys := make([]string, 0, len(kvMap))
		for k := range kvMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items := make([]struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}, 0, len(keys))
		for _, k := range keys {
			items = append(items, struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			}{Name: k, Value: kvMap[k]})
		}
		origins = append(origins, pwOriginEntry{Origin: orig, LocalStorage: items})
	}

	profName := fmt.Sprintf("task_%d_live", sess.taskID)
	if statePath, ok := sess.s.pwStatePath(profName); ok {
		stateObj := pwStorageState{Cookies: pwCookies, Origins: origins}
		if stateObj.Cookies == nil {
			stateObj.Cookies = []pwCookie{}
		}
		if stateObj.Origins == nil {
			stateObj.Origins = []pwOriginEntry{}
		}
		if rawState, mErr := json.MarshalIndent(stateObj, "", "  "); mErr == nil {
			_ = os.MkdirAll(filepath.Dir(statePath), 0o700)
			if wErr := os.WriteFile(statePath, rawState, 0o600); wErr == nil {
				cacheBase := sess.s.dataDir
				if cacheBase == "" && sess.s.m != nil {
					cacheBase = sess.s.m.dir
				}
				mirrorStateToBuildCacheIn(cacheBase, profName, rawState)
				agent.SetTaskPlaywrightProfile(sess.taskID, statePath)
				if sess.s.m != nil && sess.s.m.pg != nil {
					_ = sess.s.m.pg.SetSetting(taskPlaywrightSettingKey(sess.taskID), profName)
				}
			}
		}
	}

	if len(cookieParts) > 0 {
		cookieHdr := strings.Join(cookieParts, "; ")
		config.RegisterSecret(cookieHdr)
		hdrs["Cookie"] = cookieHdr
	}
	if len(jwts) > 0 {
		config.RegisterSecret(jwts[0])
		hdrs["Authorization"] = "Bearer " + jwts[0]
	}
	agent.UpdateTaskSessionAuth(sess.taskID, role, hdrs, httpCookies)

	rt := agent.GetTaskCRSRuntime(sess.taskID, nil)
	var newAuthEvents []TaskBrowserAuthEvent
	if rt != nil {
		if ckHdr := hdrs["Cookie"]; ckHdr != "" && rt.RecordAuthArtifact(agent.CRSAuthArtifact{
			Kind:          "cookie",
			PrincipalTier: role,
			Header:        "Cookie",
			Value:         ckHdr,
			OriginURL:     curURL,
		}) {
			newAuthEvents = append(newAuthEvents, TaskBrowserAuthEvent{
				TS:            time.Now().Format("15:04:05"),
				Kind:          "cookie",
				Header:        "Cookie",
				MaskedPreview: fmt.Sprintf("%d cookies (%s)", len(pwCookies), maskSecretPreview(ckHdr)),
				OriginURL:     curURL,
			})
		}
		for _, tok := range jwts {
			if rt.RecordAuthArtifact(agent.CRSAuthArtifact{
				Kind:          "bearer",
				PrincipalTier: role,
				Header:        "Authorization",
				Value:         "Bearer " + tok,
				OriginURL:     curURL,
			}) {
				newAuthEvents = append(newAuthEvents, TaskBrowserAuthEvent{
					TS:            time.Now().Format("15:04:05"),
					Kind:          "bearer",
					Header:        "Authorization",
					MaskedPreview: "Bearer " + maskSecretPreview(tok),
					OriginURL:     curURL,
				})
			}
		}
	}

	if sess.s != nil && sess.s.vault != nil && len(jwts) > 0 {
		existingHashes := map[string]bool{}
		if items, lErr := sess.s.vault.List(ctx, sess.taskID, 0, "token"); lErr == nil {
			for _, it := range items {
				if it.TaskID != sess.taskID || len(it.Meta) == 0 {
					continue
				}
				var m map[string]any
				if json.Unmarshal(it.Meta, &m) == nil {
					if h, ok := m["token_sha256"].(string); ok && h != "" {
						existingHashes[h] = true
					}
				}
			}
		}
		for _, tok := range jwts {
			sum := sha256.Sum256([]byte(role + "|" + tok))
			tokHash := hex.EncodeToString(sum[:])
			sess.mu.Lock()
			if sess.vaultSavedTokens == nil {
				sess.vaultSavedTokens = map[string]bool{}
			}
			alreadySaved := sess.vaultSavedTokens[tokHash] || existingHashes[tokHash]
			sess.mu.Unlock()
			if alreadySaved {
				continue
			}
			metaBytes, _ := json.Marshal(map[string]any{"token_sha256": tokHash})
			if _, sErr := sess.s.vault.Save(ctx, vault.SaveInput{
				TaskID:    sess.taskID,
				Kind:      "bearer",
				Username:  "computer_browser",
				Secret:    tok,
				Privilege: role,
				Note:      "Captured from hybrid task Computer browser",
				Meta:      metaBytes,
			}, "task_computer"); sErr == nil {
				sess.mu.Lock()
				sess.vaultSavedTokens[tokHash] = true
				sess.mu.Unlock()
			}
		}
	}

	var reopened int64
	if sess.s != nil && sess.s.m != nil {
		if t, ok := sess.s.m.Task(strconv.FormatInt(sess.taskID, 10)); ok && t != nil && t.Store != nil {
			reopened, _ = t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedAuthStale)
			if reopened > 0 && canAutoResumeTask(sess.s, t) {
				sess.s.engine.Resume(t)
			}
		}
	}

	sess.mu.Lock()
	sess.cookieCount = len(pwCookies)
	sess.jwtCount = len(jwts)
	if len(newAuthEvents) > 0 {
		sess.authEvents = append(sess.authEvents, newAuthEvents...)
		if len(sess.authEvents) > maxBrowserTelemetryHistory {
			sess.authEvents = sess.authEvents[len(sess.authEvents)-maxBrowserTelemetryHistory:]
		}
	}
	sess.appendActionLocked("system", "sync_auth", fmt.Sprintf("role=%s cookies=%d jwts=%d reopened_auth_stale=%d", role, len(pwCookies), len(jwts), reopened), curURL)
	sess.mu.Unlock()
	sess.broadcastState()
	return nil
}

func canAutoResumeTask(s *Server, t *Task) bool {
	if s == nil || s.engine == nil || t == nil {
		return false
	}
	if s.engine.IsPaused(t.ID) {
		return false
	}
	lc := t.lifecycleSnapshot()
	if lc.Paused || lc.Queued || lc.PeakHold || isTerminalStatus(lc.Status) {
		return false
	}
	if s.m != nil && s.m.pg != nil {
		if tid, pErr := strconv.ParseInt(t.ID, 10, 64); pErr == nil && tid > 0 {
			if pt, err := s.m.pg.GetTask(tid); err == nil && pt != nil {
				if pt.Paused || pt.Queued || isTerminalStatus(pt.Status) {
					return false
				}
			}
		}
	}
	return true
}

func (sess *taskBrowserSession) wakePlanner() {
	if sess.s == nil || sess.s.m == nil || sess.s.engine == nil {
		return
	}
	if t, ok := sess.s.m.Task(strconv.FormatInt(sess.taskID, 10)); ok && canAutoResumeTask(sess.s, t) {
		sess.s.engine.Resume(t)
	}
}

func (sess *taskBrowserSession) appendActionLocked(actor, action, detail, pageURL string) {
	sess.actions = append(sess.actions, TaskBrowserAction{
		TS:     time.Now().Format("15:04:05"),
		Actor:  actor,
		Action: action,
		Detail: config.RedactSecrets(detail),
		URL:    config.RedactSecrets(pageURL),
	})
	if len(sess.actions) > maxBrowserTelemetryHistory {
		sess.actions = sess.actions[len(sess.actions)-maxBrowserTelemetryHistory:]
	}
}

func (sess *taskBrowserSession) subscribe() *browserFrameSubscriber {
	sub := &browserFrameSubscriber{
		frameCh: make(chan []byte, 4),
		eventCh: make(chan []byte, 8),
	}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		sub.close()
		return sub
	}
	sess.nextViewerID++
	sub.id = sess.nextViewerID
	sess.viewers[sub.id] = sub
	sess.mu.Unlock()

	go sess.reconcileScreencastTarget()
	sess.broadcastState()
	return sub
}

func (sess *taskBrowserSession) unsubscribe(id int64) {
	sess.mu.Lock()
	sub, ok := sess.viewers[id]
	if ok {
		delete(sess.viewers, id)
	}
	sess.mu.Unlock()
	if sub != nil {
		sub.close()
	}

	go sess.reconcileScreencastTarget()
	sess.broadcastState()
}

func (sess *taskBrowserSession) broadcastState() {
	payload, err := json.Marshal(map[string]any{
		"type":  "state",
		"state": sess.DTO(),
	})
	if err != nil {
		return
	}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	subs := make([]*browserFrameSubscriber, 0, len(sess.viewers))
	for _, sub := range sess.viewers {
		subs = append(subs, sub)
	}
	sess.mu.Unlock()
	for _, sub := range subs {
		sub.sendEvent(payload)
	}
}

func (s *Server) requestHumanBrowserClearance(ctx context.Context, req agent.HumanClearanceRequest) (agent.HumanClearanceResult, error) {
	if s == nil || req.TaskID <= 0 {
		return agent.HumanClearanceResult{URL: req.URL, WorkerRole: req.WorkerRole, Message: "taskID required"}, nil
	}
	targetURL := strings.TrimSpace(req.URL)
	sess, err := s.ensureTaskBrowser(ctx, req.TaskID, targetURL)
	if err != nil {
		return agent.HumanClearanceResult{URL: targetURL, WorkerRole: req.WorkerRole, Message: err.Error()}, err
	}
	challengeID := fmt.Sprintf("chl-%d-%d", req.TaskID, time.Now().UnixNano())
	ctype := strings.TrimSpace(req.ChallengeType)
	if ctype == "" {
		ctype = "captcha"
	}
	role := strings.TrimSpace(req.WorkerRole)
	if role == "" {
		role = "worker"
	}
	ch := make(chan string, 1)
	pending := &TaskBrowserPendingChallenge{
		ChallengeID:   challengeID,
		TaskID:        req.TaskID,
		URL:           targetURL,
		ChallengeType: ctype,
		WorkerRole:    role,
		IntentID:      req.IntentID,
		Reason:        strings.TrimSpace(req.Reason),
		StatusCode:    req.StatusCode,
		CreatedAt:     time.Now().Format(time.RFC3339),
	}

	sess.mu.Lock()
	if sess.pendingChallengeCh != nil {
		select {
		case sess.pendingChallengeCh <- "superseded":
		default:
		}
		close(sess.pendingChallengeCh)
	}
	sess.pendingChallenge = pending
	sess.pendingChallengeCh = ch
	sess.appendActionLocked("agent", "human_challenge", fmt.Sprintf("worker=%s type=%s waiting for manual solve", role, ctype), targetURL)
	sess.mu.Unlock()

	holdSec := req.TimeoutSec
	if holdSec < 600 {
		holdSec = 600
	}
	sess.SetMode(ctx, BrowserModeHumanControl, holdSec)
	if s.engine != nil && s.m != nil {
		if t, ok := s.m.Task(strconv.FormatInt(req.TaskID, 10)); ok && t != nil {
			s.engine.emitActivity(t, db.Activity{
				Worker:  role,
				Kind:    "text",
				Summary: fmt.Sprintf("需要人工处理人机验证/登录 (%s)：已在 Computer Use 打开 %s，请完成后点击「Solved — Resume %s」继续。", ctype, config.RedactSecrets(targetURL), role),
			})
		}
	}

	if !req.Wait {
		return agent.HumanClearanceResult{
			ChallengeID: challengeID,
			Opened:      true,
			Resolved:    false,
			URL:         targetURL,
			WorkerRole:  role,
			Message:     "Opened page in Computer Use and alerted operator; not blocking",
		}, nil
	}

	waitTimeout := time.Duration(req.TimeoutSec) * time.Second
	if waitTimeout <= 0 {
		waitTimeout = 300 * time.Second
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case outcome, ok := <-ch:
		if !ok || outcome == "closed" || outcome == "superseded" {
			return agent.HumanClearanceResult{
				ChallengeID: challengeID,
				Opened:      true,
				Resolved:    false,
				URL:         targetURL,
				WorkerRole:  role,
				Message:     "Browser challenge waiter ended: " + outcome,
			}, nil
		}
		if outcome == "skipped" {
			return agent.HumanClearanceResult{
				ChallengeID: challengeID,
				Opened:      true,
				Resolved:    false,
				Skipped:     true,
				URL:         targetURL,
				WorkerRole:  role,
				Message:     "Operator skipped human challenge",
			}, nil
		}
		return agent.HumanClearanceResult{
			ChallengeID: challengeID,
			Opened:      true,
			Resolved:    true,
			URL:         targetURL,
			WorkerRole:  role,
			Message:     fmt.Sprintf("Operator completed challenge in Computer Use; synced auth & resumed %s", role),
		}, nil
	case <-timer.C:
		sess.mu.Lock()
		if sess.pendingChallenge != nil && sess.pendingChallenge.ChallengeID == challengeID {
			if sess.pendingChallengeCh != nil {
				close(sess.pendingChallengeCh)
				sess.pendingChallengeCh = nil
			}
			sess.pendingChallenge = nil
		}
		sess.mu.Unlock()
		sess.SetMode(context.Background(), BrowserModeWatching, 0)
		return agent.HumanClearanceResult{
			ChallengeID: challengeID,
			Opened:      true,
			Resolved:    false,
			TimedOut:    true,
			URL:         targetURL,
			WorkerRole:  role,
			Message:     fmt.Sprintf("Timed out after %ds waiting for manual Computer Use completion", int(waitTimeout.Seconds())),
		}, nil
	case <-ctx.Done():
		sess.mu.Lock()
		if sess.pendingChallenge != nil && sess.pendingChallenge.ChallengeID == challengeID {
			if sess.pendingChallengeCh != nil {
				close(sess.pendingChallengeCh)
				sess.pendingChallengeCh = nil
			}
			sess.pendingChallenge = nil
		}
		sess.mu.Unlock()
		sess.SetMode(context.Background(), BrowserModeWatching, 0)
		return agent.HumanClearanceResult{
			ChallengeID: challengeID,
			Opened:      true,
			Resolved:    false,
			URL:         targetURL,
			WorkerRole:  role,
			Message:     ctx.Err().Error(),
		}, ctx.Err()
	}
}

func (sess *taskBrowserSession) resolvePendingChallenge(ctx context.Context, action string, challengeID string) (*TaskBrowserPendingChallenge, error) {
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "" {
		act = "solved"
	}
	if act != "solved" && act != "skipped" {
		return nil, fmt.Errorf("action must be 'solved' or 'skipped'")
	}

	sess.mu.Lock()
	cur := sess.pendingChallenge
	if cur == nil {
		sess.mu.Unlock()
		return nil, fmt.Errorf("no active pending challenge")
	}
	if challengeID != "" && cur.ChallengeID != challengeID {
		sess.mu.Unlock()
		return nil, fmt.Errorf("challenge_id mismatch")
	}
	resolvedCopy := *cur
	ch := sess.pendingChallengeCh
	sess.pendingChallenge = nil
	sess.pendingChallengeCh = nil
	sess.appendActionLocked("human", "challenge_"+act, fmt.Sprintf("worker=%s challenge=%s", resolvedCopy.WorkerRole, resolvedCopy.ChallengeID), resolvedCopy.URL)
	sess.mu.Unlock()

	if act == "solved" {
		_ = sess.syncAuth(ctx)
	}
	sess.SetMode(ctx, BrowserModeWatching, defaultBrowserAutoReleaseSec)
	if ch != nil {
		select {
		case ch <- act:
		default:
		}
		close(ch)
	}
	return &resolvedCopy, nil
}

func (sess *taskBrowserSession) DTO() TaskBrowserStateDTO {
	sess.mu.Lock()
	defer sess.mu.Unlock()

	tabs := make([]BrowserTabInfo, 0, len(sess.targets))
	curURL, curTitle := "", ""
	for _, tgt := range sess.targets {
		isActive := tgt.id == sess.activeTargetID
		if isActive {
			curURL = tgt.url
			curTitle = tgt.title
		}
		tabs = append(tabs, BrowserTabInfo{
			TargetID: string(tgt.id),
			URL:      config.RedactSecrets(tgt.url),
			Title:    config.RedactSecrets(tgt.title),
			Active:   isActive,
			OpenerID: string(tgt.openerID),
		})
	}
	rem := 0
	if sess.mode == BrowserModeHumanControl && !sess.autoReleaseUntil.IsZero() {
		if d := time.Until(sess.autoReleaseUntil); d > 0 {
			rem = int(d.Seconds())
		}
	}
	var upstream string
	var chained bool
	if sess.s != nil && sess.s.m != nil && sess.s.m.traffic != nil {
		if up := sess.s.m.traffic.UpstreamProxy(); up != "" {
			upstream = maskProxyURL(up)
			chained = sess.s.m.TrafficEnabled()
		}
	}
	var pendingCopy *TaskBrowserPendingChallenge
	if sess.pendingChallenge != nil {
		cp := *sess.pendingChallenge
		cp.URL = config.RedactSecrets(cp.URL)
		cp.Reason = config.RedactSecrets(cp.Reason)
		pendingCopy = &cp
	}
	return TaskBrowserStateDTO{
		TaskID:                   sess.taskID,
		Running:                  !sess.closed,
		Mode:                     sess.mode,
		CDPEndpoint:              sess.cdpURL,
		CurrentURL:               config.RedactSecrets(curURL),
		Title:                    config.RedactSecrets(curTitle),
		ActiveTargetID:           string(sess.activeTargetID),
		Tabs:                     tabs,
		ViewerCount:              len(sess.viewers),
		ScreencastActive:         sess.screencastTargetID != "",
		AutoReleaseSec:           sess.autoReleaseSec,
		AutoReleaseRemainingSec:  rem,
		CookieCount:              sess.cookieCount,
		JWTCount:                 sess.jwtCount,
		DiscoveredEndpointsCount: sess.endpointCount,
		ProxyChained:             chained,
		UpstreamProxy:            upstream,
		PendingChallenge:         pendingCopy,
		RecentActions:            append([]TaskBrowserAction(nil), sess.actions...),
		RecentEndpoints:          append([]TaskBrowserEndpointEvent(nil), sess.endpoints...),
		RecentAuth:               append([]TaskBrowserAuthEvent(nil), sess.authEvents...),
	}
}
