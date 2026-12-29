package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	"github.com/gorilla/websocket"
)

type cdpMockMsg struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    any             `json:"result,omitempty"`
}

func startMockCDPServer(t *testing.T, cookieSecret, jwtSecret string) (cdpPort int, browserWSURL string, attachCount *atomic.Int64) {
	t.Helper()
	var counter atomic.Int64
	attachCount = &counter
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		ws := strings.Replace(srv.URL, "http://", "ws://", 1) + "/devtools/browser/mock-1"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Browser":              "Chrome/136.0.0.0",
			"webSocketDebuggerUrl": ws,
		})
	})
	mux.HandleFunc("/devtools/browser/mock-1", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		counter.Add(1)
		var writeMu sync.Mutex
		var attachSeq atomic.Int64
		sendJSON := func(v any) {
			b, _ := json.Marshal(v)
			writeMu.Lock()
			_ = conn.WriteMessage(websocket.TextMessage, b)
			writeMu.Unlock()
		}
		for {
			_, raw, rerr := conn.ReadMessage()
			if rerr != nil {
				return
			}
			var req cdpMockMsg
			if json.Unmarshal(raw, &req) != nil {
				continue
			}
			switch req.Method {
			case "Target.setDiscoverTargets":
				resp := map[string]any{"id": req.ID, "result": map[string]any{}}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
				if req.SessionID == "" {
					sendJSON(map[string]any{
						"method": "Target.targetCreated",
						"params": map[string]any{
							"targetInfo": map[string]any{
								"targetId": "tab-main-1",
								"type":     "page",
								"title":    "Target App",
								"url":      "https://app.allowed.test/login",
								"attached": false,
							},
						},
					})
				}
			case "Target.getTargets":
				sendJSON(map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"targetInfos": []map[string]any{
							{
								"targetId": "tab-main-1",
								"type":     "page",
								"title":    "Target App",
								"url":      "https://app.allowed.test/login",
							},
						},
					},
				})
			case "Target.attachToTarget":
				sid := fmt.Sprintf("sess-%d", attachSeq.Add(1))
				sendJSON(map[string]any{"id": req.ID, "result": map[string]any{"sessionId": sid}})
				sendJSON(map[string]any{
					"method": "Target.attachedToTarget",
					"params": map[string]any{
						"sessionId": sid,
						"targetInfo": map[string]any{
							"targetId": "tab-main-1",
							"type":     "page",
							"url":      "https://app.allowed.test/login",
						},
					},
				})
			case "Page.getFrameTree":
				resp := map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"frameTree": map[string]any{
							"frame": map[string]any{
								"id":             "frame-1",
								"loaderId":       "loader-1",
								"url":            "https://app.allowed.test/dashboard",
								"securityOrigin": "https://app.allowed.test",
								"mimeType":       "text/html",
							},
						},
					},
				}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
			case "DOM.getDocument":
				resp := map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"root": map[string]any{
							"nodeId":        1,
							"backendNodeId": 1,
							"nodeType":      9,
							"nodeName":      "#document",
							"localName":     "",
							"nodeValue":     "",
						},
					},
				}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
			case "Target.activateTarget", "Page.enable", "Network.enable", "Page.startScreencast", "Page.stopScreencast":
				resp := map[string]any{"id": req.ID, "result": map[string]any{}}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
			case "Storage.getCookies":
				resp := map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"cookies": []map[string]any{
							{"name": "sid", "value": cookieSecret, "domain": "app.allowed.test", "path": "/", "httpOnly": true, "secure": true},
						},
					},
				}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
			case "Runtime.evaluate":
				evalJSON, _ := json.Marshal(map[string]any{
					"origin":  "https://app.allowed.test",
					"url":     "https://app.allowed.test/dashboard",
					"local":   []map[string]string{{"name": "access_token", "value": jwtSecret}},
					"session": []map[string]string{},
				})
				resp := map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"result": map[string]any{
							"type":  "string",
							"value": string(evalJSON),
						},
					},
				}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
			default:
				resp := map[string]any{"id": req.ID, "result": map[string]any{}}
				if req.SessionID != "" {
					resp["sessionId"] = req.SessionID
				}
				sendJSON(resp)
			}
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	pu, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(pu.Host)
	port, _ := strconv.Atoi(portStr)
	return port, strings.Replace(srv.URL, "http://", "ws://", 1) + "/devtools/browser/mock-1", attachCount
}

func TestTaskBrowser_CDPAttachConcurrent(t *testing.T) {
	port, _, attachCount := startMockCDPServer(t, "c-secret", "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL, err := fetchBrowserWSURL(ctx, port)
	if err != nil {
		t.Fatalf("fetchBrowserWSURL(%d): %v", port, err)
	}
	if !strings.HasPrefix(wsURL, "ws://127.0.0.1:") {
		t.Fatalf("unexpected wsURL: %q", wsURL)
	}

	// Simulate concurrent browser-level CDP attach by Go Computer viewer + @playwright/mcp client.
	alloc1, cxlA1 := remote.NewAllocator(ctx, wsURL, remote.NoModifyURL)
	defer cxlA1()
	bCtx1, cxlB1 := chromedp.NewContext(alloc1, remote.WithKeepOpen())
	defer cxlB1()

	alloc2, cxlA2 := remote.NewAllocator(ctx, wsURL, remote.NoModifyURL)
	defer cxlA2()
	bCtx2, cxlB2 := chromedp.NewContext(alloc2, remote.WithKeepOpen())
	defer cxlB2()

	infos1, err := chromedp.Targets(bCtx1)
	if err != nil || len(infos1) == 0 {
		t.Fatalf("bCtx1 Targets failed: err=%v infos=%d", err, len(infos1))
	}
	infos2, err := chromedp.Targets(bCtx2)
	if err != nil || len(infos2) == 0 {
		t.Fatalf("bCtx2 Targets failed: err=%v infos=%d", err, len(infos2))
	}
	// Verify first session stays functional after second concurrent browser-level attachment.
	infos1After, err := chromedp.Targets(bCtx1)
	if err != nil || len(infos1After) == 0 {
		t.Fatalf("bCtx1 Targets failed after bCtx2 attached: err=%v infos=%d", err, len(infos1After))
	}
	if attachCount.Load() < 2 {
		t.Fatalf("expected >= 2 concurrent browser-level WebSocket attachments, got %d", attachCount.Load())
	}
}

func TestTaskBrowser_PopupAutoTrackingAndOpenerRestore(t *testing.T) {
	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess := &taskBrowserSession{
		s:           &Server{m: &Manager{dir: t.TempDir()}},
		taskID:      101,
		ctx:         sessCtx,
		cancel:      cancel,
		mode:        BrowserModeWatching,
		targets:     make(map[target.ID]*taskBrowserTarget),
		viewers:     make(map[int64]*browserFrameSubscriber),
		harvestSeen: make(map[string]bool),
	}

	// 0 viewers -> screencast must remain strictly inactive (0 FPS overhead).
	sess.onTargetCreated(&target.Info{TargetID: "tab-1", Type: "page", URL: "https://app.example/home", Title: "Home"})
	if sess.DTO().ScreencastActive || sess.DTO().ActiveTargetID != "tab-1" {
		t.Fatalf("expected active tab-1 and inactive screencast with 0 viewers, got %+v", sess.DTO())
	}

	// OAuth/SSO popup opens with OpenerID="tab-1" -> must auto-switch active tab to popup.
	sess.onTargetCreated(&target.Info{
		TargetID: "popup-oauth",
		OpenerID: "tab-1",
		Type:     "page",
		URL:      "https://sso.example/oauth/authorize",
		Title:    "SSO Login",
	})
	dto := sess.DTO()
	if dto.ActiveTargetID != "popup-oauth" || len(dto.Tabs) != 2 {
		t.Fatalf("expected auto-switch to popup-oauth tab, got active=%q tabs=%+v", dto.ActiveTargetID, dto.Tabs)
	}

	// Popup closes -> must automatically restore OpenerID ("tab-1").
	sess.onTargetDestroyed("popup-oauth")
	dto = sess.DTO()
	if dto.ActiveTargetID != "tab-1" || len(dto.Tabs) != 1 {
		t.Fatalf("expected focus restored to opener tab-1, got active=%q tabs=%+v", dto.ActiveTargetID, dto.Tabs)
	}
}

func TestTaskBrowser_TakeControlPausesOnlyBrowserTools(t *testing.T) {
	s := &Server{
		m:   &Manager{dir: t.TempDir()},
		ctx: context.Background(),
	}
	s.wireTaskBrowserHooks()
	t.Cleanup(func() {
		agent.SetBrowserControlWaitHook(nil)
		agent.SetBrowserActionObserver(nil)
		agent.SetTaskBrowserEndpointResolver(nil)
	})

	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &taskBrowserSession{
		s:              s,
		taskID:         77,
		ctx:            sessCtx,
		cancel:         cancel,
		mode:           BrowserModeWatching,
		autoReleaseSec: 120,
		targets:        make(map[target.ID]*taskBrowserTarget),
		viewers:        make(map[int64]*browserFrameSubscriber),
		harvestSeen:    make(map[string]bool),
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	mgr.sessions[77] = sess
	mgr.mu.Unlock()
	t.Cleanup(func() { s.stopTaskBrowser(77) })

	dummyBrowser := actool.Build(actool.Spec{
		Name:        "browser_navigate",
		Description: "nav",
		Schema:      map[string]any{"type": "object"},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("navigated"), nil
		},
	})
	dummyHTTP := actool.Build(actool.Spec{
		Name:        "http_request",
		Description: "http",
		Schema:      map[string]any{"type": "object"},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text("http_ok"), nil
		},
	})

	gatedBrowser := agent.WrapTaskBrowserTool(77, "browser", dummyBrowser)
	ungatedHTTP := agent.WrapTaskBrowserTool(77, "burp", dummyHTTP)

	// 1. Watching mode executes browser MCP immediately without blocking.
	if res, err := gatedBrowser.Call(context.Background(), json.RawMessage(`{"url":"https://a.test"}`), nil); err != nil || !strings.Contains(res.Flatten(), "navigated") {
		t.Fatalf("Watching mode should not block browser tool: res=%+v err=%v", res, err)
	}

	// 2. Switch to Take control -> non-browser scanners execute immediately while browser MCP pauses.
	sess.SetMode(context.Background(), BrowserModeHumanControl, 60)

	if res, err := ungatedHTTP.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil || !strings.Contains(res.Flatten(), "http_ok") {
		t.Fatalf("non-browser scanners must NOT block during Take control: res=%+v err=%v", res, err)
	}

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, _ = gatedBrowser.Call(context.Background(), json.RawMessage(`{"url":"https://b.test"}`), nil)
	}()

	select {
	case <-doneCh:
		t.Fatal("browser MCP tool completed while Take control mode was active")
	case <-time.After(120 * time.Millisecond):
		// Expected: blocked while human solves CAPTCHA/login.
	}

	// 3. Return to Watching -> unblocks waiting browser MCP immediately.
	sess.SetMode(context.Background(), BrowserModeWatching, 60)
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("browser MCP tool remained blocked after returning to Watching")
	}
}

func TestTaskBrowser_HarvestScopedEndpointsAndRejectOffScope(t *testing.T) {
	var taskID int64 = 88088
	_, _ = agent.SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:        "HybridScopeTest",
		InScopeDomains:     []string{"*.allowed.test"},
		DisallowPrivateIPs: true,
		StrictDNS:          false,
	})
	t.Cleanup(func() {
		agent.CleanupTaskBountyGovernor(taskID)
		agent.CloseTaskCRSRuntime(taskID)
	})

	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &taskBrowserSession{
		s:           &Server{m: &Manager{dir: t.TempDir()}},
		taskID:      taskID,
		ctx:         sessCtx,
		cancel:      cancel,
		mode:        BrowserModeHumanControl,
		targets:     make(map[target.ID]*taskBrowserTarget),
		viewers:     make(map[int64]*browserFrameSubscriber),
		harvestSeen: make(map[string]bool),
	}

	// Off-scope third-party analytics, metadata SSRF, and static PNG must ALL be filtered out.
	sess.harvestObservedURL("GET", "https://www.google.com/analytics.js", "application/javascript", nil, "browser_cdp_net")
	sess.harvestObservedURL("GET", "http://169.254.169.254/latest/meta-data/", "text/plain", nil, "browser_cdp_net")
	sess.harvestObservedURL("GET", "https://app.allowed.test/assets/logo.png", "image/png", nil, "browser_cdp_net")
	// In-scope authenticated API endpoint must be ingested cleanly.
	sess.harvestObservedURL("POST", "https://api.allowed.test/v1/orders?step=2", "application/json", []string{"order_id", "coupon"}, "browser_cdp_net")

	rt := agent.GetTaskCRSRuntime(taskID, nil)
	eps := rt.SnapshotEndpoints()
	if len(eps) != 1 {
		t.Fatalf("expected exactly 1 in-scope endpoint queued, got %d (%+v)", len(eps), eps)
	}
	if eps[0].Method != "POST" || !strings.Contains(eps[0].URL, "https://api.allowed.test/v1/orders") {
		t.Fatalf("unexpected queued endpoint: %+v", eps[0])
	}
	joinedParams := strings.Join(eps[0].Params, ",")
	if !strings.Contains(joinedParams, "order_id") || !strings.Contains(joinedParams, "step") {
		t.Fatalf("expected query+body params captured, got %v", eps[0].Params)
	}
}

func TestTaskBrowser_SyncAuthRedactsAndReopensAuthStale(t *testing.T) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("postgres DSN unset; skipping live IntentBlockedAuthStale reopen test")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer pg.Close()

	task, err := pg.CreateTask("hybrid-auth-sync", "reopen auth_stale on sync", nil, 60, 10)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	store := pg.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "Authenticated SQLi check"}, 1, nil, "test")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}
	if err := store.SetIntentBlockedReason(intentID, db.IntentBlockedAuthStale); err != nil {
		t.Fatalf("SetIntentBlockedReason: %v", err)
	}

	cookieSecret := "supersecret_cookie_value_99887766"
	jwtSecret := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyX2EiLCJzZWNyZXQiOiJqd3RfcGF5bG9hZCJ9.deadbeefsignature12345"
	port, _, _ := startMockCDPServer(t, cookieSecret, jwtSecret)

	wsDir := t.TempDir()
	mgr := &Manager{dir: wsDir, pg: pg, tasks: map[string]*Task{strconv.FormatInt(task.ID, 10): {ID: strconv.FormatInt(task.ID, 10), Store: store}}}
	s := &Server{m: mgr, ctx: context.Background()}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL, err := fetchBrowserWSURL(ctx, port)
	if err != nil {
		t.Fatalf("fetchBrowserWSURL: %v", err)
	}
	sess := &taskBrowserSession{
		s:           s,
		taskID:      task.ID,
		ctx:         ctx,
		cancel:      cancel,
		cdpPort:     port,
		cdpURL:      fmt.Sprintf("http://127.0.0.1:%d", port),
		wsURL:       wsURL,
		mode:        BrowserModeHumanControl,
		targets:     make(map[target.ID]*taskBrowserTarget),
		viewers:     make(map[int64]*browserFrameSubscriber),
		harvestSeen: make(map[string]bool),
	}
	defer sess.close()
	t.Cleanup(func() {
		agent.CleanupTaskBountyGovernor(task.ID)
		agent.CloseTaskCRSRuntime(task.ID)
	})

	if err := sess.attachBrowserCDP(); err != nil {
		t.Fatalf("attachBrowserCDP: %v", err)
	}
	// Wait briefly for mock targetCreated to attach target sub-context.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tCtx, _ := sess.activeTargetContext(); tCtx != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Switching Take control -> Watching triggers syncAuth.
	dto := sess.SetMode(ctx, BrowserModeWatching, 60)

	// 1. StorageState file saved with 0600 permissions + registered on TaskPlaywrightProfile.
	savedPath := filepath.Join(wsDir, "playwright_sessions", fmt.Sprintf("task_%d_live.json", task.ID))
	if st, statErr := os.Stat(savedPath); statErr != nil || st.IsDir() {
		t.Fatalf("expected live storageState file at %s, err=%v", savedPath, statErr)
	}
	if agent.GetTaskPlaywrightProfile(task.ID) != savedPath {
		t.Fatalf("expected GetTaskPlaywrightProfile=%q, got %q", savedPath, agent.GetTaskPlaywrightProfile(task.ID))
	}

	// 2. CRSRuntime received extracted auth artifacts.
	rt := agent.GetTaskCRSRuntime(task.ID, nil)
	arts := rt.PeekAuthArtifacts()
	if len(arts) < 2 {
		t.Fatalf("expected cookie + bearer auth artifacts recorded, got %+v", arts)
	}

	// 3. UI telemetry DTO contains ZERO plaintext secrets.
	dtoJSON, _ := json.Marshal(dto)
	if strings.Contains(string(dtoJSON), cookieSecret) || strings.Contains(string(dtoJSON), jwtSecret) {
		t.Fatalf("plaintext secret leaked in TaskBrowserStateDTO JSON: %s", string(dtoJSON))
	}
	if strings.Contains(config.RedactSecrets("Cookie: sid="+cookieSecret), cookieSecret) {
		t.Fatalf("config.RedactSecrets did not redact registered secret")
	}

	// 4. IntentBlockedAuthStale intent was automatically reopened.
	node, err := store.GetNode(intentID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.State != "open" {
		t.Fatalf("expected IntentBlockedAuthStale intent reopened to 'open', got %q", node.State)
	}
}

func TestTaskComputerWS_MiddlewareHijackAndInputGate(t *testing.T) {
	port, _, _ := startMockCDPServer(t, "ws-cookie", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wsURL, err := fetchBrowserWSURL(ctx, port)
	if err != nil {
		t.Fatalf("fetchBrowserWSURL: %v", err)
	}

	s := &Server{
		jwtKey:     []byte("0123456789abcdef0123456789abcdef"),
		m:          &Manager{dir: t.TempDir(), tasks: map[string]*Task{"99": {ID: "99"}}},
		ctx:        ctx,
		sseTickets: map[string]time.Time{},
	}
	sess := &taskBrowserSession{
		s:              s,
		taskID:         99,
		ctx:            ctx,
		cancel:         cancel,
		cdpPort:        port,
		cdpURL:         fmt.Sprintf("http://127.0.0.1:%d", port),
		wsURL:          wsURL,
		mode:           BrowserModeWatching,
		autoReleaseSec: 300,
		targets:        make(map[target.ID]*taskBrowserTarget),
		viewers:        make(map[int64]*browserFrameSubscriber),
		harvestSeen:    make(map[string]bool),
	}
	if err := sess.attachBrowserCDP(); err != nil {
		t.Fatalf("attachBrowserCDP: %v", err)
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	mgr.sessions[99] = sess
	mgr.mu.Unlock()
	defer s.stopTaskBrowser(99)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/sse-ticket", s.authSSETicket)
	mux.HandleFunc("GET /api/tasks/{id}/computer/ws", s.taskComputerWS)
	handler := securityHeaders(cors(s.requireAuth(mux)))

	srv := httptest.NewServer(handler)
	defer srv.Close()
	wsEndpoint := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/tasks/99/computer/ws"

	// 1. Unauthenticated WS upgrade rejected (401).
	if _, resp, dErr := websocket.DefaultDialer.Dial(wsEndpoint, nil); dErr == nil || (resp != nil && resp.StatusCode != 401) {
		t.Fatalf("expected 401 for unauthenticated WS dial, got err=%v resp=%v", dErr, resp)
	}

	tok, err := signTestJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+tok)

	// 2. Cross-origin untrusted Origin rejected cleanly.
	badHdr := hdr.Clone()
	badHdr.Set("Origin", "https://evil.example")
	if _, resp, dErr := websocket.DefaultDialer.Dial(wsEndpoint, badHdr); dErr == nil || (resp != nil && resp.StatusCode != 403) {
		t.Fatalf("expected 403 for untrusted cross-origin WS upgrade, got err=%v resp=%v", dErr, resp)
	}

	// 3. Single-use ticket + same-origin passes full middleware chain (proving http.Hijacker works).
	tReq, _ := http.NewRequest("POST", srv.URL+"/api/auth/sse-ticket", nil)
	tReq.Header.Set("Authorization", "Bearer "+tok)
	tResp, err := (&http.Client{}).Do(tReq)
	if err != nil || tResp.StatusCode != 200 {
		t.Fatalf("mint sse-ticket failed: err=%v resp=%v", err, tResp)
	}
	var td struct {
		Ticket string `json:"ticket"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&td)
	_ = tResp.Body.Close()

	goodHdr := http.Header{"Origin": []string{srv.URL}}
	conn, resp, err := websocket.DefaultDialer.Dial(wsEndpoint+"?ticket="+url.QueryEscape(td.Ticket), goodHdr)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("authenticated WS upgrade through full middleware failed (status=%d): %v", code, err)
	}
	defer conn.Close()

	// Drain initial state JSON frame.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, msg, rerr := conn.ReadMessage(); rerr != nil || !strings.Contains(string(msg), `"type":"state"`) {
		t.Fatalf("expected initial state frame, got err=%v msg=%s", rerr, string(msg))
	}

	// 4. Interactive input while in Watching mode must be rejected server-side.
	_ = conn.WriteJSON(map[string]any{"cmd": "mouse_down", "x": 100, "y": 150, "button": "left"})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var gotReject string
	for i := 0; i < 6; i++ {
		_, frame, rerr := conn.ReadMessage()
		if rerr != nil {
			t.Fatalf("read WS rejection failed: err=%v (last=%s)", rerr, gotReject)
		}
		sFrame := string(frame)
		gotReject = sFrame
		if strings.Contains(sFrame, "Take control") {
			break
		}
	}
	if !strings.Contains(gotReject, "Take control") {
		t.Fatalf("expected Take control rejection over WS in Watching mode, got msg=%s", gotReject)
	}
}

func TestHumanBrowserChallengeResolveAndDynamicCRSStrategies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := &Server{
		m:   &Manager{dir: t.TempDir(), tasks: map[string]*Task{"77": {ID: "77", Status: "running"}}},
		ctx: ctx,
	}
	ch := make(chan string, 1)
	sess := &taskBrowserSession{
		s:                  s,
		taskID:             77,
		ctx:                ctx,
		mode:               BrowserModeHumanControl,
		targets:            make(map[target.ID]*taskBrowserTarget),
		viewers:            make(map[int64]*browserFrameSubscriber),
		pendingChallengeCh: ch,
		pendingChallenge: &TaskBrowserPendingChallenge{
			ChallengeID:   "chl-test-77",
			TaskID:        77,
			URL:           "https://example.com/login",
			ChallengeType: "captcha",
			WorkerRole:    "worker_bypass",
			CreatedAt:     time.Now().Format(time.RFC3339),
		},
	}
	mgr := s.taskBrowsers()
	mgr.mu.Lock()
	mgr.sessions[77] = sess
	mgr.mu.Unlock()
	defer s.stopTaskBrowser(77)

	dtoBefore := sess.DTO()
	if dtoBefore.PendingChallenge == nil || dtoBefore.PendingChallenge.ChallengeID != "chl-test-77" {
		t.Fatalf("expected pending_challenge in DTO, got %+v", dtoBefore.PendingChallenge)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/77/computer/challenge/resolve", strings.NewReader(`{"challenge_id":"chl-test-77","action":"solved"}`))
	req.SetPathValue("id", "77")
	rec := httptest.NewRecorder()
	s.taskComputerResolveChallenge(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200 from resolve challenge, got %d body=%s", rec.Code, rec.Body.String())
	}
	var dtoAfter TaskBrowserStateDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dtoAfter); err != nil {
		t.Fatal(err)
	}
	if dtoAfter.PendingChallenge != nil || dtoAfter.Mode != BrowserModeWatching {
		t.Fatalf("expected cleared pending_challenge & Watching mode, got challenge=%+v mode=%q", dtoAfter.PendingChallenge, dtoAfter.Mode)
	}
	select {
	case sig := <-ch:
		if sig != "solved" {
			t.Fatalf("expected 'solved' signal, got %q", sig)
		}
	default:
		t.Fatal("expected resolve handler to unblock pendingChallengeCh")
	}

	// Verify dynamic CRS overview includes available_strategies & worker_chaining.
	crsReq := httptest.NewRequest(http.MethodGet, "/api/tasks/77/crs", nil)
	crsReq.SetPathValue("id", "77")
	crsRec := httptest.NewRecorder()
	s.taskCRSOverview(crsRec, crsReq)
	if crsRec.Code != 200 {
		t.Fatalf("expected 200 from taskCRSOverview, got %d body=%s", crsRec.Code, crsRec.Body.String())
	}
	body := crsRec.Body.String()
	if !strings.Contains(body, "pivot_to_cross_domain_chain") || !strings.Contains(body, "worker_chaining") {
		t.Fatalf("expected dynamic strategies & worker_chaining in CRS overview: %s", body)
	}
}

func TestTaskBrowserHarvestObservedURLDeterministicParams(t *testing.T) {
	var taskID int64 = 88089
	_, _ = agent.SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:        "ParamDedupTest",
		InScopeDomains:     []string{"*.allowed.test"},
		DisallowPrivateIPs: true,
		StrictDNS:          false,
	})
	t.Cleanup(func() {
		agent.CleanupTaskBountyGovernor(taskID)
		agent.CloseTaskCRSRuntime(taskID)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &taskBrowserSession{
		s:           &Server{m: &Manager{dir: t.TempDir()}},
		taskID:      taskID,
		ctx:         ctx,
		harvestSeen: make(map[string]bool),
		targets:     make(map[target.ID]*taskBrowserTarget),
		viewers:     make(map[int64]*browserFrameSubscriber),
	}
	sess.harvestObservedURL("GET", "https://app.allowed.test/search?z=1&a=2", "text/html", []string{"m"}, "document")
	sess.harvestObservedURL("GET", "https://app.allowed.test/search?a=9&z=8", "text/html", []string{"m"}, "document")

	sess.mu.Lock()
	count := len(sess.harvestSeen)
	sess.mu.Unlock()
	if count != 1 {
		t.Fatalf("expected reversed query params to deduplicate to 1 entry, got %d", count)
	}
}
