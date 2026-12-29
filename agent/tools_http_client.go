package agent

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/opsec"
)

// SetEgressProxy injects the outbound egress proxy and MITM CA cert path
// (matching Bash HTTP_PROXY/HTTPS_PROXY semantics for native HTTP tools).
func (t *ToolSet) SetEgressProxy(addr, caCert string) {
	t.egressProxy = strings.TrimSpace(addr)
	t.egressCA = strings.TrimSpace(caCert)
}

const (
	proxyAllowCacheTTL     = 30 * time.Second
	proxyAllowCacheMaxSize = 128
)

type cachedProxyEndpoints struct {
	parsedURL     *url.URL
	proxyHostPort string
	allowed       map[string]bool
	expiresAt     time.Time
}

var (
	proxyAllowCacheMu sync.RWMutex
	proxyAllowCache   = make(map[string]cachedProxyEndpoints)
)

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}

func cloneAllowedSet(src map[string]bool) map[string]bool {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]bool, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// resolveProxyAllowEndpoints parses an operator proxy URL into a URL plus the
// exact resolved IP:port tuples permitted by the dial-time Control hook (normalizing
// localhost/::1 and pre-resolving proxy hostnames so arbitrary ports on the proxy host
// can never bypass RoE), caching resolved entries safely with a short TTL.
func resolveProxyAllowEndpoints(rawProxy string) (*url.URL, string, map[string]bool, error) {
	pu := strings.TrimSpace(rawProxy)
	if pu == "" {
		return nil, "", nil, nil
	}
	if !strings.Contains(pu, "://") {
		pu = "http://" + pu
	}

	now := time.Now()
	proxyAllowCacheMu.RLock()
	if ent, ok := proxyAllowCache[pu]; ok && now.Before(ent.expiresAt) {
		proxyAllowCacheMu.RUnlock()
		return cloneURL(ent.parsedURL), ent.proxyHostPort, cloneAllowedSet(ent.allowed), nil
	}
	proxyAllowCacheMu.RUnlock()

	u, err := url.Parse(pu)
	if err != nil || u.Host == "" {
		return nil, "", nil, fmt.Errorf("出口代理解析失败: %v", err)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	port := strings.TrimSpace(u.Port())
	if port != "" {
		if pn, perr := strconv.Atoi(port); perr == nil && pn > 0 && pn <= 65535 {
			port = strconv.Itoa(pn)
		}
	} else {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "socks5", "socks5h", "socks4", "socks4a", "socks":
			port = "1080"
		default:
			port = "80"
		}
	}
	allowed := make(map[string]bool)
	normHost := host
	if normHost == "localhost" || normHost == "::1" {
		normHost = "127.0.0.1"
		allowed[net.JoinHostPort("127.0.0.1", port)] = true
		allowed[net.JoinHostPort("::1", port)] = true
	}
	proxyHostPort := net.JoinHostPort(normHost, port)
	allowed[strings.ToLower(proxyHostPort)] = true
	allowed[strings.ToLower(net.JoinHostPort(host, port))] = true
	if ip := net.ParseIP(host); ip != nil {
		allowed[strings.ToLower(net.JoinHostPort(ip.String(), port))] = true
	} else if ips, lerr := net.LookupIP(host); lerr == nil {
		for _, ip := range ips {
			allowed[strings.ToLower(net.JoinHostPort(ip.String(), port))] = true
		}
	}

	proxyAllowCacheMu.Lock()
	if len(proxyAllowCache) >= proxyAllowCacheMaxSize {
		for k, ent := range proxyAllowCache {
			if !now.Before(ent.expiresAt) {
				delete(proxyAllowCache, k)
			}
		}
		if len(proxyAllowCache) >= proxyAllowCacheMaxSize {
			clear(proxyAllowCache)
		}
	}
	proxyAllowCache[pu] = cachedProxyEndpoints{
		parsedURL:     cloneURL(u),
		proxyHostPort: proxyHostPort,
		allowed:       cloneAllowedSet(allowed),
		expiresAt:     now.Add(proxyAllowCacheTTL),
	}
	proxyAllowCacheMu.Unlock()

	return u, proxyHostPort, allowed, nil
}

// proxyAllowsAddr checks whether addr matches a cached/resolved proxy endpoint without copying the map on cache hit.
func proxyAllowsAddr(rawProxy, addr string) bool {
	pu := strings.TrimSpace(rawProxy)
	if pu == "" {
		return false
	}
	if !strings.Contains(pu, "://") {
		pu = "http://" + pu
	}
	lowAddr := strings.ToLower(addr)
	now := time.Now()
	proxyAllowCacheMu.RLock()
	if ent, ok := proxyAllowCache[pu]; ok && now.Before(ent.expiresAt) {
		okAddr := ent.allowed[lowAddr]
		proxyAllowCacheMu.RUnlock()
		return okAddr
	}
	proxyAllowCacheMu.RUnlock()
	_, _, allowed, err := resolveProxyAllowEndpoints(pu)
	return err == nil && allowed[lowAddr]
}

func stripCrossOriginRedirectHeaders(req *http.Request, via []*http.Request) {
	if req == nil || req.URL == nil || len(via) == 0 {
		return
	}
	prev := via[len(via)-1]
	if prev == nil || prev.URL == nil {
		return
	}
	sameOrigin := strings.EqualFold(prev.URL.Scheme, req.URL.Scheme) && strings.EqualFold(prev.URL.Host, req.URL.Host)
	if !sameOrigin {
		for _, hdr := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-API-Key", "X-Auth-Token", "X-CSRF-Token"} {
			req.Header.Del(hdr)
		}
	}
}

func newScopeControlledDialer(taskID int64, timeout time.Duration, proxyURL string) (*net.Dialer, *url.URL, string, error) {
	parsedProxy, proxyHostPort, allowedProxyAddrs, err := resolveProxyAllowEndpoints(proxyURL)
	if err != nil {
		return nil, nil, "", err
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if len(allowedProxyAddrs) > 0 && allowedProxyAddrs[strings.ToLower(address)] {
				return nil
			}
			// If no explicit task proxy was passed, allow exact endpoint matching env HTTP(S)_PROXY/ALL_PROXY.
			if len(allowedProxyAddrs) == 0 {
				for _, envKey := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
					if ep := strings.TrimSpace(os.Getenv(envKey)); ep != "" {
						if proxyAllowsAddr(ep, address) {
							return nil
						}
					}
				}
			}
			host, _, serr := net.SplitHostPort(address)
			if serr != nil {
				host = address
			}
			if ip := guard.NormalizeIP(host); ip != nil {
				if gov := getOrInitTaskBountyGovernor(taskID); gov != nil {
					if err := gov.CheckIPScope(ip); err != nil {
						return fmt.Errorf("dial-time RoE violation: %w", err)
					}
				}
			}
			return nil
		},
	}
	return dialer, parsedProxy, proxyHostPort, nil
}

// buildHTTPClient builds an HTTP client routed through t.egressProxy (if set)
// with dial-time RoE/scope enforcement, redirect validation, and OPSEC header
// normalization via opsec.WrapBrowserHeaders.
func (t *ToolSet) buildHTTPClient(jar http.CookieJar, follow, insecure bool, timeout time.Duration) (*http.Client, error) {
	rc := RuntimeConfigSnapshot()
	scaleTimeout := func(d time.Duration) time.Duration {
		if d <= 0 {
			return d
		}
		if rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
			scaled := time.Duration(float64(d) * rc.TimeoutScale)
			if scaled < time.Second {
				scaled = time.Second
			}
			return scaled
		}
		return d
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	timeout = scaleTimeout(timeout)

	dialTimeout := scaleTimeout(10 * time.Second)
	dialer, parsedProxy, _, err := newScopeControlledDialer(t.taskID, dialTimeout, t.egressProxy)
	if err != nil {
		return nil, err
	}

	proxyFn := http.ProxyFromEnvironment
	if parsedProxy != nil {
		proxyFn = http.ProxyURL(parsedProxy)
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}
	if t.egressCA != "" {
		caPath := filepath.Clean(t.egressCA)
		caMaxBytes := int64(1 << 20)
		if rc != nil {
			if fb := int64(rc.EffectiveMaxFieldBytes()); fb > caMaxBytes {
				caMaxBytes = fb
			}
		}
		if f, err := os.Open(caPath); err == nil {
			pem, rerr := io.ReadAll(io.LimitReader(f, caMaxBytes))
			_ = f.Close()
			if rerr == nil && len(pem) > 0 {
				pool, _ := x509.SystemCertPool()
				if pool == nil {
					pool = x509.NewCertPool()
				}
				if pool.AppendCertsFromPEM(pem) {
					tlsCfg.RootCAs = pool
				}
			}
		}
	}

	tr := &http.Transport{
		Proxy:                 proxyFn,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       scaleTimeout(30 * time.Second),
		TLSHandshakeTimeout:   scaleTimeout(15 * time.Second),
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       tlsCfg,
	}

	var rt http.RoundTripper = opsec.WrapBrowserHeaders(tr, opsec.DefaultUserAgent)
	c := &http.Client{Transport: rt, Timeout: timeout}
	if jar != nil {
		c.Jar = jar
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !follow {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if allowed, reason := t.authorizeWebTarget(req.Context(), req.URL.String()); !allowed {
			return fmt.Errorf("redirect scope violation: %s", reason)
		}
		if parsedProxy != nil || envProxyActive(req) {
			if err := verifyProxiedTargetIPs(req.Context(), t.taskID, req.URL.String()); err != nil {
				return err
			}
		}
		stripCrossOriginRedirectHeaders(req, via)
		if t != nil && (t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun) && !isSafeHTTPMethod(req.Method) {
			return fmt.Errorf("redirect dry-run blocks method %s", req.Method)
		}
		if t != nil && t.programProfile != nil {
			if ex := checkProgramExcluded(req.URL.String(), t.programProfile.Excluded); ex != "" {
				return fmt.Errorf("redirect program profile excluded (%s)", ex)
			}
			if err := checkProgramEgress(req.URL.Hostname(), time.Now(), t.programAllowedHosts, t.programDeniedHosts, t.programWindowStart, t.programWindowEnd, t.programLoc); err != nil {
				return err
			}
		}
		return nil
	}
	return c, nil
}

// NewTaskScopedHTTPClient builds a scope-checked, proxy-aware HTTP client for background
// control-plane requests (such as vault OAuth/CSRF/form re-login renewal) bound to taskID.
func NewTaskScopedHTTPClient(taskID int64, timeout time.Duration, proxyURL string, followRedirects bool) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer, parsedProxy, _, err := newScopeControlledDialer(taskID, timeout, proxyURL)
	if err != nil {
		return nil, err
	}
	proxyFn := http.ProxyFromEnvironment
	if parsedProxy != nil {
		proxyFn = http.ProxyURL(parsedProxy)
	}
	tr := &http.Transport{
		Proxy:                 proxyFn,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	c := &http.Client{
		Transport: opsec.WrapBrowserHeaders(tr, opsec.DefaultUserAgent),
		Timeout:   timeout,
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !followRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) >= 8 {
			return fmt.Errorf("stopped after 8 redirects")
		}
		if gov := getOrInitTaskBountyGovernor(taskID); gov != nil {
			if allowed, reason := gov.ValidateTarget(req.URL.String()); !allowed {
				return fmt.Errorf("redirect scope violation: %s", reason)
			}
		}
		if err := verifyProxiedTargetIPs(req.Context(), taskID, req.URL.String()); err != nil {
			return err
		}
		return nil
	}
	return c, nil
}

type pacingRoundTripper struct {
	ts   *ToolSet
	next http.RoundTripper
}

func (p *pacingRoundTripper) Unwrap() http.RoundTripper {
	if p == nil {
		return nil
	}
	return p.next
}

type transportUnwrapper interface {
	Unwrap() http.RoundTripper
}

// unwrapHTTPTransport peels off pacing and opsec RoundTripper wrappers to reach the underlying *http.Transport.
func unwrapHTTPTransport(rt http.RoundTripper) *http.Transport {
	for rt != nil {
		if tr, ok := rt.(*http.Transport); ok && tr != nil {
			return tr
		}
		if uw, ok := rt.(transportUnwrapper); ok {
			next := uw.Unwrap()
			if next == rt {
				break
			}
			rt = next
			continue
		}
		if tr := opsec.UnwrapTransport(rt); tr != nil {
			return tr
		}
		break
	}
	return nil
}

func (p *pacingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.ts != nil && req != nil && req.URL != nil {
		rel, err := p.ts.preflightProgramHTTP(req.Context(), req.Method, req.URL.String())
		if err != nil {
			return nil, err
		}
		defer rel()
	} else if p.ts != nil && p.ts.taskID > 0 {
		rel, err := p.ts.acquireStealthProgramPacing(req.Context())
		if err != nil {
			return nil, err
		}
		defer rel()
	}
	return p.next.RoundTrip(req)
}

// buildValidatorHTTPClient returns a buildHTTPClient whose Transport acquires and
// releases the task ProgramProfile/Stealth concurrency + RPS slot per HTTP probe,
// avoiding multi-minute slot starvation across parallel workers.
func (t *ToolSet) buildValidatorHTTPClient(jar http.CookieJar, follow, insecure bool, timeout time.Duration) (*http.Client, error) {
	c, err := t.buildHTTPClient(jar, follow, insecure, timeout)
	if err != nil {
		return nil, err
	}
	if t != nil && t.taskID > 0 {
		c.Transport = &pacingRoundTripper{ts: t, next: c.Transport}
	}
	return c, nil
}
