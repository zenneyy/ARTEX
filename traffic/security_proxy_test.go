package traffic

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func reserveLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestProxy_AuthSSRFAndHeaderStripping(t *testing.T) {
	upstreamGotProxyAuth := ""
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamGotProxyAuth = r.Header.Get("Proxy-Authorization")
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer upstream.Close()

	addr := reserveLoopbackPort(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	defer tr.Close()

	go func() { _ = tr.Start() }()
	// Wait briefly until listener is accepting
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	// ProxyAddr must never leak credentials; AuthenticatedProxyAddr must contain them
	if strings.Contains(tr.ProxyAddr(), "@") {
		t.Fatalf("ProxyAddr() leaked credentials: %q", tr.ProxyAddr())
	}
	user, pass := tr.ProxyCredentials()
	if user == "" || len(pass) < 16 {
		t.Fatalf("expected strong per-boot proxy credentials, got user=%q passLen=%d", user, len(pass))
	}
	authURL, err := url.Parse(tr.AuthenticatedProxyAddr())
	if err != nil || authURL.User == nil {
		t.Fatalf("invalid AuthenticatedProxyAddr: %q (%v)", tr.AuthenticatedProxyAddr(), err)
	}

	// 1. Unauthenticated HTTP proxy request must return 407
	noAuthURL, _ := url.Parse(tr.ProxyAddr())
	noAuthClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(noAuthURL)},
		Timeout:   5 * time.Second,
	}
	respUnauth, err := noAuthClient.Get(upstream.URL + "/ping")
	if err != nil {
		t.Fatalf("unexpected error on unauthenticated HTTP proxy check (want 407): %v", err)
	}
	defer respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 without Proxy-Authorization, got %d", respUnauth.StatusCode)
	}

	// 2. Unauthenticated raw CONNECT must receive 407
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	statusLine, _ := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(statusLine, "407") {
		t.Fatalf("expected 407 on unauthenticated CONNECT, got %q", statusLine)
	}

	// 3. Authenticated request to upstream test server succeeds, strips Proxy-Authorization, and records flow
	authClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(authURL)},
		Timeout:   5 * time.Second,
	}
	respOK, err := authClient.Get(upstream.URL + "/ok")
	if err != nil {
		t.Fatalf("authenticated proxy GET failed: %v", err)
	}
	body, _ := io.ReadAll(respOK.Body)
	respOK.Body.Close()
	if respOK.StatusCode != 200 || string(body) != "proxied-ok" {
		t.Fatalf("unexpected proxied response status=%d body=%q", respOK.StatusCode, string(body))
	}
	if upstreamGotProxyAuth != "" {
		t.Fatalf("Proxy-Authorization leaked to upstream server: %q", upstreamGotProxyAuth)
	}

	// 4. Authenticated SSRF to cloud metadata 169.254.169.254 or control port 8787 must be blocked
	for _, ssrfTarget := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8787/api/health",
	} {
		rBlocked, err := authClient.Get(ssrfTarget)
		if err == nil {
			rBlocked.Body.Close()
			if rBlocked.StatusCode != http.StatusForbidden && rBlocked.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("expected 403/407 block for SSRF target %s, got %d", ssrfTarget, rBlocked.StatusCode)
			}
		}
	}
}

func TestProxyAddrAdvertiseHostOverride(t *testing.T) {
	trWildcard := &Traffic{addr: "0.0.0.0:8788"}
	if got := trWildcard.ProxyAddr(); got != "http://0.0.0.0:8788" {
		t.Fatalf("expected unoverridden wildcard proxy to preserve address, got %q", got)
	}
	t.Setenv("ARTEX_PROXY_ADVERTISE_HOST", "artex")
	if got := trWildcard.ProxyAddr(); got != "http://artex:8788" {
		t.Fatalf("expected ARTEX_PROXY_ADVERTISE_HOST override, got %q", got)
	}
}
