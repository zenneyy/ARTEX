package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestU1_UpdateTaskSessionAuth_MultiProxyAndCookieDelivery(t *testing.T) {
	t.Setenv("ARTEX_WORK_DIR", t.TempDir())
	const taskID int64 = 98101
	t.Cleanup(func() { CleanupTaskSessions(taskID) })

	// Create both direct ("") and proxied (":8788") session buckets for "default" before updating "user_a".
	directState := getTaskSessionClientForRun(taskID, "", "default", 5*time.Second, "")
	proxiedState := getTaskSessionClientForRun(taskID, "", "default", 5*time.Second, "http://127.0.0.1:8788")

	UpdateTaskSessionAuth(taskID, "user_a", map[string]string{
		"Authorization": "Bearer refreshed-jwt-u1",
		"X-CSRF-Token":  "csrf-u1",
	}, []*http.Cookie{
		{Name: "sid", Value: "sess-123", Domain: "app.example.test", Path: "/"},
		{Name: "other_dom", Value: "secret-other", Domain: "other.example.test", Path: "/"},
	})

	// Both direct and proxied jars must receive refreshed auth headers & host-scoped cookies.
	for label, st := range map[string]*sessionState{"direct": directState, "proxied": proxiedState} {
		req, err := http.NewRequest("GET", "https://app.example.test/api/me", nil)
		if err != nil {
			t.Fatalf("%s: new request: %v", label, err)
		}
		prepareSessionHTTPRequest(req, st, nil, false)
		if got := req.Header.Get("Authorization"); got != "Bearer refreshed-jwt-u1" {
			t.Errorf("%s: expected refreshed Authorization header, got %q", label, got)
		}
		if got := req.Header.Get("X-CSRF-Token"); got != "csrf-u1" {
			t.Errorf("%s: expected X-CSRF-Token, got %q", label, got)
		}
		cMap := map[string]string{}
		for _, c := range req.Cookies() {
			cMap[c.Name] = c.Value
		}
		if cMap["sid"] != "sess-123" {
			t.Errorf("%s: expected sid cookie attached, got %+v", label, cMap)
		}
		if _, leaked := cMap["other_dom"]; leaked {
			t.Errorf("%s: cross-domain cookie leaked into app.example.test: %+v", label, cMap)
		}
	}
}

func TestU1_NativeRepeaterFailover_PreservesHostAndRawWireBytes(t *testing.T) {
	var seenHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("vhost-ok:" + r.Host))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	ts := NewToolSet(nil, "u1-repeater")
	ts.taskID = 98102
	t.Cleanup(func() { CleanupTaskBountyGovernor(98102) })
	_ = getOrInitTaskBountyGovernor(98102).SetPolicy(guard.BountyScopePolicy{AllowPrivateLab: true})

	rawReq := "GET /check HTTP/1.1\r\nHost: internal-vhost.local\r\nX-Probe: u1\r\n\r\n"
	res, err := ts.executeNativeRepeaterFailoverWithWire(context.Background(), rawReq, "", host, port, false, "1.1")
	if err != nil {
		t.Fatalf("http failover failed: %v", err)
	}
	if seenHost != "internal-vhost.local" {
		t.Fatalf("expected custom Host header preserved, got %q (res=%s)", seenHost, res.Flatten())
	}

	// Verify raw_bytes_b64 raw TCP wire path cleanly transmits exact bytes over loopback lab.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotWire := make(chan string, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		gotWire <- string(buf[:n])
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwire")
	}()
	tcpPort := ln.Addr().(*net.TCPAddr).Port
	wirePayload := "GET /raw HTTP/1.1\r\nHost: raw.local\r\nX-Weird: a\r\n\r\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(wirePayload))
	wireRes, err := ts.executeNativeRepeaterFailoverWithWire(context.Background(), "", b64, "127.0.0.1", tcpPort, false, "1.1")
	if err != nil {
		t.Fatalf("raw wire failover failed: %v", err)
	}
	var parsed map[string]any
	if jerr := json.Unmarshal([]byte(wireRes.Flatten()), &parsed); jerr != nil {
		t.Fatalf("invalid json response: %v (%s)", jerr, wireRes.Flatten())
	}
	if parsed["engine"] != "artex_native_raw_wire_failover" || int(parsed["status_code"].(float64)) != 200 {
		t.Fatalf("unexpected raw wire response: %+v", parsed)
	}
	if !strings.Contains(<-gotWire, "X-Weird: a") {
		t.Fatalf("expected raw wire payload transmitted intact")
	}
}

func TestU1_ResolveConfinedHexStrikePath_BlocksPosixRoot(t *testing.T) {
	dir := t.TempDir()
	if _, err := resolveConfinedHexStrikePath(context.Background(), dir, "/etc/passwd"); err == nil {
		t.Fatal("expected /etc/passwd to be rejected outside runDir")
	}
}
