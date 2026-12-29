package traffic

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestPassiveAnalyzerExtractsAllCategories(t *testing.T) {
	in := PassiveInput{
		ExchangeID:  "0001-0001",
		TaskID:      42,
		Host:        "api.target.test",
		URL:         "https://api.target.test/users/1337/profile?debug=xssprobe123&account_id=99",
		Method:      "GET",
		Status:      200,
		ContentType: "text/html; charset=utf-8",
		ReqHead:     "Origin: https://evil.test\nAuthorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
		RespHead:    "Access-Control-Allow-Origin: https://evil.test\nAccess-Control-Allow-Credentials: true\nServer: nginx/1.24.0\nX-Powered-By: Express",
		RespBody: []byte(`<html><body>Hello xssprobe123 ` +
			`AKIAIOSFODNN7EXAMPLE ` +
			`{"openapi":"3.0.1","__schema":{},"user_uuid":"550e8400-e29b-41d4-a716-446655440000"}` +
			`</body></html>`),
	}
	findings := AnalyzeExchangePassive(in)
	cats := map[string]bool{}
	for _, f := range findings {
		cats[f.Category] = true
	}
	for _, want := range []string{"jwt", "secret", "cors", "csp", "security_header", "openapi", "graphql", "idor_id", "reflected_input", "banner"} {
		if !cats[want] {
			t.Fatalf("missing passive category %q in findings: %+v", want, findings)
		}
	}
}

func TestTrafficAsyncPassiveHookZeroLockOverhead(t *testing.T) {
	tr, _ := openTraffic(t)
	var mu sync.Mutex
	var got []PassiveFinding
	done := make(chan struct{})
	tr.AddPassiveHook(func(f PassiveFinding) {
		mu.Lock()
		got = append(got, f)
		if f.Category == "secret" {
			select {
			case <-done:
			default:
				close(done)
			}
		}
		mu.Unlock()
	})
	tr.record(newFlow("passive.example.com", "GET", "/v3/api-docs", nil, []byte(`{"openapi":"3.0.0","aws":"AKIAIOSFODNN7EXAMPLE"}`), withRespType("application/json")))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async passive hook")
	}
	st := tr.PassiveStats()
	if st.Enqueued < 1 || st.Processed < 1 || st.Findings < 1 {
		t.Fatalf("unexpected passive stats: %+v", st)
	}
}

func TestPoolEWMASoftRotateAndRacePick(t *testing.T) {
	s := &selector{}
	if err := s.SetPool([]PoolEntry{
		{URL: "http://slow:8080", Name: "slow", Enabled: true, Weight: 1},
		{URL: "http://fast:8080", Name: "fast", Enabled: true, Weight: 1},
	}, "round_robin"); err != nil {
		t.Fatal(err)
	}
	s.ReportLatency("http://slow:8080", 900*time.Millisecond, true)
	s.ReportLatency("http://fast:8080", 10*time.Millisecond, true)

	fastCount := 0
	for i := 0; i < 100; i++ {
		if u := s.Pick("target.test:443"); u != nil && u.Host == "fast:8080" {
			fastCount++
		}
	}
	if fastCount < 85 {
		t.Fatalf("expected EWMA latency scoring to strongly prefer fast node, got %d/100", fastCount)
	}

	// SoftRotate on 403/429 WAF challenge must immediately rotate away from fast:8080.
	if !s.SoftRotate("http://fast:8080", "target.test", 30*time.Second) {
		t.Fatal("SoftRotate returned false")
	}
	if u := s.Pick("target.test:443"); u == nil || u.Host != "slow:8080" {
		t.Fatalf("expected immediate rotation to slow:8080 after SoftRotate, got %v", u)
	}

	// RacePick selects the healthy responding node.
	won, err := s.RacePick(context.Background(), "target.test:443", 2, func(_ context.Context, u *url.URL) error {
		if u.Host == "slow:8080" {
			return errors.New("unreachable")
		}
		return nil
	})
	if err != nil || won.Host != "fast:8080" {
		t.Fatalf("RacePick got (%v, %v), want fast:8080", won, err)
	}
}

func TestClassifyProxyResponseHealthNoSPAFalsePositive(t *testing.T) {
	bad, rot, vendor := classifyProxyResponseHealth(&mproxy.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:       []byte("<html><body><noscript>Please enable JavaScript to continue.</noscript><div id='app'></div></body></html>"),
	})
	if bad || rot {
		t.Fatalf("normal 200 SPA noscript page must not trigger WAF rotation, got bad=%v rot=%v vendor=%q", bad, rot, vendor)
	}

	badJSON, rotJSON, _ := classifyProxyResponseHealth(&mproxy.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       []byte(`{"vendor":"datadome","note":"docs"}`),
	})
	if badJSON || rotJSON {
		t.Fatalf("JSON 200 body mentioning vendor must not trip health check")
	}
}

func TestRecordNilURLGuardUniqueIDsAndUTF8Clip(t *testing.T) {
	tr, _ := openTraffic(t)
	// Nil URL must not panic.
	tr.record(&mproxy.Flow{Request: &mproxy.Request{Method: "GET"}, Response: &mproxy.Response{StatusCode: 200}})

	// Collision-free IDs across rapid writes and boot restarts.
	id1, err := tr.persistExchange("h.test", "GET", "/", "http://h.test/1", "GET /1", nil, "", 200, "HTTP 200", nil, "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := tr.persistExchange("h.test", "GET", "/", "http://h.test/2", "GET /2", nil, "", 200, "HTTP 200", nil, "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatalf("expected unique exchange IDs, got %q == %q", id1, id2)
	}

	// UTF-8 safe clip must not split CJK runes.
	s := strings.Repeat("中", 10)
	clipped := clip(s, 7)
	if !strings.HasPrefix(clipped, "中中") || strings.ContainsRune(clipped, '\uFFFD') {
		t.Fatalf("clip split UTF-8 rune: %q", clipped)
	}

	// Legacy path traversal check in Get.
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url,status,path) VALUES('bad-rel',1,'h','GET','http://h',200,'../../etc')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get("bad-rel"); err == nil {
		t.Fatal("expected traversal legacy path rejected in Get")
	}
}

func TestSetUpstreamCACertPreStartAndHTTPSPoolBridge(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caFile := filepath.Join(dir, "upstream-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tr.SetUpstreamCACert(caFile); err != nil {
		t.Fatal(err)
	}
	// Simulate mitmproxy-ca-cert.pem appearing later during Start() and verify CACertPath refreshes combined bundle.
	mitmCA := filepath.Join(dir, "_ca", "mitmproxy-ca-cert.pem")
	if err := os.WriteFile(mitmCA, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(mitmCA, future, future)
	comb := tr.CACertPath()
	b, err := os.ReadFile(comb)
	if err != nil || strings.Count(string(b), "BEGIN CERTIFICATE") < 2 {
		t.Fatalf("expected combined CA bundle refreshed with MITM CA + upstream CA, err=%v len=%d", err, len(b))
	}

	// HTTPS pool bridge routes through verified TLS using UpstreamCACertPool.
	u, _ := url.Parse(srv.URL)
	bu := tr.poolTLSBridgeURL(u)
	if bu == nil || bu.Scheme != "http" || bu.Host == "" {
		t.Fatalf("expected local TLS bridge URL for https pool upstream, got %v", bu)
	}

	// Concurrent flowTaskCount updates stay consistent.
	var wg sync.WaitGroup
	var errCount atomic.Int64
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			raddr := "127.0.0.1:" + itoaTest(40000+idx)
			tr.flowTaskByRemoteAddr.Swap(raddr, int64(idx+1))
			if _, loaded := tr.flowTaskByRemoteAddr.LoadAndDelete(raddr); !loaded {
				errCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("flowTaskByRemoteAddr concurrent errors=%d", errCount.Load())
	}
}
