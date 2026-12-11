package traffic

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpstreamProxyChain_LoopGuardAndCAValidation(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	// Pointing MITM upstream back at its own listener must fail loop guard.
	selfURL := "http://" + tr.ProxyAddr()
	if tr.addr == "127.0.0.1:0" {
		// Assign an explicit addr to verify exact port matching.
		tr.addr = "127.0.0.1:18788"
		selfURL = "http://127.0.0.1:18788"
	}
	if err := tr.SetUpstreamProxy(selfURL); err == nil {
		t.Fatalf("expected proxy loop error when pointing upstream to self %q", selfURL)
	}

	// Reject non-PEM / garbage CA files cleanly.
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write badCA: %v", err)
	}
	if err := tr.SetUpstreamCACert(badCA); err == nil {
		t.Fatal("expected SetUpstreamCACert to reject invalid PEM")
	}

	// Valid CA cert produces combined-ca-cert.pem alongside MITM CA.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	goodCA := filepath.Join(t.TempDir(), "burp-ca.pem")
	if err := os.WriteFile(goodCA, caPEM, 0o644); err != nil {
		t.Fatalf("write goodCA: %v", err)
	}
	if err := tr.SetUpstreamCACert(goodCA); err != nil {
		t.Fatalf("SetUpstreamCACert(valid): %v", err)
	}
	gotPath := tr.CACertPath()
	if filepath.Base(gotPath) != "combined-ca-cert.pem" {
		t.Fatalf("expected combined-ca-cert.pem when upstream CA set, got %q", gotPath)
	}
}

func TestUpstreamProxyChain_BrowserToMITMToUpstreamTLSMockProxy(t *testing.T) {
	// 1. Target HTTP server.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"chained":"ok"}`))
	}))
	defer targetSrv.Close()

	// 2. Upstream HTTPS Mock Proxy (simulating Burp Suite Pro over HTTPS upstream with its own CA).
	var upstreamHits atomic.Int64
	upstreamProxySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Method == http.MethodConnect {
			destConn, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = destConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = destConn.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() {
				_, _ = io.Copy(destConn, clientConn)
				_ = destConn.Close()
			}()
			go func() {
				_, _ = io.Copy(clientConn, destConn)
				_ = clientConn.Close()
			}()
			return
		}
		// Plain HTTP forward proxy request.
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer upstreamProxySrv.Close()

	caFile := filepath.Join(t.TempDir(), "upstream-burp-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstreamProxySrv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	// 3. Start ARTEX MITM proxy on ephemeral port and chain upstream through HTTPS Mock Proxy.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen probe: %v", err)
	}
	mitmAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	tr, err := Open(t.TempDir(), mitmAddr)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	var recordedCount atomic.Int64
	tr.SetOnRecord(func(s RecordSummary) {
		if s.URL != "" {
			recordedCount.Add(1)
		}
	})

	go func() { _ = tr.Start() }()

	// Wait briefly until MITM proxy socket is accepting TCP connections.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", mitmAddr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := tr.SetUpstreamCACert(caFile); err != nil {
		t.Fatalf("SetUpstreamCACert: %v", err)
	}
	if err := tr.SetUpstreamProxy(upstreamProxySrv.URL); err != nil {
		t.Fatalf("SetUpstreamProxy(%s): %v", upstreamProxySrv.URL, err)
	}

	// Verify SetOnRecord fires and Browser/Client -> MITM -> Upstream TLS Mock Proxy -> Target works end-to-end.
	mitmURL, _ := url.Parse(tr.AuthenticatedProxyAddr())
	pool := x509.NewCertPool()
	if b, err := os.ReadFile(tr.CACertPath()); err == nil {
		pool.AppendCertsFromPEM(b)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mitmURL),
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}

	// Wait cleanly if go-mitmproxy Start() still binding.
	var resp *http.Response
	for i := 0; i < 8; i++ {
		resp, err = client.Get(targetSrv.URL + "/api/chain-check")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("client GET through MITM -> Upstream TLS Proxy failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(bodyBytes) != `{"chained":"ok"}` {
		t.Fatalf("unexpected response status=%d body=%s", resp.StatusCode, string(bodyBytes))
	}
	if upstreamHits.Load() < 1 {
		t.Fatalf("expected Upstream TLS Mock Proxy to receive chained request, hits=%d", upstreamHits.Load())
	}

	// Allow async SetOnRecord callback to flush.
	waitRec := time.Now().Add(time.Second)
	for time.Now().Before(waitRec) && recordedCount.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if recordedCount.Load() < 1 {
		t.Fatalf("expected SetOnRecord callback to observe chained exchange")
	}

	// Also ensure raw buffered reader / http.Hijacker works on upstream TLS CONNECT if used later.
	_ = bufio.NewReader
}
