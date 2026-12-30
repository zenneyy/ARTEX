package validators

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestPlan1B_SendRawHTTP11ProbeChunkedAndCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Transfer-Encoding", "chunked")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("chunk1-rate-limited"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	start := time.Now()
	st, _, err := sendRawHTTP11Probe(context.Background(), srv.Client(), u,
		fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\n{}", u.Host),
		2*time.Second,
	)
	if err != nil || st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from chunked server, got st=%d err=%v", st, err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("sendRawHTTP11Probe took too long on chunked response: %v", time.Since(start))
	}

	// Verify immediate cancellation when ctx is cancelled against a slow/hanging server.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()
	su, _ := url.Parse(slowSrv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	tCancel := time.Now()
	_, _, cerr := sendRawHTTP11Probe(ctx, slowSrv.Client(), su,
		fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}", su.Host),
		5*time.Second,
	)
	if cerr == nil {
		t.Fatalf("expected error on cancelled context")
	}
	if time.Since(tCancel) > time.Second {
		t.Fatalf("expected sendRawHTTP11Probe to abort promptly on ctx cancel, took %v", time.Since(tCancel))
	}
}
