package sandbox

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRunnerRPC_FailClosedOnEmptyToken_And_StreamRoundTrip(t *testing.T) {
	allowedDir := t.TempDir()

	// 1. Empty token RunnerServer must reject all authenticated endpoints (fail-closed)
	emptySrv := NewRunnerServer("", allowedDir)
	req := httptest.NewRequest(http.MethodGet, "/v1/telemetry", nil)
	rr := httptest.NewRecorder()
	emptySrv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when RunnerServer token is empty, got %d", rr.Code)
	}

	// 2. ListenAndServeRunner must reject empty token even for unix:// listeners
	if err := ListenAndServeRunner(context.Background(), "unix://"+allowedDir+"/r.sock", "", allowedDir); err == nil {
		t.Fatalf("expected ListenAndServeRunner to refuse empty token")
	}

	// 3. Stream RPC works end-to-end with stdin/stdout over RemoteRunner
	token := "stream-rpc-token-xyz"
	srv := NewRunnerServer(token, allowedDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	remote := NewRemoteRunner("http://"+ln.Addr().String(), token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	py := ResolvePythonBin()
	stream, err := remote.StartStream(ctx, ExecRequest{
		Program:    py,
		Args:       []string{"-u", "-c", "import sys; line=sys.stdin.readline().strip(); print('ECHO:'+line, flush=True)"},
		WorkingDir: allowedDir,
	})
	if err != nil {
		t.Fatalf("StartStream: %v", err)
	}
	defer stream.Close()

	if err := stream.StdinWrite([]byte("ping-stream\n")); err != nil {
		t.Fatalf("StdinWrite: %v", err)
	}
	sc := bufio.NewScanner(stream.StdoutReader())
	if !sc.Scan() {
		t.Fatalf("expected stdout line from stream, err=%v", sc.Err())
	}
	if !strings.Contains(sc.Text(), "ECHO:ping-stream") {
		t.Fatalf("unexpected streamed stdout: %q", sc.Text())
	}
}

func TestSSRF_CanonicalIPAndMetadataPorts(t *testing.T) {
	ctx := context.Background()
	blockedStrict := []string{
		"http://0x7f000001/latest",
		"http://2130706433/admin",
		"http://0177.0.0.1/",
	}
	for _, u := range blockedStrict {
		if err := ValidateExternalURL(ctx, u, false, true, 8787, 5432); err == nil {
			t.Fatalf("expected ValidateExternalURL(blockPrivate=true) to block %q", u)
		}
	}
	blockedAlways := []string{
		"http://0x7f000001:8787/api/stats",
		"http://2130706433:5432/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://0.0.0.1/",
	}
	for _, u := range blockedAlways {
		if err := ValidateExternalURL(ctx, u, false, false, 8787, 5432); err == nil {
			t.Fatalf("expected ValidateExternalURL(blockPrivate=false) to block %q", u)
		}
	}
}
