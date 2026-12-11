package sandbox

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRunnerTelemetry_LocalAndRemoteRPC(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()

	// 1. LocalRunner telemetry
	local := NewLocalRunner(workDir)
	ltel, err := local.Telemetry(ctx)
	if err != nil {
		t.Fatalf("LocalRunner.Telemetry: %v", err)
	}
	if !ltel.Reachable || ltel.Role != "local-runner" || ltel.PID <= 0 || ltel.MemoryRSSBytes <= 0 {
		t.Fatalf("unexpected local telemetry: %+v", ltel)
	}

	// 2. RemoteRunner over RunnerServer RPC (/v1/telemetry)
	token := "telemetry-test-token-123"
	srv := NewRunnerServer(token, workDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	baseURL := "http://" + ln.Addr().String()

	// Wrong token rejected 401
	badClient := NewRemoteRunner(baseURL, "wrong")
	if btel, err := badClient.Telemetry(ctx); err == nil || btel.Reachable || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 on wrong token telemetry, got err=%v tel=%+v", err, btel)
	}

	// Valid token returns remote artex-runner telemetry
	client := NewRemoteRunner(baseURL, token)
	rtel, err := client.Telemetry(ctx)
	if err != nil {
		t.Fatalf("RemoteRunner.Telemetry: %v", err)
	}
	if !rtel.Reachable || rtel.Role != "artex-runner" || rtel.PID <= 0 || rtel.MemoryRSSBytes <= 0 || rtel.Endpoint != baseURL {
		t.Fatalf("unexpected remote telemetry: %+v", rtel)
	}

	// Offline runner returns Reachable=false cleanly
	_ = httpSrv.Close()
	if otel, err := client.Telemetry(ctx); err == nil || otel == nil || otel.Reachable {
		t.Fatalf("expected offline telemetry Reachable=false, got err=%v tel=%+v", err, otel)
	}
}

func TestListenAndServeRunner_UnixSocketPermissionsAndTelemetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket chmod semantics verified on POSIX")
	}
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "ipc", "runner.sock")
	token := "unix-sock-test-token"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- ListenAndServeRunner(ctx, "unix://"+sockPath, token, dir)
	}()

	var st os.FileInfo
	var err error
	for i := 0; i < 40; i++ {
		st, err = os.Stat(sockPath)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("runner socket did not appear: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o660 {
		t.Fatalf("expected socket mode 0660, got %o", perm)
	}

	client := NewRemoteRunner("unix://"+sockPath, token)
	tel, err := client.Telemetry(context.Background())
	if err != nil {
		t.Fatalf("RemoteRunner Unix Telemetry failed: %v", err)
	}
	if !tel.Reachable || tel.Role != "artex-runner" {
		t.Fatalf("unexpected unix telemetry: %+v", tel)
	}
	cancel()
	select {
	case rerr := <-errCh:
		if rerr != nil {
			t.Fatalf("ListenAndServeRunner exit err: %v", rerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServeRunner shutdown timeout")
	}
}
