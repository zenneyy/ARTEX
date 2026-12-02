package sandbox

import (
	"context"
	"net"
	"net/http"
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
