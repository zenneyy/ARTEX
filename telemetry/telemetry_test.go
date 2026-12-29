package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

func TestStartNoopDefault(t *testing.T) {
	ctx, span := Start(context.Background(), "test", attribute.String("k", "v"))
	if ctx == nil || span == nil {
		t.Fatal("span/context must not be nil")
	}
	span.End()

	allocs := testing.AllocsPerRun(100, func() {
		c, sp := Start(context.Background(), "noop.hotpath", attribute.String("tool.name", "bash"))
		sp.End()
		_ = c
	})
	if allocs != 0 {
		t.Fatalf("disabled Start() allocated %.1f objects/call, want 0", allocs)
	}
}

func TestConfigFromEnvAndDisabledModes(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("ARTEX_OTEL_ENDPOINT", "http://127.0.0.1:4318/v1/traces")
	t.Setenv("ARTEX_OTEL_TIMEOUT_SEC", "7")
	cfg := ConfigFromEnv()
	if !cfg.Disabled || cfg.Timeout != 7*time.Second || cfg.Endpoint != "http://127.0.0.1:4318/v1/traces" {
		t.Fatalf("unexpected ConfigFromEnv: %+v", cfg)
	}
	if err := InitWithConfig(context.Background(), cfg); err != nil {
		t.Fatalf("disabled InitWithConfig error: %v", err)
	}
	if Enabled() {
		t.Fatal("Expected telemetry disabled when OTEL_SDK_DISABLED=true")
	}
}

func TestInitWithConfigFlushAndShutdownNoLeak(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	before := runtime.NumGoroutine()
	err := InitWithConfig(context.Background(), Config{
		Exporter:       "otlp",
		Endpoint:       srv.URL + "/v1/traces",
		Timeout:        2 * time.Second,
		ServiceVersion: "test-1.0",
	})
	if err != nil {
		t.Fatalf("InitWithConfig: %v", err)
	}
	if !Enabled() {
		t.Fatal("expected telemetry Enabled()=true")
	}

	ctx, sp := Start(context.Background(), "op.test", attribute.String("k", "v"))
	sp.End()
	_ = ctx

	if err := ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	if err := Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	srv.Close()
	if Enabled() {
		t.Fatal("expected Enabled()=false after Shutdown")
	}
	if hits.Load() == 0 {
		t.Fatal("expected OTLP HTTP receiver to get at least one export request")
	}

	// Give runtime scheduler a brief moment to reap exporter/batcher/HTTP-conn goroutines.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > before+1 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > before+2 {
		t.Fatalf("goroutine leak after Shutdown: before=%d after=%d", before, got)
	}
}
