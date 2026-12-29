// Package telemetry is the smallest useful OpenTelemetry wiring for ARTEX.
//
// Default is a pure no-op: without OTEL_TRACES_EXPORTER=otlp (and an endpoint)
// the global tracer provider stays the OTel no-op provider, so existing
// deployments pay no network cost and zero hot-path allocations. When enabled,
// planner/worker/main-agent runs and every tool call become spans; export is
// OTLP/HTTP (standard OTEL_EXPORTER_OTLP_ENDPOINT / OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
// or ARTEX_OTEL_ENDPOINT / ARTEX_OTEL_TIMEOUT_SEC env).
package telemetry

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const tracerName = "github.com/Autumn-27/artex"

// Config configures OTLP/HTTP trace export.
type Config struct {
	Disabled       bool
	Exporter       string
	Endpoint       string
	Timeout        time.Duration
	ServiceVersion string
}

var (
	defaultGlobalTP = otel.GetTracerProvider()
	_, noopSpan     = noop.NewTracerProvider().Tracer(tracerName).Start(context.Background(), "")
	initOnce        sync.Once
	mu              sync.Mutex
	active          atomic.Bool
	tracerProvider  *sdktrace.TracerProvider
)

// ConfigFromEnv builds telemetry configuration from standard OTEL_* and ARTEX_OTEL_* env vars.
func ConfigFromEnv() Config {
	disabled := strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")), "true")
	exporter := strings.ToLower(strings.TrimSpace(os.Getenv("OTEL_TRACES_EXPORTER")))
	if exporter == "none" {
		disabled = true
	}
	endpoint := firstNonEmptyEnv(
		"ARTEX_OTEL_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
	)
	var timeout time.Duration
	if raw := firstNonEmptyEnv("ARTEX_OTEL_TIMEOUT_MS", "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "OTEL_EXPORTER_OTLP_TIMEOUT"); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			timeout = time.Duration(ms) * time.Millisecond
		}
	} else if raw := strings.TrimSpace(os.Getenv("ARTEX_OTEL_TIMEOUT_SEC")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			timeout = time.Duration(sec) * time.Second
		}
	}
	return Config{
		Disabled:       disabled,
		Exporter:       exporter,
		Endpoint:       endpoint,
		Timeout:        timeout,
		ServiceVersion: firstNonEmptyEnv("ARTEX_VERSION", "POJUN_VERSION"),
	}
}

// Init installs the OTLP/HTTP tracer provider when explicitly enabled by env.
// Safe to call repeatedly; later calls are no-ops.
func Init(ctx context.Context) {
	initOnce.Do(func() {
		_ = InitWithConfig(ctx, ConfigFromEnv())
	})
}

// InitWithConfig installs an OTLP/HTTP tracer provider from cfg. If disabled or
// neither exporter=="otlp" nor an endpoint is set, it leaves the no-op provider
// untouched and returns nil.
func InitWithConfig(ctx context.Context, cfg Config) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Disabled || strings.EqualFold(strings.TrimSpace(cfg.Exporter), "none") {
		return nil
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	exporter := strings.ToLower(strings.TrimSpace(cfg.Exporter))
	if exporter != "otlp" && endpoint == "" {
		return nil
	}

	var opts []otlptracehttp.Option
	if endpoint != "" {
		if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
			opts = append(opts, otlptracehttp.WithEndpointURL(endpoint))
		} else {
			opts = append(opts, otlptracehttp.WithEndpoint(endpoint))
		}
	}
	if cfg.Timeout > 0 {
		opts = append(opts, otlptracehttp.WithTimeout(cfg.Timeout))
	}

	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return err
	}
	res, err := resource.New(ctx, resource.WithAttributes(
		attribute.String("service.name", "artex"),
		attribute.String("service.version", strings.TrimSpace(cfg.ServiceVersion)),
	))
	if err != nil {
		res = resource.Empty()
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(1))),
	)

	mu.Lock()
	prev := tracerProvider
	tracerProvider = tp
	active.Store(true)
	otel.SetTracerProvider(tp)
	mu.Unlock()

	if prev != nil {
		_ = prev.Shutdown(ctx)
	}
	return nil
}

// Enabled reports whether an exporter was installed (diagnostics only).
func Enabled() bool {
	return active.Load()
}

// ForceFlush flushes pending spans without tearing down the tracer provider.
func ForceFlush(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	mu.Lock()
	tp := tracerProvider
	mu.Unlock()
	if tp == nil {
		return nil
	}
	return tp.ForceFlush(ctx)
}

// Shutdown flushes pending spans and shuts down the installed tracer provider.
func Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	mu.Lock()
	tp := tracerProvider
	tracerProvider = nil
	active.Store(false)
	if tp != nil {
		otel.SetTracerProvider(defaultGlobalTP)
	}
	mu.Unlock()
	if tp == nil {
		return nil
	}
	return tp.Shutdown(ctx)
}

// Start begins a span. With the default no-op provider this allocates zero heap
// objects and returns immediately without blocking.
func Start(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	if !active.Load() && otel.GetTracerProvider() == defaultGlobalTP {
		return ctx, noopSpan
	}
	return startRecording(ctx, name, attrs)
}

func startRecording(ctx context.Context, name string, attrs []attribute.KeyValue) (context.Context, trace.Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(attrs) == 0 {
		return otel.Tracer(tracerName).Start(ctx, name)
	}
	copied := make([]attribute.KeyValue, len(attrs))
	copy(copied, attrs)
	return otel.Tracer(tracerName).Start(ctx, name, trace.WithAttributes(copied...))
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}
