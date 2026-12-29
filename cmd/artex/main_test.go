package main

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

func TestServerTimeoutsAndRunnerConfigOverrides(t *testing.T) {
	defSrv := buildHTTPServer("127.0.0.1:8787", http.NewServeMux(), config.ServerConfig{})
	if defSrv.ReadHeaderTimeout != 10*time.Second || defSrv.ReadTimeout != 30*time.Second ||
		defSrv.WriteTimeout != 60*time.Second || defSrv.IdleTimeout != 120*time.Second {
		t.Fatalf("unexpected default HTTP timeouts: %+v", defSrv)
	}
	if resolveShutdownTimeout(config.ServerConfig{}) != 5*time.Second {
		t.Fatalf("expected default 5s shutdown timeout")
	}

	customCfg := config.ServerConfig{
		ReadHeaderTimeoutSec: 15,
		ReadTimeoutSec:       90,
		WriteTimeoutSec:      180,
		IdleTimeoutSec:       300,
		ShutdownTimeoutSec:   20,
	}
	custSrv := buildHTTPServer("127.0.0.1:8787", http.NewServeMux(), customCfg)
	if custSrv.ReadHeaderTimeout != 15*time.Second || custSrv.ReadTimeout != 90*time.Second ||
		custSrv.WriteTimeout != 180*time.Second || custSrv.IdleTimeout != 300*time.Second {
		t.Fatalf("custom HTTP timeouts not applied: %+v", custSrv)
	}
	if resolveShutdownTimeout(customCfg) != 20*time.Second {
		t.Fatalf("custom shutdown timeout not applied")
	}

	unboundedSrv := buildHTTPServer("127.0.0.1:8787", http.NewServeMux(), config.ServerConfig{
		ReadTimeoutSec:  -1,
		WriteTimeoutSec: -1,
		IdleTimeoutSec:  -1,
	})
	if unboundedSrv.ReadTimeout != 0 || unboundedSrv.WriteTimeout != 0 || unboundedSrv.IdleTimeout != 0 {
		t.Fatalf("negative timeout overrides should disable timeouts (0), got %+v", unboundedSrv)
	}

	t.Setenv("ARTEX_DATA_DIR", "")
	_, defWorkdir, defExtra := resolveRunnerDefaults(nil)
	if !strings.HasSuffix(filepath.ToSlash(defWorkdir), "data/tasks") {
		t.Fatalf("nil snapshot workdir=%q should end with data/tasks", defWorkdir)
	}
	if strings.TrimSpace(defExtra) == "" {
		t.Fatalf("nil snapshot extra roots must not be empty")
	}

	t.Setenv("ARTEX_DATA_DIR", filepath.Join(t.TempDir(), "data"))
	snap := &config.RuntimeSnapshot{
		Config: config.Config{
			Runner: config.RunnerConfig{
				SocketPath:       "127.0.0.1:9999",
				BuildDir:         "/custom/build",
				FuzzWorkspaceDir: "/custom/fuzz",
				TempDir:          "/custom/tmp",
			},
		},
	}
	listen, workdir, extra := resolveRunnerDefaults(snap)
	if listen != "127.0.0.1:9999" || !strings.Contains(workdir, "tasks") {
		t.Fatalf("unexpected runner defaults: listen=%q workdir=%q", listen, workdir)
	}
	for _, want := range []string{"/custom/build", "/custom/fuzz", "/custom/tmp"} {
		if !strings.Contains(extra, want) {
			t.Fatalf("extra roots %q missing %q", extra, want)
		}
	}
}
