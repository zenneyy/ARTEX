// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "runner" {
		os.Exit(runRunner(os.Args[2:]))
	}
	os.Exit(run())
}

func isLoopbackBindAddr(addr string) bool {
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func extractListenPort(addr string, fallback int) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fallback
	}
	if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
		return p
	}
	return fallback
}

func run() int {
	var (
		addr               = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir            = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy              = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		tlsCert            = flag.String("tls-cert", os.Getenv("ARTEX_TLS_CERT"), "path to TLS certificate PEM (enables native HTTPS)")
		tlsKey             = flag.String("tls-key", os.Getenv("ARTEX_TLS_KEY"), "path to TLS private key PEM (enables native HTTPS)")
		proxyAllowNonLocal = flag.Bool("proxy-allow-nonlocal", os.Getenv("ARTEX_PROXY_ALLOW_NONLOCAL") == "1", "allow -proxy to bind non-loopback interfaces")
	)
	flag.Parse()

	tlsEnabled := strings.TrimSpace(*tlsCert) != "" && strings.TrimSpace(*tlsKey) != ""
	if *proxy != "" && !isLoopbackBindAddr(*proxy) && !*proxyAllowNonLocal {
		log.Fatalf("[SECURITY] refusing to bind recording proxy %q on non-loopback interface without -proxy-allow-nonlocal", *proxy)
	}
	if !isLoopbackBindAddr(*addr) && !tlsEnabled && os.Getenv("ARTEX_TRUST_PROXY") != "1" {
		log.Printf("[SECURITY WARNING] Web console bound to non-loopback %s without TLS (-tls-cert/-tls-key)! Terminate TLS via reverse proxy (set ARTEX_TRUST_PROXY=1) or bind 127.0.0.1:8787.", *addr)
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	// Initialize unified execution runner client (sidecar socket/TCP or local sandbox)
	// before startup env secrets are scrubbed from os.Environ().
	runner := sandbox.InitRunnerFromEnv()
	if runner.IsRemote() {
		log.Printf("[sandbox] execution broker wired to isolated remote runner")
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	secretDir := config.SecretDir()
	log.Printf("[config] skill 目录: %s, secret 目录: %s", skillDir, secretDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, secretDir)
	httpPort := extractListenPort(*addr, 8787)
	controlPorts := []int{httpPort, 5432}
	if proxyPort := extractListenPort(*proxy, 8788); proxyPort > 0 && proxyPort != httpPort {
		controlPorts = append(controlPorts, proxyPort)
	}
	srv.SetNetworkPosture(*addr, tlsEnabled, controlPorts...)
	// Scrub DB DSN, LLM keys, setup tokens, and runner credentials from os.Environ() now that
	// all runtime state is loaded into memory — no child process or PTY can inherit them.
	config.ScrubProcessSecrets()
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if tlsEnabled {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	go func() {
		scheme := "http"
		if tlsEnabled {
			scheme = "https"
		}
		log.Printf("ARTEX %s backend listening on %s://%s (data=%s, workers=%d, tls=%v)", version, scheme, *addr, *dataDir, mgr.Workers(), tlsEnabled)
		var serveErr error
		if tlsEnabled {
			serveErr = httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Fatalf("serve: %v", serveErr)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
