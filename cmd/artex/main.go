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
	"net/url"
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
	"github.com/Autumn-27/artex/hosttools"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/resource"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
	"github.com/Autumn-27/artex/telemetry"
	"github.com/Autumn-27/artex/tlsmgr"
	"github.com/Autumn-27/artex/traffic"
	"golang.org/x/net/http2"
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
		tlsMode            = flag.String("tls", "auto", "certificate mode override for this run: auto|off|selfsigned|import|acme (auto = persisted settings)")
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

	resource.Init(*dataDir)
	capSnap, _, _ := resource.Snapshot()
	log.Printf("[resource] 容量: CPU=%.2f 核 内存=%dMB 可用=%dMB 磁盘剩余=%dMB 负载=%.2f cgroup_v2=%v 容器=%v",
		capSnap.CPUCores, capSnap.MemTotal>>20, capSnap.MemAvailable>>20, capSnap.DiskFree>>20, capSnap.Load1, capSnap.CgroupV2, capSnap.InContainer)
	traffic.SetupProxyLog(*dataDir)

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
	telemetry.Init(ctx)

	// Initialize unified execution runner client (sidecar socket/TCP or local sandbox)
	// before startup env secrets are scrubbed from os.Environ().
	runner := sandbox.InitRunnerFromEnv()
	if runner.IsRemote() {
		log.Printf("[sandbox] execution broker wired to isolated remote runner")
		wireRemoteHostToolsProbe(runner)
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
	defer srv.Close()
	if m := strings.ToLower(strings.TrimSpace(*tlsMode)); m != "" && m != "auto" {
		if err := srv.OverrideTLSMode(m); err != nil {
			log.Fatalf("tls override %q: %v", m, err)
		}
	}
	listenAddr := srv.TLSEffectiveAddr(*addr)
	if !tlsEnabled {
		srv.EnsureTLS(ctx)
	}
	httpPort := extractListenPort(listenAddr, 8787)
	pgPort := 5432
	if dsn, _, derr := config.PostgresDSN(); derr == nil {
		pgPort = extractDSNPort(dsn, 5432)
	}
	controlPortsForAddr := func(addr string) []int {
		hp := extractListenPort(addr, httpPort)
		ports := []int{hp}
		if pgPort > 0 && pgPort != hp {
			ports = append(ports, pgPort)
		}
		if proxyPort := extractListenPort(*proxy, 8788); proxyPort > 0 && proxyPort != hp {
			ports = append(ports, proxyPort)
		}
		return ports
	}
	controlPorts := controlPortsForAddr(listenAddr)
	tm := srv.TLSManager()
	tlsModeValue := tlsmgr.ModeOff
	if tm != nil {
		tlsModeValue = tm.Settings().Mode
	}
	useManagedTLS := !tlsEnabled && tm != nil && tlsModeValue != tlsmgr.ModeOff
	srv.SetNetworkPosture(listenAddr, tlsEnabled || useManagedTLS, controlPorts...)
	// Scrub DB DSN, LLM keys, setup tokens, and runner credentials from os.Environ() now that
	// all runtime state is loaded into memory — no child process or PTY can inherit them.
	config.ScrubProcessSecrets()
	httpSrv := buildHTTPServer(listenAddr, srv.Handler(), config.Snapshot().Config.Server)
	startedTLS := false
	if tlsEnabled {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		go func() {
			log.Printf("ARTEX %s backend listening on https://%s (data=%s, workers=%d, tls=flag)", version, *addr, *dataDir, mgr.Workers())
			if serveErr := httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey); serveErr != nil && serveErr != http.ErrServerClosed {
				log.Fatalf("serve: %v", serveErr)
			}
		}()
		startedTLS = true
	} else if useManagedTLS {
		if _, cerr := tm.GetCertificate(nil); cerr != nil {
			log.Printf("[tls] 证书不可用，回落明文 HTTP：%v", cerr)
		} else {
			httpSrv.Handler = tlsmgr.RedirectHandler(srv.Handler(), listenAddr, tlsRedirectHosts(tm)...)
			httpSrv.TLSConfig = &tls.Config{
				GetCertificate: tm.GetCertificate,
				MinVersion:     tls.VersionTLS12,
				NextProtos:     []string{"h2", "http/1.1"},
			}
			ln, actualAddr, lerr := listenTCP(listenAddr, *addr)
			if lerr != nil {
				log.Fatalf("listen %s: %v", listenAddr, lerr)
			}
			if actualAddr != listenAddr {
				log.Printf("[tls] 监听 %s 失败，回退到启动参数 %s", listenAddr, actualAddr)
				listenAddr = actualAddr
				srv.SetNetworkPosture(listenAddr, tlsEnabled || useManagedTLS, controlPortsForAddr(listenAddr)...)
				httpSrv.Handler = tlsmgr.RedirectHandler(srv.Handler(), listenAddr, tlsRedirectHosts(tm)...)
			}
			sniff := &tlsmgr.SniffListener{Listener: ln, TLSConfig: httpSrv.TLSConfig}
			if err := http2.ConfigureServer(httpSrv, &http2.Server{}); err != nil {
				log.Printf("[tls] HTTP/2 配置失败（继续用 HTTP/1.1）：%v", err)
			}
			srv.SetTLSRuntime(listenAddr)
			tm.StartRenewLoop(ctx, func() (tlsmgr.Settings, bool) {
				return srv.TLSSettings(), true
			})
			log.Printf("ARTEX %s backend listening on https://%s (HTTPS+HTTP 同端口, data=%s, workers=%d)", version, listenAddr, *dataDir, mgr.Workers())
			go func() {
				if serveErr := httpSrv.Serve(sniff); serveErr != nil && serveErr != http.ErrServerClosed {
					log.Fatalf("serve: %v", serveErr)
				}
			}()
			startedTLS = true
		}
	}
	if !startedTLS {
		ln, actualAddr, lerr := listenTCP(listenAddr, *addr)
		if lerr != nil {
			log.Fatalf("listen %s: %v", listenAddr, lerr)
		}
		if actualAddr != listenAddr {
			listenAddr = actualAddr
			srv.SetNetworkPosture(listenAddr, false, controlPortsForAddr(listenAddr)...)
		}
		srv.SetPlainRuntime(listenAddr)
		log.Printf("ARTEX %s backend listening on http://%s (data=%s, workers=%d, tls=false)", version, listenAddr, *dataDir, mgr.Workers())
		go func() {
			if serveErr := httpSrv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
				log.Fatalf("serve: %v", serveErr)
			}
		}()
	}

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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), resolveShutdownTimeout(config.Snapshot().Config.Server))
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	srv.Close()
	_ = llmrec.CloseAll(shutdownCtx)
	_ = telemetry.Shutdown(shutdownCtx)
	return code
}

func tlsRedirectHosts(tm *tlsmgr.Manager) []string {
	if tm == nil {
		return nil
	}
	s := tm.Settings()
	out := append([]string(nil), s.ACME.Identifiers...)
	out = append(out, s.SelfSignedSANs...)
	if info := tm.CertInfo(); info != nil {
		out = append(out, info.SANs...)
	}
	return out
}

func listenTCP(primary, fallback string) (net.Listener, string, error) {
	ln, err := net.Listen("tcp", primary)
	if err == nil {
		return ln, primary, nil
	}
	if fallback != "" && fallback != primary {
		if ln2, err2 := net.Listen("tcp", fallback); err2 == nil {
			return ln2, fallback, nil
		}
	}
	return nil, primary, err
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

// wireRemoteHostToolsProbe routes hosttools.Inventory()/Summary() checks
// through the remote execution sidecar instead of the control-plane container.
func wireRemoteHostToolsProbe(runner sandbox.Runner) {
	hosttools.SetRemoteWhichFunc(func(bin string) bool {
		bin = strings.TrimSpace(bin)
		if bin == "" {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		res, err := runner.Exec(ctx, sandbox.ExecRequest{
			Program: "which",
			Args:    []string{bin},
			Timeout: 3 * time.Second,
		})
		return err == nil && res.ExitCode == 0 && strings.TrimSpace(res.Output) != ""
	})
	hosttools.SetRemoteDetectFunc(func(detect string) bool {
		kind, target, ok := strings.Cut(detect, ":")
		if !ok || target == "" {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		var req sandbox.ExecRequest
		req.Timeout = 4 * time.Second
		switch kind {
		case "path":
			req.Program = "test"
			req.Args = []string{"-e", target}
		case "dir":
			req.Program = "test"
			req.Args = []string{"-d", target}
		case "python":
			req.Program = "python3"
			req.Args = []string{"-c", "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec(" + strconv.Quote(target) + ") else 1)"}
		default:
			return false
		}
		res, err := runner.Exec(ctx, req)
		return err == nil && res.ExitCode == 0
	})
}

func extractDSNPort(dsn string, fallback int) int {
	raw := strings.TrimSpace(dsn)
	if raw == "" {
		return fallback
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			if pStr := strings.TrimSpace(u.Port()); pStr != "" {
				if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	for _, field := range strings.Fields(raw) {
		k, v, ok := strings.Cut(field, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "port") {
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if p, perr := strconv.Atoi(v); perr == nil && p > 0 && p <= 65535 {
				return p
			}
		}
	}
	return fallback
}

// buildHTTPServer constructs the HTTP server using config.ServerConfig overrides:
// positive values set seconds, negative values disable the timeout (0) for streaming
// endpoints, and 0 falls back to defaults (10s/30s/60s/120s).
func buildHTTPServer(addr string, handler http.Handler, cfg config.ServerConfig) *http.Server {
	readHeader := 10 * time.Second
	if cfg.ReadHeaderTimeoutSec > 0 {
		readHeader = time.Duration(cfg.ReadHeaderTimeoutSec) * time.Second
	}
	readTO := 30 * time.Second
	if cfg.ReadTimeoutSec < 0 {
		readTO = 0
	} else if cfg.ReadTimeoutSec > 0 {
		readTO = time.Duration(cfg.ReadTimeoutSec) * time.Second
	}
	writeTO := 60 * time.Second
	if cfg.WriteTimeoutSec < 0 {
		writeTO = 0
	} else if cfg.WriteTimeoutSec > 0 {
		writeTO = time.Duration(cfg.WriteTimeoutSec) * time.Second
	}
	idleTO := 120 * time.Second
	if cfg.IdleTimeoutSec < 0 {
		idleTO = 0
	} else if cfg.IdleTimeoutSec > 0 {
		idleTO = time.Duration(cfg.IdleTimeoutSec) * time.Second
	}
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: readHeader,
		ReadTimeout:       readTO,
		WriteTimeout:      writeTO,
		IdleTimeout:       idleTO,
		MaxHeaderBytes:    1 << 20,
	}
}

func resolveShutdownTimeout(cfg config.ServerConfig) time.Duration {
	if cfg.ShutdownTimeoutSec > 0 {
		return time.Duration(cfg.ShutdownTimeoutSec) * time.Second
	}
	return 5 * time.Second
}
