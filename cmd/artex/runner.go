package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

func resolveRunnerDefaults(snap *config.RuntimeSnapshot) (defaultListen, defaultWorkdir, defaultExtraRoots string) {
	var cfg config.Config
	if snap != nil {
		cfg = snap.Config
	}
	baseData := strings.TrimSpace(os.Getenv("ARTEX_DATA_DIR"))
	if baseData == "" && strings.TrimSpace(cfg.DataDir) != "" {
		baseData = strings.TrimSpace(cfg.DataDir)
	}
	if baseData == "" && snap != nil && strings.TrimSpace(snap.DataDir) != "" {
		baseData = strings.TrimSpace(snap.DataDir)
	}
	if baseData == "" {
		baseData = filepath.Join(config.BaseDir(), "data")
	}
	if strings.TrimSpace(baseData) == "" {
		if runtime.GOOS == "windows" {
			baseData = filepath.Join(".", "data")
		} else {
			baseData = "/app/data"
		}
	}

	hasAppRoot := false
	if runtime.GOOS != "windows" {
		if st, err := os.Stat("/app"); err == nil && st.IsDir() {
			hasAppRoot = true
		}
	}

	buildDir := strings.TrimSpace(cfg.Runner.BuildDir)
	if buildDir == "" {
		if hasAppRoot {
			buildDir = "/app/.artex_build"
		} else {
			buildDir = filepath.Join(baseData, ".artex_build")
		}
	}
	fuzzDir := strings.TrimSpace(cfg.Runner.FuzzWorkspaceDir)
	if fuzzDir == "" {
		if hasAppRoot {
			fuzzDir = "/app/fuzz_workspace"
		} else {
			fuzzDir = filepath.Join(baseData, "fuzz_workspace")
		}
	}
	tmpDir := strings.TrimSpace(cfg.Runner.TempDir)
	if tmpDir == "" {
		tmpDir = os.TempDir()
		if tmpDir == "" {
			tmpDir = "/tmp"
		}
	}

	defaultListen = strings.TrimSpace(cfg.Runner.SocketPath)
	if defaultListen == "" {
		if runtime.GOOS == "windows" {
			defaultListen = "127.0.0.1:8789"
		} else {
			defaultListen = "unix:///run/artex/runner.sock"
		}
	}

	defaultWorkdir = filepath.Join(baseData, "tasks")
	defaultExtraRoots = strings.Join([]string{
		buildDir,
		fuzzDir,
		filepath.Join(baseData, "uploads"),
		filepath.Join(baseData, "drafts"),
		filepath.Join(baseData, "sessions"),
		filepath.Join(baseData, "android_pulled"),
		filepath.Join(baseData, "rules"),
		filepath.Join(baseData, "playwright_sessions"),
		filepath.Join(baseData, "nuclei-templates"),
		filepath.Join(baseData, "payloadsallthethings"),
		tmpDir,
	}, ",")
	return defaultListen, defaultWorkdir, defaultExtraRoots
}

// runRunner starts ARTEX in isolated execution-plane mode (no database, no LLM keys, no JWT secret).
func runRunner(args []string) int {
	defaultListen, defaultWorkdir, defaultExtraRoots := resolveRunnerDefaults(config.Snapshot())
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	listen := fs.String("listen", envOr("ARTEX_RUNNER_LISTEN", defaultListen), "runner listen address (unix:///path or host:port)")
	workdir := fs.String("workdir", envOr("ARTEX_RUNNER_WORKDIR", defaultWorkdir), "confined execution workspace root")
	extraRoots := fs.String("extra-roots", envOr("ARTEX_RUNNER_EXTRA_ROOTS", defaultExtraRoots), "comma-separated additional allowed working roots")
	token := fs.String("token", os.Getenv("ARTEX_RUNNER_TOKEN"), "bearer token required on runner RPC requests")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// Scrub any sensitive env vars immediately after reading -token / ARTEX_RUNNER_TOKEN.
	config.ScrubProcessSecrets()
	if strings.TrimSpace(*token) == "" {
		log.Printf("[runner] fatal: ARTEX_RUNNER_TOKEN / -token must be non-empty")
		return 2
	}

	roots := []string{filepath.Clean(*workdir)}
	for _, r := range strings.Split(*extraRoots, ",") {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			roots = append(roots, filepath.Clean(trimmed))
		}
	}
	for _, dir := range roots {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			log.Printf("[runner] warning: mkdir %s: %v", dir, err)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	log.Printf("[runner] ARTEX isolated execution runner listening on %s (roots=%v)", *listen, roots)
	if err := sandbox.ListenAndServeRunner(ctx, *listen, *token, roots...); err != nil {
		log.Printf("[runner] fatal: %v", err)
		return 1
	}
	return 0
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
