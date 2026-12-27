package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

// runRunner starts ARTEX in isolated execution-plane mode (no database, no LLM keys, no JWT secret).
func runRunner(args []string) int {
	baseData := strings.TrimSpace(os.Getenv("ARTEX_DATA_DIR"))
	if baseData == "" {
		baseData = config.BaseDir()
	}
	if strings.TrimSpace(baseData) == "" {
		baseData = "/app/data"
	}
	defaultWorkdir := filepath.Join(baseData, "tasks")
	defaultExtraRoots := strings.Join([]string{
		"/app/.artex_build",
		"/app/fuzz_workspace",
		filepath.Join(baseData, "uploads"),
		filepath.Join(baseData, "drafts"),
		filepath.Join(baseData, "sessions"),
		filepath.Join(baseData, "android_pulled"),
		filepath.Join(baseData, "rules"),
		filepath.Join(baseData, "playwright_sessions"),
		filepath.Join(baseData, "nuclei-templates"),
		filepath.Join(baseData, "payloadsallthethings"),
		"/tmp",
	}, ",")
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	listen := fs.String("listen", envOr("ARTEX_RUNNER_LISTEN", "unix:///run/artex/runner.sock"), "runner listen address (unix:///path or host:port)")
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
		_ = os.MkdirAll(dir, 0o755)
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
