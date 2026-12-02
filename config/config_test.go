package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestSecretDirAndScrubProcessSecrets(t *testing.T) {
	secRoot := filepath.Join(t.TempDir(), "secrets")
	t.Setenv("ARTEX_SECRET_DIR", secRoot)
	got := SecretDir()
	if got != secRoot {
		t.Fatalf("SecretDir() = %q, want %q", got, secRoot)
	}
	info, err := os.Stat(got)
	if err != nil {
		t.Fatalf("stat SecretDir: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("SecretDir is not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("SecretDir perms = %o, want 0700", info.Mode().Perm())
	}

	t.Setenv("ARTEX_PG_DSN", "postgres://secret/db")
	t.Setenv("OPENAI_API_KEY", "sk-secret-key")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("ARTEX_RUNNER_TOKEN", "runner-secret")
	t.Setenv("POSTGRES_PASSWORD", "pg-secret")

	ScrubProcessSecrets()

	for _, k := range []string{"ARTEX_PG_DSN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARTEX_RUNNER_TOKEN", "POSTGRES_PASSWORD"} {
		if v, exists := os.LookupEnv(k); exists || v != "" {
			t.Fatalf("expected %s to be scrubbed from process env, still got %q (exists=%v)", k, v, exists)
		}
	}
}
