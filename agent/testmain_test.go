package agent

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	var tmpSecretDir string
	if os.Getenv("ARTEX_SECRET_DIR") == "" {
		if d, err := os.MkdirTemp("", "artex_test_secrets_*"); err == nil {
			tmpSecretDir = d
			_ = os.Setenv("ARTEX_SECRET_DIR", d)
		}
	}
	cleanupSecrets := func() {
		if tmpSecretDir != "" {
			_ = os.RemoveAll(tmpSecretDir)
		}
	}

	dsn, _, err := db.DSN()
	if err != nil {
		code := m.Run()
		cleanupSecrets()
		os.Exit(code)
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		code := m.Run()
		cleanupSecrets()
		os.Exit(code)
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		code := m.Run()
		cleanupSecrets()
		os.Exit(code)
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	code := m.Run()
	cleanupSecrets()
	os.Exit(code)
}
