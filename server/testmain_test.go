package server

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	vulnSyncDisabled = true
	if os.Getenv("ARTEX_SECRET_DIR") == "" {
		if secTmp, serr := os.MkdirTemp("", "artex-secrets-test-*"); serr == nil {
			_ = os.Setenv("ARTEX_SECRET_DIR", secTmp)
			defer func() { _ = os.RemoveAll(secTmp) }()
		}
	}
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
