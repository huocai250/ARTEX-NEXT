package server

import (
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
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

// skipIfNoDatabaseConfig skips the calling test when err reports that no
// PostgreSQL configuration exists at all (neither ARTEX_PG_DSN nor
// config.json database settings), which is the normal state on a bare
// checkout / CI runner without a database service. Any other error —
// including a configured DSN whose server is unreachable — is left for the
// caller to fail on, so a broken database setup never masquerades as a skip.
func skipIfNoDatabaseConfig(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, config.ErrNoDatabaseConfig) {
		t.Skipf("postgres not configured (%v) — skipping; set ARTEX_PG_DSN to run this test", err)
	}
}
