package server

import (
	"errors"
	"os"
	"testing"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pgtest"
)

// TestMain holds the cross-package PostgreSQL suite lock (see
// internal/pgtest) for the entire server test suite so parallel
// `go test ./...` package binaries serialize on the shared test DB.
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	if release, ok := pgtest.LockSuite(dsn); ok {
		defer release()
	}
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
