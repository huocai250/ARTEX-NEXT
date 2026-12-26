package db

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/pgtest"
)

// TestMain holds the cross-package PostgreSQL suite lock (see
// internal/pgtest) for the entire db test suite so parallel
// `go test ./...` package binaries serialize on the shared test DB
// and avoid cross-package cleanup/DDL races.
func TestMain(m *testing.M) {
	dsn, _, err := DSN()
	if err != nil {
		// No DB configured — tests that need PG will skip themselves.
		os.Exit(m.Run())
	}
	if release, ok := pgtest.LockSuite(dsn); ok {
		defer release()
	}
	os.Exit(m.Run())
}
