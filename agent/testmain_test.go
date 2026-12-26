package agent

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pgtest"
)

// TestMain holds the cross-package PostgreSQL suite lock (see
// internal/pgtest) for the entire agent test suite so parallel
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
