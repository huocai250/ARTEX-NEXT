package llmrec

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/pgtest"
)

// TestMain holds the cross-package PostgreSQL suite lock (see
// internal/pgtest): the PG-backed test here calls db.Open, whose
// schema DDL deadlocks against other suites' writes when unlocked.
func TestMain(m *testing.M) {
	if dsn := os.Getenv("ARTEX_PG_DSN"); dsn != "" {
		if release, ok := pgtest.LockSuite(dsn); ok {
			defer release()
		}
	}
	os.Exit(m.Run())
}
