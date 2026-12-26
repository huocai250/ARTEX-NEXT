package evidence

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/pgtest"
)

// TestMain holds the cross-package PostgreSQL suite lock (see
// internal/pgtest) before any test opens the DB: db.Open re-applies
// schema DDL, which deadlocks against other suites' writes when it
// runs unlocked, so the lock must come first (pgtest also creates
// the database on a fresh server so the lock connection can ping).
func TestMain(m *testing.M) {
	if dsn := os.Getenv("ARTEX_PG_DSN"); dsn != "" {
		if release, ok := pgtest.LockSuite(dsn); ok {
			defer release()
		}
	}
	os.Exit(m.Run())
}
