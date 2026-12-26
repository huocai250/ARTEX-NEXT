// Package pgtest serializes PostgreSQL-backed test suites across packages.
//
// Several packages (agent, db, evidence, llmrec, server) run against one
// shared test database under `go test ./...`, which executes package test
// binaries in parallel. Without serialization they race each other:
// cross-package DELETE cleanup removes rows another suite just created, and
// one suite's db.Open schema DDL (AccessExclusiveLock, table by table)
// deadlocks against another suite's ordinary reads/writes.
//
// LockSuite takes the shared advisory lock (7337741002) for the whole suite.
// It first creates the target database if needed — on a fresh CI database
// the lock connection cannot even ping until the database exists, and
// letting each suite race db.Open's create+DDL unlocked reintroduces exactly
// the deadlock above. The lock is pinned to one checked-out connection:
// pg_advisory_lock is session-level, so running it through a *sql.DB pool
// can lock one pooled session and unlock (or lose) another.
package pgtest

import (
	"context"
	"database/sql"
	"net/url"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// SuiteLockKey is the cross-package test-suite advisory lock key.
// 7337741001 is the schema-migration lock and 7337741003 the company-scope
// mutation lock; do not reuse those here.
const SuiteLockKey int64 = 7337741002

// LockSuite ensures the DSN's database exists, then blocks until this suite
// holds the shared advisory lock. The returned release func unlocks and
// closes the pinned connection. ok=false means PostgreSQL is unreachable;
// the caller should run the suite anyway and let DB-backed tests skip/fail
// on their own terms, matching the historical TestMain behavior.
func LockSuite(dsn string) (release func(), ok bool) {
	ensureDatabase(dsn)
	pool, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, false
	}
	conn, err := pool.Conn(context.Background())
	if err != nil {
		_ = pool.Close()
		return nil, false
	}
	if err := conn.PingContext(context.Background()); err != nil {
		_ = conn.Close()
		_ = pool.Close()
		return nil, false
	}
	if _, err := conn.ExecContext(context.Background(),
		`SELECT pg_advisory_lock($1)`, SuiteLockKey); err != nil {
		_ = conn.Close()
		_ = pool.Close()
		return nil, false
	}
	return func() {
		_, _ = conn.ExecContext(context.Background(),
			`SELECT pg_advisory_unlock($1)`, SuiteLockKey)
		_ = conn.Close()
		_ = pool.Close()
	}, true
}

// ensureDatabase creates the DSN's database via the postgres maintenance
// database when it does not exist yet. Best-effort: any failure is left for
// the lock connection / db.Open to surface with a clearer error. A
// concurrent creator losing the race gets duplicate_database, which is fine.
func ensureDatabase(dsn string) {
	u, err := url.Parse(dsn)
	if err != nil {
		return
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return
	}
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return
	}
	defer admin.Close() //nolint:errcheck
	if err := admin.Ping(); err != nil {
		return
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		_, _ = admin.Exec(`CREATE DATABASE "` + strings.ReplaceAll(dbName, `"`, `""`) + `"`)
	}
}
