package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

// TestContextVariantsPropagateCancellation proves the *Context query variants
// really hand the caller's ctx to database/sql: with an already-cancelled ctx
// they must return context.Canceled immediately, without dialing. The DSN
// points at a port nothing listens on — if a variant silently used
// context.Background() (the old behavior), it would instead block on dialing
// and return a connection error, failing this test. No live PG needed.
func TestContextVariantsPropagateCancellation(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://artex:artex@127.0.0.1:1/artex?connect_timeout=30")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	d := &DB{DB: sqlDB}
	es := d.Exploration(1)
	as := d.Assets()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	calls := map[string]func() error{
		"HealthCheck":               func() error { return d.HealthCheck(ctx) },
		"ActivityListContext":       func() error { _, _, err := es.ActivityListContext(ctx, nil, 0, 10); return err },
		"ActivityPageContext":       func() error { _, _, err := es.ActivityPageContext(ctx, ActivitySessionFilter{}, 0, 10); return err },
		"ActivityMaxIDContext":      func() error { _, err := es.ActivityMaxIDContext(ctx); return err },
		"ActivityDetailContext":     func() error { _, err := es.ActivityDetailContext(ctx, 1); return err },
		"StatsContext":              func() error { _, err := es.StatsContext(ctx); return err },
		"CountByKindStateContext":   func() error { _, err := es.CountByKindStateContext(ctx, KindIntent, "running"); return err },
		"TokenStatsByWorkerContext": func() error { _, err := es.TokenStatsByWorkerContext(ctx); return err },
		"TokenDailyAllContext":      func() error { _, err := d.TokenDailyAllContext(ctx, 7); return err },
		"ConversationTokenSummariesContext": func() error {
			_, err := d.ConversationTokenSummariesContext(ctx)
			return err
		},
		"QueryByTypeContext":    func() error { _, err := as.QueryByTypeContext(ctx, "ip", 10, 0); return err },
		"QueryDSLContext":       func() error { _, err := as.QueryDSLContext(ctx, "id==1", "", 0, 10, 0); return err },
		"CountDSLContext":       func() error { _, err := as.CountDSLContext(ctx, "id==1", "", 0); return err },
		"CountsByTypeContext":   func() error { _, err := as.CountsByTypeContext(ctx); return err },
		"RecentLogsContext":     func() error { _, err := d.RecentLogsContext(ctx, 10); return err },
		"ListLogsBeforeContext": func() error { _, err := d.ListLogsBeforeContext(ctx, 10, 10); return err },
		"InsertLogContext":      func() error { _, err := d.InsertLogContext(ctx, "info", "t", "x"); return err },
		"DirectSourceStoresContext": func() error {
			_, err := es.DirectSourceStoresContext(ctx)
			return err
		},
		"ActivityListWithSourcesContext": func() error {
			_, _, err := es.ActivityListWithSourcesContext(ctx, 1, 0, 10)
			return err
		},
	}
	for name, call := range calls {
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s: err=%v, want context.Canceled (ctx not propagated?)", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: did not return within 5s on cancelled ctx", name)
		}
	}
}

// TestHealthCheckNilDB: a nil/unconfigured DB is unhealthy, never a panic or ok.
func TestHealthCheckNilDB(t *testing.T) {
	var d *DB
	if err := d.HealthCheck(context.Background()); err == nil {
		t.Fatal("nil DB HealthCheck returned nil")
	}
	if err := (&DB{}).HealthCheck(nil); err == nil {
		t.Fatal("empty DB HealthCheck returned nil")
	}
}
