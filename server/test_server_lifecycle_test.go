package server

import (
	"context"
	"testing"
)

// newTestServer starts a real Server and registers its shutdown with the test.
// Server.New launches task, scheduler, proxy and Next background loops that read
// process-wide agent hooks and use the Manager's database. A test that starts
// those loops with context.Background() and returns without cancelling them can
// race the next test's hook overrides/cleanup under -race. Cleanup is LIFO, so
// registering it after the Manager means this runs before the database closes.
func newTestServer(t *testing.T, m *Manager, skillDir, dataDir, keyDir string) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, skillDir, dataDir, keyDir)
	t.Cleanup(func() {
		cancel()
		s.Close()
	})
	return s
}
