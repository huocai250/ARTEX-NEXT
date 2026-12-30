package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoggerJSONRedactionAndContext(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(Config{Level: slog.LevelDebug, Format: "json", Output: &buf})
	ctx := WithTaskID(WithRequestID(context.Background(), "req-123"), "task-9")
	l.InfoContext(ctx, "calling provider api_key=sk-1234567890abcdef",
		"component", "test", "api_key", "sk-secret-value", "model", "gpt-x",
		"authorization", "Bearer abcdefghij")
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("log line is not JSON: %v (%s)", err, buf.String())
	}
	if rec["request_id"] != "req-123" || rec["task_id"] != "task-9" {
		t.Fatalf("context ids missing: %v", rec)
	}
	if rec["api_key"] != "***" || rec["authorization"] != "***" {
		t.Fatalf("sensitive attrs not masked: %v", rec)
	}
	if strings.Contains(buf.String(), "sk-1234567890") || strings.Contains(buf.String(), "sk-secret") {
		t.Fatalf("secret leaked: %s", buf.String())
	}
	if rec["model"] != "gpt-x" || rec["level"] != "INFO" {
		t.Fatalf("unexpected record: %v", rec)
	}
}

func TestLoggerTextFormatAndLevel(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(Config{Level: slog.LevelWarn, Format: "text", Output: &buf})
	l.Info("should not appear")
	l.Warn("visible", "n", 1)
	out := buf.String()
	if strings.Contains(out, "should not appear") || !strings.Contains(out, "visible") {
		t.Fatalf("level filtering broken: %q", out)
	}
}

func TestMiddlewareSlowAndStats(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(Config{Level: slog.LevelDebug, Format: "json", Output: &buf})
	rec := NewRecorder(10 * time.Millisecond)
	h := MiddlewareWith(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/slow" {
			time.Sleep(30 * time.Millisecond)
		}
		if r.URL.Path == "/api/boom" {
			w.WriteHeader(500)
		}
		_, _ = w.Write([]byte("ok"))
	}), rec, logger)

	for _, path := range []string{"/api/fast", "/api/slow", "/api/boom", "/static/app.js"} {
		req := httptest.NewRequest("GET", path, nil)
		rw := httptest.NewRecorder()
		rw.Header().Set("X-Request-Id", "rid-1")
		h.ServeHTTP(rw, req)
	}
	st := rec.Snapshot()
	if st.Total != 3 {
		t.Fatalf("total=%d want 3 (static skipped)", st.Total)
	}
	if st.Slow != 1 || len(st.RecentSlow) != 1 || st.RecentSlow[0].Path != "/api/slow" {
		t.Fatalf("slow tracking wrong: %+v", st)
	}
	if st.Errors != 1 || st.ByStatusClass["5xx"] != 1 || st.ByStatusClass["2xx"] != 2 {
		t.Fatalf("status classes wrong: %+v", st)
	}
	if st.P95Ms < 25 {
		t.Fatalf("p95 should reflect slow request: %+v", st)
	}
	logs := buf.String()
	if !strings.Contains(logs, "slow http request") || !strings.Contains(logs, `"request_id":"rid-1"`) {
		t.Fatalf("slow log missing request_id: %s", logs)
	}
	if !strings.Contains(logs, "http request failed") {
		t.Fatalf("5xx log missing: %s", logs)
	}
}

func TestMiddlewareStreamNotSlowLogged(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(Config{Level: slog.LevelDebug, Format: "json", Output: &buf})
	rec := NewRecorder(time.Millisecond)
	h := MiddlewareWith(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: x\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(5 * time.Millisecond)
	}), rec, logger)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/logs/stream", nil))
	if strings.Contains(buf.String(), "slow http request") {
		t.Fatalf("SSE stream must not be slow-logged: %s", buf.String())
	}
	if rec.Snapshot().Total != 1 {
		t.Fatalf("stream should still be counted")
	}
}

func TestRegisterPprof(t *testing.T) {
	mux := http.NewServeMux()
	RegisterPprof(mux, "/api/debug/pprof")
	for _, path := range []string{"/api/debug/pprof/", "/api/debug/pprof/goroutine?debug=1", "/api/debug/pprof/heap"} {
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest("GET", path, nil))
		if rw.Code != 200 {
			t.Fatalf("%s -> %d", path, rw.Code)
		}
	}
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest("GET", "/api/debug/pprof/goroutine?debug=1", nil))
	if !strings.Contains(rw.Body.String(), "goroutine") {
		t.Fatalf("goroutine profile body unexpected: %.200s", rw.Body.String())
	}
}

func TestPriceBookEstimateAndPrefix(t *testing.T) {
	book := PriceBook{Currency: "USD", Models: map[string]ModelPrice{
		"gpt-x": {InputPerMillion: 2, OutputPerMillion: 10, CacheReadPerMillion: 0.2},
	}}
	cost, priced := book.Estimate("gpt-x-2026-01-01", TokenCounts{
		Input: 1_000_000, Output: 100_000, CacheRead: 1_000_000, CacheWrite: 500_000,
	})
	// 2 + 1 + 0.2 + cache-write falls back to input price 1 = 4.2
	if !priced || cost != 4.2 {
		t.Fatalf("cost=%v priced=%v want 4.2 true", cost, priced)
	}
	if _, priced := book.Estimate("unknown-model", TokenCounts{Input: 10}); priced {
		t.Fatalf("unknown model must be unpriced")
	}
}
