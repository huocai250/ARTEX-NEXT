package observability

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

// SlowRequest is one recorded request that exceeded the slow threshold.
type SlowRequest struct {
	At         time.Time `json:"at"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Status     int       `json:"status"`
	DurationMs float64   `json:"duration_ms"`
	Bytes      int64     `json:"bytes"`
	RequestID  string    `json:"request_id,omitempty"`
}

// HTTPStats is a point-in-time snapshot of the request recorder.
type HTTPStats struct {
	Total           uint64            `json:"total"`
	Slow            uint64            `json:"slow"`
	Errors          uint64            `json:"errors"` // status >= 500
	ByStatusClass   map[string]uint64 `json:"by_status_class"`
	P50Ms           float64           `json:"p50_ms"`
	P95Ms           float64           `json:"p95_ms"`
	P99Ms           float64           `json:"p99_ms"`
	SlowThresholdMs float64           `json:"slow_threshold_ms"`
	RecentSlow      []SlowRequest     `json:"recent_slow"`
}

const (
	recentSlowCap   = 100
	durationRingCap = 1024
)

// Recorder counts API requests, keeps a duration ring for percentiles and a
// bounded list of the most recent slow requests. It is safe for concurrent
// use; the zero value is not usable, use NewRecorder / DefaultRecorder.
type Recorder struct {
	mu        sync.Mutex
	threshold time.Duration
	total     uint64
	slow      uint64
	errors    uint64
	byClass   map[string]uint64
	durations []float64 // ring, ms
	durNext   int
	recent    []SlowRequest // newest last, capped
}

func NewRecorder(threshold time.Duration) *Recorder {
	if threshold <= 0 {
		threshold = time.Second
	}
	return &Recorder{threshold: threshold, byClass: map[string]uint64{}}
}

// ThresholdFromEnv reads ARTEX_SLOW_REQUEST_MS (default 1000).
func ThresholdFromEnv() time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_SLOW_REQUEST_MS"))); err == nil && n > 0 {
		return time.Duration(n) * time.Millisecond
	}
	return time.Second
}

var (
	defaultRecorderOnce sync.Once
	defaultRecorder     *Recorder
)

// DefaultRecorder is the process-wide recorder the server middleware feeds
// and the /api/observability/http endpoint reads.
func DefaultRecorder() *Recorder {
	defaultRecorderOnce.Do(func() {
		defaultRecorder = NewRecorder(ThresholdFromEnv())
	})
	return defaultRecorder
}

func (r *Recorder) record(sr SlowRequest, dur time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total++
	class := strconv.Itoa(sr.Status/100) + "xx"
	if sr.Status <= 0 {
		class = "0xx"
	}
	r.byClass[class]++
	if sr.Status >= 500 {
		r.errors++
	}
	ms := float64(dur) / float64(time.Millisecond)
	if len(r.durations) < durationRingCap {
		r.durations = append(r.durations, ms)
	} else {
		r.durations[r.durNext] = ms
		r.durNext = (r.durNext + 1) % durationRingCap
	}
	if dur >= r.threshold {
		r.slow++
		sr.DurationMs = ms
		r.recent = append(r.recent, sr)
		if len(r.recent) > recentSlowCap {
			r.recent = append([]SlowRequest(nil), r.recent[len(r.recent)-recentSlowCap:]...)
		}
	}
}

// Snapshot returns current counters, percentiles over the duration ring and
// the recent slow list (newest first).
func (r *Recorder) Snapshot() HTTPStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := HTTPStats{
		Total: r.total, Slow: r.slow, Errors: r.errors,
		ByStatusClass:   make(map[string]uint64, len(r.byClass)),
		SlowThresholdMs: float64(r.threshold) / float64(time.Millisecond),
		RecentSlow:      []SlowRequest{},
	}
	for k, v := range r.byClass {
		st.ByStatusClass[k] = v
	}
	if len(r.durations) > 0 {
		sorted := append([]float64(nil), r.durations...)
		sort.Float64s(sorted)
		st.P50Ms = percentile(sorted, 0.50)
		st.P95Ms = percentile(sorted, 0.95)
		st.P99Ms = percentile(sorted, 0.99)
	}
	for i := len(r.recent) - 1; i >= 0; i-- {
		st.RecentSlow = append(st.RecentSlow, r.recent[i])
	}
	return st
}

func percentile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	// Nearest-rank: p95 of a small sample is (near) the max, not the median.
	idx := int(q*float64(len(sorted)) + 0.999999)
	if idx < 1 {
		idx = 1
	}
	if idx > len(sorted) {
		idx = len(sorted)
	}
	return sorted[idx-1]
}

// Middleware records every /api/* and /mcp request, logs slow requests at
// warn and 5xx at error (every request at info when ARTEX_LOG_HTTP=1), and
// injects the X-Request-Id response header value into the request context so
// downstream slog records carry request_id.
//
// Long-lived SSE streams are counted but never logged as "slow": their
// duration is the connection lifetime, not handler latency. Static frontend
// assets are skipped entirely.
func Middleware(next http.Handler) http.Handler {
	return MiddlewareWith(next, DefaultRecorder(), Component("http"))
}

// MiddlewareWith is Middleware with an explicit recorder/logger (tests).
func MiddlewareWith(next http.Handler, rec *Recorder, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Re-read on every request: the settings center can switch per-request
		// logging at runtime. Use the shared boolean dialect so on/true/yes and
		// off/false/no work just like the other switches in the product.
		logAll := config.BoolFromEnv("ARTEX_LOG_HTTP", false)
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/mcp" {
			next.ServeHTTP(w, r)
			return
		}
		if id := w.Header().Get("X-Request-Id"); id != "" {
			r = r.WithContext(WithRequestID(r.Context(), id))
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		dur := time.Since(start)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		sr := SlowRequest{
			At: start, Method: r.Method, Path: r.URL.Path, Status: status,
			Bytes: sw.bytes, RequestID: RequestIDFromContext(r.Context()),
		}
		rec.record(sr, dur)

		isStream := strings.HasSuffix(r.URL.Path, "/stream") ||
			strings.HasPrefix(sw.Header().Get("Content-Type"), "text/event-stream")
		attrs := []any{
			"method", r.Method, "path", r.URL.Path, "status", status,
			"duration_ms", float64(dur) / float64(time.Millisecond),
			"bytes", sw.bytes,
		}
		switch {
		case status >= 500:
			logger.ErrorContext(r.Context(), "http request failed", attrs...)
		case !isStream && dur >= rec.threshold:
			logger.WarnContext(r.Context(), "slow http request", attrs...)
		case logAll && !isStream:
			logger.InfoContext(r.Context(), "http request", attrs...)
		}
	})
}

// statusWriter captures status/bytes while preserving the optional
// interfaces handlers rely on (Flusher for SSE, Hijacker for websockets).
// Unwrap lets http.ResponseController reach the underlying writer.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return h.Hijack()
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
