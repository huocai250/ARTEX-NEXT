// Package observability is the shared structured-logging / HTTP-metrics /
// profiling / token-cost infrastructure for ARTEX.
//
// It deliberately has no dependency on db/server/next so every layer can
// import it without cycles. The next/ package keeps its own trace logger;
// this package is the process-wide slog setup for the main server, db and
// report paths.
//
// Configuration (environment):
//
//	ARTEX_LOG_LEVEL   debug|info|warn|error   (default info)
//	ARTEX_LOG_FORMAT  json|text               (default json)
//	ARTEX_LOG_OUTPUT  stderr|log              (default stderr; "log" forwards
//	                  each structured line through the std log package, so it
//	                  also lands in the UI log sink installed by
//	                  server.StartLogCapture)
//	ARTEX_SLOW_REQUEST_MS  slow-request threshold in ms (default 1000)
//	ARTEX_LOG_HTTP    1 = log every API request at info (default: only slow
//	                  requests and 5xx are logged; all are counted)
package observability

import (
	"context"
	"io"
	"log"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config controls the process-wide slog logger.
type Config struct {
	Level  slog.Level
	Format string // "json" (default) or "text"
	Output io.Writer
}

// ConfigFromEnv reads ARTEX_LOG_* from the environment. Unknown values fall
// back to the defaults instead of failing startup: logging config must never
// take the server down.
func ConfigFromEnv() Config {
	cfg := Config{Level: slog.LevelInfo, Format: "json", Output: os.Stderr}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LOG_LEVEL"))) {
	case "debug":
		cfg.Level = slog.LevelDebug
	case "warn", "warning":
		cfg.Level = slog.LevelWarn
	case "error":
		cfg.Level = slog.LevelError
	case "info", "":
	default:
		// Numeric levels (slog.Level is an int) are accepted as-is.
		if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_LOG_LEVEL"))); err == nil {
			cfg.Level = slog.Level(n)
		}
	}
	if f := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LOG_FORMAT"))); f == "text" {
		cfg.Format = "text"
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_LOG_OUTPUT")), "log") {
		cfg.Output = stdLogWriter{}
	}
	return cfg
}

// stdLogWriter forwards to whatever the std log package currently writes to
// (the UI log sink after server.StartLogCapture, stderr before that).
type stdLogWriter struct{}

func (stdLogWriter) Write(p []byte) (int, error) { return log.Writer().Write(p) }

// NewLogger builds a slog logger with credential redaction and automatic
// request_id/task_id attributes taken from the log call's context.
func NewLogger(cfg Config) *slog.Logger {
	out := cfg.Output
	if out == nil {
		out = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: cfg.Level, ReplaceAttr: replaceAttr}
	var h slog.Handler
	if cfg.Format == "text" {
		h = slog.NewTextHandler(out, opts)
	} else {
		h = slog.NewJSONHandler(out, opts)
	}
	return slog.New(&contextHandler{inner: h})
}

var (
	setupOnce sync.Once
	defaultMu sync.RWMutex
	defLogger *slog.Logger
)

// SetupDefault installs the env-configured logger as slog's default (once)
// and returns it. Safe to call from every entry point; later calls are no-ops
// so tests that build several handlers do not churn the global logger.
func SetupDefault() *slog.Logger {
	setupOnce.Do(func() {
		l := NewLogger(ConfigFromEnv())
		slog.SetDefault(l)
		defaultMu.Lock()
		defLogger = l
		defaultMu.Unlock()
	})
	return Default()
}

// Default returns the process logger, lazily creating the env-configured one
// if SetupDefault was never called (library/test use).
func Default() *slog.Logger {
	defaultMu.RLock()
	l := defLogger
	defaultMu.RUnlock()
	if l != nil {
		return l
	}
	return SetupDefault()
}

// Component returns a child logger tagged component=<name>, e.g.
// observability.Component("db").InfoContext(ctx, "...").
func Component(name string) *slog.Logger {
	return Default().With("component", name)
}

// --- context propagation -------------------------------------------------

type ctxKey int

const (
	ctxRequestID ctxKey = iota
	ctxTaskID
)

// WithRequestID / WithTaskID attach correlation ids that every slog record
// logged with that context picks up automatically.
func WithRequestID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxRequestID, id)
}

func WithTaskID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxTaskID, id)
}

func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(ctxRequestID).(string)
	return id
}

func TaskIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(ctxTaskID).(string)
	return id
}

// contextHandler injects request_id/task_id from the record's context.
type contextHandler struct{ inner slog.Handler }

func (h *contextHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := RequestIDFromContext(ctx); id != "" && !recordHas(r, "request_id") {
		r.AddAttrs(slog.String("request_id", id))
	}
	if id := TaskIDFromContext(ctx); id != "" && !recordHas(r, "task_id") {
		r.AddAttrs(slog.String("task_id", id))
	}
	return h.inner.Handle(ctx, r)
}

func (h *contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &contextHandler{inner: h.inner.WithAttrs(attrs)}
}

func (h *contextHandler) WithGroup(name string) slog.Handler {
	return &contextHandler{inner: h.inner.WithGroup(name)}
}

func recordHas(r slog.Record, key string) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			found = true
			return false
		}
		return true
	})
	return found
}

// --- redaction -----------------------------------------------------------

// sensitiveKeys are attribute names whose values never reach the log output.
// Matching is on the lower-cased key with -/_ removed, so api_key, apiKey
// and Api-Key all hit.
var sensitiveKeys = map[string]bool{
	"apikey": true, "authorization": true, "auth": true, "password": true,
	"passwd": true, "secret": true, "token": true, "accesstoken": true,
	"refreshtoken": true, "cookie": true, "setcookie": true,
	"proxyauthorization": true, "privatekey": true, "credential": true,
	"credentials": true, "session": true, "jwt": true,
}

var (
	bearerPattern     = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}`)
	kvSecretPattern   = regexp.MustCompile(`(?i)(api[_-]?key|authorization|password|secret|token)\s*[:=]\s*[^\s"',}]+`)
	bareSecretPattern = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`)
)

// Redact masks credential-looking substrings in free text. Only real
// credentials are masked; findings/evidence text is left intact.
func Redact(s string) string {
	s = bearerPattern.ReplaceAllString(s, "$1 ***")
	s = kvSecretPattern.ReplaceAllString(s, "$1=***")
	return bareSecretPattern.ReplaceAllString(s, "***")
}

func isSensitiveKey(key string) bool {
	k := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(key))
	return sensitiveKeys[k]
}

// replaceAttr is the slog ReplaceAttr hook: sensitive keys are masked,
// remaining string values and the message pass through Redact, and the time
// attribute is rendered RFC3339Nano for stable machine parsing.
func replaceAttr(_ []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey {
		if t, ok := a.Value.Any().(time.Time); ok {
			return slog.String(slog.TimeKey, t.Format(time.RFC3339Nano))
		}
		return a
	}
	if isSensitiveKey(a.Key) {
		return slog.String(a.Key, "***")
	}
	if a.Value.Kind() == slog.KindString {
		if red := Redact(a.Value.String()); red != a.Value.String() {
			return slog.String(a.Key, red)
		}
	}
	return a
}
