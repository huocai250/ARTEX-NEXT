package next

import (
	"context"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// 统一日志：log/slog 结构化输出 + 敏感信息脱敏（密钥/令牌永不落日志）。

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(api[_-]?key|authorization|bearer|password|secret|token)\s*[:=]\s*\S+`),
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`),
}

// Redact 脱敏一段文本。
func Redact(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, "$1=***")
	}
	return s
}

// Logger 是带脱敏的结构化日志器。
type Logger struct{ inner *slog.Logger }

func NewLogger(level slog.Level) *Logger {
	h := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	return &Logger{inner: slog.New(h)}
}

func (l *Logger) log(ctx context.Context, level slog.Level, msg string, attrs ...any) {
	clean := make([]any, len(attrs))
	for i, a := range attrs {
		if s, ok := a.(string); ok {
			clean[i] = Redact(s)
		} else {
			clean[i] = a
		}
	}
	l.inner.Log(ctx, level, Redact(msg), clean...)
}

func (l *Logger) Info(ctx context.Context, msg string, attrs ...any) {
	l.log(ctx, slog.LevelInfo, msg, attrs...)
}
func (l *Logger) Warn(ctx context.Context, msg string, attrs ...any) {
	l.log(ctx, slog.LevelWarn, msg, attrs...)
}
func (l *Logger) Error(ctx context.Context, msg string, attrs ...any) {
	l.log(ctx, slog.LevelError, msg, attrs...)
}

// UsageRecord 是一条 token/成本记账。
type UsageRecord struct {
	TaskID   string
	Purpose  string
	Model    string
	Provider string
	Usage    Usage
	Cost     float64
	At       time.Time
}

// UsageSummary 是聚合结果。
type UsageSummary struct {
	Calls        int
	InputTokens  int
	OutputTokens int
	Cost         float64
	ByModel      map[string]*UsageSummary
	ByPurpose    map[string]*UsageSummary
}

// UsageTracker 是 Token 统计器，线程安全；Sink 可落库（next_usage 表）。
type UsageTracker struct {
	mu      sync.Mutex
	records []UsageRecord
	Sink    func(UsageRecord) error
}

func NewUsageTracker() *UsageTracker { return &UsageTracker{} }

func (t *UsageTracker) Record(r UsageRecord) {
	if r.At.IsZero() {
		r.At = time.Now()
	}
	t.mu.Lock()
	t.records = append(t.records, r)
	t.mu.Unlock()
	if t.Sink != nil {
		_ = t.Sink(r) // 记账落库失败不阻断主流程，上层可另行监控
	}
}

// Summary 聚合全部记录（taskID 为空表示全部任务）。
func (t *UsageTracker) Summary(taskID string) UsageSummary {
	t.mu.Lock()
	defer t.mu.Unlock()
	sum := UsageSummary{ByModel: map[string]*UsageSummary{}, ByPurpose: map[string]*UsageSummary{}}
	add := func(dst *UsageSummary, r UsageRecord) {
		dst.Calls++
		dst.InputTokens += r.Usage.InputTokens
		dst.OutputTokens += r.Usage.OutputTokens
		dst.Cost += r.Cost
	}
	for _, r := range t.records {
		if taskID != "" && r.TaskID != taskID {
			continue
		}
		add(&sum, r)
		if sum.ByModel[r.Model] == nil {
			sum.ByModel[r.Model] = &UsageSummary{}
		}
		add(sum.ByModel[r.Model], r)
		p := strings.TrimSpace(r.Purpose)
		if p == "" {
			p = "unknown"
		}
		if sum.ByPurpose[p] == nil {
			sum.ByPurpose[p] = &UsageSummary{}
		}
		add(sum.ByPurpose[p], r)
	}
	return sum
}
