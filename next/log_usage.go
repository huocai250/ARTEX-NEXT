package next

import (
	"context"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// 统一日志：log/slog 结构化输出 + 敏感信息脱敏（密钥/令牌永不落日志）。

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}`),
	// Allow a closing key quote and an opening value quote so credentials in
	// JSON/form-style diagnostic payloads (e.g. `"password":"hunter2"`) are
	// redacted without breaking the surrounding quoted form.
	regexp.MustCompile(`(?i)(api[_-]?key|authorization|password|secret|token)(["']?\s*[:=]\s*)(["']?)([^\s\"\',}]+)`),
}
var bareSecretPattern = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b`)

// Redact 只脱真实凭据/Key/令牌值；漏洞/证据/结果完整呈现不打码（用户口径）。
func Redact(s string) string {
	for i, re := range secretPatterns {
		if i == 0 {
			s = re.ReplaceAllString(s, "$1=***")
		} else {
			s = re.ReplaceAllString(s, "$1$2$3***")
		}
	}
	return bareSecretPattern.ReplaceAllString(s, "***")
}

// Logger 是带脱敏的结构化日志器。closer 非空时为文件日志器（见 NewFileLogger）；
// category 非空时每条日志自动带 category（V4.0 第十八章日志分类，见 WithCategory）。
type Logger struct {
	inner    *slog.Logger
	closer   io.Closer
	category LogCategory
}

func NewLogger(level slog.Level) *Logger {
	h := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	return &Logger{inner: slog.New(h)}
}

func (l *Logger) log(ctx context.Context, level slog.Level, msg string, attrs ...any) {
	if l == nil || l.inner == nil {
		return
	}
	clean := make([]any, len(attrs))
	for i, a := range attrs {
		if s, ok := a.(string); ok {
			clean[i] = Redact(s)
		} else {
			clean[i] = a
		}
	}
	// 自动关联 trace_id / task_id / agent_id / category（V4.0 第十八章）；
	// 调用方已显式给同名键时不重复。
	attach := func(key, val string) {
		if val == "" {
			return
		}
		for _, a := range attrs {
			if a == key {
				return
			}
		}
		clean = append(clean, key, val)
	}
	attach("trace_id", TraceIDFromContext(ctx))
	attach("task_id", TaskIDFromContext(ctx))
	attach("agent_id", AgentIDFromContext(ctx))
	attach("category", string(l.category))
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

// UsageRecord 是一条 token/成本记账（字段按 V4.0 9.2：Provider/Gateway/
// Model/Agent/Task ID/Input/Output/Cached Tokens/Duration/Retry Count/
// Status/Estimated Cost；Cached 在 Usage 内）。
type UsageRecord struct {
	TaskID     string
	Purpose    string
	Model      string
	Provider   string
	Gateway    string
	Agent      string
	Usage      Usage
	Cost       float64 // Estimated Cost；无可靠价格时为估算/未知，不得当实际费用展示
	Duration   time.Duration
	RetryCount int
	Status     string // 如 ok / error / rate_limited
	At         time.Time
}

// UsageSummary 是聚合结果。
type UsageSummary struct {
	Calls        int                      `json:"calls"`
	InputTokens  int                      `json:"input_tokens"`
	OutputTokens int                      `json:"output_tokens"`
	Cost         float64                  `json:"cost"`
	ByModel      map[string]*UsageSummary `json:"by_model,omitempty"`
	ByPurpose    map[string]*UsageSummary `json:"by_purpose,omitempty"`
}

// UsageTracker 是 Token 统计器，线程安全；Sink 可落库（next_usage 表）。
type UsageTracker struct {
	mu      sync.Mutex
	records []UsageRecord
	Sink    func(UsageRecord) error
	Logger  *Logger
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
		if err := t.Sink(r); err != nil && t.Logger != nil {
			// 记账落库失败不阻断主流程，但必须留痕可监控。
			t.Logger.WithCategory(LogLLM).Error(context.Background(),
				"usage sink failed", "model", r.Model, "error", err.Error())
		}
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
