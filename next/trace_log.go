// Trace 贯穿、日志文件轮转与带生效时间的模型价格表。作者：火柴(huocai250)
// 参考项目：ARTEX（日志/用量统计思路）；轮转与价格表为标准库重写，AGPL-3.0。
package next

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// --- Trace ID ---

type traceIDKey struct{}

// NewTraceID 生成 32 位 hex 的随机 trace ID（crypto/rand 16 字节）。
func NewTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand 实际不会失败；兜底保证 ID 非空且大概率唯一。
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// WithTraceID 把 trace ID 挂到 ctx 上。id 为空时原样返回 ctx（不清除已有 ID）。
func WithTraceID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, traceIDKey{}, id)
}

// TraceIDFromContext 取 ctx 上的 trace ID，无则返回 ""。ctx 为 nil 安全。
func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(traceIDKey{}).(string)
	return id
}

// EnsureTrace 保证 ctx 带 trace ID：已有则复用并返回原 ctx，
// 没有则生成新 ID 挂上。返回的 ID 与 ctx 内的恒一致。
func EnsureTrace(ctx context.Context) (context.Context, string) {
	if id := TraceIDFromContext(ctx); id != "" {
		return ctx, id
	}
	id := NewTraceID()
	return WithTraceID(ctx, id), id
}

// Task/Agent 关联（V4.0 第十八章：日志带 Task ID、Agent ID，
// 能够根据 Task ID 追踪完整执行链）。Logger 会自动附到每条日志。

type taskIDKey struct{}
type agentIDKey struct{}

func WithTaskID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDKey{}, id)
}

func TaskIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(taskIDKey{}).(string)
	return id
}

func WithAgentID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, agentIDKey{}, id)
}

func AgentIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(agentIDKey{}).(string)
	return id
}

// --- 日志轮转 ---

// RotatingWriter 是按大小轮转的文件 Writer，并发安全。
// 写入将使当前文件超过 MaxBytes 时先轮转：Path -> Path.1 -> Path.2 …，
// 只保留 MaxBackups 份备份（MaxBackups<=0 表示轮转时直接丢弃旧内容）。
// MaxBytes<=0 表示不轮转。单次写入大于 MaxBytes 时整段写入新文件，不截断。
// 必须以指针使用（内含互斥锁与文件句柄），用完 Close。
type RotatingWriter struct {
	Path       string
	MaxBytes   int64
	MaxBackups int

	mu   sync.Mutex
	file *os.File
	size int64
}

// openLocked 打开（或复用）当前文件并同步已有大小。调用方须持锁。
func (w *RotatingWriter) openLocked() error {
	if w.file != nil {
		return nil
	}
	if w.Path == "" {
		return errors.New("next: RotatingWriter Path 必填")
	}
	if dir := filepath.Dir(w.Path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(w.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.file, w.size = f, st.Size()
	return nil
}

// rotateLocked 关闭当前文件并把备份链整体后移一位。调用方须持锁。
func (w *RotatingWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file, w.size = nil, 0
	}
	if w.MaxBackups <= 0 {
		_ = os.Remove(w.Path)
		return w.openLocked()
	}
	_ = os.Remove(fmt.Sprintf("%s.%d", w.Path, w.MaxBackups))
	for i := w.MaxBackups - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", w.Path, i), fmt.Sprintf("%s.%d", w.Path, i+1))
	}
	if err := os.Rename(w.Path, w.Path+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return w.openLocked()
}

func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.openLocked(); err != nil {
		return 0, err
	}
	if w.MaxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.MaxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

// Close 关闭当前文件；之后再 Write 会重新打开（追加模式）。
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file, w.size = nil, 0
	return err
}

// NewFileLogger 创建写到轮转文件的结构化日志器（JSON、带脱敏与 trace_id）。
// 路径不可写在构造时即报错。用完调用 Logger.Close 释放文件。
func NewFileLogger(path string, level slog.Level, maxBytes int64, maxBackups int) (*Logger, error) {
	rw := &RotatingWriter{Path: path, MaxBytes: maxBytes, MaxBackups: maxBackups}
	rw.mu.Lock()
	err := rw.openLocked()
	rw.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("next: 打开日志文件失败: %w", err)
	}
	h := slog.NewJSONHandler(rw, &slog.HandlerOptions{Level: level})
	return &Logger{inner: slog.New(h), closer: rw}, nil
}

// WithCategory 返回带日志分类（系统/API/Agent/LLM/工具/任务/审批/审计/部署，
// V4.0 第十八章）的日志器副本，共享同一输出与轮转文件；每条日志自动带 category。
func (l *Logger) WithCategory(cat LogCategory) *Logger {
	if l == nil {
		return nil
	}
	cp := *l
	cp.category = cat
	return &cp
}

// Close 释放文件日志器的底层文件；stderr 日志器（NewLogger）为无操作。
func (l *Logger) Close() error {
	if l == nil || l.closer == nil {
		return nil
	}
	return l.closer.Close()
}

// --- 带生效时间的模型价格表 ---

// PriceEntry 是一条模型价格（V4.0 9.3 自定义价格表：输入/输出/缓存读取/
// 缓存写入/其他特殊计费项/货币单位/价格生效时间）。
// 单价均为每 1K token；EffectiveFrom 为生效时刻（含），零值表示自始生效。
type PriceEntry struct {
	Model           string
	InputPer1K      float64
	OutputPer1K     float64
	CachedPer1K     float64 // 缓存读取价
	CacheWritePer1K float64 // 缓存写入价
	// ExtraFixedPerRequest 是其他特殊计费项：计费项名 -> 每请求固定费用
	//（与 token 数无关的项，如按次计费的工具/检索费用）。
	ExtraFixedPerRequest map[string]float64
	Currency             string // 货币单位，如 USD / CNY；同一模型各条目应一致
	EffectiveFrom        time.Time
}

// PriceTable 按模型保存多条带生效时间的价格，查价时选「已生效中最新的一条」，
// 未生效条目不参与。并发安全，零值可用。
type PriceTable struct {
	mu      sync.RWMutex
	byModel map[string][]PriceEntry
}

func NewPriceTable() *PriceTable {
	return &PriceTable{byModel: map[string][]PriceEntry{}}
}

// Add 加入一条价格。Model 为空忽略；同模型同生效时刻重复 Add 以后加者为准。
func (t *PriceTable) Add(e PriceEntry) {
	if e.Model == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byModel == nil {
		t.byModel = map[string][]PriceEntry{}
	}
	entries := t.byModel[e.Model]
	for i, old := range entries {
		if old.EffectiveFrom.Equal(e.EffectiveFrom) {
			entries[i] = e
			t.byModel[e.Model] = entries
			return
		}
	}
	t.byModel[e.Model] = append(entries, e)
}

// PriceAt 返回 model 在 at 时刻生效的价格（EffectiveFrom <= at 中最新的一条）。
// at 为零值表示当前时间。无已生效条目时 ok=false。
func (t *PriceTable) PriceAt(model string, at time.Time) (PriceEntry, bool) {
	if t == nil {
		return PriceEntry{}, false
	}
	if at.IsZero() {
		at = time.Now()
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	var best PriceEntry
	found := false
	for _, e := range t.byModel[model] {
		if e.EffectiveFrom.After(at) {
			continue // 未生效，不选
		}
		if !found || e.EffectiveFrom.After(best.EffectiveFrom) {
			best, found = e, true
		}
	}
	return best, found
}

// CostAt 按 at 时刻生效的价格计算用量成本；无生效价格返回 0。
// 注意（V4.0 9.3）：没有可靠价格时应显示未知或估算、不得伪造实际费用，
// 因此展示层应优先用 CostAtKnown 区分「未知」与「确实为 0」。
func (t *PriceTable) CostAt(model string, u Usage, at time.Time) float64 {
	cost, _ := t.CostAtKnown(model, u, at)
	return cost
}

// CostAtKnown 同 CostAt，但无生效价格时 ok=false（成本未知，不是免费）。
// 用量口径见 Usage：CachedTokens/CacheWriteTokens 为 InputTokens 子集，
// 非缓存输入按 InputPer1K、缓存读取按 CachedPer1K、缓存写入按
// CacheWritePer1K 计；缓存价未设置（0）时该部分按 InputPer1K 计
// （与 registry.ModelInfo.Cost 忽略缓存折扣的口径一致），
// 另加 ExtraFixedPerRequest 各特殊计费项的每请求固定费用。
// 返回金额的货币单位为所选 PriceEntry.Currency。
func (t *PriceTable) CostAtKnown(model string, u Usage, at time.Time) (float64, bool) {
	e, ok := t.PriceAt(model, at)
	if !ok {
		return 0, false
	}
	clamp := func(n int) int {
		if n < 0 {
			return 0
		}
		if n > u.InputTokens {
			return u.InputTokens
		}
		return n
	}
	cached := clamp(u.CachedTokens)
	cacheWrite := clamp(u.CacheWriteTokens)
	plain := u.InputTokens - cached - cacheWrite
	if plain < 0 {
		plain = 0
	}
	cachedPrice := e.CachedPer1K
	if cachedPrice == 0 {
		cachedPrice = e.InputPer1K
	}
	cacheWritePrice := e.CacheWritePer1K
	if cacheWritePrice == 0 {
		cacheWritePrice = e.InputPer1K
	}
	cost := float64(plain)/1000*e.InputPer1K +
		float64(cached)/1000*cachedPrice +
		float64(cacheWrite)/1000*cacheWritePrice +
		float64(u.OutputTokens)/1000*e.OutputPer1K
	for _, v := range e.ExtraFixedPerRequest {
		cost += v
	}
	return cost, true
}
