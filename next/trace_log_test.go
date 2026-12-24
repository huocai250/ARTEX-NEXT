// Trace / 日志轮转 / 价格生效时间测试。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTraceIDContext(t *testing.T) {
	ctx, id := EnsureTrace(context.Background())
	if len(id) != 32 || TraceIDFromContext(ctx) != id {
		t.Fatalf("EnsureTrace 生成错误: %q", id)
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			t.Fatalf("trace ID 非 hex: %q", id)
		}
	}
	// 已有 ID 时复用，不换。
	ctx2, id2 := EnsureTrace(ctx)
	if id2 != id || TraceIDFromContext(ctx2) != id {
		t.Fatal("EnsureTrace 应复用已有 ID")
	}
	// 显式设置与空值不清除。
	if got := TraceIDFromContext(WithTraceID(ctx, "fixed-id")); got != "fixed-id" {
		t.Fatalf("WithTraceID 错误: %q", got)
	}
	if got := TraceIDFromContext(WithTraceID(ctx, "")); got != id {
		t.Fatalf("空 ID 不应清除已有: %q", got)
	}
	if TraceIDFromContext(nil) != "" {
		t.Fatal("nil ctx 应返回空")
	}
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		v := NewTraceID()
		if seen[v] {
			t.Fatalf("trace ID 重复: %q", v)
		}
		seen[v] = true
	}
}

func TestLoggerTraceID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "app.log")
	lg, err := NewFileLogger(path, slog.LevelInfo, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithTraceID(context.Background(), "trace-abc")
	lg.Info(ctx, "带 trace")
	lg.Info(context.Background(), "无 trace")
	lg.Info(ctx, "显式 trace", "trace_id", "explicit")
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("日志行数错误: %d\n%s", len(lines), raw)
	}
	if !strings.Contains(lines[0], `"trace_id":"trace-abc"`) {
		t.Fatalf("第一行缺 trace_id: %s", lines[0])
	}
	if strings.Contains(lines[1], "trace_id") {
		t.Fatalf("无 trace 的行不应带 trace_id: %s", lines[1])
	}
	if strings.Count(lines[2], `"trace_id"`) != 1 || !strings.Contains(lines[2], `"explicit"`) {
		t.Fatalf("显式 trace_id 不应重复: %s", lines[2])
	}
	if _, err := NewFileLogger("", slog.LevelInfo, 0, 0); err == nil {
		t.Fatal("空路径应报错")
	}
}

func TestRotatingWriterRotationAndBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	w := &RotatingWriter{Path: path, MaxBytes: 64, MaxBackups: 2}
	line := strings.Repeat("a", 31) + "\n" // 32 字节
	for i := 0; i < 2; i++ {               // 恰好填满 64，不轮转
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatal("未超限不应轮转")
	}
	// 再写多轮，验证备份链上限为 2。
	for i := 0; i < 10; i++ {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", ".1", ".2"} {
		st, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatalf("备份 %q 应存在: %v", suffix, err)
		}
		if st.Size() == 0 || st.Size() > 64 {
			t.Fatalf("文件 %q 大小异常: %d", suffix, st.Size())
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatal("备份数超过 MaxBackups=2")
	}
	// MaxBackups=0：轮转丢弃旧内容，只留当前文件。
	path0 := filepath.Join(dir, "zero.log")
	w0 := &RotatingWriter{Path: path0, MaxBytes: 32, MaxBackups: 0}
	for i := 0; i < 5; i++ {
		if _, err := w0.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	_ = w0.Close()
	if _, err := os.Stat(path0 + ".1"); !os.IsNotExist(err) {
		t.Fatal("MaxBackups=0 不应留备份")
	}
}

func TestRotatingWriterConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "conc.log")
	w := &RotatingWriter{Path: path, MaxBytes: 4096, MaxBackups: 3}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_, _ = fmt.Fprintf(w, "line-%d-%03d\n", g, i)
			}
		}(g)
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// 所有保留下来的行都应完整（无并发撕裂）。
	re := regexp.MustCompile(`^line-\d-\d{3}$`)
	total := 0
	for _, suffix := range []string{"", ".1", ".2", ".3"} {
		raw, err := os.ReadFile(path + suffix)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if l == "" {
				continue
			}
			total++
			if !re.MatchString(l) {
				t.Fatalf("日志行被撕裂: %q", l)
			}
		}
	}
	if total == 0 {
		t.Fatal("并发写入后无日志保留")
	}
	if _, err := os.Stat(path + ".4"); !os.IsNotExist(err) {
		t.Fatal("备份数超过 MaxBackups=3")
	}
}

func TestPriceTableEffectiveTime(t *testing.T) {
	jan := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	jun := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	nextYear := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	pt := NewPriceTable()
	// 乱序加入，验证按生效时间而非加入顺序选价。
	pt.Add(PriceEntry{Model: "m", InputPer1K: 0.5, OutputPer1K: 1.5, EffectiveFrom: nextYear})
	pt.Add(PriceEntry{Model: "m", InputPer1K: 1, OutputPer1K: 2, CachedPer1K: 0.1, EffectiveFrom: jan})
	pt.Add(PriceEntry{Model: "m", InputPer1K: 2, OutputPer1K: 4, CachedPer1K: 0.2, EffectiveFrom: jun})

	if _, ok := pt.PriceAt("m", jan.Add(-time.Hour)); ok {
		t.Fatal("首个价格生效前不应有价")
	}
	if e, ok := pt.PriceAt("m", jan); !ok || e.InputPer1K != 1 {
		t.Fatalf("生效时刻（含）应选新价: %+v %v", e, ok)
	}
	if e, _ := pt.PriceAt("m", jun.Add(-time.Second)); e.InputPer1K != 1 {
		t.Fatalf("6 月价生效前应仍是 1 月价: %+v", e)
	}
	if e, _ := pt.PriceAt("m", jun.Add(24*time.Hour)); e.InputPer1K != 2 {
		t.Fatalf("应选最新已生效价，未生效的明年价不选: %+v", e)
	}
	if _, ok := pt.PriceAt("unknown", jun); ok {
		t.Fatal("未知模型不应有价")
	}
	// 同生效时刻重复 Add 以后加者为准。
	pt.Add(PriceEntry{Model: "m", InputPer1K: 3, OutputPer1K: 6, EffectiveFrom: jun})
	if e, _ := pt.PriceAt("m", jun); e.InputPer1K != 3 {
		t.Fatalf("同生效时刻应以后加为准: %+v", e)
	}

	// 成本：输入 10000（缓存 4000）+ 输出 2000，按 1 月价：
	// 6000/1000*1 + 4000/1000*0.1 + 2000/1000*2 = 6 + 0.4 + 4 = 10.4
	u := Usage{InputTokens: 10000, OutputTokens: 2000, CachedTokens: 4000}
	if got := pt.CostAt("m", u, jan.Add(time.Hour)); math.Abs(got-10.4) > 1e-9 {
		t.Fatalf("成本计算错误: %v want 10.4", got)
	}
	if got := pt.CostAt("unknown", u, jan); got != 0 {
		t.Fatalf("无价模型成本应为 0: %v", got)
	}
	// CachedPer1K 未设置时缓存部分按输入价计（6 月修正价 Input=3, Output=6）：
	// 10000/1000*3 + 2000/1000*6 = 42
	if got := pt.CostAt("m", u, jun); math.Abs(got-42) > 1e-9 {
		t.Fatalf("缓存价未设置时口径错误: %v want 42", got)
	}
}

// V4.0 第十八章：日志自动关联 task_id/agent_id/category。
func TestLoggerTaskAgentCategory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	lg, err := NewFileLogger(path, slog.LevelInfo, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithAgentID(WithTaskID(WithTraceID(context.Background(), "tr-1"), "task-9"), "advisor")
	lg.WithCategory(LogLLM).Info(ctx, "llm 请求")
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"trace_id":"tr-1"`, `"task_id":"task-9"`,
		`"agent_id":"advisor"`, `"category":"llm"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("日志缺 %s: %s", want, raw)
		}
	}
	if TaskIDFromContext(ctx) != "task-9" || AgentIDFromContext(ctx) != "advisor" {
		t.Fatal("task/agent ctx 往返错误")
	}
}

// V4.0 9.3：缓存写入价、货币单位、特殊计费项、无价未知。
func TestPriceTableCacheWriteCurrencyExtra(t *testing.T) {
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	pt := NewPriceTable()
	pt.Add(PriceEntry{
		Model: "m", Currency: "CNY", EffectiveFrom: at.Add(-time.Hour),
		InputPer1K: 1, OutputPer1K: 2, CachedPer1K: 0.1, CacheWritePer1K: 1.25,
		ExtraFixedPerRequest: map[string]float64{"search": 0.05},
	})
	// 输入总量 10000 = 普通 5000 + 缓存读 4000 + 缓存写 1000；输出 2000。
	// 5*1 + 4*0.1 + 1*1.25 + 2*2 + 0.05 = 5 + 0.4 + 1.25 + 4 + 0.05 = 10.7
	u := Usage{InputTokens: 10000, OutputTokens: 2000, CachedTokens: 4000, CacheWriteTokens: 1000}
	cost, ok := pt.CostAtKnown("m", u, at)
	if !ok || math.Abs(cost-10.7) > 1e-9 {
		t.Fatalf("成本错误: %v ok=%v want 10.7", cost, ok)
	}
	if e, _ := pt.PriceAt("m", at); e.Currency != "CNY" {
		t.Fatalf("货币单位丢失: %+v", e)
	}
	if _, ok := pt.CostAtKnown("no-price", u, at); ok {
		t.Fatal("无可靠价格时必须报未知，不得伪造费用")
	}
}
