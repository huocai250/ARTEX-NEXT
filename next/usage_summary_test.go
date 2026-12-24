package next

// 用量合并口径单测（作者：火柴(huocai250)）：纯函数合并 + fake DB
// 验证 to_regclass 守卫、task_id 两表过滤与 SQL 口径（无真实 PG）。

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestMergeUsageSummary(t *testing.T) {
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	nextAgg := usageAgg{Calls: 2, Input: 100, Output: 50, CacheRead: 10,
		CacheWrite: 5, Errors: 1, Cost: 0.25, LatencySum: 300, LatencyRows: 2,
		TodayCalls: 1, TodayInput: 40, TodayOutput: 20}
	llmAgg := usageAgg{Calls: 3, Input: 1000, Output: 500, CacheRead: 700,
		CacheWrite: 60, Errors: 1, LatencySum: 900, LatencyRows: 3,
		TodayCalls: 2, TodayInput: 600, TodayOutput: 300}
	nextBy := []usageModelAgg{
		{Model: "m1", Calls: 2, Input: 100, Output: 50, Errors: 1,
			LatencySum: 300, LatencyRows: 2, LastAt: now.Add(-time.Hour), HasLastAt: true},
	}
	llmBy := []usageModelAgg{
		{Model: "m1", Profile: "", Calls: 1, Input: 200, Output: 100,
			LatencySum: 100, LatencyRows: 1, LastAt: now, HasLastAt: true},
		{Model: "m1", Profile: "prof-a", Calls: 2, Input: 800, Output: 400,
			Errors: 1, LatencySum: 800, LatencyRows: 2,
			LastAt: now.Add(-2 * time.Hour), HasLastAt: true},
	}
	var nextRecent, llmRecent []UsageRecent
	for i := 0; i < 8; i++ {
		llmRecent = append(llmRecent, UsageRecent{
			At: now.Add(-time.Duration(i) * time.Minute), Model: "m1",
			Source: "llm_usage", Status: "ok"})
		nextRecent = append(nextRecent, UsageRecent{
			At:    now.Add(-time.Duration(i)*time.Minute - 30*time.Second),
			Model: "m1", Source: "next_usage", Status: "ok"})
	}

	out := mergeUsageSummary(nextAgg, llmAgg, nextBy, llmBy, nextRecent, llmRecent)
	checks := map[string]any{
		"calls": int64(5), "input_tokens": int64(1100),
		"output_tokens": int64(550), "total_tokens": int64(1650),
		"cache_read": int64(710), "cache_write": int64(65),
		"errors": int64(2), "cost": 0.25, // cost 只来自 next_usage
		"today_calls": int64(3), "today_input_tokens": int64(640),
		"today_output_tokens": int64(320),
	}
	for k, want := range checks {
		if out[k] != want {
			t.Fatalf("%s=%v want %v", k, out[k], want)
		}
	}
	if got := out["avg_latency_ms"]; got != 240.0 { // (300+900)/(2+3)
		t.Fatalf("avg_latency_ms=%v want 240", got)
	}
	byModel := out["by_model"].([]UsageByModel)
	if len(byModel) != 2 {
		t.Fatalf("by_model len=%d want 2 (prof-a 独立，空 profile 合并): %+v", len(byModel), byModel)
	}
	// 按总量倒序：prof-a(1200) 在前，合并行 m1/""(450) 在后。
	if byModel[0].Profile != "prof-a" || byModel[0].Calls != 2 ||
		byModel[0].AvgLatencyMS != 400 || byModel[0].Errors != 1 {
		t.Fatalf("by_model[0]=%+v", byModel[0])
	}
	merged := byModel[1]
	if merged.Profile != "" || merged.Calls != 3 || merged.InputTokens != 300 ||
		merged.OutputTokens != 150 || merged.Errors != 1 ||
		merged.AvgLatencyMS != 133.3 { // (300+100)/(2+1)
		t.Fatalf("merged=%+v", merged)
	}
	if merged.LastAt == nil || !merged.LastAt.Equal(now) {
		t.Fatalf("merged last_at=%v want %v (取两表最大)", merged.LastAt, now)
	}
	recent := out["recent"].([]UsageRecent)
	if len(recent) != usageRecentLimit {
		t.Fatalf("recent len=%d want %d", len(recent), usageRecentLimit)
	}
	for i := 1; i < len(recent); i++ {
		if recent[i].At.After(recent[i-1].At) {
			t.Fatalf("recent 未按时间倒序: %+v", recent)
		}
	}
	if recent[0].Source != "llm_usage" {
		t.Fatalf("recent[0]=%+v", recent[0])
	}
	// 空数据：数组非 nil（JSON 输出 [] 不是 null），平均延迟 0。
	empty := mergeUsageSummary(usageAgg{}, usageAgg{}, nil, nil, nil, nil)
	if len(empty["by_model"].([]UsageByModel)) != 0 ||
		len(empty["recent"].([]UsageRecent)) != 0 ||
		empty["avg_latency_ms"] != 0.0 || empty["calls"] != int64(0) {
		t.Fatalf("empty=%+v", empty)
	}
}

// usageFakeDB 按 SQL 标记路由的 fake，记录查询与参数。
type usageFakeDB struct {
	llmPresent bool
	queries    []string
	args       [][]any
	now        time.Time
}

func (f *usageFakeDB) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return nil, nil
}
func (f *usageFakeDB) BeginTx(ctx context.Context, opts *sql.TxOptions) (TxI, error) {
	return nil, nil
}
func (f *usageFakeDB) QueryContext(ctx context.Context, q string, args ...any) (RowsI, error) {
	f.queries = append(f.queries, q)
	f.args = append(f.args, args)
	switch {
	case strings.Contains(q, "to_regclass"):
		return &fakeRows{data: [][]any{{f.llmPresent}}}, nil
	case strings.Contains(q, "FROM next_usage") && strings.Contains(q, "GROUP BY"):
		return &fakeRows{data: [][]any{
			{"m1", "", int64(2), int64(100), int64(50), int64(1),
				int64(300), int64(2), sql.NullTime{Time: f.now, Valid: true}},
		}}, nil
	case strings.Contains(q, "FROM llm_usage") && strings.Contains(q, "GROUP BY"):
		return &fakeRows{data: [][]any{
			{"m1", "prof-a", int64(3), int64(1000), int64(500), int64(1),
				int64(900), int64(3), sql.NullTime{Time: f.now, Valid: true}},
		}}, nil
	case strings.Contains(q, "FROM next_usage") && strings.Contains(q, "ORDER BY created_at DESC"):
		return &fakeRows{data: [][]any{
			{f.now.Add(-time.Minute), "m1", "prov", "advisor",
				int64(40), int64(20), int64(120), "ok"},
		}}, nil
	case strings.Contains(q, "FROM llm_usage") && strings.Contains(q, "ORDER BY ts DESC"):
		return &fakeRows{data: [][]any{
			{f.now, "m1", "prof-a", "worker",
				int64(600), int64(300), int64(300), "error"},
		}}, nil
	case strings.Contains(q, "FROM next_usage"):
		return &fakeRows{data: [][]any{
			{int64(2), int64(100), int64(50), int64(10), int64(5), int64(1),
				0.25, int64(300), int64(2), int64(1), int64(40), int64(20)},
		}}, nil
	case strings.Contains(q, "FROM llm_usage"):
		return &fakeRows{data: [][]any{
			{int64(3), int64(1000), int64(500), int64(700), int64(60), int64(1),
				0.0, int64(900), int64(3), int64(2), int64(600), int64(300)},
		}}, nil
	default:
		return &fakeRows{}, nil
	}
}

func TestUsageSummaryMergesBothTables(t *testing.T) {
	f := &usageFakeDB{llmPresent: true, now: time.Now()}
	s := &PGStore{DB: f}
	out, err := s.UsageSummary(context.Background(), "task-9")
	if err != nil {
		t.Fatal(err)
	}
	if out["calls"] != int64(5) || out["input_tokens"] != int64(1100) ||
		out["cost"] != 0.25 || out["llm_usage_present"] != true {
		t.Fatalf("out=%+v", out)
	}
	if len(out["by_model"].([]UsageByModel)) != 2 ||
		len(out["recent"].([]UsageRecent)) != 2 {
		t.Fatalf("by_model/recent=%+v %+v", out["by_model"], out["recent"])
	}
	recent := out["recent"].([]UsageRecent)
	if recent[0].Source != "llm_usage" || recent[0].Profile != "prof-a" ||
		recent[0].Worker != "worker" || recent[1].Source != "next_usage" {
		t.Fatalf("recent=%+v", recent)
	}
	// task_id 过滤两表都生效：除 to_regclass 外每条查询都带 task-9。
	llmQueries := 0
	for i, q := range f.queries {
		if strings.Contains(q, "to_regclass") {
			continue
		}
		if len(f.args[i]) != 1 || f.args[i][0] != "task-9" {
			t.Fatalf("query %q args=%v，未带 task_id 过滤", q, f.args[i])
		}
		if strings.Contains(q, "llm_usage") {
			llmQueries++
		}
	}
	if llmQueries != 3 { // 聚合 + by_model + recent
		t.Fatalf("llm_usage 查询数=%d want 3", llmQueries)
	}
}

func TestUsageSummaryWithoutLLMUsageTable(t *testing.T) {
	f := &usageFakeDB{llmPresent: false, now: time.Now()}
	s := &PGStore{DB: f}
	out, err := s.UsageSummary(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if out["calls"] != int64(2) || out["llm_usage_present"] != false ||
		out["today_calls"] != int64(1) {
		t.Fatalf("out=%+v", out)
	}
	for _, q := range f.queries {
		if strings.Contains(q, "FROM llm_usage") {
			t.Fatalf("llm_usage 不存在时不应查它: %q", q)
		}
	}
}

func TestUsageSummarySQLShape(t *testing.T) {
	// 口径守卫：today 用本地自然日、时间列 next=created_at/llm=ts、
	// task_id 过滤、llm 存在性 to_regclass、cost 只在 next 聚合。
	for _, q := range []string{usageNextAggSQL, usageLLMAggSQL,
		usageNextByModelSQL, usageLLMByModelSQL,
		usageNextRecentSQL, usageLLMRecentSQL} {
		if !strings.Contains(q, "($1='' OR task_id=$1)") {
			t.Fatalf("SQL 缺 task_id 过滤: %q", q)
		}
	}
	if !strings.Contains(usageLLMExistsSQL, "to_regclass('llm_usage')") {
		t.Fatalf("缺 to_regclass 守卫: %q", usageLLMExistsSQL)
	}
	if !strings.Contains(usageNextAggSQL, "created_at >= date_trunc('day', now())") ||
		!strings.Contains(usageLLMAggSQL, "ts >= date_trunc('day', now())") {
		t.Fatal("today 口径应为 date_trunc('day', now())（DB 会话时区自然日）")
	}
	if !strings.Contains(usageNextAggSQL, "sum(cost)") ||
		strings.Contains(usageLLMAggSQL, "sum(cost)") {
		t.Fatal("cost 只应来自 next_usage")
	}
	if !strings.Contains(usageLLMByModelSQL, "profile_name") ||
		!strings.Contains(usageLLMRecentSQL, "LIMIT 10") ||
		!strings.Contains(usageNextRecentSQL, "LIMIT 10") {
		t.Fatal("by_model/recent SQL 口径不对")
	}
}
