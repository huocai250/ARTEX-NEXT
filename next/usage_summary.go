package next

import (
	"context"
	"database/sql"
	"math"
	"sort"
	"time"
)

// 用量统计口径合并（作者：火柴(huocai250)，AGPL-3.0）：
// GET /api/next/usage 原来只查 next_usage（NEXT 子系统自己的记账），
// 主系统每次 LLM 调用记在 llm_usage（db/llm_usage.go，ts/task_id/
// worker/model/profile_name/latency_ms/input_tokens/output_tokens/
// cache_read/cache_write/status），页面因此全 0。本文件把两表合并：
//   - next_usage：created_at、cached_tokens/cache_write_tokens、
//     duration_ms、status、cost（cost 只来自此表，llm_usage 无成本列）；
//   - llm_usage：可能不存在（旧库/未启用主系统记账），先用
//     to_regclass 守卫，不存在时只报 next_usage，不报错；
//   - task_id 过滤两表都生效（空 = 全部）；
//   - today_* 为「今日」口径：ts/created_at >= date_trunc('day', now())，
//     即数据库会话时区（本地时区）的自然日零点，非 UTC 日。
// 聚合合并抽成纯函数 mergeUsageSummary，无 PG 环境也可单测。

// usageAgg 一张表的总量聚合（内部口径，含加权平均延迟所需的分子分母）。
type usageAgg struct {
	Calls       int64
	Input       int64
	Output      int64
	CacheRead   int64
	CacheWrite  int64
	Errors      int64
	Cost        float64 // 仅 next_usage 有
	LatencySum  int64   // latency>0 的行延迟之和（ms）
	LatencyRows int64   // latency>0 的行数（0/NULL 不拖低平均）
	TodayCalls  int64
	TodayInput  int64
	TodayOutput int64
}

// usageModelAgg 一张表按模型（llm_usage 再按 profile）聚合的一行。
type usageModelAgg struct {
	Model       string
	Profile     string // llm_usage=profile_name；next_usage 无 profile，恒 ""
	Calls       int64
	Input       int64
	Output      int64
	Errors      int64
	LatencySum  int64
	LatencyRows int64
	LastAt      time.Time
	HasLastAt   bool
}

// UsageByModel by_model 数组元素（两表合并后）。
type UsageByModel struct {
	Model        string     `json:"model"`
	Profile      string     `json:"profile"`
	Calls        int64      `json:"calls"`
	InputTokens  int64      `json:"input_tokens"`
	OutputTokens int64      `json:"output_tokens"`
	AvgLatencyMS float64    `json:"avg_latency_ms"`
	Errors       int64      `json:"errors"`
	LastAt       *time.Time `json:"last_at"`
}

// UsageRecent recent 数组元素（最近调用，两表合并后取前 10）。
type UsageRecent struct {
	At           time.Time `json:"at"`
	Model        string    `json:"model"`
	Profile      string    `json:"profile"` // llm_usage=profile_name；next_usage=provider
	Worker       string    `json:"worker"`  // llm_usage=worker；next_usage=agent（空时 purpose）
	InputTokens  int64     `json:"input_tokens"`
	OutputTokens int64     `json:"output_tokens"`
	LatencyMS    int64     `json:"latency_ms"`
	Status       string    `json:"status"`
	Source       string    `json:"source"` // llm_usage | next_usage
}

const usageRecentLimit = 10

// 错误口径：status 非空且不是 ok/success 即错误（next: error/
// rate_limited 等；llm_usage: error）。空 status 按非错误计。
const usageErrFilter = `lower(coalesce(status,'')) NOT IN ('','ok','success')`

const usageLLMExistsSQL = `SELECT to_regclass('llm_usage') IS NOT NULL`

// 延迟和显式 ::bigint：sum(bigint) 在 PG 返回 numeric，扫 int64 会失败。
// 总量聚合列序（两表一致，cost 列 llm_usage 恒 0 占位）：
// calls,input,output,cache_read,cache_write,errors,cost,
// latency_sum,latency_rows,today_calls,today_input,today_output
const usageNextAggSQL = `SELECT count(*),
	coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0),
	coalesce(sum(cached_tokens),0), coalesce(sum(cache_write_tokens),0),
	count(*) FILTER (WHERE ` + usageErrFilter + `),
	coalesce(sum(cost),0),
	coalesce(sum(duration_ms) FILTER (WHERE duration_ms>0),0)::bigint,
	count(*) FILTER (WHERE duration_ms>0),
	count(*) FILTER (WHERE created_at >= date_trunc('day', now())),
	coalesce(sum(input_tokens) FILTER (WHERE created_at >= date_trunc('day', now())),0),
	coalesce(sum(output_tokens) FILTER (WHERE created_at >= date_trunc('day', now())),0)
	FROM next_usage WHERE ($1='' OR task_id=$1)`

const usageLLMAggSQL = `SELECT count(*),
	coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0),
	coalesce(sum(cache_read),0), coalesce(sum(cache_write),0),
	count(*) FILTER (WHERE ` + usageErrFilter + `),
	0::double precision,
	coalesce(sum(latency_ms) FILTER (WHERE latency_ms>0),0)::bigint,
	count(*) FILTER (WHERE latency_ms>0),
	count(*) FILTER (WHERE ts >= date_trunc('day', now())),
	coalesce(sum(input_tokens) FILTER (WHERE ts >= date_trunc('day', now())),0),
	coalesce(sum(output_tokens) FILTER (WHERE ts >= date_trunc('day', now())),0)
	FROM llm_usage WHERE ($1='' OR task_id=$1)`

// by_model 列序：model,profile,calls,input,output,errors,
// latency_sum,latency_rows,last_at
const usageNextByModelSQL = `SELECT coalesce(nullif(model,''),'(unknown)'), '',
	count(*), coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0),
	count(*) FILTER (WHERE ` + usageErrFilter + `),
	coalesce(sum(duration_ms) FILTER (WHERE duration_ms>0),0)::bigint,
	count(*) FILTER (WHERE duration_ms>0), max(created_at)
	FROM next_usage WHERE ($1='' OR task_id=$1)
	GROUP BY coalesce(nullif(model,''),'(unknown)')`

const usageLLMByModelSQL = `SELECT coalesce(nullif(model,''),'(unknown)'),
	coalesce(profile_name,''),
	count(*), coalesce(sum(input_tokens),0), coalesce(sum(output_tokens),0),
	count(*) FILTER (WHERE ` + usageErrFilter + `),
	coalesce(sum(latency_ms) FILTER (WHERE latency_ms>0),0)::bigint,
	count(*) FILTER (WHERE latency_ms>0), max(ts)
	FROM llm_usage WHERE ($1='' OR task_id=$1)
	GROUP BY coalesce(nullif(model,''),'(unknown)'), coalesce(profile_name,'')`

// recent 列序：at,model,profile,worker,input,output,latency_ms,status
const usageNextRecentSQL = `SELECT created_at,
	coalesce(nullif(model,''),'(unknown)'), coalesce(provider,''),
	coalesce(nullif(agent,''), coalesce(purpose,'')),
	coalesce(input_tokens,0), coalesce(output_tokens,0),
	coalesce(duration_ms,0), coalesce(nullif(status,''),'ok')
	FROM next_usage WHERE ($1='' OR task_id=$1)
	ORDER BY created_at DESC LIMIT 10`

const usageLLMRecentSQL = `SELECT ts,
	coalesce(nullif(model,''),'(unknown)'), coalesce(profile_name,''),
	coalesce(worker,''),
	coalesce(input_tokens,0), coalesce(output_tokens,0),
	coalesce(latency_ms,0), coalesce(nullif(status,''),'ok')
	FROM llm_usage WHERE ($1='' OR task_id=$1)
	ORDER BY ts DESC LIMIT 10`

func avgLatencyMS(sum, rows int64) float64 {
	if rows <= 0 {
		return 0
	}
	return math.Round(float64(sum)/float64(rows)*10) / 10
}

// mergeUsageSummary 纯函数：合并两表聚合结果为接口响应。
// 旧字段 calls/input_tokens/output_tokens/cost 保留（数值改为两表
// 合并，cost 仍只来自 next_usage）；by_model 以 model+profile 为键
// 合并——next_usage profile 恒 ""，与 llm_usage 同模型空 profile 行
// 合并，其余 profile 行各自保留；recent 按时间倒序合并取前 10。
func mergeUsageSummary(nextAgg, llmAgg usageAgg,
	nextBy, llmBy []usageModelAgg,
	nextRecent, llmRecent []UsageRecent) map[string]any {
	calls := nextAgg.Calls + llmAgg.Calls
	input := nextAgg.Input + llmAgg.Input
	output := nextAgg.Output + llmAgg.Output

	byKey := map[string]*usageModelAgg{}
	var order []*usageModelAgg
	addModel := func(r usageModelAgg) {
		key := r.Model + "\x00" + r.Profile
		dst, ok := byKey[key]
		if !ok {
			cp := r
			dst = &cp
			byKey[key] = dst
			order = append(order, dst)
			return
		}
		dst.Calls += r.Calls
		dst.Input += r.Input
		dst.Output += r.Output
		dst.Errors += r.Errors
		dst.LatencySum += r.LatencySum
		dst.LatencyRows += r.LatencyRows
		if r.HasLastAt && (!dst.HasLastAt || r.LastAt.After(dst.LastAt)) {
			dst.LastAt, dst.HasLastAt = r.LastAt, true
		}
	}
	for _, r := range llmBy {
		addModel(r)
	}
	for _, r := range nextBy {
		addModel(r)
	}
	byModel := make([]UsageByModel, 0, len(order))
	for _, r := range order {
		row := UsageByModel{
			Model: r.Model, Profile: r.Profile, Calls: r.Calls,
			InputTokens: r.Input, OutputTokens: r.Output,
			AvgLatencyMS: avgLatencyMS(r.LatencySum, r.LatencyRows),
			Errors:       r.Errors,
		}
		if r.HasLastAt {
			at := r.LastAt
			row.LastAt = &at
		}
		byModel = append(byModel, row)
	}
	sort.Slice(byModel, func(i, j int) bool {
		ti, tj := byModel[i].InputTokens+byModel[i].OutputTokens,
			byModel[j].InputTokens+byModel[j].OutputTokens
		if ti != tj {
			return ti > tj
		}
		if byModel[i].Calls != byModel[j].Calls {
			return byModel[i].Calls > byModel[j].Calls
		}
		if byModel[i].Model != byModel[j].Model {
			return byModel[i].Model < byModel[j].Model
		}
		return byModel[i].Profile < byModel[j].Profile
	})

	recent := make([]UsageRecent, 0, len(nextRecent)+len(llmRecent))
	recent = append(recent, llmRecent...)
	recent = append(recent, nextRecent...)
	sort.SliceStable(recent, func(i, j int) bool {
		if !recent[i].At.Equal(recent[j].At) {
			return recent[i].At.After(recent[j].At)
		}
		if recent[i].Source != recent[j].Source {
			return recent[i].Source < recent[j].Source
		}
		return recent[i].Model < recent[j].Model
	})
	if len(recent) > usageRecentLimit {
		recent = recent[:usageRecentLimit]
	}

	return map[string]any{
		"calls":               calls,
		"input_tokens":        input,
		"output_tokens":       output,
		"total_tokens":        input + output,
		"cache_read":          nextAgg.CacheRead + llmAgg.CacheRead,
		"cache_write":         nextAgg.CacheWrite + llmAgg.CacheWrite,
		"errors":              nextAgg.Errors + llmAgg.Errors,
		"cost":                nextAgg.Cost, // 只来自 next_usage
		"avg_latency_ms":      avgLatencyMS(nextAgg.LatencySum+llmAgg.LatencySum, nextAgg.LatencyRows+llmAgg.LatencyRows),
		"today_calls":         nextAgg.TodayCalls + llmAgg.TodayCalls,
		"today_input_tokens":  nextAgg.TodayInput + llmAgg.TodayInput,
		"today_output_tokens": nextAgg.TodayOutput + llmAgg.TodayOutput,
		"by_model":            byModel,
		"recent":              recent,
	}
}

func (s *PGStore) usageAggRow(ctx context.Context, query, taskID string) (usageAgg, error) {
	rows, err := s.DB.QueryContext(ctx, query, taskID)
	if err != nil {
		return usageAgg{}, err
	}
	defer rows.Close()
	var a usageAgg
	if rows.Next() {
		if err := rows.Scan(&a.Calls, &a.Input, &a.Output, &a.CacheRead,
			&a.CacheWrite, &a.Errors, &a.Cost, &a.LatencySum, &a.LatencyRows,
			&a.TodayCalls, &a.TodayInput, &a.TodayOutput); err != nil {
			return usageAgg{}, err
		}
	}
	return a, rows.Err()
}

func (s *PGStore) usageByModelRows(ctx context.Context, query, taskID string) ([]usageModelAgg, error) {
	rows, err := s.DB.QueryContext(ctx, query, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []usageModelAgg{}
	for rows.Next() {
		var r usageModelAgg
		var last sql.NullTime
		if err := rows.Scan(&r.Model, &r.Profile, &r.Calls, &r.Input,
			&r.Output, &r.Errors, &r.LatencySum, &r.LatencyRows, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			r.LastAt, r.HasLastAt = last.Time, true
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) usageRecentRows(ctx context.Context, query, taskID, source string) ([]UsageRecent, error) {
	rows, err := s.DB.QueryContext(ctx, query, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UsageRecent{}
	for rows.Next() {
		var r UsageRecent
		if err := rows.Scan(&r.At, &r.Model, &r.Profile, &r.Worker,
			&r.InputTokens, &r.OutputTokens, &r.LatencyMS, &r.Status); err != nil {
			return nil, err
		}
		r.Source = source
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsageSummary 合并 next_usage + llm_usage（存在时）用量统计。
// taskID 为空统计全部；非空两表都按 task_id 过滤。
// today_* 按数据库会话时区自然日（date_trunc('day', now())）。
func (s *PGStore) UsageSummary(ctx context.Context, taskID string) (map[string]any, error) {
	nextAgg, err := s.usageAggRow(ctx, usageNextAggSQL, taskID)
	if err != nil {
		return nil, err
	}
	nextBy, err := s.usageByModelRows(ctx, usageNextByModelSQL, taskID)
	if err != nil {
		return nil, err
	}
	nextRecent, err := s.usageRecentRows(ctx, usageNextRecentSQL, taskID, "next_usage")
	if err != nil {
		return nil, err
	}

	// llm_usage 可能不存在（主系统记账表未建）：to_regclass 守卫，
	// 不存在时只报 next_usage 并明示 llm_usage_present=false。
	llmPresent := false
	rows, err := s.DB.QueryContext(ctx, usageLLMExistsSQL)
	if err != nil {
		return nil, err
	}
	if rows.Next() {
		if err := rows.Scan(&llmPresent); err != nil {
			rows.Close()
			return nil, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var llmAgg usageAgg
	llmBy := []usageModelAgg{}
	llmRecent := []UsageRecent{}
	if llmPresent {
		if llmAgg, err = s.usageAggRow(ctx, usageLLMAggSQL, taskID); err != nil {
			return nil, err
		}
		if llmBy, err = s.usageByModelRows(ctx, usageLLMByModelSQL, taskID); err != nil {
			return nil, err
		}
		if llmRecent, err = s.usageRecentRows(ctx, usageLLMRecentSQL, taskID, "llm_usage"); err != nil {
			return nil, err
		}
	}

	out := mergeUsageSummary(nextAgg, llmAgg, nextBy, llmBy, nextRecent, llmRecent)
	out["llm_usage_present"] = llmPresent
	return out, nil
}
