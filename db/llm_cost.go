package db

import (
	"context"
	"sort"
	"time"

	"github.com/Autumn-27/artex/observability"
)

// Token cost summary over the always-on llm_usage ledger (see llm_usage.go).
// Two grouped queries total — one by (model, profile, worker), one by
// (day, model) — then all rollups and pricing happen in Go, so the endpoint
// cost does not grow with the number of profiles/workers (no N+1).
//
// Money comes from observability.PriceBook (ARTEX_MODEL_PRICES_JSON). Models
// without a configured price contribute tokens but no cost and are listed in
// UnpricedModels, so a missing price table reads as "unknown", never as 0.

// CostBucket is one aggregated slice (a model, profile, worker or day).
type CostBucket struct {
	Key              string  `json:"key"`
	Calls            int64   `json:"calls"`
	Errors           int64   `json:"errors"`
	Tasks            int64   `json:"tasks,omitempty"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	AvgLatencyMs     float64 `json:"avg_latency_ms,omitempty"`
	P95LatencyMs     float64 `json:"p95_latency_ms,omitempty"`
	Cost             float64 `json:"cost"`
	Priced           bool    `json:"priced"`
}

// TokenCostSummary is the full rollup for a time window.
type TokenCostSummary struct {
	Days           int          `json:"days"`
	Currency       string       `json:"currency"`
	GeneratedAt    time.Time    `json:"generated_at"`
	Total          CostBucket   `json:"total"`
	ByModel        []CostBucket `json:"by_model"`
	ByProfile      []CostBucket `json:"by_profile"`
	ByWorker       []CostBucket `json:"by_worker"`
	Daily          []CostBucket `json:"daily"` // key = YYYY-MM-DD (UTC)
	UnpricedModels []string     `json:"unpriced_models"`
	PricedModels   []string     `json:"priced_models"`
}

// costRow is one (model, profile, worker) group from the ledger.
type costRow struct {
	model, profile, worker        string
	calls, errors, tasks          int64
	input, output, cacheR, cacheW int64
	avgLatency, p95Latency        float64
}

// TokenCostSummary aggregates the last `days` days (default 30, cap 3650).
func (d *DB) TokenCostSummary(ctx context.Context, days int, book observability.PriceBook) (TokenCostSummary, error) {
	if days <= 0 {
		days = 30
	}
	if days > 3650 {
		days = 3650
	}
	ctx = ctxOrBackground(ctx)
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(NULLIF(model,''),'(unknown)'),
       COALESCE(profile_name,''), COALESCE(NULLIF(worker,''),'(unknown)'),
       COUNT(*), COUNT(*) FILTER (WHERE COALESCE(status,'') <> 'ok'),
       COUNT(DISTINCT task_id),
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0),
       COALESCE(AVG(latency_ms),0),
       COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms),0)
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
GROUP BY 1, 2, 3`, days)
	if err != nil {
		return TokenCostSummary{}, err
	}
	defer rows.Close()
	var groups []costRow
	for rows.Next() {
		var g costRow
		if err := rows.Scan(&g.model, &g.profile, &g.worker, &g.calls, &g.errors, &g.tasks,
			&g.input, &g.output, &g.cacheR, &g.cacheW, &g.avgLatency, &g.p95Latency); err != nil {
			return TokenCostSummary{}, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return TokenCostSummary{}, err
	}

	dayRows, err := d.QueryContext(ctx, `
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD'),
       COALESCE(NULLIF(model,''),'(unknown)'),
       COUNT(*), COUNT(*) FILTER (WHERE COALESCE(status,'') <> 'ok'),
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
GROUP BY 1, 2
ORDER BY 1`, days)
	if err != nil {
		return TokenCostSummary{}, err
	}
	defer dayRows.Close()
	type dayRow struct {
		day, model                    string
		calls, errors                 int64
		input, output, cacheR, cacheW int64
	}
	var daysRows []dayRow
	for dayRows.Next() {
		var r dayRow
		if err := dayRows.Scan(&r.day, &r.model, &r.calls, &r.errors,
			&r.input, &r.output, &r.cacheR, &r.cacheW); err != nil {
			return TokenCostSummary{}, err
		}
		daysRows = append(daysRows, r)
	}
	if err := dayRows.Err(); err != nil {
		return TokenCostSummary{}, err
	}

	sum := aggregateCost(groups, book)
	sum.Days = days
	sum.GeneratedAt = time.Now().UTC()
	// Daily buckets: price per (day, model), then fold models into the day.
	daily := map[string]*CostBucket{}
	var order []string
	for _, r := range daysRows {
		b, ok := daily[r.day]
		if !ok {
			b = &CostBucket{Key: r.day, Priced: true}
			daily[r.day] = b
			order = append(order, r.day)
		}
		b.Calls += r.calls
		b.Errors += r.errors
		b.InputTokens += r.input
		b.OutputTokens += r.output
		b.CacheReadTokens += r.cacheR
		b.CacheWriteTokens += r.cacheW
		cost, priced := book.Estimate(r.model, observability.TokenCounts{
			Input: r.input, Output: r.output, CacheRead: r.cacheR, CacheWrite: r.cacheW,
		})
		b.Cost += cost
		if !priced {
			b.Priced = false
		}
	}
	sum.Daily = []CostBucket{}
	for _, day := range order {
		sum.Daily = append(sum.Daily, *daily[day])
	}
	return sum, nil
}

// aggregateCost folds (model, profile, worker) groups into the summary
// rollups. Pure function so pricing/rollup math is unit-testable without PG.
// Note Tasks in rollups sums per-group distinct counts, so a task using two
// models counts once per model in ByModel and twice in Total.Tasks; token and
// cost figures are exact.
func aggregateCost(groups []costRow, book observability.PriceBook) TokenCostSummary {
	sum := TokenCostSummary{
		Currency:       book.Currency,
		ByModel:        []CostBucket{},
		ByProfile:      []CostBucket{},
		ByWorker:       []CostBucket{},
		Daily:          []CostBucket{},
		UnpricedModels: []string{},
		PricedModels:   book.PricedModels(),
	}
	if sum.Currency == "" {
		sum.Currency = "USD"
	}
	sum.Total.Priced = true
	byModel := map[string]*CostBucket{}
	byProfile := map[string]*CostBucket{}
	byWorker := map[string]*CostBucket{}
	unpriced := map[string]bool{}
	// latency is call-weighted; p95 of a rollup is approximated by the max
	// group p95 (exact p95 would need raw rows — not worth a third query).
	latencySum := map[*CostBucket]float64{}
	add := func(m map[string]*CostBucket, key string, g costRow, cost float64, priced bool) {
		b, ok := m[key]
		if !ok {
			b = &CostBucket{Key: key, Priced: true}
			m[key] = b
		}
		foldBucket(b, g, cost, priced, latencySum)
	}
	for _, g := range groups {
		cost, priced := book.Estimate(g.model, observability.TokenCounts{
			Input: g.input, Output: g.output, CacheRead: g.cacheR, CacheWrite: g.cacheW,
		})
		if !priced {
			unpriced[g.model] = true
		}
		foldBucket(&sum.Total, g, cost, priced, latencySum)
		add(byModel, g.model, g, cost, priced)
		add(byProfile, g.profile, g, cost, priced)
		add(byWorker, g.worker, g, cost, priced)
	}
	finish := func(m map[string]*CostBucket) []CostBucket {
		out := make([]CostBucket, 0, len(m))
		for _, b := range m {
			if b.Calls > 0 {
				b.AvgLatencyMs = latencySum[b] / float64(b.Calls)
			}
			out = append(out, *b)
		}
		sort.Slice(out, func(i, j int) bool {
			ti, tj := out[i].InputTokens+out[i].OutputTokens, out[j].InputTokens+out[j].OutputTokens
			if ti != tj {
				return ti > tj
			}
			return out[i].Key < out[j].Key
		})
		return out
	}
	if sum.Total.Calls > 0 {
		sum.Total.AvgLatencyMs = latencySum[&sum.Total] / float64(sum.Total.Calls)
	}
	sum.ByModel = finish(byModel)
	sum.ByProfile = finish(byProfile)
	sum.ByWorker = finish(byWorker)
	for m := range unpriced {
		sum.UnpricedModels = append(sum.UnpricedModels, m)
	}
	sort.Strings(sum.UnpricedModels)
	return sum
}

func foldBucket(b *CostBucket, g costRow, cost float64, priced bool, latencySum map[*CostBucket]float64) {
	b.Calls += g.calls
	b.Errors += g.errors
	b.Tasks += g.tasks
	b.InputTokens += g.input
	b.OutputTokens += g.output
	b.CacheReadTokens += g.cacheR
	b.CacheWriteTokens += g.cacheW
	b.Cost += cost
	if !priced {
		b.Priced = false
	}
	latencySum[b] += g.avgLatency * float64(g.calls)
	if g.p95Latency > b.P95LatencyMs {
		b.P95LatencyMs = g.p95Latency
	}
}
