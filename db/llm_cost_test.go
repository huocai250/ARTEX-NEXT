package db

import (
	"testing"

	"github.com/Autumn-27/artex/observability"
)

func TestAggregateCost(t *testing.T) {
	book := observability.PriceBook{Currency: "USD", Models: map[string]observability.ModelPrice{
		"model-a": {InputPerMillion: 2, OutputPerMillion: 10, CacheReadPerMillion: 0.2, CacheWritePerMillion: 2.5},
	}}
	groups := []costRow{
		{model: "model-a", profile: "p1", worker: "worker", calls: 10, errors: 1, tasks: 3,
			input: 1_000_000, output: 100_000, cacheR: 500_000, cacheW: 100_000,
			avgLatency: 100, p95Latency: 300},
		{model: "model-a", profile: "p1", worker: "planner", calls: 10, tasks: 3,
			input: 1_000_000, output: 100_000, avgLatency: 300, p95Latency: 900},
		{model: "mystery", profile: "p2", worker: "worker", calls: 5, tasks: 1,
			input: 50_000, output: 5_000, avgLatency: 50, p95Latency: 80},
	}
	sum := aggregateCost(groups, book)

	// model-a: group1 2+1+0.1+0.25=3.35, group2 2+1=3 -> 6.35 total priced cost.
	if sum.Total.Calls != 25 || sum.Total.Errors != 1 {
		t.Fatalf("total calls/errors wrong: %+v", sum.Total)
	}
	if sum.Total.Cost != 6.35 {
		t.Fatalf("total cost=%v want 6.35", sum.Total.Cost)
	}
	if sum.Total.Priced {
		t.Fatalf("total must be unpriced while a model has no price")
	}
	if len(sum.UnpricedModels) != 1 || sum.UnpricedModels[0] != "mystery" {
		t.Fatalf("unpriced=%v", sum.UnpricedModels)
	}
	if len(sum.ByModel) != 2 || sum.ByModel[0].Key != "model-a" || !sum.ByModel[0].Priced {
		t.Fatalf("by_model wrong: %+v", sum.ByModel)
	}
	// call-weighted avg latency: (100*10+300*10+50*5)/25 = 170
	if sum.Total.AvgLatencyMs != 170 {
		t.Fatalf("avg latency=%v want 170", sum.Total.AvgLatencyMs)
	}
	if sum.Total.P95LatencyMs != 900 {
		t.Fatalf("p95=%v want max group p95 900", sum.Total.P95LatencyMs)
	}
	byWorker := map[string]CostBucket{}
	for _, b := range sum.ByWorker {
		byWorker[b.Key] = b
	}
	if byWorker["worker"].Calls != 15 || byWorker["planner"].Calls != 10 {
		t.Fatalf("by_worker wrong: %+v", sum.ByWorker)
	}
	if sum.Currency != "USD" || len(sum.PricedModels) != 1 {
		t.Fatalf("currency/priced models wrong: %+v", sum)
	}
}

func TestAggregateCostEmpty(t *testing.T) {
	sum := aggregateCost(nil, observability.PriceBook{})
	if sum.Total.Calls != 0 || !sum.Total.Priced || sum.Currency != "USD" {
		t.Fatalf("empty summary wrong: %+v", sum.Total)
	}
	if sum.ByModel == nil || sum.Daily == nil || sum.UnpricedModels == nil {
		t.Fatalf("slices must be non-nil for JSON []: %+v", sum)
	}
}
