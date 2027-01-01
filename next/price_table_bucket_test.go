package next

import (
	"math"
	"testing"
	"time"
)

func TestPriceTableDoesNotBillOverlappingCacheSubsetsTwice(t *testing.T) {
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	pt := NewPriceTable()
	pt.Add(PriceEntry{
		Model: "m", EffectiveFrom: at.Add(-time.Hour),
		InputPer1K: 1, OutputPer1K: 2, CachedPer1K: 0.1, CacheWritePer1K: 1.25,
	})
	// Reported cache subsets overlap: 8000 read + 6000 write > 10000 input.
	// Clamp to read=8000, write=remaining 2000, plain=0; output=2000.
	// 8000/1000*0.1 + 2000/1000*1.25 + 2000/1000*2 = 7.3 (not 12.3).
	u := Usage{InputTokens: 10000, OutputTokens: 2000, CachedTokens: 8000, CacheWriteTokens: 6000}
	cost, ok := pt.CostAtKnown("m", u, at)
	if !ok || math.Abs(cost-7.3) > 1e-9 {
		t.Fatalf("cache buckets overbilled: cost=%v ok=%v want 7.3", cost, ok)
	}
	// The registry path already uses shared buckets; both pricing paths must agree.
	registryCost := (ModelInfo{InputPricePerM: 1000, OutputPricePerM: 2000,
		CacheReadPricePerM: 100, CacheWritePricePerM: 1250}).Cost(u)
	if math.Abs(registryCost-cost) > 1e-9 {
		t.Fatalf("price table and registry disagree: table=%v registry=%v", cost, registryCost)
	}
}
