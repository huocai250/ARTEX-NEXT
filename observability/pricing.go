package observability

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
)

// ModelPrice is the per-million-token price of one model. Cache prices may be
// left zero, in which case cache tokens are billed at the input price (the
// conservative reading when a provider does not publish a cache rate).
type ModelPrice struct {
	InputPerMillion      float64 `json:"input_per_million"`
	OutputPerMillion     float64 `json:"output_per_million"`
	CacheReadPerMillion  float64 `json:"cache_read_per_million,omitempty"`
	CacheWritePerMillion float64 `json:"cache_write_per_million,omitempty"`
}

// TokenCounts is the token volume a price is applied to.
type TokenCounts struct {
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
}

// PriceBook maps model names to prices. Lookup is exact first, then the
// longest configured key that is a prefix of the model name (so a dated
// variant like "gpt-x-2026-01-01" matches a "gpt-x" entry).
//
// There are deliberately no built-in prices: provider prices change and a
// stale hard-coded table would silently misstate cost. Configure via
// ARTEX_MODEL_PRICES_JSON, e.g.
//
//	{"gpt-x":{"input_per_million":2.5,"output_per_million":10,
//	          "cache_read_per_million":0.25,"cache_write_per_million":3.125}}
//
// Models without a price are reported as unpriced by callers instead of
// being costed at zero.
type PriceBook struct {
	Currency string                `json:"currency"`
	Models   map[string]ModelPrice `json:"models"`
}

var (
	priceBookOnce sync.Once
	priceBook     PriceBook
	priceBookErr  error
)

// PriceBookFromEnv returns the env-configured price book (parsed once).
// ARTEX_COST_CURRENCY overrides the currency label (default USD). A malformed
// ARTEX_MODEL_PRICES_JSON yields an empty book plus the parse error, so the
// caller can surface it instead of silently reporting zero cost.
func PriceBookFromEnv() (PriceBook, error) {
	priceBookOnce.Do(func() {
		priceBook = PriceBook{Currency: "USD", Models: map[string]ModelPrice{}}
		if c := strings.TrimSpace(os.Getenv("ARTEX_COST_CURRENCY")); c != "" {
			priceBook.Currency = c
		}
		raw := strings.TrimSpace(os.Getenv("ARTEX_MODEL_PRICES_JSON"))
		if raw == "" {
			return
		}
		var models map[string]ModelPrice
		if err := json.Unmarshal([]byte(raw), &models); err != nil {
			priceBookErr = err
			return
		}
		validated := make(map[string]ModelPrice, len(models))
		for name, p := range models {
			key := strings.ToLower(strings.TrimSpace(name))
			if key == "" {
				priceBookErr = fmt.Errorf("model price table contains an empty model name")
				return
			}
			for _, value := range []float64{p.InputPerMillion, p.OutputPerMillion, p.CacheReadPerMillion, p.CacheWritePerMillion} {
				if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
					priceBookErr = fmt.Errorf("model price for %q must be finite and non-negative", key)
					return
				}
			}
			validated[key] = p
		}
		priceBook.Models = validated
	})
	return priceBook, priceBookErr
}

// Lookup finds the price for a model (exact, then longest prefix).
func (b PriceBook) Lookup(model string) (ModelPrice, bool) {
	if len(b.Models) == 0 {
		return ModelPrice{}, false
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if p, ok := b.Models[m]; ok {
		return p, true
	}
	best := ""
	for key := range b.Models {
		if strings.HasPrefix(m, key) && len(key) > len(best) {
			best = key
		}
	}
	if best == "" {
		return ModelPrice{}, false
	}
	return b.Models[best], true
}

// Estimate returns the cost of the token volume for a model and whether a
// price was configured for it. Unpriced models return (0, false).
func (b PriceBook) Estimate(model string, t TokenCounts) (float64, bool) {
	p, ok := b.Lookup(model)
	if !ok {
		return 0, false
	}
	cacheRead := p.CacheReadPerMillion
	if cacheRead == 0 {
		cacheRead = p.InputPerMillion
	}
	cacheWrite := p.CacheWritePerMillion
	if cacheWrite == 0 {
		cacheWrite = p.InputPerMillion
	}
	cost := (float64(t.Input)*p.InputPerMillion +
		float64(t.Output)*p.OutputPerMillion +
		float64(t.CacheRead)*cacheRead +
		float64(t.CacheWrite)*cacheWrite) / 1e6
	return math.Round(cost*1e6) / 1e6, true
}

// PricedModels lists configured model keys, sorted (for diagnostics/UI).
func (b PriceBook) PricedModels() []string {
	out := make([]string, 0, len(b.Models))
	for k := range b.Models {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
