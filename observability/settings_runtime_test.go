package observability

import (
	"sync"
	"testing"
)

func TestDefaultRecorderHonorsEnvironmentAtFirstUse(t *testing.T) {
	// The settings overlay is applied in main after package initialization.
	// A package-level recorder built in init would permanently keep the default
	// threshold and ignore both the overlay and the documented env setting.
	defaultRecorderOnce = sync.Once{}
	defaultRecorder = nil
	t.Cleanup(func() {
		defaultRecorderOnce = sync.Once{}
		defaultRecorder = nil
	})
	t.Setenv("ARTEX_SLOW_REQUEST_MS", "37")
	if got := DefaultRecorder().Snapshot().SlowThresholdMs; got != 37 {
		t.Fatalf("default slow threshold=%v, want 37 (environment ignored at package init?)", got)
	}
}

func TestPriceBookRejectsNegativeAndEndpointlessPrices(t *testing.T) {
	for _, raw := range []string{
		`{"gpt-x":{"input_per_million":-1,"output_per_million":10}}`,
		`{"gpt-x":{"input_per_million":1,"output_per_million":-0.1}}`,
		`{"gpt-x":{"input_per_million":1,"output_per_million":2,"cache_read_per_million":-1}}`,
		`{"":{"input_per_million":1,"output_per_million":2}}`,
	} {
		priceBookOnce = sync.Once{}
		priceBook, priceBookErr = PriceBook{}, nil
		t.Run(raw, func(t *testing.T) {
			t.Setenv("ARTEX_MODEL_PRICES_JSON", raw)
			book, err := PriceBookFromEnv()
			if err == nil {
				t.Fatalf("invalid prices accepted: %+v", book.Models)
			}
			if len(book.Models) != 0 {
				t.Fatalf("rejected price table partially applied: %+v", book.Models)
			}
			if _, priced := book.Estimate("gpt-x", TokenCounts{Input: 1_000_000}); priced {
				t.Fatal("rejected price table still produced a priced estimate")
			}
		})
	}
	priceBookOnce = sync.Once{}
	priceBook, priceBookErr = PriceBook{}, nil
	t.Cleanup(func() {
		priceBookOnce = sync.Once{}
		priceBook, priceBookErr = PriceBook{}, nil
	})
}
