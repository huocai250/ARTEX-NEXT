package next

import (
	"math"
	"strings"
	"testing"
)

func TestLLMConfigRejectsNegativeOrNonFinitePrices(t *testing.T) {
	base := func() LLMConfig {
		return LLMConfig{
			Providers: []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: "http://127.0.0.1:1/v1"}},
			Models:    []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1", InputPricePerM: 1, OutputPricePerM: 2}},
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := map[string]func(*ModelEntry){
		"negative input":       func(m *ModelEntry) { m.InputPricePerM = -0.01 },
		"negative output":      func(m *ModelEntry) { m.OutputPricePerM = -0.01 },
		"negative cache read":  func(m *ModelEntry) { m.CacheReadPricePerM = -0.01 },
		"negative cache write": func(m *ModelEntry) { m.CacheWritePricePerM = -0.01 },
		"NaN input":            func(m *ModelEntry) { m.InputPricePerM = math.NaN() },
		"infinite cache read":  func(m *ModelEntry) { m.CacheReadPricePerM = math.Inf(1) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			mutate(&cfg.Models[0])
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "价格") {
				t.Fatalf("invalid price accepted or wrong error: %v", err)
			}
		})
	}
}
