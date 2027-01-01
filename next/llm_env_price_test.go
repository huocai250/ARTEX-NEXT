package next

import "testing"

func TestDefaultLLMConfigRejectsNonFinitePriceEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, key, raw string
	}{
		{"input +Inf", "ARTEX_NEXT_LLM_INPUT_PRICE_PER_M", "+Inf"},
		{"output Infinity", "ARTEX_NEXT_LLM_OUTPUT_PRICE_PER_M", "Infinity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{
				"DEEPSEEK_API_KEY": "sk-unit-test-valid-value-123",
				tc.key:             tc.raw,
			}
			cfg := DefaultLLMConfig(func(k string) string { return env[k] })
			if len(cfg.Models) != 1 {
				t.Fatalf("default model unexpectedly absent: %+v", cfg)
			}
			m := cfg.Models[0]
			if m.InputPricePerM != 0.5 || m.OutputPricePerM != 2.0 || m.CacheReadPricePerM != 0.05 || m.CacheWritePricePerM != 0.5 {
				t.Fatalf("non-finite env price was not replaced by safe default: %+v", m)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("default config invalid after non-finite env price: %v", err)
			}
		})
	}
}
