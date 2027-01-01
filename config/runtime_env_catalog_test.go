package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRuntimeEnvCatalogValidatesOperationalValues(t *testing.T) {
	valid := map[string]string{
		"ARTEX_LOG_LEVEL": "warn", "ARTEX_LOG_FORMAT": "text", "ARTEX_LOG_OUTPUT": "log",
		"ARTEX_LOG_HTTP": "1", "ARTEX_SLOW_REQUEST_MS": "750",
		"ARTEX_NEXT_BUDGET_SAVER_TOKENS": "1", "ARTEX_NEXT_BUDGET_BALANCED_OUTPUT": "0",
		"ARTEX_NEXT_BUDGET_SAVER_COST": "0", "ARTEX_NEXT_BUDGET_BALANCED_COST": "2.25",
		"FOFA_API_URL":                    "https://fofa.example/api/v1/search/all",
		"ARTEX_MODEL_PRICES_JSON":         `{"gpt-x":{"input_per_million":2.5,"output_per_million":10,"cache_read_per_million":0.25,"cache_write_per_million":0}}`,
		"ARTEX_WORKER_STALE_SECONDS":      "-1",
		"ARTEX_NEXT_MIANSHA_ENROLL_TOKEN": "new-enrollment-secret",
	}
	for name, value := range valid {
		if problem := ValidateEnvValue(name, value); problem != "" {
			t.Errorf("%s=%q unexpectedly invalid: %s", name, value, problem)
		}
	}
	invalid := map[string]string{
		"ARTEX_LOG_LEVEL": "verbose", "ARTEX_LOG_FORMAT": "xml", "ARTEX_LOG_OUTPUT": "/tmp/log",
		"ARTEX_LOG_HTTP": "maybe", "ARTEX_SLOW_REQUEST_MS": "0",
		"ARTEX_NEXT_BUDGET_SAVER_TOKENS": "0", "ARTEX_NEXT_BUDGET_BALANCED_OUTPUT": "-1",
		"ARTEX_NEXT_BUDGET_SAVER_COST": "-0.01", "ARTEX_NEXT_BUDGET_BALANCED_COST": "NaN",
		"FOFA_API_URL":               "fofa.example/api",
		"ARTEX_MODEL_PRICES_JSON":    `{"gpt-x":{"input_per_million":-1,"output_per_million":10}}`,
		"ARTEX_WORKER_STALE_SECONDS": "soon",
	}
	for name, value := range invalid {
		problem := ValidateEnvValue(name, value)
		if problem == "" {
			t.Errorf("%s=%q unexpectedly accepted", name, value)
			continue
		}
	}
	const mistypedPrices = `{"gpt-x":{"output_per_token":1}}`
	if ValidateEnvValue("ARTEX_MODEL_PRICES_JSON", mistypedPrices) == "" {
		t.Errorf("model prices accepted unknown/mistyped fields: %s", mistypedPrices)
	}
}

func TestRuntimeEnvBudgetSavingsApplyImmediatelyAndRestartStaysPending(t *testing.T) {
	r, fake := newRuntimeSettingsForTest(t, t.TempDir(), map[string]string{
		"ARTEX_NEXT_BUDGET_BALANCED_TOKENS": "800000",
		"ARTEX_NEXT_BUDGET_BALANCED_COST":   "2.00",
		"FOFA_KEY":                          "baseline-fofa-secret",
	})
	view, err := r.Update(0, map[string]*string{
		"ARTEX_NEXT_BUDGET_BALANCED_TOKENS": ptrString("640000"),
		"ARTEX_NEXT_BUDGET_BALANCED_COST":   ptrString("1.25"),
		"FOFA_API_URL":                      ptrString("https://other.example/fofa"),
		"FOFA_KEY":                          ptrString("new-fofa-secret"),
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := fake.values["ARTEX_NEXT_BUDGET_BALANCED_TOKENS"]; got != "640000" {
		t.Fatalf("hot budget tokens env=%q", got)
	}
	if got := fake.values["ARTEX_NEXT_BUDGET_BALANCED_COST"]; got != "1.25" {
		t.Fatalf("hot budget cost env=%q", got)
	}
	if got := fake.values["FOFA_API_URL"]; got != "" {
		t.Fatalf("restart-class URL changed live env to %q", got)
	}
	if got := fake.values["FOFA_KEY"]; got != "baseline-fofa-secret" {
		t.Fatalf("restart-class secret changed live env to %q", got)
	}
	if item := runtimeItem(t, view, "FOFA_API_URL"); !item.PendingRestart || item.Apply != "restart" {
		t.Fatalf("FOFA URL view=%+v", item)
	}
	secret := runtimeItem(t, view, "FOFA_KEY")
	if !secret.PendingRestart || secret.Value != "" || secret.Source != "override" {
		t.Fatalf("secret must be pending and redacted: %+v", secret)
	}
	if strings.Contains(mustJSONString(t, view), "new-fofa-secret") || strings.Contains(mustJSONString(t, view), "baseline-fofa-secret") {
		t.Fatal("secret material leaked from runtime settings view")
	}
	if item := runtimeItem(t, view, "ARTEX_NEXT_BUDGET_BALANCED_COST"); item.Value != "1.25" || item.PendingRestart || item.Kind != "number" {
		t.Fatalf("hot cost view=%+v", item)
	}
}

func mustJSONString(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal test view: %v", err)
	}
	return string(data)
}
