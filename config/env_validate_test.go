package config

import (
	"strings"
	"testing"
)

func TestValidateEnvFromCleanAndUnset(t *testing.T) {
	env := map[string]string{
		"ARTEX_PORT":                 "8787",
		"ARTEX_NEXT_TOOL_EXEC":       "on",
		"ARTEX_SANDBOX_MODE":         "docker",
		"ARTEX_SANDBOX_CPUS":         "1.5",
		"ARTEX_SANDBOX_USER":         "1000:1000",
		"ARTEX_NEXT_EGRESS_ADDR":     "127.0.0.1:18080",
		"ARTEX_NEXT_LLM_BASE_URL":    "https://api.deepseek.com/v1",
		"ARTEX_PG_DSN":               "postgres://u:p@localhost:5432/artex?sslmode=disable",
		"ARTEX_TOOL_MEMORY_LIMIT_MB": "0", // documented: 0 = off
		"ARTEX_WORKER_STALE_SECONDS": "-1",
		"ARTEX_NEXT_EXECUTION_MODE":  "scoped_auto",
		"POSTGRES_SSLMODE":           "disable",
		"ARTEX_TOOL_TIMEOUT_S":       "120",
	}
	if issues := ValidateEnvFrom(func(k string) string { return env[k] }); len(issues) != 0 {
		t.Fatalf("clean env flagged: %v", issues)
	}
	if issues := ValidateEnvFrom(func(string) string { return "" }); len(issues) != 0 {
		t.Fatalf("unset env flagged: %v", issues)
	}
}

func TestValidateEnvFromAggregatesAndRedactsSecrets(t *testing.T) {
	env := map[string]string{
		"ARTEX_PORT":             "99999",
		"ARTEX_NEXT_TOOL_EXEC":   "maybe",
		"ARTEX_TOOL_TIMEOUT_S":   "-5",
		"ARTEX_SANDBOX_MODE":     "podman",
		"ARTEX_NEXT_EGRESS_ADDR": "no-port",
		"ARTEX_LLM_PROXY":        "user:secretpass@proxy", // no scheme/host shape
		"ARTEX_PG_DSN":           "mysql://u:supersecret@localhost/db",
		"ARTEX_SANDBOX_USER":     "root",
	}
	issues := ValidateEnvFrom(func(k string) string { return env[k] })
	if len(issues) != len(env) {
		t.Fatalf("want %d issues, got %d: %v", len(env), len(issues), issues)
	}
	// Sorted by name for a stable boot log.
	for i := 1; i < len(issues); i++ {
		if issues[i-1].Name > issues[i].Name {
			t.Fatalf("issues not sorted: %v", issues)
		}
	}
	joined := ""
	for _, is := range issues {
		joined += is.String() + "\n"
	}
	for _, secret := range []string{"secretpass", "supersecret"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("secret %q echoed in issues:\n%s", secret, joined)
		}
	}
}
