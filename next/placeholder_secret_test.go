package next

import (
	"context"
	"testing"
)

func TestPlaceholderSecretNotConfigured(t *testing.T) {
	placeholders := []string{
		"", "  ", "sk-your-api-key", "your-api-key", "your_api_key",
		"change-me-please", "changeme", "<your-key>", "${DEEPSEEK_API_KEY}",
		"sk-xxxx", "sk-***", "placeholder", "DEEPSEEK_API_KEY",
	}
	for _, v := range placeholders {
		t.Setenv("ARTEX_TEST_PLACEHOLDER_KEY", v)
		if EnvSecretConfigured("ARTEX_TEST_PLACEHOLDER_KEY") {
			t.Fatalf("placeholder %q counted as configured", v)
		}
		got, err := ResolveSecretRef(context.Background(), "ARTEX_TEST_PLACEHOLDER_KEY", nil)
		if err != nil || got != "" {
			t.Fatalf("placeholder %q resolved to %q, err=%v", v, got, err)
		}
	}
	real := "sk-1234567890abcdef1234567890abcdef"
	t.Setenv("ARTEX_TEST_PLACEHOLDER_KEY", real)
	if !EnvSecretConfigured("ARTEX_TEST_PLACEHOLDER_KEY") {
		t.Fatal("real-looking key not counted as configured")
	}
	got, err := ResolveSecretRef(context.Background(), "env:ARTEX_TEST_PLACEHOLDER_KEY", nil)
	if err != nil || got != real {
		t.Fatalf("real key resolved to %q, err=%v", got, err)
	}
}
