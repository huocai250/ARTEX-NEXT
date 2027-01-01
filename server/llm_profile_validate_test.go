package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Regression: POST /api/llm/profiles with a bogus/empty format used to fall
// through to the DB CHECK constraint and return 500 leaking the constraint
// name; empty name/model were accepted with 200.
func TestValidateLLMProfileInput(t *testing.T) {
	valid := func() *db.LLMProfile {
		return &db.LLMProfile{Name: "p", Format: "openai", Model: "m"}
	}
	if err := validateLLMProfileInput(valid()); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	for _, format := range []string{"openai", "anthropic", "openai-responses", "gemini", "jev"} {
		p := valid()
		p.Format = format
		if err := validateLLMProfileInput(p); err != nil {
			t.Errorf("format %q rejected: %v", format, err)
		}
	}
	cases := []struct {
		name   string
		mutate func(*db.LLMProfile)
	}{
		{"bogus format", func(p *db.LLMProfile) { p.Format = "bogus" }},
		{"empty format", func(p *db.LLMProfile) { p.Format = "" }},
		{"empty name", func(p *db.LLMProfile) { p.Name = "" }},
		{"blank name", func(p *db.LLMProfile) { p.Name = "  " }},
		{"empty model", func(p *db.LLMProfile) { p.Model = "" }},
		{"blank model", func(p *db.LLMProfile) { p.Model = " " }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := valid()
			tc.mutate(p)
			err := validateLLMProfileInput(p)
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if strings.Contains(err.Error(), "llm_profiles_format_check") {
				t.Fatalf("error leaks DB constraint name: %v", err)
			}
		})
	}
}
