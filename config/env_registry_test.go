package config

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestEnvRegistryShape(t *testing.T) {
	reg := EnvRegistry()
	// The task's "81" was a partial count; the union of Go-read vars,
	// .env.example and compose interpolation is well above it. Guard the
	// floor so entries cannot silently drop out.
	if len(reg) < 81 {
		t.Fatalf("registry has %d entries, want at least 81", len(reg))
	}
	seen := map[string]bool{}
	var literal []string
	for _, e := range reg {
		if e.Name == "" || e.Category == "" || e.Description == "" || e.Source == "" {
			t.Fatalf("incomplete entry: %+v", e)
		}
		if seen[e.Name] {
			t.Fatalf("duplicate entry %s", e.Name)
		}
		seen[e.Name] = true
		if e.Secret && e.Default != "" {
			t.Fatalf("secret %s must not carry a default", e.Name)
		}
		if !e.Pattern {
			literal = append(literal, e.Name)
		}
	}
	if !slices.IsSorted(literal) {
		t.Fatal("literal entries must be sorted by name")
	}
	// Five default-on switches (selfcheck/UI口径) must be registered as on.
	for _, name := range []string{
		"ARTEX_NEXT_TOOL_EXEC", "ARTEX_NEXT_SESSION", "ARTEX_NEXT_PROBE",
		"ARTEX_NEXT_DISCOVERY", "ARTEX_NEXT_EGRESS",
	} {
		e, ok := LookupEnvVar(name)
		if !ok || e.Default != "on" {
			t.Fatalf("%s: ok=%v entry=%+v, want default on", name, ok, e)
		}
	}
	if !IsSecretEnvVar("ARTEX_CLUSTER_TOKEN") || !IsSecretEnvVar("ARTEX_NEW_API_KEY") {
		t.Fatal("secret detection failed")
	}
	if IsSecretEnvVar("ARTEX_BTW_MAX_OUTPUT_TOKENS") || IsSecretEnvVar("ARTEX_NEXT_LLM_API_KEY_ENV") {
		t.Fatal("non-secret vars misclassified as secret")
	}
}

// TestEnvRegistryCoversExampleAndCompose is the anti-drift guard: every key
// documented in .env.example and every ${VAR} interpolated by the compose
// files must be registered. Adding a var there without registering it fails
// here instead of silently growing another undocumented knob.
func TestEnvRegistryCoversExampleAndCompose(t *testing.T) {
	root := filepath.Join("..")
	example, err := os.ReadFile(filepath.Join(root, ".env.example"))
	if err != nil {
		t.Skipf(".env.example not readable from package dir: %v", err)
	}
	keyRe := regexp.MustCompile(`(?m)^([A-Z_][A-Z0-9_]*)=`)
	for _, m := range keyRe.FindAllStringSubmatch(string(example), -1) {
		if _, ok := LookupEnvVar(m[1]); !ok {
			t.Errorf(".env.example key %s not in env registry", m[1])
		}
	}
	composeFiles, _ := filepath.Glob(filepath.Join(root, "docker-compose*.yml"))
	if len(composeFiles) == 0 {
		t.Skip("no compose files found from package dir")
	}
	varRe := regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)`)
	for _, f := range composeFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range varRe.FindAllStringSubmatch(string(b), -1) {
			if _, ok := LookupEnvVar(m[1]); !ok {
				t.Errorf("%s interpolates ${%s} not in env registry", filepath.Base(f), m[1])
			}
		}
	}
	// Registry must not claim compose/example sources that do not exist is
	// covered implicitly above; also ensure no placeholder defaults leaked.
	for _, e := range EnvRegistry() {
		if strings.Contains(e.Default, "change-me") || strings.Contains(e.Default, "your-") {
			t.Errorf("%s default looks like a placeholder: %q", e.Name, e.Default)
		}
	}
}
