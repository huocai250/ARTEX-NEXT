package server

import "testing"

func TestProfileMirrorNaming(t *testing.T) {
	if id, ok := profileRefID("profile:3"); !ok || id != 3 {
		t.Fatalf("profileRefID = %d,%v", id, ok)
	}
	if _, ok := profileRefID("DEEPSEEK_API_KEY"); ok {
		t.Fatal("env name must not be profile ref")
	}
	if id, ok := isLegacyProfileName("profile-1"); !ok || id != 1 {
		t.Fatalf("legacy = %d,%v", id, ok)
	}
	used := map[string]bool{"magpie": true}
	if got := uniqueMirrorName("magpie", used); got != "magpie (2)" {
		t.Fatalf("dedupe = %q", got)
	}
	if got := uniqueMirrorName("deepseek-llm", used); got != "deepseek-llm" {
		t.Fatalf("real name = %q", got)
	}
}
