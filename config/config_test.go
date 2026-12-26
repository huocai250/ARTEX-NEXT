package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); !errors.Is(err, ErrNoDatabaseConfig) {
		t.Fatalf("missing config should wrap ErrNoDatabaseConfig, got %q err %v", got, err)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestLoadMalformedJSONIsNotSwallowed(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// Missing file: zero config, no error (env/defaults fallback).
	if cfg, err := Load(); err != nil || cfg != (Config{}) {
		t.Fatalf("missing file: cfg=%+v err=%v", cfg, err)
	}
	// Empty / whitespace-only file: same as missing.
	os.WriteFile(cfgPath, []byte("  \n"), 0o644)
	if cfg, err := Load(); err != nil || cfg != (Config{}) {
		t.Fatalf("empty file: cfg=%+v err=%v", cfg, err)
	}
	// Malformed JSON must surface, naming the path — not a silent zero config.
	os.WriteFile(cfgPath, []byte(`{"database": {"host": }`), 0o644)
	if _, err := Load(); err == nil {
		t.Fatal("malformed JSON should return an error")
	} else if !filepath.IsAbs(cfgPath) || !strings.Contains(err.Error(), cfgPath) {
		t.Fatalf("error should name config path %s, got %v", cfgPath, err)
	}
	// Type mismatch is also a JSON error, not a partial config.
	os.WriteFile(cfgPath, []byte(`{"database": {"port": "not-a-number"}}`), 0o644)
	if _, err := Load(); err == nil {
		t.Fatal("type-mismatched JSON should return an error")
	}
	// PostgresDSN must propagate the parse error instead of masking it as
	// ErrNoDatabaseConfig.
	t.Setenv("ARTEX_PG_DSN", "")
	if _, _, err := PostgresDSN(); err == nil || errors.Is(err, ErrNoDatabaseConfig) {
		t.Fatalf("PostgresDSN should propagate parse error, got %v", err)
	}
	// SkillDirE likewise; SkillDir convenience form returns "".
	t.Setenv("ARTEX_SKILL_DIR", "")
	if _, err := SkillDirE(); err == nil {
		t.Fatal("SkillDirE should propagate parse error")
	}
	if d := SkillDir(); d != "" {
		t.Fatalf("SkillDir on malformed config = %q, want empty", d)
	}
	// Valid file still parses.
	os.WriteFile(cfgPath, []byte(`{"skill_dir":"/tmp/skills-x","database":{"dsn":"postgres://h/d"}}`), 0o644)
	cfg, err := Load()
	if err != nil || cfg.SkillDir != "/tmp/skills-x" || cfg.Database.DSN != "postgres://h/d" {
		t.Fatalf("valid file: cfg=%+v err=%v", cfg, err)
	}
}
