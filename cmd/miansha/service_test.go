package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMianshaServiceArgumentsReuseEnrollmentWithoutPersistingSecrets(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "enrolled.json")
	if err := saveAgentState(statePath, agentState{
		Server:     "http://agent.example:8080/",
		AgentID:    "agent-7",
		AgentToken: "agent-secret",
	}); err != nil {
		t.Fatal(err)
	}
	cfg := agentConfig{
		Server:      "http://agent.example:8080/",
		EnrollToken: "enrollment-secret-must-not-leak",
		Name:        "windows-worker",
		StatePath:   statePath,
		Interval:    3 * time.Second,
		Once:        true,
	}
	args, err := prepareMianshaServiceInstall("ArtexMianSha", cfg)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\x00")
	for _, required := range []string{
		"-service", "-service-name", "ArtexMianSha", "-server", "http://agent.example:8080",
		"-name", "windows-worker", "-state", statePath, "-interval", "3s",
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("service arguments missing %q: %v", required, args)
		}
	}
	for _, forbidden := range []string{"-enroll-token", "-once", "enrollment-secret-must-not-leak", "agent-secret"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("service arguments must not contain %q: %v", forbidden, args)
		}
	}
}

func TestMianshaServiceInstallRequiresMatchingEnrolledState(t *testing.T) {
	dir := t.TempDir()
	cfg := agentConfig{
		Server:    "http://server-a.example",
		Name:      "worker",
		StatePath: filepath.Join(dir, "missing.json"),
		Interval:  time.Second,
	}
	if _, err := prepareMianshaServiceInstall("ArtexMianSha", cfg); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("missing state should explain enrollment prerequisite, got %v", err)
	}
	if err := saveAgentState(cfg.StatePath, agentState{Server: cfg.Server, AgentID: "a", AgentToken: "secret"}); err != nil {
		t.Fatal(err)
	}
	cfg.Server = "http://server-b.example"
	if _, err := prepareMianshaServiceInstall("ArtexMianSha", cfg); err == nil || !strings.Contains(err.Error(), "belongs to server") {
		t.Fatalf("server mismatch should be rejected, got %v", err)
	}
	cfg.Server = "http://server-a.example/"
	if _, err := prepareMianshaServiceInstall("ArtexMianSha", cfg); err != nil {
		t.Fatalf("matching server with trailing slash should work: %v", err)
	}
}

func TestMianshaServiceArgumentValidation(t *testing.T) {
	base := agentConfig{Server: "http://server.example", Name: "worker", StatePath: "relative-agent.json", Interval: time.Millisecond}
	for _, name := range []string{"", "  ", "bad/name", "bad\\name", strings.Repeat("a", 257)} {
		if _, err := mianshaServiceArguments(name, base); err == nil {
			t.Fatalf("invalid service name %q accepted", name)
		}
	}
	args, err := mianshaServiceArguments("  Custom-Artex  ", base)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, "\x00"), "Custom-Artex") {
		t.Fatalf("trimmed service name missing: %v", args)
	}
	if args[len(args)-1] != "500ms" {
		t.Fatalf("short interval should be clamped to 500ms, got %v", args)
	}
	for i, arg := range args {
		if arg == "-state" && i+1 < len(args) && !filepath.IsAbs(args[i+1]) {
			t.Fatalf("service state path must be absolute: %v", args)
		}
	}
	if _, err := mianshaServiceArguments("ArtexMianSha", agentConfig{Server: " ", StatePath: "x"}); err == nil {
		t.Fatal("empty server accepted")
	}
	if _, err := mianshaServiceArguments("ArtexMianSha", agentConfig{Server: "http://x", StatePath: " "}); err == nil {
		t.Fatal("empty state path accepted")
	}
}
