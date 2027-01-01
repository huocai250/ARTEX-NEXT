package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultMianshaServiceName = "ArtexMianSha"

// defaultServiceStatePath is deliberately separate from the interactive
// agent's per-user state. A Windows service normally runs as LocalSystem and
// cannot rely on access to a particular user's profile.
func defaultServiceStatePath() string {
	if value := strings.TrimSpace(os.Getenv("ARTEX_MIANSHA_SERVICE_STATE")); value != "" {
		return value
	}
	if dir := strings.TrimSpace(os.Getenv("ProgramData")); dir != "" {
		return filepath.Join(dir, "ArtexMianSha", "agent.json")
	}
	return filepath.Join(filepath.Dir(defaultStatePath()), "service", "agent.json")
}

func normalizeMianshaServiceName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("service name is required")
	}
	if len(name) > 256 || strings.ContainsAny(name, "/\\\x00\r\n") {
		return "", errors.New("service name must be at most 256 characters and contain no path separators or control characters")
	}
	return name, nil
}

// mianshaServiceArguments builds the SCM command line for the background
// agent. Enrollment credentials are intentionally absent: the service reuses
// an already enrolled state, so rotating the enrollment token does not require
// reinstalling the service and the token is not exposed in service metadata.
func mianshaServiceArguments(serviceName string, cfg agentConfig) ([]string, error) {
	name, err := normalizeMianshaServiceName(serviceName)
	if err != nil {
		return nil, err
	}
	server := strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	if server == "" {
		return nil, errors.New("server URL is required")
	}
	if strings.TrimSpace(cfg.StatePath) == "" {
		return nil, errors.New("state path is required")
	}
	statePath, err := filepath.Abs(cfg.StatePath)
	if err != nil {
		return nil, fmt.Errorf("resolve state path: %w", err)
	}
	interval := cfg.Interval
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	return []string{
		"-service",
		"-service-name", name,
		"-server", server,
		"-name", cfg.Name,
		"-state", statePath,
		"-interval", interval.String(),
	}, nil
}

// prepareMianshaServiceInstall verifies that this endpoint already has usable
// enrolled credentials for the requested server before touching the SCM.
func prepareMianshaServiceInstall(serviceName string, cfg agentConfig) ([]string, error) {
	state, err := loadAgentState(cfg.StatePath)
	if err != nil {
		return nil, fmt.Errorf("service installation needs an already enrolled state file; enroll with -once and the same -state first: %w", err)
	}
	server := strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	if server == "" {
		return nil, errors.New("server URL is required")
	}
	if strings.TrimRight(state.Server, "/") != server {
		return nil, fmt.Errorf("agent state belongs to server %q, not %q", state.Server, server)
	}
	cfg.Server = server
	return mianshaServiceArguments(serviceName, cfg)
}
