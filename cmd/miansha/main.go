package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/next"
)

type agentConfig struct {
	Server      string
	EnrollToken string
	Name        string
	StatePath   string
	Interval    time.Duration
	Once        bool
}

type agentState struct {
	Server     string                        `json:"server"`
	AgentID    string                        `json:"agent_id"`
	AgentToken string                        `json:"agent_token"`
	Completed  map[string]next.MianshaResult `json:"completed,omitempty"`
}

const maxAgentPendingResults = 256
const maxAgentPollBackoff = 30 * time.Second
const mianshaMaxServiceLogBytes = 5 << 20

type agentHTTP struct {
	base   string
	client *http.Client
}

type agentHTTPError struct {
	Status int
	Body   string
}

func (e *agentHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Body)
}

func newAgentHTTP(server string, client *http.Client) *agentHTTP {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &agentHTTP{base: strings.TrimRight(strings.TrimSpace(server), "/"), client: client}
}

func (a *agentHTTP) post(ctx context.Context, path, token string, input, output any) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 24<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		text := strings.TrimSpace(string(body))
		if len(text) > 1024 {
			text = text[:1024]
		}
		return &agentHTTPError{Status: resp.StatusCode, Body: text}
	}
	if output != nil {
		if err := json.Unmarshal(body, output); err != nil {
			return fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return nil
}

func loadAgentState(path string) (agentState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return agentState{}, err
	}
	var state agentState
	if err := json.Unmarshal(raw, &state); err != nil {
		return agentState{}, fmt.Errorf("decode agent state: %w", err)
	}
	if state.AgentID == "" || state.AgentToken == "" || state.Server == "" {
		return agentState{}, errors.New("agent state is incomplete")
	}
	if len(state.Completed) > maxAgentPendingResults {
		return agentState{}, errors.New("agent pending result cache is too large")
	}
	for id, result := range state.Completed {
		if id == "" || result.CommandID != id {
			return agentState{}, errors.New("agent pending result cache is inconsistent")
		}
	}
	if state.Completed == nil {
		state.Completed = make(map[string]next.MianshaResult)
	}
	return state, nil
}

func saveAgentState(path string, state agentState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func registerMianshaAgent(ctx context.Context, client *agentHTTP, cfg agentConfig) (agentState, error) {
	info := currentHostInfo()
	req := struct {
		EnrollToken string `json:"enroll_token"`
		Name        string `json:"name"`
		Hostname    string `json:"hostname"`
		Username    string `json:"username"`
		OS          string `json:"os"`
		Arch        string `json:"arch"`
		Version     string `json:"version"`
	}{cfg.EnrollToken, cfg.Name, info.Hostname, info.Username, info.OS, info.Arch, agentVersion}
	var resp struct {
		AgentID    string `json:"agent_id"`
		AgentToken string `json:"agent_token"`
	}
	if err := client.post(ctx, "/api/miansha/agent/register", "", req, &resp); err != nil {
		return agentState{}, err
	}
	if resp.AgentID == "" || resp.AgentToken == "" {
		return agentState{}, errors.New("registration returned empty credentials")
	}
	return agentState{Server: client.base, AgentID: resp.AgentID, AgentToken: resp.AgentToken, Completed: make(map[string]next.MianshaResult)}, nil
}

func pollMiansha(ctx context.Context, client *agentHTTP, state agentState) ([]next.MianshaCommand, error) {
	var resp struct {
		Commands []next.MianshaCommand `json:"commands"`
	}
	err := client.post(ctx, "/api/miansha/agent/poll", state.AgentToken, map[string]string{"agent_id": state.AgentID}, &resp)
	return resp.Commands, err
}

func submitMianshaResult(ctx context.Context, client *agentHTTP, state *agentState, result next.MianshaResult) error {
	return client.post(ctx, "/api/miansha/agent/result", state.AgentToken, map[string]any{"agent_id": state.AgentID, "result": result}, nil)
}

// flushPendingMianshaResults retries completed results that were durably cached
// before a failed acknowledgement. Redelivery is not required to submit them.
func flushPendingMianshaResults(ctx context.Context, client *agentHTTP, state *agentState, statePath string, logger *log.Logger) error {
	if state.Completed == nil {
		state.Completed = make(map[string]next.MianshaResult)
	}
	ids := make([]string, 0, len(state.Completed))
	for id := range state.Completed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		result, ok := state.Completed[id]
		if !ok {
			continue
		}
		if err := submitMianshaResult(ctx, client, state, result); err != nil {
			return fmt.Errorf("submit cached result %s: %w", id, err)
		}
		delete(state.Completed, id)
		if err := saveAgentState(statePath, *state); err != nil {
			return fmt.Errorf("save flushed result %s: %w", id, err)
		}
		if logger != nil {
			logger.Printf("command=%s flushed cached result ok=%v exit=%d", id, result.OK, result.ExitCode)
		}
	}
	return nil
}

// processMianshaBatch executes each command at most once while its result is
// cached. The result is atomically saved before submission; a redelivered
// command ID reuses that result instead of executing the action again.
func processMianshaBatch(ctx context.Context, client *agentHTTP, state *agentState, statePath string, commands []next.MianshaCommand, logger *log.Logger) error {
	if state.Completed == nil {
		state.Completed = make(map[string]next.MianshaResult)
	}
	for _, cmd := range commands {
		result, cached := state.Completed[cmd.ID]
		if !cached {
			if len(state.Completed) >= maxAgentPendingResults {
				return errors.New("pending result cache is full; refusing to execute more commands")
			}
			result = executeMianshaCommand(ctx, cmd)
			state.Completed[cmd.ID] = result
			if err := saveAgentState(statePath, *state); err != nil {
				return fmt.Errorf("persist result %s before submit: %w", cmd.ID, err)
			}
		} else if logger != nil {
			logger.Printf("command=%s attempt=%d reusing cached result action=%s", cmd.ID, cmd.Attempts, cmd.Action)
		}
		if err := submitMianshaResult(ctx, client, state, result); err != nil {
			return fmt.Errorf("submit result %s: %w", cmd.ID, err)
		}
		delete(state.Completed, cmd.ID)
		if err := saveAgentState(statePath, *state); err != nil {
			return fmt.Errorf("save acknowledged result %s: %w", cmd.ID, err)
		}
		if logger != nil {
			logger.Printf("command=%s action=%s ok=%v exit=%d", cmd.ID, cmd.Action, result.OK, result.ExitCode)
		}
	}
	return nil
}

// mianshaPollDelay slows repeated control-plane failures without exceeding the
// configured polling interval when the operator already chose a long one.
// failures is the number of consecutive failed loop iterations; the first
// failure waits the normal interval, the next doubles it, up to the cap.
func mianshaPollDelay(interval time.Duration, failures int) time.Duration {
	limit := maxAgentPollBackoff
	if interval > limit {
		limit = interval
	}
	delay := interval
	for i := 1; i < failures; i++ {
		if delay >= limit {
			return limit
		}
		delay *= 2
		if delay > limit {
			return limit
		}
	}
	if delay > limit {
		return limit
	}
	return delay
}

func runMianshaAgent(ctx context.Context, cfg agentConfig, logger *log.Logger) error {
	if strings.TrimSpace(cfg.Server) == "" {
		return errors.New("server URL is required")
	}
	if cfg.StatePath == "" {
		return errors.New("state path is required")
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	client := newAgentHTTP(cfg.Server, nil)
	state, err := loadAgentState(cfg.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		state, err = registerMianshaAgent(ctx, client, cfg)
		if err != nil {
			return fmt.Errorf("register: %w", err)
		}
		if err := saveAgentState(cfg.StatePath, state); err != nil {
			return fmt.Errorf("save state: %w", err)
		}
		logger.Printf("enrolled agent=%s name=%s", state.AgentID, cfg.Name)
	} else if err != nil {
		return err
	}
	if strings.TrimRight(state.Server, "/") != client.base {
		return fmt.Errorf("state belongs to server %q, not %q", state.Server, client.base)
	}
	if cfg.Once {
		if err := flushPendingMianshaResults(ctx, client, &state, cfg.StatePath, logger); err != nil {
			logger.Printf("pending result flush failed: %v", err)
		}
		commands, err := pollMiansha(ctx, client, state)
		if err != nil {
			return fmt.Errorf("poll: %w", err)
		}
		return processMianshaBatch(ctx, client, &state, cfg.StatePath, commands, logger)
	}
	interval := cfg.Interval
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	logger.Printf("agent=%s polling %s every %s", state.AgentID, client.base, interval)
	consecutiveFailures := 0
	for {
		if err := flushPendingMianshaResults(ctx, client, &state, cfg.StatePath, logger); err != nil && ctx.Err() == nil {
			logger.Printf("pending result flush failed: %v", err)
		}
		commands, err := pollMiansha(ctx, client, state)
		if err != nil {
			var httpErr *agentHTTPError
			if errors.As(err, &httpErr) && (httpErr.Status == http.StatusUnauthorized || httpErr.Status == http.StatusForbidden) {
				return fmt.Errorf("poll rejected: %w", err)
			}
			if ctx.Err() != nil {
				return nil
			}
			logger.Printf("poll failed: %v", err)
			consecutiveFailures++
		} else if err := processMianshaBatch(ctx, client, &state, cfg.StatePath, commands, logger); err != nil {
			logger.Printf("batch failed: %v", err)
			consecutiveFailures++
		} else {
			consecutiveFailures = 0
		}
		delay := mianshaPollDelay(interval, consecutiveFailures)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
}

func defaultStatePath() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_MIANSHA_STATE")); v != "" {
		return v
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "artex-miansha", "agent.json")
	}
	return "miansha-agent-state.json"
}

func main() {
	hostname, _ := os.Hostname()
	var cfg agentConfig
	flag.StringVar(&cfg.Server, "server", "http://127.0.0.1:8080", "ARTEX-NEXT server base URL")
	flag.StringVar(&cfg.EnrollToken, "enroll-token", os.Getenv("ARTEX_NEXT_MIANSHA_ENROLL_TOKEN"), "enrollment token configured on the server")
	flag.StringVar(&cfg.Name, "name", hostname, "display name for this endpoint")
	flag.StringVar(&cfg.StatePath, "state", defaultStatePath(), "agent credential state file")
	flag.DurationVar(&cfg.Interval, "interval", 2*time.Second, "poll interval")
	flag.BoolVar(&cfg.Once, "once", false, "register if needed, poll and process one batch, then exit")
	runAsService := flag.Bool("service", false, "run under the Windows Service Control Manager (normally supplied by -install-service)")
	installService := flag.Bool("install-service", false, "install and start the Windows service using an already enrolled state")
	uninstallService := flag.Bool("uninstall-service", false, "stop and remove the Windows service; enrolled state and log are kept")
	serviceName := flag.String("service-name", defaultMianshaServiceName, "Windows service name")
	showVersion := flag.Bool("version", false, "print version and exit")
	showInfo := flag.Bool("info", false, "print local host inventory JSON and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("MianSha agent %s (%s/%s)\n", agentVersion, runtime.GOOS, runtime.GOARCH)
		return
	}
	if *showInfo {
		raw, _ := json.MarshalIndent(currentHostInfo(), "", "  ")
		fmt.Println(string(raw))
		return
	}
	stateExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "state" {
			stateExplicit = true
		}
	})
	serviceActions := 0
	for _, enabled := range []bool{*runAsService, *installService, *uninstallService} {
		if enabled {
			serviceActions++
		}
	}
	if serviceActions > 1 {
		fmt.Fprintln(os.Stderr, "choose only one of -service, -install-service and -uninstall-service")
		os.Exit(2)
	}
	if *installService && !stateExplicit {
		// The per-user interactive state is not normally readable by
		// LocalSystem. Default service installation to machine-wide storage.
		cfg.StatePath = defaultServiceStatePath()
	}
	logger := log.New(os.Stderr, "[miansha] ", log.LstdFlags)
	if *runAsService {
		logFile, err := openMianshaServiceLog(cfg.StatePath + ".log")
		if err != nil {
			logger.Printf("open service log: %v", err)
			os.Exit(1)
		}
		defer logFile.Close()
		logger = log.New(logFile, "[miansha-service] ", log.LstdFlags)
		if err := runWindowsService(*serviceName, cfg, logger); err != nil {
			logger.Printf("fatal service error: %v", err)
			os.Exit(1)
		}
		return
	}
	if *installService {
		if err := installWindowsService(*serviceName, cfg, logger); err != nil {
			logger.Printf("install service failed: %v", err)
			os.Exit(1)
		}
		return
	}
	if *uninstallService {
		if err := uninstallWindowsService(*serviceName, logger); err != nil {
			logger.Printf("uninstall service failed: %v", err)
			os.Exit(1)
		}
		return
	}
	if cfg.Once && cfg.StatePath == defaultServiceStatePath() {
		// Enrollment into machine-wide storage is intended to run elevated.
		// Protect it before writing the newly issued agent token.
		if err := hardenMianshaServiceStorage(cfg.StatePath); err != nil {
			logger.Printf("prepare protected service state storage: %v", err)
			os.Exit(1)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := runMianshaAgent(ctx, cfg, logger); err != nil {
		logger.Printf("fatal: %v", err)
		os.Exit(1)
	}
}
