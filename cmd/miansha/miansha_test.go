package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/next"
)

func TestExecuteMianshaLocalCommands(t *testing.T) {
	ctx := context.Background()
	if got := executeMianshaCommand(ctx, next.MianshaCommand{ID: "p", Action: "ping"}); !got.OK || got.Output != "pong" {
		t.Fatalf("ping result=%+v", got)
	}
	info := executeMianshaCommand(ctx, next.MianshaCommand{ID: "i", Action: "info"})
	if !info.OK {
		t.Fatalf("info failed: %+v", info)
	}
	var parsed localHostInfo
	if err := json.Unmarshal([]byte(info.Output), &parsed); err != nil || parsed.PID != os.Getpid() || parsed.OS != runtime.GOOS {
		t.Fatalf("bad host info: %s err=%v", info.Output, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "probe.txt")
	payload := []byte("miansha-file-probe\x00\xff")
	written := executeMianshaCommand(ctx, next.MianshaCommand{ID: "w", Action: "write_file", Path: path, DataBase64: base64.StdEncoding.EncodeToString(payload)})
	if !written.OK {
		t.Fatalf("write_file failed: %+v", written)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != string(payload) {
		t.Fatalf("written file mismatch: %q err=%v", raw, err)
	}
	read := executeMianshaCommand(ctx, next.MianshaCommand{ID: "r", Action: "read_file", Path: path})
	decoded, err := base64.StdEncoding.DecodeString(read.DataBase64)
	if !read.OK || err != nil || string(decoded) != string(payload) {
		t.Fatalf("read_file failed: result=%+v decode-err=%v", read, err)
	}
	listed := executeMianshaCommand(ctx, next.MianshaCommand{ID: "l", Action: "list_files", Path: filepath.Dir(path)})
	if !listed.OK || listed.Output == "" {
		t.Fatalf("list_files failed: %+v", listed)
	}
	bad := executeMianshaCommand(ctx, next.MianshaCommand{ID: "x", Action: "rm_rf_everything"})
	if bad.OK || bad.Error == "" {
		t.Fatalf("unsupported action should fail: %+v", bad)
	}
}

func TestMianshaPollDelayBacksOffAndHonorsLongerInterval(t *testing.T) {
	for _, tc := range []struct {
		failures int
		want     time.Duration
	}{
		{0, 2 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 30 * time.Second},
		{20, 30 * time.Second},
	} {
		if got := mianshaPollDelay(2*time.Second, tc.failures); got != tc.want {
			t.Errorf("failures=%d delay=%s want=%s", tc.failures, got, tc.want)
		}
	}
	if got := mianshaPollDelay(time.Minute, 5); got != time.Minute {
		t.Fatalf("long configured interval was shortened to %s", got)
	}
}

func TestExecuteMianshaShellExitStatus(t *testing.T) {
	ctx := context.Background()
	okCommand := "printf miansha-ok"
	failCommand := "exit 7"
	if runtime.GOOS == "windows" {
		okCommand = "Write-Output 'miansha-ok'"
	}
	ok := executeMianshaCommand(ctx, next.MianshaCommand{ID: "ok", Action: "exec", Command: okCommand, TimeoutSec: 10})
	if !ok.OK || ok.ExitCode != 0 || ok.Output == "" {
		t.Fatalf("successful shell command failed: %+v", ok)
	}
	failed := executeMianshaCommand(ctx, next.MianshaCommand{ID: "bad", Action: "exec", Command: failCommand, TimeoutSec: 10})
	if failed.OK || failed.ExitCode != 7 || failed.Error == "" {
		t.Fatalf("failed shell command not reported correctly: %+v", failed)
	}
}

func TestMianshaAgentOnceEndToEnd(t *testing.T) {
	hub := next.NewMianshaHub()
	api := &next.MianshaAPI{Hub: hub, EnrollToken: "test-enroll-token"}
	srv := httptest.NewServer(api.AgentHandler())
	defer srv.Close()
	cfg := agentConfig{Server: srv.URL, EnrollToken: "test-enroll-token", Name: "test-agent", StatePath: filepath.Join(t.TempDir(), "state", "agent.json"), Once: true}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("agent enrollment poll failed: %v", err)
	}
	agents := hub.ListAgents()
	if len(agents) != 1 {
		t.Fatalf("agent did not enroll: %+v", agents)
	}
	id := agents[0].ID
	state, err := loadAgentState(cfg.StatePath)
	if err != nil || state.AgentID != id || state.AgentToken == "" || state.Server != srv.URL {
		t.Fatalf("persisted enrollment mismatch: %+v err=%v", state, err)
	}
	token := state.AgentToken
	commands := []next.MianshaCommand{{Action: "ping"}, {Action: "info"}}
	shell := "printf miansha-e2e"
	if runtime.GOOS == "windows" {
		shell = "Write-Output 'miansha-e2e'"
	}
	commands = append(commands, next.MianshaCommand{Action: "exec", Command: shell, TimeoutSec: 10})
	for _, cmd := range commands {
		if _, err := hub.Enqueue(id, cmd); err != nil {
			t.Fatal(err)
		}
	}
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("agent once failed: %v", err)
	}
	results, err := hub.Results(id)
	if err != nil || len(results) != 3 {
		t.Fatalf("results=%+v err=%v", results, err)
	}
	for _, result := range results {
		if !result.OK || result.Error != "" {
			t.Fatalf("command did not succeed: %+v", result)
		}
	}
	state, err = loadAgentState(cfg.StatePath)
	if err != nil || state.AgentID != id || state.AgentToken != token || state.Server != srv.URL {
		t.Fatalf("persisted state mismatch: %+v err=%v", state, err)
	}
	// A second invocation must reuse enrollment rather than registering another agent.
	if _, err := hub.Enqueue(id, next.MianshaCommand{Action: "ping"}); err != nil {
		t.Fatal(err)
	}
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("second agent once failed: %v", err)
	}
	if agents := hub.ListAgents(); len(agents) != 1 || agents[0].ResultCount != 4 {
		t.Fatalf("unexpected agents after second poll: %+v", agents)
	}
}

func TestMianshaAgentReusesCachedResultOnRedelivery(t *testing.T) {
	execCountPath := filepath.Join(t.TempDir(), "executions.txt")
	var shell string
	if runtime.GOOS == "windows" {
		escaped := strings.ReplaceAll(execCountPath, "'", "''")
		shell = "Add-Content -LiteralPath '" + escaped + "' -Value 'executed' -NoNewline -Encoding UTF8"
	} else {
		shell = "printf executed >> '" + strings.ReplaceAll(execCountPath, "'", `'\''`) + "'"
	}
	cmd := next.MianshaCommand{ID: "retry-command-1", Action: "exec", Command: shell, TimeoutSec: 10}

	var mu sync.Mutex
	submitAttempts := 0
	submitted := []next.MianshaResult{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/miansha/agent/result" {
			http.NotFound(w, r)
			return
		}
		var payload struct {
			Result next.MianshaResult `json:"result"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		submitAttempts++
		if submitAttempts == 1 {
			http.Error(w, "simulated lost acknowledgement", http.StatusInternalServerError)
			return
		}
		submitted = append(submitted, payload.Result)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"accepted":true}`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := newAgentHTTP(srv.URL, srv.Client())
	statePath := filepath.Join(t.TempDir(), "agent-state.json")
	state := agentState{Server: srv.URL, AgentID: "agent-1", AgentToken: "token", Completed: make(map[string]next.MianshaResult)}
	if err := saveAgentState(statePath, state); err != nil {
		t.Fatal(err)
	}
	if err := processMianshaBatch(ctx, client, &state, statePath, []next.MianshaCommand{cmd}, nil); err == nil {
		t.Fatal("first submission failure was not reported")
	}
	executions, err := os.ReadFile(execCountPath)
	if err != nil || strings.TrimPrefix(string(executions), "\ufeff") != "executed" {
		t.Fatalf("execution side effect=%q err=%v, want exactly one execution", executions, err)
	}
	persisted, err := loadAgentState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cached, ok := persisted.Completed[cmd.ID]
	if !ok || !cached.OK || cached.CommandID != cmd.ID {
		t.Fatalf("completed result was not durably cached before submit: %+v err=%v", persisted.Completed, err)
	}

	// The server redelivers the same command ID after the lease expired. The
	// endpoint must submit its cached result without repeating the side effect.
	if err := processMianshaBatch(ctx, client, &state, statePath, []next.MianshaCommand{cmd}, nil); err != nil {
		t.Fatalf("cached result was not accepted: %v", err)
	}
	executions, err = os.ReadFile(execCountPath)
	if err != nil || strings.TrimPrefix(string(executions), "\ufeff") != "executed" || len(state.Completed) != 0 {
		t.Fatalf("redelivery re-executed command or left cache: side-effect=%q cache=%d err=%v", executions, len(state.Completed), err)
	}
	persisted, err = loadAgentState(statePath)
	if err != nil || len(persisted.Completed) != 0 {
		t.Fatalf("acknowledged result remained in persisted cache: %+v err=%v", persisted.Completed, err)
	}

	// A cached result can also be flushed before a redelivery is polled.
	persisted.Completed["already-completed"] = next.MianshaResult{CommandID: "already-completed", OK: true, Output: "cached"}
	if err := saveAgentState(statePath, persisted); err != nil {
		t.Fatal(err)
	}
	if err := flushPendingMianshaResults(ctx, client, &persisted, statePath, nil); err != nil {
		t.Fatalf("flush cached result: %v", err)
	}
	if len(persisted.Completed) != 0 {
		t.Fatalf("flushed result remained cached: %+v", persisted.Completed)
	}
	persisted, err = loadAgentState(statePath)
	if err != nil || len(persisted.Completed) != 0 {
		t.Fatalf("flushed result remained in state file: %+v err=%v", persisted.Completed, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if submitAttempts != 3 || len(submitted) != 2 {
		t.Fatalf("submit attempts=%d accepted=%d", submitAttempts, len(submitted))
	}
	if submitted[0].CommandID != cmd.ID || !submitted[0].OK || submitted[1].CommandID != "already-completed" || submitted[1].Output != "cached" {
		t.Fatalf("unexpected submitted results: %+v", submitted)
	}
}
