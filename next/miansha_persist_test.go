package next

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func mianshaOpenPersistentTest(t *testing.T, path string) *MianshaHub {
	t.Helper()
	hub, err := OpenPersistentMianshaHub(path)
	if err != nil {
		t.Fatalf("open persistent miansha hub: %v", err)
	}
	return hub
}

func TestPersistentMianshaSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "miansha.json")
	hub := mianshaOpenPersistentTest(t, path)
	agentID, token, err := hub.Register(MianshaRegistration{Name: "persistent-lab", Hostname: "lab", OS: "windows", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	ping, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	execCmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "Write-Output 'persisted'"})
	if err != nil {
		t.Fatal(err)
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != 2 {
		t.Fatalf("initial poll: commands=%d err=%v", len(leased), err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: ping.ID, OK: true, Output: "pong"}); err != nil {
		t.Fatal(err)
	}
	readCmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "read_file", Path: `C:\lab\result.txt`})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "enroll") {
		t.Fatal("persistent snapshot leaked the issued bearer token")
	}
	if !strings.Contains(string(raw), `"token_hash"`) {
		t.Fatal("persistent snapshot did not record a token hash")
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("snapshot permissions=%v err=%v, want 0600", info.Mode().Perm(), err)
		}
	}

	restarted := mianshaOpenPersistentTest(t, path)
	if _, err := restarted.Poll(agentID, "wrong-token"); err != ErrMianshaUnauthorized {
		t.Fatalf("wrong token after restart err=%v", err)
	}
	agents := restarted.ListAgents()
	if len(agents) != 1 || agents[0].ID != agentID || agents[0].Name != "persistent-lab" || agents[0].Online {
		t.Fatalf("restarted inventory=%+v, want one offline enrolled agent", agents)
	}
	if agents[0].Pending != 1 || agents[0].Inflight != 1 || agents[0].ResultCount != 1 {
		t.Fatalf("restart lost queues or receipts: %+v", agents[0])
	}
	replayed, err := restarted.Poll(agentID, token)
	if err != nil || len(replayed) != 1 || replayed[0].ID != readCmd.ID || replayed[0].Path != readCmd.Path {
		t.Fatalf("pending command not recovered: %+v err=%v", replayed, err)
	}
	if agents := restarted.ListAgents(); !agents[0].Online || agents[0].Pending != 0 || agents[0].Inflight != 2 {
		t.Fatalf("recovered agent state after poll: %+v", agents[0])
	}
	if err := restarted.SubmitResult(agentID, token, MianshaResult{CommandID: execCmd.ID, OK: true, Output: "persisted"}); err != nil {
		t.Fatalf("inflight command receipt after restart: %v", err)
	}
	if err := restarted.SubmitResult(agentID, token, MianshaResult{CommandID: ping.ID, OK: false, Output: "overwrite"}); err != nil {
		t.Fatalf("idempotent receipt after restart: %v", err)
	}
	if err := restarted.SubmitResult(agentID, token, MianshaResult{CommandID: readCmd.ID, OK: true, Output: "done"}); err != nil {
		t.Fatal(err)
	}

	final := mianshaOpenPersistentTest(t, path)
	results, err := final.Results(agentID)
	if err != nil || len(results) != 3 {
		t.Fatalf("final receipts=%+v err=%v", results, err)
	}
	if results[0].CommandID != ping.ID || !results[0].OK || results[0].Output != "pong" ||
		results[1].CommandID != execCmd.ID || results[2].CommandID != readCmd.ID {
		t.Fatalf("receipt order/content not preserved: %+v", results)
	}
	if view := final.ListAgents()[0]; view.Online || view.Pending != 0 || view.Inflight != 0 || view.ResultCount != 3 {
		t.Fatalf("final restarted state=%+v", view)
	}
}

func TestPersistentMianshaRejectsCorruptSnapshot(t *testing.T) {
	dir := t.TempDir()
	for name, raw := range map[string]string{
		"malformed":           `{"version":1,"agents":[`,
		"unsupported-version": `{"version":99,"agents":[]}`,
		"bad-hash":            `{"version":1,"agents":[{"info":{"id":"a1","name":"lab"},"token_hash":"abcd"}]}`,
		"duplicate-id": `{"version":1,"agents":[` +
			`{"info":{"id":"a1","name":"one"},"token_hash":"` + strings.Repeat("ab", 32) + `"},` +
			`{"info":{"id":"a1","name":"two"},"token_hash":"` + strings.Repeat("cd", 32) + `"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".json")
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			hub, err := OpenPersistentMianshaHub(path)
			if err == nil || hub != nil {
				t.Fatalf("corrupt snapshot accepted: hub=%v err=%v", hub, err)
			}
			after, _ := os.ReadFile(path)
			if string(after) != raw {
				t.Fatal("failed open modified the corrupt snapshot")
			}
		})
	}
}

func TestPersistentMianshaRollsBackFailedWrites(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.json")
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("blocker"), 0600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(blocker, "state.json")

	hub := NewMianshaHub()
	hub.storePath = badPath
	if _, _, err := hub.Register(MianshaRegistration{Name: "rollback"}); err == nil {
		t.Fatal("register succeeded despite unwritable snapshot path")
	}
	if got := len(hub.ListAgents()); got != 0 {
		t.Fatalf("failed register left %d agents in memory", got)
	}

	hub.storePath = goodPath
	agentID, token, err := hub.Register(MianshaRegistration{Name: "rollback"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	hub.storePath = badPath
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "info"}); err == nil {
		t.Fatal("enqueue succeeded despite unwritable snapshot path")
	}
	if agents := hub.ListAgents(); agents[0].Pending != 1 {
		t.Fatalf("failed enqueue left pending=%d, want 1", agents[0].Pending)
	}
	if _, err := hub.Poll(agentID, token); err == nil {
		t.Fatal("poll succeeded despite unwritable snapshot path")
	}
	if agents := hub.ListAgents(); agents[0].Pending != 1 || agents[0].Inflight != 0 || agents[0].Online {
		t.Fatalf("failed poll was not rolled back: %+v", agents[0])
	}
	hub.storePath = goodPath
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 1 || leased[0].ID != cmd.ID {
		t.Fatalf("poll after restoring storage: commands=%+v err=%v", leased, err)
	}
	hub.storePath = badPath
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: cmd.ID, OK: true, Output: "pong"}); err == nil {
		t.Fatal("result succeeded despite unwritable snapshot path")
	}
	if agents := hub.ListAgents(); agents[0].Inflight != 1 || agents[0].ResultCount != 0 {
		t.Fatalf("failed result was not rolled back: %+v", agents[0])
	}
	hub.storePath = goodPath
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: cmd.ID, OK: true, Output: "pong"}); err != nil {
		t.Fatal(err)
	}
	restarted := mianshaOpenPersistentTest(t, goodPath)
	results, err := restarted.Results(agentID)
	if err != nil || len(results) != 1 || results[0].CommandID != cmd.ID || results[0].Output != "pong" {
		t.Fatalf("successful retry was not durable: %+v err=%v", results, err)
	}
}

func TestPersistentMianshaMigratesLegacyInflightLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	token := "legacy-token-not-on-disk"
	hash := sha256.Sum256([]byte(token))
	legacy := mianshaSnapshot{
		Version: 1,
		Agents: []mianshaPersistedAgent{{
			Info:      MianshaAgentView{ID: "agent-legacy", Name: "legacy"},
			TokenHash: hex.EncodeToString(hash[:]),
			Inflight:  []MianshaCommand{{ID: "command-legacy", Action: "ping", TimeoutSec: 1}},
		}},
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce a snapshot written before delivery metadata fields existed.
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	command := document["agents"].([]any)[0].(map[string]any)["inflight"].([]any)[0].(map[string]any)
	delete(command, "attempts")
	delete(command, "lease_until")
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "attempts") || strings.Contains(string(raw), "lease_until") {
		t.Fatalf("legacy fixture unexpectedly has lease metadata: %s", raw)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	hub := mianshaOpenPersistentTest(t, path)
	view := hub.ListAgents()[0]
	if view.ID != "agent-legacy" || view.Inflight != 1 || view.Online {
		t.Fatalf("legacy inflight state=%+v", view)
	}
	if leased, err := hub.Poll("agent-legacy", token); err != nil || len(leased) != 0 {
		t.Fatalf("legacy inflight command was redelivered before a fresh lease: %+v err=%v", leased, err)
	}
	if view := hub.ListAgents()[0]; view.Inflight != 1 || !view.Online {
		t.Fatalf("legacy migrated lease state=%+v", view)
	}
}
