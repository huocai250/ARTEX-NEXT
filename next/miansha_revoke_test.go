package next

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMianshaRevokeInvalidatesTokenAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "miansha.json")
	hub := mianshaOpenPersistentTest(t, path)
	agentA, tokenA, err := hub.Register(MianshaRegistration{Name: "revoke-me", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	agentB, tokenB, err := hub.Register(MianshaRegistration{Name: "keep-me", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	completed, err := hub.Enqueue(agentA, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	leasedA, err := hub.Poll(agentA, tokenA)
	if err != nil || len(leasedA) != 1 || leasedA[0].ID != completed.ID {
		t.Fatalf("initial poll: %+v err=%v", leasedA, err)
	}
	if err := hub.SubmitResult(agentA, tokenA, MianshaResult{CommandID: completed.ID, OK: true, Output: "pong"}); err != nil {
		t.Fatal(err)
	}
	inflight, err := hub.Enqueue(agentA, MianshaCommand{Action: "exec", Command: "Start-Sleep 30"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Poll(agentA, tokenA); err != nil {
		t.Fatal(err)
	}
	pending, err := hub.Enqueue(agentA, MianshaCommand{Action: "read_file", Path: `C:\lab\secret.txt`})
	if err != nil {
		t.Fatal(err)
	}
	other, err := hub.Enqueue(agentB, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}

	summary, err := hub.RevokeAgent(agentA)
	if err != nil {
		t.Fatal(err)
	}
	if summary.AgentID != agentA || summary.DiscardedPending != 1 || summary.DiscardedInflight != 1 || summary.DiscardedResults != 1 {
		t.Fatalf("unexpected revocation summary: %+v", summary)
	}
	agents := hub.ListAgents()
	if len(agents) != 1 || agents[0].ID != agentB {
		t.Fatalf("revoked agent remains in inventory: %+v", agents)
	}
	if _, err := hub.Poll(agentA, tokenA); err != ErrMianshaUnauthorized {
		t.Fatalf("revoked token poll err=%v, want unauthorized", err)
	}
	if err := hub.SubmitResult(agentA, tokenA, MianshaResult{CommandID: inflight.ID, OK: true}); err != ErrMianshaUnauthorized {
		t.Fatalf("revoked token result err=%v, want unauthorized", err)
	}
	if err := hub.SubmitResult(agentA, tokenA, MianshaResult{CommandID: completed.ID, OK: true}); err != ErrMianshaUnauthorized {
		t.Fatalf("revoked token replay err=%v, want unauthorized", err)
	}
	if _, err := hub.Results(agentA); err != ErrMianshaNotFound {
		t.Fatalf("revoked receipts err=%v, want not found", err)
	}
	if _, err := hub.ListCommands(agentA); err != ErrMianshaNotFound {
		t.Fatalf("revoked command history err=%v, want not found", err)
	}
	if _, err := hub.Enqueue(agentA, MianshaCommand{Action: "ping"}); err != ErrMianshaNotFound {
		t.Fatalf("enqueue to revoked agent err=%v, want not found", err)
	}
	if _, err := hub.RevokeAgent(agentA); err != ErrMianshaNotFound {
		t.Fatalf("second revoke err=%v, want not found", err)
	}
	if _, err := hub.RevokeAgent(""); err != ErrMianshaNotFound {
		t.Fatalf("empty agent revoke err=%v, want not found", err)
	}
	// Revoking one endpoint must not disturb another endpoint's lease.
	leasedB, err := hub.Poll(agentB, tokenB)
	if err != nil || len(leasedB) != 1 || leasedB[0].ID != other.ID {
		t.Fatalf("other agent poll after revoke: %+v err=%v", leasedB, err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), agentA) || strings.Contains(string(raw), pending.ID) || strings.Contains(string(raw), inflight.ID) {
		t.Fatal("revoked agent or its commands remained in the persistent snapshot")
	}
	if !strings.Contains(string(raw), agentB) {
		t.Fatal("unrelated agent missing from persistent snapshot")
	}
	restarted := mianshaOpenPersistentTest(t, path)
	if agents := restarted.ListAgents(); len(agents) != 1 || agents[0].ID != agentB {
		t.Fatalf("revoked agent returned after restart: %+v", agents)
	}
	if _, err := restarted.Poll(agentA, tokenA); err != ErrMianshaUnauthorized {
		t.Fatalf("revoked token accepted after restart: %v", err)
	}
}

func TestMianshaRevokeAPIAndPersistenceFailureRollback(t *testing.T) {
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "api-revoke", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"}); err != nil {
		t.Fatal(err)
	}
	api := &MianshaAPI{Hub: hub}
	server := httptest.NewServer(api.Handler())
	defer server.Close()
	request, err := http.NewRequest(http.MethodDelete, server.URL+"/api/next/miansha/agents/"+agentID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("revoke API status=%d body=%s", response.StatusCode, body)
	}
	var summary MianshaRevocation
	if err := json.Unmarshal(body, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.AgentID != agentID || summary.DiscardedPending != 1 || summary.DiscardedResults != 0 {
		t.Fatalf("unexpected API revocation summary: %+v", summary)
	}
	if _, err := hub.Poll(agentID, token); err != ErrMianshaUnauthorized {
		t.Fatalf("API-revoked token err=%v", err)
	}
	repeat, err := http.NewRequest(http.MethodDelete, server.URL+"/api/next/miansha/agents/"+agentID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err = server.Client().Do(repeat)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("second revoke API status=%d, want 404", response.StatusCode)
	}
	// If the durable delete cannot be committed, the live endpoint and its
	// queue must be restored rather than returning a false success.
	path := filepath.Join(t.TempDir(), "state", "miansha.json")
	persistent := mianshaOpenPersistentTest(t, path)
	failID, failToken, err := persistent.Register(MianshaRegistration{Name: "rollback", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistent.Enqueue(failID, MianshaCommand{Action: "ping"}); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parent, []byte("block state directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := persistent.RevokeAgent(failID); err == nil {
		t.Fatal("revocation reported success without a durable commit")
	}
	if agents := persistent.ListAgents(); len(agents) != 1 || agents[0].ID != failID || agents[0].Pending != 1 {
		t.Fatalf("failed revocation was not rolled back: %+v", agents)
	}
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	leased, err := persistent.Poll(failID, failToken)
	if err != nil || len(leased) != 1 {
		t.Fatalf("endpoint did not survive failed revocation: %+v err=%v", leased, err)
	}
}
