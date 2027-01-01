package next

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mianshaTestPost(t *testing.T, client *http.Client, url, bearer string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &out)
	}
	return resp.StatusCode, out
}

func TestMianshaEnrollmentPollResultProtocol(t *testing.T) {
	hub := NewMianshaHub()
	api := &MianshaAPI{Hub: hub, EnrollToken: "enroll-secret"}
	srv := httptest.NewServer(api.AgentHandler())
	defer srv.Close()
	client := srv.Client()
	registration := map[string]any{"name": "win-lab", "hostname": "win-lab", "os": "windows", "arch": "amd64", "version": "test", "enroll_token": "wrong"}
	status, _ := mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/register", "", registration)
	if status != http.StatusForbidden {
		t.Fatalf("wrong enrollment token status=%d, want 403", status)
	}
	registration["enroll_token"] = "enroll-secret"
	status, registered := mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/register", "", registration)
	if status != http.StatusCreated {
		t.Fatalf("register status=%d body=%v", status, registered)
	}
	agentID, _ := registered["agent_id"].(string)
	token, _ := registered["agent_token"].(string)
	if agentID == "" || len(token) < 32 {
		t.Fatalf("bad registration credentials: id=%q token-len=%d", agentID, len(token))
	}
	agents := hub.ListAgents()
	if len(agents) != 1 || agents[0].ID != agentID || agents[0].Online {
		t.Fatalf("unexpected initial inventory: %+v", agents)
	}
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec"}); err == nil {
		t.Fatal("empty exec command was accepted")
	}
	ping, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	execCmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "Write-Output 'ok'", TimeoutSec: 10})
	if err != nil {
		t.Fatal(err)
	}
	status, _ = mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/poll", "", map[string]any{"agent_id": agentID})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated poll status=%d, want 401", status)
	}
	status, polled := mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/poll", token, map[string]any{"agent_id": agentID})
	if status != http.StatusOK {
		t.Fatalf("poll status=%d body=%v", status, polled)
	}
	commands, ok := polled["commands"].([]any)
	if !ok || len(commands) != 2 {
		t.Fatalf("expected 2 commands, got %#v", polled["commands"])
	}
	if agents := hub.ListAgents(); !agents[0].Online || agents[0].Pending != 0 || agents[0].Inflight != 2 {
		t.Fatalf("unexpected leased agent state: %+v", agents[0])
	}
	status, _ = mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/poll", token, map[string]any{"agent_id": agentID})
	if status != http.StatusOK {
		t.Fatalf("second poll status=%d", status)
	}
	status, _ = mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/result", "bad-token", map[string]any{"agent_id": agentID, "result": MianshaResult{CommandID: ping.ID, OK: true, Output: "pong"}})
	if status != http.StatusUnauthorized {
		t.Fatalf("bad-token result status=%d, want 401", status)
	}
	status, accepted := mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/result", token, map[string]any{"agent_id": agentID, "result": MianshaResult{CommandID: ping.ID, OK: true, Output: "pong"}})
	if status != http.StatusOK || accepted["accepted"] != true {
		t.Fatalf("ping result status=%d body=%v", status, accepted)
	}
	status, _ = mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/result", token, map[string]any{"agent_id": agentID, "result": MianshaResult{CommandID: execCmd.ID, OK: true, Output: "ok\r\n"}})
	if status != http.StatusOK {
		t.Fatalf("exec result status=%d", status)
	}
	// Re-delivery is accepted without duplicating or overwriting the first result.
	status, _ = mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/result", token, map[string]any{"agent_id": agentID, "result": MianshaResult{CommandID: ping.ID, OK: false, Output: "changed"}})
	if status != http.StatusOK {
		t.Fatalf("idempotent result status=%d", status)
	}
	status, _ = mianshaTestPost(t, client, srv.URL+"/api/miansha/agent/result", token, map[string]any{"agent_id": agentID, "result": MianshaResult{CommandID: "not-leased", OK: true}})
	if status != http.StatusNotFound {
		t.Fatalf("unleased result status=%d, want 404", status)
	}
	results, err := hub.Results(agentID)
	if err != nil || len(results) != 2 || results[0].Output != "pong" || !results[0].OK || results[1].CommandID != execCmd.ID {
		t.Fatalf("unexpected results: %+v err=%v", results, err)
	}
	view := hub.ListAgents()[0]
	if view.Pending != 0 || view.Inflight != 0 || view.ResultCount != 2 {
		t.Fatalf("unexpected final agent state: %+v", view)
	}
	// Safe operator inventory must never serialize the issued bearer token.
	encoded, _ := json.Marshal(view)
	if strings.Contains(string(encoded), token) {
		t.Fatal("operator inventory leaked agent token")
	}
}
