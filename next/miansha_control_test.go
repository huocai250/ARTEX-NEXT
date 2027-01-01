package next

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMianshaCancelStopsPendingAndInvalidatesInflightResult(t *testing.T) {
	hub := NewMianshaHub()
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	hub.now = func() time.Time { return now }
	agentID, token, err := hub.Register(MianshaRegistration{Name: "control-lab"})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := hub.Enqueue(agentID, MianshaCommand{Action: "info"})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := hub.CancelCommand(agentID, pending.ID)
	if err != nil || !receipt.Cancelled || receipt.OK || receipt.Error != "cancelled by operator" || !receipt.ReceivedAt.Equal(now) {
		t.Fatalf("cancel pending receipt=%+v err=%v", receipt, err)
	}
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 0 {
		t.Fatalf("cancelled pending command was leased: %+v err=%v", leased, err)
	}
	again, err := hub.CancelCommand(agentID, pending.ID)
	if err != nil || !again.Cancelled || !again.ReceivedAt.Equal(receipt.ReceivedAt) {
		t.Fatalf("idempotent cancel changed receipt: %+v err=%v", again, err)
	}

	running, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "Start-Sleep 1", TimeoutSec: 30})
	if err != nil {
		t.Fatal(err)
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != 1 || leased[0].ID != running.ID {
		t.Fatalf("lease running command=%+v err=%v", leased, err)
	}
	receipt, err = hub.CancelCommand(agentID, running.ID)
	if err != nil || !receipt.Cancelled {
		t.Fatalf("cancel inflight receipt=%+v err=%v", receipt, err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: running.ID, OK: true, Output: "late"}); err != nil {
		t.Fatalf("late endpoint report should be acknowledged: %v", err)
	}
	results, err := hub.Results(agentID)
	if err != nil || len(results) != 2 || !results[1].Cancelled || results[1].OK || results[1].Output != "" {
		t.Fatalf("late report overwrote cancellation: %+v err=%v", results, err)
	}
	views, err := hub.ListCommands(agentID)
	if err != nil || len(views) != 2 {
		t.Fatalf("command history=%+v err=%v", views, err)
	}
	for _, view := range views {
		if view.Status != "cancelled" || view.Action == "" || view.Result == nil || !view.Result.Cancelled {
			t.Fatalf("cancelled command view lost metadata: %+v", view)
		}
		if view.ID == running.ID && (view.Action != "exec" || view.Command != "Start-Sleep 1" || view.Attempts != 1 || view.TimeoutSec != 30) {
			t.Fatalf("cancelled inflight metadata=%+v", view)
		}
	}
	if _, err := hub.CancelCommand(agentID, "missing"); !errors.Is(err, ErrMianshaNotFound) {
		t.Fatalf("cancel missing err=%v", err)
	}
}

func TestMianshaRetryUsesFreshIDAndPreventsConcurrentDuplicateReruns(t *testing.T) {
	hub := NewMianshaHub()
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	hub.now = func() time.Time { return now }
	agentID, token, err := hub.Register(MianshaRegistration{Name: "retry-lab"})
	if err != nil {
		t.Fatal(err)
	}
	original, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "Write-Output 'run'", TimeoutSec: 45})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.RetryCommand(agentID, original.ID); !errors.Is(err, ErrMianshaConflict) {
		t.Fatalf("retry pending err=%v, want conflict", err)
	}
	if _, err := hub.Poll(agentID, token); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.RetryCommand(agentID, original.ID); !errors.Is(err, ErrMianshaConflict) {
		t.Fatalf("retry inflight err=%v, want conflict", err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: original.ID, OK: false, ExitCode: 7, Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	rerun, err := hub.RetryCommand(agentID, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rerun.ID == "" || rerun.ID == original.ID || rerun.RetryOf != original.ID || rerun.Attempts != 0 || !rerun.LeaseUntil.IsZero() ||
		rerun.Action != original.Action || rerun.Command != original.Command || rerun.TimeoutSec != original.TimeoutSec || !rerun.CreatedAt.Equal(now) {
		t.Fatalf("rerun command=%+v original=%+v", rerun, original)
	}
	if _, err := hub.RetryCommand(agentID, original.ID); !errors.Is(err, ErrMianshaConflict) {
		t.Fatalf("duplicate active rerun err=%v, want conflict", err)
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != 1 || leased[0].ID != rerun.ID || leased[0].RetryOf != original.ID || leased[0].Attempts != 1 {
		t.Fatalf("rerun lease=%+v err=%v", leased, err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: rerun.ID, OK: true, Output: "run"}); err != nil {
		t.Fatal(err)
	}
	results, err := hub.Results(agentID)
	if err != nil || len(results) != 2 || results[0].CommandID != original.ID || results[0].OK || results[1].CommandID != rerun.ID || !results[1].OK {
		t.Fatalf("original and rerun receipts=%+v err=%v", results, err)
	}
	views, err := hub.ListCommands(agentID)
	if err != nil || len(views) != 2 || views[0].ID != rerun.ID || views[0].Status != "succeeded" || views[0].RetryOf != original.ID ||
		views[1].ID != original.ID || views[1].Status != "failed" || views[1].Attempts != 1 {
		t.Fatalf("newest-first command views=%+v err=%v", views, err)
	}
}

func TestMianshaEndpointCannotForgeOperatorCancellation(t *testing.T) {
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "forge-lab"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Poll(agentID, token); err != nil {
		t.Fatal(err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: cmd.ID, OK: true, Output: "pong", Cancelled: true}); err != nil {
		t.Fatal(err)
	}
	results, err := hub.Results(agentID)
	if err != nil || len(results) != 1 || !results[0].OK || results[0].Cancelled {
		t.Fatalf("endpoint-forged cancellation was retained: %+v err=%v", results, err)
	}
	views, err := hub.ListCommands(agentID)
	if err != nil || len(views) != 1 || views[0].Status != "succeeded" {
		t.Fatalf("forged cancellation changed command status: %+v err=%v", views, err)
	}
}

func TestPersistentMianshaRetainsTerminalMetadataForRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.json")
	hub := mianshaOpenPersistentTest(t, path)
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	hub.now = func() time.Time { return now }
	agentID, token, err := hub.Register(MianshaRegistration{Name: "persist-control"})
	if err != nil {
		t.Fatal(err)
	}
	original, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "exit 7", TimeoutSec: 12})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Poll(agentID, token); err != nil {
		t.Fatal(err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: original.ID, OK: false, ExitCode: 7, Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	rerun, err := hub.RetryCommand(agentID, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.CancelCommand(agentID, rerun.ID); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"finished"`) || !strings.Contains(string(raw), `"cancelled": true`) || !strings.Contains(string(raw), `"retry_of"`) {
		t.Fatalf("terminal command metadata was not persisted: %s", raw)
	}

	restarted := mianshaOpenPersistentTest(t, path)
	views, err := restarted.ListCommands(agentID)
	if err != nil || len(views) != 2 {
		t.Fatalf("restarted views=%+v err=%v", views, err)
	}
	byID := map[string]MianshaCommandView{}
	for _, view := range views {
		byID[view.ID] = view
	}
	if got := byID[original.ID]; got.Status != "failed" || got.Action != "exec" || got.Command != "exit 7" || got.Attempts != 1 || got.Result == nil || got.Result.ExitCode != 7 {
		t.Fatalf("restarted original view=%+v", got)
	}
	if got := byID[rerun.ID]; got.Status != "cancelled" || got.RetryOf != original.ID || got.Action != "exec" || got.Command != "exit 7" || got.Attempts != 0 || got.Result == nil || !got.Result.Cancelled {
		t.Fatalf("restarted rerun view=%+v", got)
	}
	again, err := restarted.RetryCommand(agentID, original.ID)
	if err != nil || again.ID == rerun.ID || again.RetryOf != original.ID {
		t.Fatalf("retry after restart=%+v err=%v", again, err)
	}
}

func TestPersistentMianshaRollsBackFailedCancelAndRetry(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.json")
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(blocker, "state.json")
	hub := NewMianshaHub()
	hub.storePath = goodPath
	agentID, token, err := hub.Register(MianshaRegistration{Name: "rollback-control"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Poll(agentID, token); err != nil {
		t.Fatal(err)
	}
	hub.storePath = badPath
	if _, err := hub.CancelCommand(agentID, cmd.ID); err == nil {
		t.Fatal("cancel succeeded despite unwritable snapshot")
	}
	if agents := hub.ListAgents(); agents[0].Inflight != 1 || agents[0].ResultCount != 0 {
		t.Fatalf("failed cancel was not rolled back: %+v", agents[0])
	}
	if views, err := hub.ListCommands(agentID); err != nil || len(views) != 1 || views[0].Status != "inflight" {
		t.Fatalf("failed cancel left terminal metadata: %+v err=%v", views, err)
	}
	hub.storePath = goodPath
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: cmd.ID, OK: true, Output: "pong"}); err != nil {
		t.Fatal(err)
	}
	hub.storePath = badPath
	if _, err := hub.RetryCommand(agentID, cmd.ID); err == nil {
		t.Fatal("retry succeeded despite unwritable snapshot")
	}
	if agents := hub.ListAgents(); agents[0].Pending != 0 || agents[0].ResultCount != 1 {
		t.Fatalf("failed retry was not rolled back: %+v", agents[0])
	}
	if views, err := hub.ListCommands(agentID); err != nil || len(views) != 1 || views[0].Status != "succeeded" {
		t.Fatalf("failed retry left queued work: %+v err=%v", views, err)
	}
	hub.storePath = goodPath
	if _, err := hub.RetryCommand(agentID, cmd.ID); err != nil {
		t.Fatalf("retry after restoring storage: %v", err)
	}
}

func TestMianshaOperatorCommandControlAPI(t *testing.T) {
	hub := NewMianshaHub()
	api := &MianshaAPI{Hub: hub, EnrollToken: "enroll"}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	agentID, _, err := hub.Register(MianshaRegistration{Name: "api-control"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	status, cancelled := mianshaTestPost(t, srv.Client(), srv.URL+"/api/next/miansha/commands/cancel", "", map[string]any{"agent_id": agentID, "command_id": cmd.ID})
	if status != http.StatusOK || cancelled["cancelled"] != true {
		t.Fatalf("cancel status=%d body=%v", status, cancelled)
	}
	status, retried := mianshaTestPost(t, srv.Client(), srv.URL+"/api/next/miansha/commands/retry", "", map[string]any{"agent_id": agentID, "command_id": cmd.ID})
	if status != http.StatusAccepted {
		t.Fatalf("retry status=%d body=%v", status, retried)
	}
	command, _ := retried["command"].(map[string]any)
	if command["id"] == cmd.ID || command["retry_of"] != cmd.ID {
		t.Fatalf("retry response=%v", retried)
	}
	status, _ = mianshaTestPost(t, srv.Client(), srv.URL+"/api/next/miansha/commands/retry", "", map[string]any{"agent_id": agentID, "command_id": cmd.ID})
	if status != http.StatusConflict {
		t.Fatalf("duplicate retry status=%d, want 409", status)
	}
	resp, err := srv.Client().Get(srv.URL + "/api/next/miansha/commands?agent_id=" + agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list struct {
		AgentID  string               `json:"agent_id"`
		Commands []MianshaCommandView `json:"commands"`
		Total    int                  `json:"total"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || list.AgentID != agentID || list.Total != 2 || len(list.Commands) != 2 {
		t.Fatalf("command list status=%d payload=%+v", resp.StatusCode, list)
	}
	status, _ = mianshaTestPost(t, srv.Client(), srv.URL+"/api/next/miansha/commands/cancel", "", map[string]any{"agent_id": agentID, "command_id": "missing"})
	if status != http.StatusNotFound {
		t.Fatalf("cancel missing status=%d, want 404", status)
	}
}
