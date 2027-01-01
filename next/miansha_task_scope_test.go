package next

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func mianshaTaskScopeView(t *testing.T, hub *MianshaHub, agentID, commandID string) MianshaCommandView {
	t.Helper()
	views, err := hub.ListCommands(agentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range views {
		if view.ID == commandID {
			return view
		}
	}
	t.Fatalf("miansha command %s not found", commandID)
	return MianshaCommandView{}
}

func TestMianshaControlStampsTaskAndRetryPreservesOwnership(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)
	def, _ := sys.def("miansha_control")
	ctx := withToolTaskID(context.Background(), "task-owner")
	result, err := sys.execute(ctx, nil, "test", def, map[string]any{
		"action": "enqueue", "agent_id": agentID, "operation": "exec", "command": "whoami",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	enqueued, _ := mianshaToolDecode(t, result)
	command := mianshaToolMap(t, enqueued["command"])
	commandID, _ := command["id"].(string)
	if commandID == "" || command["task_id"] != "task-owner" {
		t.Fatalf("tool command did not retain its owning task: %#v", command)
	}
	leased := mianshaToolLease(t, hub, agentID, token)
	if leased.TaskID != "task-owner" {
		t.Fatalf("leased command lost owning task: %+v", leased)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: commandID, OK: true, Output: "owner"}); err != nil {
		t.Fatal(err)
	}
	waited, _, err := mianshaToolRun(t, sys, map[string]any{
		"action": "wait_command", "agent_id": agentID, "command_id": commandID, "wait_sec": 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if waited["task_id"] != "task-owner" {
		t.Fatalf("terminal command view lost owning task: %#v", waited)
	}

	retryResult, err := sys.execute(withToolTaskID(context.Background(), "task-retry-caller"), nil, "test", def, map[string]any{
		"action": "retry", "agent_id": agentID, "command_id": commandID,
	}, nil)
	if err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	retried, raw := mianshaToolDecode(t, retryResult)
	retryCommand := mianshaToolMap(t, retried["command"])
	if retryCommand["task_id"] != "task-owner" || retryCommand["retry_of"] != commandID {
		t.Fatalf("retry changed the original owner or lineage: %#v", retryCommand)
	}
	if strings.Contains(raw, token) {
		t.Fatal("task-scoped command view leaked the endpoint token")
	}
}

func TestTaskCancellationWithdrawsOnlyItsActiveMianshaCommandsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "miansha-task-scope.json")
	hub := mianshaOpenPersistentTest(t, path)
	agentID, token, err := hub.Register(MianshaRegistration{Name: "scope-lab", Hostname: "win-scope", OS: "windows", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("MianSha task scope", Scope{}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tasks.Transition(task.ID, TaskRunning); err != nil {
		t.Fatal(err)
	}

	completed, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 1 || leased[0].ID != completed.ID {
		t.Fatalf("lease completed command: %+v err=%v", leased, err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: completed.ID, OK: true, Output: "pong"}); err != nil {
		t.Fatal(err)
	}
	inflight, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "whoami", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 1 || leased[0].ID != inflight.ID {
		t.Fatalf("lease in-flight command: %+v err=%v", leased, err)
	}
	pending, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	other, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: "task-other"})
	if err != nil {
		t.Fatal(err)
	}

	var withdrawn int
	var withdrawErr error
	tasks.OnCancel = func(taskID string) {
		withdrawn, withdrawErr = hub.CancelTaskCommands(taskID)
	}
	if err := tasks.Cancel(task.ID); err != nil {
		t.Fatal(err)
	}
	if withdrawErr != nil || withdrawn != 2 {
		t.Fatalf("task cancellation did not withdraw both active commands: count=%d err=%v", withdrawn, withdrawErr)
	}
	for _, tc := range []struct{ id, status string }{
		{completed.ID, "succeeded"}, {inflight.ID, "cancelled"}, {pending.ID, "cancelled"}, {other.ID, "pending"},
	} {
		view := mianshaTaskScopeView(t, hub, agentID, tc.id)
		if view.Status != tc.status {
			t.Fatalf("command %s status=%s, want %s", tc.id, view.Status, tc.status)
		}
	}
	for _, id := range []string{inflight.ID, pending.ID} {
		view := mianshaTaskScopeView(t, hub, agentID, id)
		if view.Result == nil || !view.Result.Cancelled || view.Result.OK || !strings.Contains(view.Result.Error, "owning task") {
			t.Fatalf("withdrawn command lacks terminal cancellation receipt: %+v", view)
		}
	}
	if agents := hub.ListAgents(); len(agents) != 1 || agents[0].Pending != 1 || agents[0].Inflight != 0 {
		t.Fatalf("queue counts did not reflect task-scoped withdrawal: %+v", agents)
	}
	// A late completion from the endpoint cannot overwrite the task cancellation.
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: inflight.ID, OK: true, Output: "too late"}); err != nil {
		t.Fatalf("late result should be acknowledged idempotently: %v", err)
	}
	late := mianshaTaskScopeView(t, hub, agentID, inflight.ID)
	if late.Status != "cancelled" || late.Result == nil || !late.Result.Cancelled || late.Result.Output != "" {
		t.Fatalf("late endpoint receipt overwrote cancellation: %+v", late)
	}

	reopened := mianshaOpenPersistentTest(t, path)
	for _, id := range []string{inflight.ID, pending.ID} {
		view := mianshaTaskScopeView(t, reopened, agentID, id)
		if view.Status != "cancelled" || view.TaskID != task.ID || view.Result == nil || !view.Result.Cancelled {
			t.Fatalf("withdrawal did not survive restart: %+v", view)
		}
	}
	remaining, err := reopened.Poll(agentID, token)
	if err != nil || len(remaining) != 1 || remaining[0].ID != other.ID {
		t.Fatalf("restart delivered withdrawn work or lost another task's work: %+v err=%v", remaining, err)
	}
	if again, err := reopened.CancelTaskCommands(task.ID); err != nil || again != 0 {
		t.Fatalf("second withdrawal should be an idempotent no-op: count=%d err=%v", again, err)
	}
	if _, err := reopened.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: task.ID}); !errors.Is(err, ErrMianshaTaskCancelled) {
		t.Fatalf("restart allowed a new command for a cancelled task: %v", err)
	}
	if _, err := reopened.RetryCommand(agentID, inflight.ID); !errors.Is(err, ErrMianshaTaskCancelled) {
		t.Fatalf("restart allowed retry of a cancelled task's command: %v", err)
	}
	if _, err := reopened.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: "task-other"}); err != nil {
		t.Fatalf("other task was blocked by cancelled task marker: %v", err)
	}
	if _, err := reopened.CancelTaskCommands(""); err != nil {
		t.Fatalf("empty task id should be a no-op, got %v", err)
	}
}

func TestCancelledTaskMarkerClosesEnqueueRaceAndSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "miansha-cancel-marker.json")
	hub := mianshaOpenPersistentTest(t, path)
	agentID, _, err := hub.Register(MianshaRegistration{Name: "marker-lab", Hostname: "marker", OS: "windows", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	// Cancellation must win even when the task has not enqueued anything yet.
	if count, err := hub.CancelTaskCommands("task-cancelled-early"); err != nil || count != 0 {
		t.Fatalf("mark cancelled task: count=%d err=%v", count, err)
	}
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "exec", Command: "whoami", TaskID: "task-cancelled-early"}); !errors.Is(err, ErrMianshaTaskCancelled) {
		t.Fatalf("enqueue raced past cancellation: %v", err)
	}
	reopened := mianshaOpenPersistentTest(t, path)
	if _, err := reopened.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: "task-cancelled-early"}); !errors.Is(err, ErrMianshaTaskCancelled) {
		t.Fatalf("cancelled task marker was not persisted: %v", err)
	}
	accepted, err := reopened.Enqueue(agentID, MianshaCommand{Action: "ping", TaskID: "task-still-active"})
	if err != nil || accepted.TaskID != "task-still-active" {
		t.Fatalf("active task could not enqueue: %+v err=%v", accepted, err)
	}
}
