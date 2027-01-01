package next

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func waitTaskAutomation(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func newAutomationTestAPI(t *testing.T, ctx context.Context, run TaskAutoRunFunc) (*QueryAPI, *TaskManager, *TaskAutoRunner, http.Handler) {
	t.Helper()
	tasks := NewTaskManager(nil)
	runner := NewTaskAutoRunner(ctx, tasks, run)
	api := &QueryAPI{Tasks: tasks, Hub: NewContextHub(nil), Auto: runner}
	return api, tasks, runner, api.Handler()
}

func createAndStartViaAPI(t *testing.T, h http.Handler, title, objective string) (string, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/next/tasks", strings.NewReader(
		`{"title":"`+title+`","scope":{"domains":["example.test"]},"objective":"`+objective+`"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create code=%d body=%s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("create returned no id: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/tasks/"+id+"/start", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("start code=%d body=%s", rec.Code, rec.Body.String())
	}
	var started map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v", err)
	}
	return id, started
}

func TestTaskAutoRunnerStartsOnStartAndCompletesTask(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan string, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		calls.Add(1)
		entered <- objective
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &PipelineResult{TaskID: taskID, Rounds: 3, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	id, started := createAndStartViaAPI(t, h, "auto", "verify the target")
	if started["auto_started"] != true || started["state"] != string(TaskRunning) {
		t.Fatalf("start response=%v", started)
	}
	select {
	case objective := <-entered:
		if objective != "verify the target" {
			t.Fatalf("objective=%q", objective)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("background loop did not start")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	if runner.Start(id, "duplicate") {
		t.Fatal("duplicate runner start must be rejected")
	}
	if calls.Load() != 1 {
		t.Fatalf("duplicate started another loop: calls=%d", calls.Load())
	}
	snap, ok := runner.Status(id)
	if !ok || snap.Status != TaskAutomationRunning {
		t.Fatalf("running snapshot=%+v ok=%v", snap, ok)
	}
	close(release)
	waitTaskAutomation(t, "task done", func() bool {
		task, err := tasks.Get(id)
		if err != nil || task.State != TaskDone {
			return false
		}
		snap, ok := runner.Status(id)
		return ok && snap.Status == TaskAutomationAchieved
	})
	snap, _ = runner.Status(id)
	if snap.Rounds != 3 || !snap.Achieved || snap.FinishedAt == nil {
		t.Fatalf("final snapshot=%+v", snap)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls after completion=%d", calls.Load())
	}
}

func TestTaskAutoRunnerBudgetPausesThenResumeCompletes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		if calls.Add(1) == 1 {
			return &PipelineResult{TaskID: taskID, Rounds: 1, StopReason: AutomationBudgetExhausted, StopNote: "budget reached"}, nil
		}
		return &PipelineResult{TaskID: taskID, Rounds: 2, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	id, _ := createAndStartViaAPI(t, h, "budget", "finish later")
	waitTaskAutomation(t, "paused after budget", func() bool {
		task, err := tasks.Get(id)
		snap, ok := runner.Status(id)
		return err == nil && task.State == TaskPaused && ok && snap.Status == TaskAutomationIncomplete
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/tasks/"+id+"/start", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("resume code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resumed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resumed); err != nil || resumed["auto_started"] != true {
		t.Fatalf("resume response=%s err=%v", rec.Body.String(), err)
	}
	waitTaskAutomation(t, "done after resume", func() bool {
		task, err := tasks.Get(id)
		snap, ok := runner.Status(id)
		return err == nil && task.State == TaskDone && ok && snap.Status == TaskAutomationAchieved && calls.Load() == 2
	})
}

func TestTaskAutoRunnerCancelStopsLoopAndPreservesCancelledTask(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 1)
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return &PipelineResult{TaskID: taskID, StopReason: AutomationCancelled}, nil
	})
	id, _ := createAndStartViaAPI(t, h, "cancel", "long running")
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not start")
	}
	tasks.OnCancel = func(taskID string) {
		if !runner.Cancel(taskID) {
			t.Errorf("runner cancel reported no active loop for %s", taskID)
		}
	}
	if err := tasks.Cancel(id); err != nil {
		t.Fatalf("cancel task: %v", err)
	}
	waitTaskAutomation(t, "cancelled snapshot", func() bool {
		snap, ok := runner.Status(id)
		return ok && snap.Status == TaskAutomationCancelled && snap.FinishedAt != nil
	})
	task, err := tasks.Get(id)
	if err != nil || task.State != TaskCancelled {
		t.Fatalf("task after runner cleanup=%+v err=%v", task, err)
	}
}

func TestTaskAutoRunnerCancelWinsOverConcurrentAchievedResult(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	release := make(chan struct{})
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(_ context.Context, taskID, _ string, _ []Asset) (*PipelineResult, error) {
		close(entered)
		<-release // an in-flight tool call that returned proof while cancel arrived
		return &PipelineResult{TaskID: taskID, Rounds: 1, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	tasks.OnCancel = func(taskID string) { runner.Cancel(taskID) }
	id, _ := createAndStartViaAPI(t, h, "cancel race", "finish")
	<-entered
	if err := tasks.Cancel(id); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitTaskAutomation(t, "cancel checkpoint", func() bool {
		snap, ok := runner.Status(id)
		return ok && snap.FinishedAt != nil
	})
	snap, _ := runner.Status(id)
	task, _ := tasks.Get(id)
	if snap.Status != TaskAutomationCancelled || snap.Achieved || snap.StopReason != AutomationCancelled || task.State != TaskCancelled {
		t.Fatalf("cancel must win over a concurrent result: snapshot=%+v task=%+v", snap, task)
	}
}

func TestTaskAutoRunnerErrorFailsAndPanicIsContained(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  TaskAutoRunFunc
	}{
		{"error", func(context.Context, string, string, []Asset) (*PipelineResult, error) {
			return nil, context.Canceled // even cancellation errors from the run itself map to a resumable state
		}},
		{"panic", func(context.Context, string, string, []Asset) (*PipelineResult, error) {
			panic("test panic")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, tasks, runner, h := newAutomationTestAPI(t, ctx, tc.run)
			id, _ := createAndStartViaAPI(t, h, tc.name, "test failure")
			waitTaskAutomation(t, "runner terminal state", func() bool {
				snap, ok := runner.Status(id)
				return ok && snap.FinishedAt != nil
			})
			snap, _ := runner.Status(id)
			task, err := tasks.Get(id)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "error" {
				if snap.Status != TaskAutomationCancelled || task.State != TaskPaused {
					t.Fatalf("cancel error mapping snapshot=%+v task=%+v", snap, task)
				}
				return
			}
			if snap.Status != TaskAutomationFailed || task.State != TaskFailed || snap.Error == "" {
				t.Fatalf("panic mapping snapshot=%+v task=%+v", snap, task)
			}
		})
	}
}

func TestQueryAPINoRunnerReportsAutoDisabled(t *testing.T) {
	tasks := NewTaskManager(nil)
	api := &QueryAPI{Tasks: tasks}
	h := api.Handler()
	id, started := createAndStartViaAPI(t, h, "manual", "no auto")
	if started["auto_started"] != false || started["automation_enabled"] != false {
		t.Fatalf("start response=%v", started)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/next/tasks/"+id, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get code=%d body=%s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["automation_enabled"] != false || got["automation"] != nil {
		t.Fatalf("task response=%v", got)
	}
}

func TestTaskAutoRunnerRejectedPauseDoesNotPoisonActiveRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	runner := NewTaskAutoRunner(ctx, NewTaskManager(nil), func(_ context.Context, taskID, _ string, _ []Asset) (*PipelineResult, error) {
		entered <- struct{}{}
		<-release
		return &PipelineResult{TaskID: taskID, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	task, err := runner.tasks.Create("pending", Scope{}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if !runner.Start(task.ID, "finish normally") {
		t.Fatal("could not start fixture run")
	}
	<-entered
	if err := runner.Pause(task.ID); err == nil {
		t.Fatal("pause of pending task unexpectedly succeeded")
	}
	close(release)
	waitTaskAutomation(t, "achieved snapshot after rejected pause", func() bool {
		snap, ok := runner.Status(task.ID)
		return ok && snap.FinishedAt != nil && snap.Status == TaskAutomationAchieved
	})
}

func TestStartTaskDoesNotLeaveRunningZombieWhenRunnerRejects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // simulate server shutdown racing with an HTTP start request
	var calls atomic.Int32
	api, tasks, _, _ := newAutomationTestAPI(t, ctx, func(context.Context, string, string, []Asset) (*PipelineResult, error) {
		calls.Add(1)
		return &PipelineResult{Achieved: true}, nil
	})
	task, err := tasks.Create("race", Scope{}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/tasks/"+task.ID+"/start", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("start code=%d body=%s", rec.Code, rec.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["auto_started"] != false || response["state"] != string(TaskPaused) || response["automation_error"] == nil {
		t.Fatalf("start response=%v", response)
	}
	got, _ := tasks.Get(task.ID)
	if got.State != TaskPaused || calls.Load() != 0 {
		t.Fatalf("rejected start left state=%s calls=%d", got.State, calls.Load())
	}
}

// Production registers both API surfaces on the same Go 1.22 ServeMux.
// Task listing/cancellation stay owned by RepairAPI; the new automatic
// controls belong to QueryAPI and must not re-register the legacy patterns.
func TestRepairAndQueryAPIsRegisterWithoutRouteConflict(t *testing.T) {
	tasks := NewTaskManager(nil)
	mux := http.NewServeMux()
	(&RepairAPI{Tasks: tasks}).Register(mux)
	(&QueryAPI{Tasks: tasks}).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/next/tasks", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tasks":[]`) {
		t.Fatalf("shared mux task list code=%d body=%s", rec.Code, rec.Body.String())
	}
}
