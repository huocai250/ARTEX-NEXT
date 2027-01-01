package next

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutomationControlConcurrencyRateAndStop(t *testing.T) {
	c := NewAutomationControl(AutomationControlConfig{MaxTasks: 1, MaxTools: 1, MinToolInterval: 40 * time.Millisecond})
	ctx := context.Background()
	releaseTask, err := c.AcquireTask(ctx)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	if releaseLate, err := c.AcquireTask(short); !errors.Is(err, context.DeadlineExceeded) || releaseLate != nil {
		t.Fatalf("second task should wait for the only slot, err=%v", err)
	}
	releaseTask()
	releaseTask() // idempotent: a second release cannot release another owner's slot
	releaseSecondTask, err := c.AcquireTask(ctx)
	if err != nil {
		t.Fatalf("released task slot was not reusable: %v", err)
	}
	if releaseAgain, err := c.AcquireTask(short); !errors.Is(err, context.DeadlineExceeded) || releaseAgain != nil {
		t.Fatalf("second lease should not alias the first: err=%v", err)
	}
	releaseSecondTask()

	release, err := c.AcquireTool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	shortTool, cancelTool := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancelTool()
	if _, err := c.AcquireTool(shortTool); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second tool should wait for the only slot, err=%v", err)
	}
	release()
	releaseSecond, err := c.AcquireTool(ctx)
	if err != nil {
		t.Fatalf("released tool slot was not reusable: %v", err)
	}
	if gap := time.Since(started); gap < 30*time.Millisecond {
		t.Fatalf("tool starts were not spaced by the configured interval: %v", gap)
	}
	releaseSecond()
	release() // idempotent: a deferred second release must not inflate active count
	if snap := c.Snapshot(); snap.ActiveTools != 0 || snap.ActiveTasks != 0 {
		t.Fatalf("released slots leaked: %+v", snap)
	}

	c.StopAll()
	if release, err := c.AcquireTool(ctx); !errors.Is(err, ErrAutomationStopped) {
		t.Fatalf("stopped control allowed a tool: release=%v err=%v", release != nil, err)
	}
	if release, err := c.AcquireTask(ctx); !errors.Is(err, ErrAutomationStopped) || release != nil {
		t.Fatalf("stopped control allowed a task: %v", err)
	}
	c.ResumeAll()
	releaseResumed, err := c.AcquireTask(ctx)
	if err != nil {
		t.Fatalf("resumed control still rejected tasks: %v", err)
	}
	releaseResumed()
}

func TestAutomationControlFromEnv(t *testing.T) {
	values := map[string]string{}
	c := AutomationControlFromEnv(func(k string) string { return values[k] })
	snap := c.Snapshot()
	if snap.MaxTasks != 2 || snap.MaxTools != 4 || snap.MinToolIntervalMS != 100 || snap.Stopped {
		t.Fatalf("defaults=%+v", snap)
	}
	values["ARTEX_NEXT_AUTOMATION_MAX_TASKS"] = "0"
	values["ARTEX_NEXT_AUTOMATION_MAX_TOOLS"] = "bad"
	values["ARTEX_NEXT_AUTOMATION_MIN_TOOL_INTERVAL_MS"] = "-1"
	snap = AutomationControlFromEnv(func(k string) string { return values[k] }).Snapshot()
	if snap.MaxTasks != 0 || snap.MaxTools != 4 || snap.MinToolIntervalMS != 100 {
		t.Fatalf("explicit zero and invalid fallbacks=%+v", snap)
	}
}

func TestAutomationControlRejectsAlreadyCancelledContext(t *testing.T) {
	c := NewAutomationControl(AutomationControlConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if lease, err := c.AcquireTask(ctx); !errors.Is(err, context.Canceled) || lease != nil {
		t.Fatalf("unlimited task control granted cancelled lease=%v err=%v", lease != nil, err)
	}
	if lease, err := c.AcquireTool(ctx); !errors.Is(err, context.Canceled) || lease != nil {
		t.Fatalf("unlimited tool control granted cancelled lease=%v err=%v", lease != nil, err)
	}
	if snap := c.Snapshot(); snap.ActiveTasks != 0 || snap.ActiveTools != 0 || snap.WaitingTasks != 0 {
		t.Fatalf("cancelled acquisitions leaked counters: %+v", snap)
	}
}

func TestTaskAutoRunnerControlQueuesLimitsAndPauses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	entered := make(chan string, 2)
	release := make(chan struct{})
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		calls.Add(1)
		entered <- taskID
		select {
		case <-release:
			return &PipelineResult{TaskID: taskID, Rounds: 1, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	runner.SetControl(NewAutomationControl(AutomationControlConfig{MaxTasks: 1}))
	first, _ := createAndStartViaAPI(t, h, "first", "objective-first")
	select {
	case got := <-entered:
		if got != first {
			t.Fatalf("entered=%s want=%s", got, first)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first task did not enter its run")
	}
	second, started := createAndStartViaAPI(t, h, "second", "objective-second")
	if snap, _ := started["automation"].(map[string]any); snap == nil || snap["status"] != string(TaskAutomationQueued) {
		t.Fatalf("second start should be queued: %v", started)
	}
	if calls.Load() != 1 {
		t.Fatalf("queued task bypassed task concurrency: calls=%d", calls.Load())
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/tasks/"+second+"/pause", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pause queued code=%d body=%s", rec.Code, rec.Body.String())
	}
	waitTaskAutomation(t, "queued task paused", func() bool {
		snap, ok := runner.Status(second)
		task, err := tasks.Get(second)
		return ok && err == nil && task.State == TaskPaused && snap.Status == TaskAutomationPaused && snap.FinishedAt != nil
	})
	if calls.Load() != 1 {
		t.Fatalf("paused queued task still invoked the loop: calls=%d", calls.Load())
	}
	close(release)
	waitTaskAutomation(t, "first task achieved", func() bool {
		snap, ok := runner.Status(first)
		return ok && snap.Status == TaskAutomationAchieved
	})
	if calls.Load() != 1 {
		t.Fatalf("paused queued task was unexpectedly resumed: calls=%d", calls.Load())
	}
}

func TestTaskAutoRunnerGlobalStopAndExplicitResume(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan string, 2)
	var calls atomic.Int32
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		if calls.Add(1) == 1 {
			entered <- objective
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &PipelineResult{TaskID: taskID, Rounds: 1, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	runner.SetControl(NewAutomationControl(AutomationControlConfig{MaxTasks: 1}))
	var legacyStopped atomic.Int32
	runner.OnGlobalStop = func() { legacyStopped.Add(1) }
	id, _ := createAndStartViaAPI(t, h, "global", "survive a global stop")
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("run did not start")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/next/automation/control", strings.NewReader(`{"action":"stop_all"}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stop code=%d body=%s", rec.Code, rec.Body.String())
	}
	waitTaskAutomation(t, "global stop recorded", func() bool {
		snap, ok := runner.Status(id)
		task, err := tasks.Get(id)
		return ok && err == nil && task.State == TaskPaused && snap.Status == TaskAutomationStopped && snap.FinishedAt != nil
	})
	if legacyStopped.Load() != 1 {
		t.Fatalf("legacy pipelines were not notified: %d", legacyStopped.Load())
	}
	if got, _ := createAndStartViaAPIExpectStatus(t, h, "blocked"); got != http.StatusLocked {
		t.Fatalf("stopped gate should reject start with 423, got %d", got)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/automation/control", strings.NewReader(`{"action":"resume_all"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("resume_all code=%d body=%s", rec.Code, rec.Body.String())
	}
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("lifting the gate must not auto-replay a stopped task: calls=%d", calls.Load())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/tasks/"+id+"/resume", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("explicit resume code=%d body=%s", rec.Code, rec.Body.String())
	}
	waitTaskAutomation(t, "explicit resume completes", func() bool {
		snap, ok := runner.Status(id)
		task, err := tasks.Get(id)
		return ok && err == nil && task.State == TaskDone && snap.Status == TaskAutomationAchieved && snap.ResumeCount == 1
	})
}

func createAndStartViaAPIExpectStatus(t *testing.T, h http.Handler, title string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/next/tasks", strings.NewReader(
		`{"title":"`+title+`","scope":{"domains":["example.test"]},"objective":"blocked by gate"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create code=%d body=%s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id, _ := created["id"].(string)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/tasks/"+id+"/start", nil))
	return rec.Code, id
}

func TestTaskAutoRunnerRecoverOnlyRunningCheckpoints(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tasks := NewTaskManager(nil)
	running, _ := tasks.CreateBound("recover-running", "", Scope{Domains: []string{"example.test"}}, Quota{})
	_ = tasks.SetObjective(running.ID, "continue the interrupted objective")
	_ = tasks.Transition(running.ID, TaskRunning)
	_ = tasks.UpdateAutomation(running.ID, TaskAutomationSnapshot{TaskID: running.ID, Status: TaskAutomationRunning, StartedAt: time.Now().UTC()})
	paused, _ := tasks.CreateBound("recover-paused", "", Scope{Domains: []string{"example.test"}}, Quota{})
	_ = tasks.Transition(paused.ID, TaskRunning)
	_ = tasks.Transition(paused.ID, TaskPaused)
	_ = tasks.UpdateAutomation(paused.ID, TaskAutomationSnapshot{TaskID: paused.ID, Status: TaskAutomationPaused, StartedAt: time.Now().UTC()})

	var calls atomic.Int32
	done := make(chan struct{})
	runner := NewTaskAutoRunner(ctx, tasks, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		calls.Add(1)
		if taskID != running.ID || objective != "continue the interrupted objective" {
			t.Errorf("recovered wrong task/objective: %s %q", taskID, objective)
		}
		close(done)
		return &PipelineResult{TaskID: taskID, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	if n := runner.Recover(); n != 1 {
		t.Fatalf("recovered=%d want=1", n)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("recovered task never ran")
	}
	waitTaskAutomation(t, "recovered task terminal", func() bool {
		snap, ok := runner.Status(running.ID)
		return ok && snap.Status == TaskAutomationAchieved
	})
	if calls.Load() != 1 {
		t.Fatalf("paused checkpoint was revived: calls=%d", calls.Load())
	}
	if p, _ := tasks.Get(paused.ID); p.State != TaskPaused {
		t.Fatalf("operator pause was not preserved: %+v", p)
	}
}

func TestTaskAutoRunnerGracefulShutdownPreservesRunningAndQueued(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan string, 1)
	_, tasks, runner, h := newAutomationTestAPI(t, ctx, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		entered <- taskID
		<-ctx.Done()
		return nil, ctx.Err()
	})
	runner.SetControl(NewAutomationControl(AutomationControlConfig{MaxTasks: 1}))
	first, _ := createAndStartViaAPI(t, h, "shutdown-first", "keep the first checkpoint")
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first task never entered")
	}
	second, _ := createAndStartViaAPI(t, h, "shutdown-second", "keep the queued checkpoint")
	cancel() // parent context cancellation models the real server shutdown path
	waitTaskAutomation(t, "both shutdown-interrupted runners parked", func() bool {
		return !runner.Active(first) && !runner.Active(second)
	})
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	if err := runner.Wait(waitCtx); err != nil {
		cancelWait()
		t.Fatalf("shutdown wait did not observe parked runners: %v", err)
	}
	cancelWait()
	for _, id := range []string{first, second} {
		task, err := tasks.Get(id)
		if err != nil || task.State != TaskRunning || task.Automation == nil {
			t.Fatalf("shutdown must preserve running task %s: task=%+v err=%v", id, task, err)
		}
		if task.Automation.FinishedAt != nil {
			t.Fatalf("shutdown must not persist a terminal checkpoint for %s: %+v", id, task.Automation)
		}
		if snap, ok := runner.Status(id); !ok || snap.FinishedAt != nil || snap.Status != task.Automation.Status {
			t.Fatalf("in-memory shutdown snapshot for %s=%+v ok=%v persisted=%+v", id, snap, ok, task.Automation)
		}
	}
	if got, _ := tasks.Get(second); got.Automation.Status != TaskAutomationQueued {
		t.Fatalf("queued task lost its recoverable checkpoint: %+v", got.Automation)
	}
	var recoveredCalls atomic.Int32
	restarted := NewTaskAutoRunner(context.Background(), tasks, func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
		recoveredCalls.Add(1)
		return &PipelineResult{TaskID: taskID, Rounds: 1, Achieved: true, StopReason: AutomationObjectiveVerified}, nil
	})
	restarted.SetControl(NewAutomationControl(AutomationControlConfig{MaxTasks: 1}))
	if n := restarted.Recover(); n != 2 {
		t.Fatalf("recovered=%d want both shutdown checkpoints", n)
	}
	waitTaskAutomation(t, "both recovered tasks achieved", func() bool {
		for _, id := range []string{first, second} {
			task, err := tasks.Get(id)
			snap, ok := restarted.Status(id)
			if err != nil || task.State != TaskDone || !ok || snap.Status != TaskAutomationAchieved {
				return false
			}
		}
		return true
	})
	if recoveredCalls.Load() != 2 {
		t.Fatalf("recovered calls=%d want=2", recoveredCalls.Load())
	}
	waitCtx, cancelWait = context.WithTimeout(context.Background(), time.Second)
	if err := restarted.Wait(waitCtx); err != nil {
		cancelWait()
		t.Fatalf("recovered runners did not finish: %v", err)
	}
	cancelWait()
}
