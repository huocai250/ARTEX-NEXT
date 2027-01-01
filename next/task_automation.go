package next

// Background ownership for the task-scoped autonomous loop. An HTTP request
// only starts the run; the loop itself is rooted at the server lifecycle so a
// browser closing its task page cannot cancel the work. Each task has at most
// one runner-owned execution, and terminal bookkeeping is guarded so a stale
// run can never pause or overwrite a newer run for the same task.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// TaskAutomationStatus is the observable state of the background task runner.
type TaskAutomationStatus string

const (
	TaskAutomationRunning        TaskAutomationStatus = "running"
	TaskAutomationAchieved       TaskAutomationStatus = "achieved"
	TaskAutomationIncomplete     TaskAutomationStatus = "incomplete"
	TaskAutomationFailed         TaskAutomationStatus = "failed"
	TaskAutomationCancelled      TaskAutomationStatus = "cancelled"
	TaskAutomationStopped        TaskAutomationStatus = "stopped"
	TaskAutomationAlreadyRunning TaskAutomationStatus = "already_running"
	TaskAutomationQueued         TaskAutomationStatus = "queued"
	TaskAutomationPaused         TaskAutomationStatus = "paused"
)

// TaskAutomationSnapshot is returned by the task API while and after a
// background loop executes. It contains only observed runner results.
type TaskAutomationSnapshot struct {
	TaskID      string               `json:"task_id"`
	RunID       string               `json:"run_id,omitempty"`
	Status      TaskAutomationStatus `json:"status"`
	StopReason  AutomationStopReason `json:"stop_reason,omitempty"`
	StopNote    string               `json:"stop_note,omitempty"`
	Error       string               `json:"error,omitempty"`
	Rounds      int                  `json:"rounds,omitempty"`
	Achieved    bool                 `json:"achieved"`
	StartedAt   time.Time            `json:"started_at"`
	FinishedAt  *time.Time           `json:"finished_at,omitempty"`
	ResumeCount int                  `json:"resume_count,omitempty"`
}

// TaskAutoRunFunc is the closed-loop implementation. The server wires this to
// Coordinator.RunClosedLoop; tests can inject a controlled implementation.
type TaskAutoRunFunc func(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error)

type taskAutoRun struct {
	cancel          context.CancelFunc
	finished        bool
	runID           string
	pauseRequested  bool
	globalStopped   bool
	cancelRequested bool
	startedAt       time.Time
	resumeCount     int
}

// TaskAutoRunner starts, observes and cancels task-scoped background loops.
// It does not schedule pending tasks or retry failures implicitly.
type TaskAutoRunner struct {
	parent  context.Context
	tasks   *TaskManager
	runFn   TaskAutoRunFunc
	control *AutomationControl
	// OnGlobalStop lets the server also cancel legacy auto-pipeline runs which
	// are not owned by this runner. It is invoked outside runner locks.
	OnGlobalStop func()

	mu     sync.Mutex
	runs   map[string]*taskAutoRun
	status map[string]TaskAutomationSnapshot
	active int
	idle   chan struct{}
}

// SetControl attaches shared concurrency/rate/emergency-stop control. It must
// be called during wiring before tasks are started.
func (r *TaskAutoRunner) SetControl(c *AutomationControl) {
	if r != nil {
		r.control = c
	}
}

func (r *TaskAutoRunner) Control() *AutomationControl {
	if r == nil {
		return nil
	}
	return r.control
}

// NewTaskAutoRunner creates a runner rooted at parent (normally the server
// context). A nil parent is replaced by context.Background.
func NewTaskAutoRunner(parent context.Context, tasks *TaskManager, run TaskAutoRunFunc) *TaskAutoRunner {
	if parent == nil {
		parent = context.Background()
	}
	return &TaskAutoRunner{
		parent: parent,
		tasks:  tasks,
		runFn:  run,
		runs:   map[string]*taskAutoRun{},
		status: map[string]TaskAutomationSnapshot{},
	}
}

// Start launches one background loop for taskID. It returns false when the
// runner is not wired, a run is already active for the task, or the server
// context has already ended. The caller must have transitioned the task to
// running first. The returned status is observable immediately via Status.
func (r *TaskAutoRunner) Start(taskID, objective string) bool {
	if r == nil || r.tasks == nil || r.runFn == nil || taskID == "" || r.parent.Err() != nil {
		return false
	}
	if r.control != nil && r.control.IsStopped() {
		return false
	}
	persistedResume := 0
	objectiveChanged := false
	if task, err := r.tasks.Get(taskID); err == nil {
		if objective == "" {
			objective = task.Objective
		}
		if objective != "" && task.Objective != objective {
			objectiveChanged = true
		}
		if task.Automation != nil {
			persistedResume = task.Automation.ResumeCount
			if task.Automation.FinishedAt != nil {
				persistedResume++
			}
		}
	}
	r.mu.Lock()
	if r.parent.Err() != nil {
		r.mu.Unlock()
		return false
	}
	if previous := r.runs[taskID]; previous != nil && !previous.finished {
		r.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithCancel(r.parent)
	resumeCount := 0
	if previous := r.status[taskID]; previous.FinishedAt != nil {
		resumeCount = previous.ResumeCount + 1
	} else if persistedResume > resumeCount {
		resumeCount = persistedResume
	}
	run := &taskAutoRun{cancel: cancel, runID: newID("run-"), startedAt: time.Now().UTC(), resumeCount: resumeCount}
	r.runs[taskID] = run
	status := TaskAutomationRunning
	if r.control != nil {
		status = TaskAutomationQueued
	}
	snap := TaskAutomationSnapshot{
		TaskID: taskID, RunID: run.runID, Status: status, StartedAt: run.startedAt, ResumeCount: resumeCount,
	}
	r.status[taskID] = snap
	if r.active == 0 {
		r.idle = make(chan struct{})
	}
	r.active++
	r.mu.Unlock()
	if objectiveChanged {
		if err := r.tasks.SetObjective(taskID, objective); err != nil {
			r.finish(taskID, run, TaskAutomationSnapshot{
				TaskID: taskID, RunID: run.runID, Status: TaskAutomationFailed,
				Error: "持久化任务目标失败: " + err.Error(), StartedAt: run.startedAt, ResumeCount: resumeCount,
			}, TaskFailed)
			return false
		}
	}
	if err := r.tasks.UpdateAutomation(taskID, snap); err != nil {
		r.finish(taskID, run, TaskAutomationSnapshot{
			TaskID: taskID, RunID: run.runID, Status: TaskAutomationFailed,
			Error: "持久化自动任务检查点失败: " + err.Error(), StartedAt: run.startedAt, ResumeCount: resumeCount,
		}, TaskFailed)
		return false
	}
	go r.execute(ctx, run, taskID, objective)
	return true
}

// Wait blocks until all started background loops have unwound, or ctx expires.
// Server shutdown cancels the parent context first, then waits here so a run
// cannot write a terminal checkpoint while the database is being closed.
func (r *TaskAutoRunner) Wait(ctx context.Context) error {
	if r == nil {
		return nil
	}
	for {
		r.mu.Lock()
		if r.active == 0 {
			r.mu.Unlock()
			return nil
		}
		idle := r.idle
		r.mu.Unlock()
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Cancel requests cancellation of the active loop for taskID without changing
// the task's state. TaskManager.Cancel persists the cancelled state first and
// invokes its OnCancel hook, which the server wires to this method.
func (r *TaskAutoRunner) Cancel(taskID string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	run := r.runs[taskID]
	active := run != nil && !run.finished
	if active {
		run.cancelRequested = true
		run.cancel()
	}
	r.mu.Unlock()
	return active
}

// Pause transitions an active task to paused and interrupts its loop. Unlike
// Cancel the task remains resumable; the terminal snapshot is written only
// after the previous goroutine has actually unwound.
func (r *TaskAutoRunner) Pause(taskID string) error {
	if r == nil || r.tasks == nil {
		return errors.New("next: 自动任务运行器未接线")
	}
	// Serialize the state transition with finish(): once Transition succeeds,
	// execute cannot observe an unflagged pause and publish a terminal result.
	r.mu.Lock()
	defer r.mu.Unlock()
	task, err := r.tasks.Get(taskID)
	if err != nil {
		return err
	}
	run := r.runs[taskID]
	active := run != nil && !run.finished
	if task.State == TaskPaused {
		if active {
			run.pauseRequested = true
			run.cancel()
		}
		return nil
	}
	if task.State != TaskRunning {
		return fmt.Errorf("next: 任务 %s 当前状态 %s 无法暂停", taskID, task.State)
	}
	if err := r.tasks.Transition(taskID, TaskPaused); err != nil {
		return err
	}
	if active {
		run.pauseRequested = true
		run.cancel()
	}
	return nil
}

// Resume starts a paused task again, preserving its objective and execution
// fingerprints. A global stop must be lifted explicitly first.
func (r *TaskAutoRunner) Resume(taskID string) (TaskAutomationSnapshot, error) {
	if r == nil || r.tasks == nil {
		return TaskAutomationSnapshot{}, errors.New("next: 自动任务运行器未接线")
	}
	if r.control != nil && r.control.IsStopped() {
		return TaskAutomationSnapshot{}, ErrAutomationStopped
	}
	task, err := r.tasks.Get(taskID)
	if err != nil {
		return TaskAutomationSnapshot{}, err
	}
	if task.State != TaskPaused {
		return TaskAutomationSnapshot{}, fmt.Errorf("next: 任务 %s 当前状态 %s 无法恢复", taskID, task.State)
	}
	if err := r.tasks.Transition(taskID, TaskRunning); err != nil {
		return TaskAutomationSnapshot{}, err
	}
	if !r.Start(taskID, task.Objective) {
		_ = r.tasks.Transition(taskID, TaskPaused)
		return TaskAutomationSnapshot{}, errors.New("next: 任务恢复启动失败")
	}
	snap, _ := r.Status(taskID)
	return snap, nil
}

// StopAll is the real emergency stop: persist the stop generation, interrupt
// every live loop (including queued work) and reject new starts. Tasks remain
// paused rather than cancelled so the operator can decide whether to resume.
func (r *TaskAutoRunner) StopAll() AutomationControlSnapshot {
	if r == nil {
		return AutomationControlSnapshot{}
	}
	if r.control != nil {
		r.control.StopAll()
	}
	r.mu.Lock()
	runs := make([]*taskAutoRun, 0, len(r.runs))
	for _, run := range r.runs {
		if run != nil && !run.finished {
			run.globalStopped = true
			runs = append(runs, run)
		}
	}
	r.mu.Unlock()
	for _, run := range runs {
		run.cancel()
	}
	if r.OnGlobalStop != nil {
		r.OnGlobalStop()
	}
	return r.control.Snapshot()
}

// ResumeAll only lifts the global gate. It does not automatically restart
// tasks; explicit Resume(taskID) keeps that decision auditable.
func (r *TaskAutoRunner) ResumeAll() AutomationControlSnapshot {
	if r == nil {
		return AutomationControlSnapshot{}
	}
	if r.control != nil {
		r.control.ResumeAll()
	}
	return r.control.Snapshot()
}

// Status returns a copy of the latest runner status for taskID.
func (r *TaskAutoRunner) Status(taskID string) (TaskAutomationSnapshot, bool) {
	if r == nil {
		return TaskAutomationSnapshot{}, false
	}
	r.mu.Lock()
	snap, ok := r.status[taskID]
	r.mu.Unlock()
	if !ok && r.tasks != nil {
		if task, err := r.tasks.Get(taskID); err == nil && task.Automation != nil {
			return *task.Automation, true
		}
	}
	return snap, ok
}

// Recover restarts only tasks whose durable checkpoint says they were running
// (or queued) when the previous process disappeared. Operator-paused,
// cancelled, failed and completed tasks are never silently revived.
func (r *TaskAutoRunner) Recover() int {
	if r == nil || r.tasks == nil || r.runFn == nil || r.parent.Err() != nil {
		return 0
	}
	if r.control != nil && r.control.IsStopped() {
		return 0
	}
	recovered := 0
	for _, task := range r.tasks.Recoverable() {
		if task.State != TaskRunning || task.Automation == nil {
			continue
		}
		if task.Automation.Status != TaskAutomationRunning && task.Automation.Status != TaskAutomationQueued {
			continue
		}
		if r.Start(task.ID, task.Objective) {
			recovered++
		}
	}
	return recovered
}

func (r *TaskAutoRunner) invoke(ctx context.Context, taskID, objective string) (res *PipelineResult, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("自动推进异常: %v", rec)
			res = &PipelineResult{TaskID: taskID, StopReason: AutomationStageError, StopNote: err.Error()}
		}
	}()
	return r.runFn(ctx, taskID, objective, nil)
}

func (r *TaskAutoRunner) execute(ctx context.Context, run *taskAutoRun, taskID, objective string) {
	if r.control != nil {
		release, err := r.control.AcquireTask(ctx)
		// Cancellation can land after AcquireTask's last context check but
		// before the queued snapshot is promoted to running. Treat that as
		// "not started" so a shutdown never persists running for queued work.
		if err == nil && ctx.Err() != nil {
			release()
			err = ctx.Err()
		}
		// failAcquire settles a run that never invoked the loop: it either
		// parks for shutdown (checkpoint untouched, still queued) or records
		// the operator stop/pause/cancel that interrupted the wait.
		failAcquire := func(err error) {
			r.mu.Lock()
			stop := run.globalStopped || errors.Is(err, ErrAutomationStopped)
			cancelled := run.cancelRequested
			paused := run.pauseRequested
			r.mu.Unlock()
			// A graceful process shutdown cancels the runner's parent context.
			// It is not an operator decision about the task: keep the durable
			// running/queued checkpoint untouched so the next process recovers it.
			if r.parent.Err() != nil && !stop && !cancelled && !paused {
				r.parkForShutdown(taskID, run)
				return
			}
			status := TaskAutomationCancelled
			reason := AutomationCancelled
			note := err.Error()
			if stop && !cancelled {
				status, reason = TaskAutomationStopped, AutomationTaskStopped
				note = "全局急停：排队任务未执行"
			} else if paused && !cancelled {
				status, reason = TaskAutomationPaused, AutomationTaskStopped
				note = "任务在等待并发槽位时被暂停"
			}
			snap := TaskAutomationSnapshot{
				TaskID: taskID, RunID: run.runID, Status: status, StopReason: reason,
				StopNote: note, StartedAt: run.startedAt, ResumeCount: run.resumeCount,
			}
			r.finish(taskID, run, snap, TaskPaused)
			run.cancel()
		}
		if err != nil {
			failAcquire(err)
			return
		}
		defer release()
		now := time.Now().UTC()
		r.mu.Lock()
		if r.runs[taskID] != run {
			r.mu.Unlock()
			return
		}
		if ctx.Err() != nil {
			// Shutdown (or an operator interrupt) landed between acquiring
			// the slot and promoting the snapshot. The loop never ran, so
			// do not persist running for what is still queued work.
			err := ctx.Err()
			r.mu.Unlock()
			failAcquire(err)
			return
		}
		snap := r.status[taskID]
		snap.Status = TaskAutomationRunning
		snap.StartedAt = now
		run.startedAt = now
		r.status[taskID] = snap
		r.mu.Unlock()
		_ = r.tasks.UpdateAutomation(taskID, snap)
		if r.parent.Err() != nil {
			// Shutdown landed after promotion but before the loop was
			// invoked. Demote back to the queued checkpoint so recovery
			// and observers see work that never started as queued, not
			// running. Operator pause/cancel/global-stop keep the normal
			// invoke path so their terminal bookkeeping still applies.
			r.mu.Lock()
			operator := run.globalStopped || run.cancelRequested || run.pauseRequested
			if !operator && r.runs[taskID] == run {
				snap := r.status[taskID]
				snap.Status = TaskAutomationQueued
				r.status[taskID] = snap
				r.mu.Unlock()
				_ = r.tasks.UpdateAutomation(taskID, snap)
				r.parkForShutdown(taskID, run)
				return
			}
			r.mu.Unlock()
		}
	}
	res, err := r.invoke(ctx, taskID, objective)
	defer run.cancel()

	stop := AutomationStopReason("")
	if res != nil {
		stop = res.StopReason
	}
	snap := TaskAutomationSnapshot{
		TaskID: taskID, RunID: run.runID, StartedAt: run.startedAt, StopReason: stop, ResumeCount: run.resumeCount,
	}
	if res != nil {
		snap.Rounds = res.Rounds
		snap.Achieved = res.Achieved || stop == AutomationObjectiveVerified
		snap.StopNote = res.StopNote
	}
	var desired TaskState
	r.mu.Lock()
	cancelRequested, pauseRequested, globalStopped := run.cancelRequested, run.pauseRequested, run.globalStopped
	r.mu.Unlock()
	switch {
	case errors.Is(err, ErrAutomationAlreadyRunning) || stop == AutomationAlreadyRunning:
		// A manual /api/next/pipeline run (or another coordinator caller) owns
		// the task. Never pause or fail the task on behalf of that other run.
		snap.Status = TaskAutomationAlreadyRunning
		if err != nil {
			snap.Error = err.Error()
		}
	// Operator intent observed before publication wins over a result that
	// happened to return concurrently. In particular a cancelled/paused task
	// must not receive an "achieved" checkpoint while its durable state stays
	// cancelled/paused, and an emergency stop must not be recorded as Done.
	case cancelRequested:
		snap.Status = TaskAutomationCancelled
		snap.StopReason = AutomationCancelled
		snap.Achieved = false
		desired = ""
	case pauseRequested:
		snap.Status = TaskAutomationPaused
		snap.StopReason = AutomationTaskStopped
		snap.Achieved = false
		desired = ""
	case globalStopped || errors.Is(err, ErrAutomationStopped):
		snap.Status = TaskAutomationStopped
		snap.StopReason = AutomationTaskStopped
		snap.StopNote = "全局急停已中断自动任务"
		snap.Achieved = false
		desired = TaskPaused
	case (res != nil && res.Achieved) || stop == AutomationObjectiveVerified:
		snap.Status = TaskAutomationAchieved
		desired = TaskDone
	case r.parent.Err() != nil:
		// Preserve the last durable running/queued checkpoint. Marking this
		// goroutine finished only releases in-memory ownership for shutdown;
		// the task stays running in storage and is picked up by Recover().
		r.parkForShutdown(taskID, run)
		return
	case stop == AutomationBudgetExhausted:
		snap.Status = TaskAutomationIncomplete
		desired = TaskPaused
	case stop == AutomationCancelled || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		snap.Status = TaskAutomationCancelled
		desired = TaskPaused
	case stop == AutomationTaskStopped:
		snap.Status = TaskAutomationStopped
		desired = TaskPaused
	case stop == AutomationFrontierExhausted:
		snap.Status = TaskAutomationIncomplete
		desired = TaskPaused
	case err != nil || stop == AutomationStageError:
		snap.Status = TaskAutomationFailed
		desired = TaskFailed
		if err != nil {
			snap.Error = err.Error()
		} else if snap.Error == "" {
			snap.Error = snap.StopNote
		}
	default:
		snap.Status = TaskAutomationFailed
		desired = TaskFailed
		snap.Error = "自动推进未返回结果"
	}
	if err != nil && snap.Error == "" && snap.Status == TaskAutomationFailed {
		snap.Error = err.Error()
	}
	r.finish(taskID, run, snap, desired)
}

// parkForShutdown releases in-memory ownership without writing a terminal
// checkpoint or changing the task state. Called only after the parent context
// has been cancelled and no operator cancel/pause/global-stop was requested.
func (r *TaskAutoRunner) parkForShutdown(taskID string, run *taskAutoRun) {
	r.mu.Lock()
	if r.runs[taskID] == run && !run.finished {
		run.finished = true
		r.active--
		if r.active == 0 && r.idle != nil {
			close(r.idle)
			r.idle = nil
		}
	}
	r.mu.Unlock()
	run.cancel()
}

// Active reports whether taskID currently owns a live background run.
func (r *TaskAutoRunner) Active(taskID string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	run := r.runs[taskID]
	return run != nil && !run.finished
}

// finish publishes the terminal snapshot and transitions the task while
// holding the runner lock. Start waits on the same lock, so once a task is
// visibly paused for resume, the previous run is already marked finished.
func (r *TaskAutoRunner) finish(taskID string, run *taskAutoRun, snap TaskAutomationSnapshot, desired TaskState) {
	now := time.Now().UTC()
	snap.FinishedAt = &now
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.runs[taskID] != run {
		return
	}
	if desired != "" {
		// Only the still-running state belongs to this runner. An explicit
		// cancel, shutdown transition, or operator state change is preserved.
		if task, err := r.tasks.Get(taskID); err == nil && task.State == TaskRunning {
			_ = r.tasks.Transition(taskID, desired)
		}
	}
	if !run.finished {
		run.finished = true
		r.active--
		if r.active == 0 && r.idle != nil {
			close(r.idle)
			r.idle = nil
		}
	}
	r.status[taskID] = snap
	_ = r.tasks.UpdateAutomation(taskID, snap)
	run.cancel()
}
