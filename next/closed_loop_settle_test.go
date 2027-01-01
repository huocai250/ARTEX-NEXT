package next

import (
	"context"
	"errors"
	"testing"
)

// Regression: a legacy-task pipeline run that finished (degraded, no
// actionable plan) left its NEXT task in "running" forever because the
// direct RunClosedLoop callers never settled the task state.
func TestSettleTaskAfterClosedLoop(t *testing.T) {
	cases := []struct {
		name string
		res  *PipelineResult
		err  error
		want TaskState
	}{
		{"frontier exhausted pauses", &PipelineResult{StopReason: AutomationFrontierExhausted}, nil, TaskPaused},
		{"budget exhausted pauses", &PipelineResult{StopReason: AutomationBudgetExhausted}, nil, TaskPaused},
		{"cancelled pauses", &PipelineResult{StopReason: AutomationCancelled}, context.Canceled, TaskPaused},
		{"task stopped pauses", &PipelineResult{StopReason: AutomationTaskStopped}, nil, TaskPaused},
		{"achieved completes", &PipelineResult{StopReason: AutomationObjectiveVerified, Achieved: true}, nil, TaskDone},
		{"stage error fails", &PipelineResult{StopReason: AutomationStageError}, errors.New("boom"), TaskFailed},
		{"plain error fails", nil, errors.New("boom"), TaskFailed},
		{"already running untouched", &PipelineResult{StopReason: AutomationAlreadyRunning}, ErrAutomationAlreadyRunning, TaskRunning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tm := NewTaskManager(nil)
			task, err := tm.Create("t", Scope{}, Quota{})
			if err != nil {
				t.Fatal(err)
			}
			if err := tm.Transition(task.ID, TaskRunning); err != nil {
				t.Fatal(err)
			}
			SettleTaskAfterClosedLoop(tm, task.ID, tc.res, tc.err)
			got, err := tm.Get(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != tc.want {
				t.Fatalf("state = %s, want %s", got.State, tc.want)
			}
		})
	}
}

// An operator state change during the run (pause/cancel) must not be
// overwritten by the settling of a concurrently finishing loop.
func TestSettleTaskAfterClosedLoopPreservesOperatorState(t *testing.T) {
	tm := NewTaskManager(nil)
	task, err := tm.Create("t", Scope{}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.Transition(task.ID, TaskRunning); err != nil {
		t.Fatal(err)
	}
	if err := tm.Cancel(task.ID); err != nil {
		t.Fatal(err)
	}
	SettleTaskAfterClosedLoop(tm, task.ID, &PipelineResult{StopReason: AutomationFrontierExhausted}, nil)
	got, err := tm.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != TaskCancelled {
		t.Fatalf("state = %s, want cancelled preserved", got.State)
	}
}
