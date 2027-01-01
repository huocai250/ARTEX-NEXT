package server

import (
	"testing"

	"github.com/Autumn-27/artex/next"
)

// Regression: deleting a legacy task left its mapped NEXT task in "running"
// (pipeline already finished), which then blocked state-based operations.
func TestCancelNextTasksForLegacy(t *testing.T) {
	tm := next.NewTaskManager(nil)
	s := &Server{nextSys: &nextSystem{tasks: tm}}

	running, err := tm.Create("legacy", next.Scope{}, next.Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.SetLegacyID(running.ID, "7"); err != nil {
		t.Fatal(err)
	}
	if err := tm.Transition(running.ID, next.TaskRunning); err != nil {
		t.Fatal(err)
	}
	other, err := tm.Create("other", next.Scope{}, next.Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.SetLegacyID(other.ID, "8"); err != nil {
		t.Fatal(err)
	}
	if err := tm.Transition(other.ID, next.TaskRunning); err != nil {
		t.Fatal(err)
	}

	s.cancelNextTasksForLegacy(7)

	got, err := tm.Get(running.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != next.TaskCancelled {
		t.Fatalf("linked NEXT task state = %s, want cancelled", got.State)
	}
	gotOther, err := tm.Get(other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotOther.State != next.TaskRunning {
		t.Fatalf("unrelated NEXT task state = %s, want running untouched", gotOther.State)
	}
}
