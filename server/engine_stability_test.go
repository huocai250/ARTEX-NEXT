package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// H1: a panicking task routine is recovered and its WaitGroup slot released.
func TestRunTaskRoutineRecoversPanic(t *testing.T) {
	e := NewEngine(nil)
	rt := e.registerTaskRoutines(context.Background(), "t1", 1)
	runTaskRoutine(rt, func(context.Context) { panic("boom") })
	done := make(chan struct{})
	go func() { rt.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("panicking routine never released its WaitGroup slot")
	}
}

// H1: a panicking worker iteration is recovered; the loop backs off and can
// still exit on retire instead of crashing the process or wedging the slot.
func TestWorkerLoopOnceRecoversPanic(t *testing.T) {
	e := NewEngine(nil)
	e.workerResolve = func(*Task, WorkerSlot) (*agent.Worker, error) { panic("resolver boom") }
	idleCtx, retire := context.WithCancel(context.Background())
	control := &workerSlotRuntime{idleCtx: idleCtx, retire: retire}
	go func() {
		time.Sleep(50 * time.Millisecond)
		retire() // cut the post-panic backoff short
	}()
	if exit := e.workerLoopOnce(context.Background(), &Task{ID: "1"}, WorkerSlot{Name: "work#1", ProfileID: 9}, control); !exit {
		t.Fatal("workerLoopOnce should report exit after retire during panic backoff")
	}
}

// H1: a panic inside runIntent is recovered and settled (returns true)
// instead of propagating. The store is nil here, so the blocked write itself
// fails — the recovery path must absorb that too.
func TestRunIntentRecoversPanic(t *testing.T) {
	e := NewEngine(nil)
	if !e.runIntent(context.Background(), &Task{ID: "1"}, "work#1", nil, &db.Node{ID: 7}, "", "") {
		t.Fatal("runIntent should return true after recovering a panic")
	}
}

// H2: shutdown cancellation returns the intent to open (pause-class), while
// goal-met still settles as stopped.
func TestTaskExecutionPausedIncludesShutdown(t *testing.T) {
	if !taskExecutionPaused(agent.AbortShutdown) {
		t.Fatal("shutdown cause must be pause-class so intents return to open")
	}
	if taskExecutionPaused(agent.AbortGoalMet) {
		t.Fatal("goal_met must not be pause-class")
	}
}

// H2: waitForRoutines waits for routines to exit and times out (without
// hanging) on a routine that ignores cancellation.
func TestWaitForRoutines(t *testing.T) {
	e := NewEngine(nil)
	if !e.waitForRoutines(time.Second) {
		t.Fatal("no routines: wait should succeed immediately")
	}
	rt := e.registerTaskRoutines(context.Background(), "t1", 1)
	release := make(chan struct{})
	runTaskRoutine(rt, func(context.Context) { <-release })
	if e.waitForRoutines(50 * time.Millisecond) {
		t.Fatal("wait should time out while a routine is stuck")
	}
	close(release)
	if !e.waitForRoutines(2 * time.Second) {
		t.Fatal("wait should succeed once routines exit")
	}
}
