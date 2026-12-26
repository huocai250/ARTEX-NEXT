package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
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

// --- 第二批 H4/M1/M2 ---

// H4: stale threshold derives conservatively from the run budget (far above
// the longest tool silence), env can override/disable, garbage env falls
// back to derived instead of silently disabling or shrinking.
func TestResolveStaleThreshold(t *testing.T) {
	cases := []struct {
		name       string
		runTimeout time.Duration
		env        string
		want       time.Duration
		enabled    bool
		wantErr    bool
	}{
		{"budget 20m", 20 * time.Minute, "", 35 * time.Minute, true, false},
		{"budget 2h", 2 * time.Hour, "", 3 * time.Hour, true, false},
		{"budget tiny still > tool cap", time.Minute, "", 16 * time.Minute, true, false},
		{"no budget", 0, "", 2 * time.Hour, true, false},
		{"env explicit", 20 * time.Minute, "3600", time.Hour, true, false},
		{"env zero derives", 20 * time.Minute, "0", 35 * time.Minute, true, false},
		{"env negative disables", 20 * time.Minute, "-1", 0, false, false},
		{"env garbage derives+err", 20 * time.Minute, "soon", 35 * time.Minute, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, enabled, err := resolveStaleThreshold(tc.runTimeout, tc.env)
			if got != tc.want || enabled != tc.enabled || (err != nil) != tc.wantErr {
				t.Fatalf("resolveStaleThreshold(%s,%q) = %s,%v,%v want %s,%v,err=%v",
					tc.runTimeout, tc.env, got, enabled, err, tc.want, tc.enabled, tc.wantErr)
			}
		})
	}
}

// H4: watchdog cancels a silent run with the stale cause; a run that keeps
// touching its heartbeat (activity/tool boundaries) is not reaped.
func TestWatchStaleWork(t *testing.T) {
	e := NewEngine(nil)

	// Silent run: reaped.
	beat := &intentHeartbeat{taskID: "1", name: "work#1", startedAt: time.Now(), staleAfter: 60 * time.Millisecond}
	beat.touch()
	beat.lastAct.Store(time.Now().Add(-time.Second).UnixNano()) // already silent
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan struct{})
	go e.watchStaleWork(done, 42, beat, cancel)
	select {
	case <-ctx.Done():
		if !errors.Is(context.Cause(ctx), agent.AbortWorkStaleReaped) {
			t.Fatalf("cause = %v, want stale reaped", context.Cause(ctx))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("silent run was not reaped")
	}
	close(done)

	// Active run: heartbeat touches keep it alive past several thresholds.
	beat2 := &intentHeartbeat{taskID: "1", name: "work#1", startedAt: time.Now(), staleAfter: 60 * time.Millisecond}
	beat2.touch()
	ctx2, cancel2 := context.WithCancelCause(context.Background())
	done2 := make(chan struct{})
	go e.watchStaleWork(done2, 43, beat2, cancel2)
	stopTouch := make(chan struct{})
	go func() {
		tick := time.NewTicker(15 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopTouch:
				return
			case <-tick.C:
				beat2.touch()
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	close(stopTouch)
	close(done2)
	if ctx2.Err() != nil {
		t.Fatalf("active run was reaped: %v", context.Cause(ctx2))
	}
	cancel2(nil)
}

// M1: terminal write retry is bounded, recovers from transient failures,
// and does not retry a CAS conflict.
func TestBoundedWriteRetry(t *testing.T) {
	oldAttempts, oldBackoff := intentStateWriteAttempts, intentStateWriteBackoff
	intentStateWriteAttempts, intentStateWriteBackoff = 4, time.Millisecond
	defer func() { intentStateWriteAttempts, intentStateWriteBackoff = oldAttempts, oldBackoff }()

	calls := 0
	err := boundedWriteRetry("test", func() error {
		calls++
		if calls < 3 {
			return errors.New("db hiccup")
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("transient: err=%v calls=%d, want nil/3", err, calls)
	}

	calls = 0
	err = boundedWriteRetry("test", func() error {
		calls++
		return db.ErrIntentStateConflict
	})
	if !errors.Is(err, db.ErrIntentStateConflict) || calls != 1 {
		t.Fatalf("conflict: err=%v calls=%d, want conflict/1", err, calls)
	}

	calls = 0
	err = boundedWriteRetry("test", func() error {
		calls++
		return errors.New("db down")
	})
	if err == nil || calls != intentStateWriteAttempts {
		t.Fatalf("exhaustion: err=%v calls=%d, want err/%d", err, calls, intentStateWriteAttempts)
	}
}

// H4: StopTask does not hang on a routine that ignores ctx cancellation.
func TestStopTaskWaitTimeout(t *testing.T) {
	old := stopTaskWaitTimeout
	stopTaskWaitTimeout = 50 * time.Millisecond
	defer func() { stopTaskWaitTimeout = old }()

	e := NewEngine(nil)
	rt := e.registerTaskRoutines(context.Background(), "t-stuck", 1)
	release := make(chan struct{})
	runTaskRoutine(rt, func(context.Context) { <-release }) // ignores ctx
	start := time.Now()
	e.StopTask("t-stuck")
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("StopTask hung %s on a stuck routine", elapsed)
	}
	close(release)
	if !waitGroupTimeout(&rt.wg, 2*time.Second) {
		t.Fatal("routine did not exit after release")
	}
}

// M2: claimNext surfaces DB errors instead of reporting an empty frontier.
type failingConnector struct{ err error }

func (c failingConnector) Connect(context.Context) (driver.Conn, error) { return nil, c.err }
func (c failingConnector) Driver() driver.Driver                        { return failingDriver{} }

type failingDriver struct{}

func (failingDriver) Open(string) (driver.Conn, error) { return nil, errors.New("nope") }

func TestClaimNextSurfacesDBError(t *testing.T) {
	sqlDB := sql.OpenDB(failingConnector{err: errors.New("pg unreachable")})
	defer sqlDB.Close()
	task := &Task{ID: "1", Store: (&db.DB{DB: sqlDB}).Exploration(1)}
	e := NewEngine(nil)
	intent, err := e.claimNext(context.Background(), task, "work#1")
	if intent != nil || err == nil || !strings.Contains(err.Error(), "frontier") {
		t.Fatalf("claimNext = %v, %v; want nil intent + frontier error", intent, err)
	}
}
