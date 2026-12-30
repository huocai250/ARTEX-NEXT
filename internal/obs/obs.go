// Package obs provides the small cross-cutting observability helpers shared
// by the backend: graded logging for errors that are intentionally not
// propagated, and panic recovery for long-lived goroutines.
//
// Before this package, best-effort failures were written as `_ = f()` and
// vanished, and a panic in any background goroutine (scheduler, proxy
// supervisor, compaction, ...) took the whole process down. The helpers here
// keep the best-effort semantics — nothing is retried, blocked, or gated —
// but make the failure visible at an appropriate level:
//
//   - LevelDebug: expected noise (closing an already-closed body, ...).
//   - LevelInfo:  noteworthy but normal.
//   - LevelWarn:  degraded behaviour the operator may want to fix.
//   - LevelError: data loss / a subsystem stopped working; panics land here.
package obs

import (
	"fmt"
	"log"
	"runtime/debug"
)

// Level is a log severity for LogIgnored.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	default:
		return fmt.Sprintf("level(%d)", int(l))
	}
}

// logf is the sink; tests swap it to capture output.
var logf = log.Printf

// LogIgnored records err at the given level under operation op. A nil err is
// a no-op, so call sites read `obs.LogIgnored(obs.LevelWarn, "close x", x.Close())`
// instead of `_ = x.Close()`. It never returns or alters the error: callers
// that must react to a failure should still handle it themselves.
func LogIgnored(level Level, op string, err error) {
	if err == nil {
		return
	}
	logf("[%s] %s: %v", level, op, err)
}

// Debug/Warn/Error are LogIgnored at a fixed level.
func Debug(op string, err error) { LogIgnored(LevelDebug, op, err) }
func Warn(op string, err error)  { LogIgnored(LevelWarn, op, err) }
func Error(op string, err error) { LogIgnored(LevelError, op, err) }

// Recover is meant to be deferred at the top of a goroutine (or any function
// whose panic must not kill the process): `defer obs.Recover("scheduler")`.
// A recovered panic is logged at error level with its stack; execution of
// the surrounding function ends, exactly as if it had returned.
func Recover(name string) {
	if r := recover(); r != nil {
		logf("[error] goroutine %s panic recovered: %v\n%s", name, r, debug.Stack())
	}
}

// Go launches fn in a new goroutine guarded by Recover(name). Use it for
// long-lived background workers whose panic should be logged, not fatal.
// fn must be non-nil.
func Go(name string, fn func()) {
	go func() {
		defer Recover(name)
		fn()
	}()
}
