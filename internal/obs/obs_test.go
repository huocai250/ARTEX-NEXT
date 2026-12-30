package obs

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type captureLog struct {
	mu    sync.Mutex
	lines []string
}

func (c *captureLog) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.lines...)
}

func capture(t *testing.T) *captureLog {
	t.Helper()
	c := &captureLog{}
	old := logf
	logf = func(format string, args ...any) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.lines = append(c.lines, fmt.Sprintf(format, args...))
	}
	t.Cleanup(func() { logf = old })
	return c
}

func TestLogIgnoredLevelsAndNil(t *testing.T) {
	lines := capture(t)
	LogIgnored(LevelWarn, "close thing", nil)
	if len(lines.snapshot()) != 0 {
		t.Fatalf("nil err logged: %v", lines.snapshot())
	}
	Warn("close thing", errors.New("boom"))
	Error("persist", errors.New("disk full"))
	Debug("close body", errors.New("already closed"))
	joined := strings.Join(lines.snapshot(), "\n")
	for _, want := range []string{"[warn] close thing: boom", "[error] persist: disk full", "[debug] close body: already closed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %q", want, joined)
		}
	}
}

func TestRecoverSwallowsPanic(t *testing.T) {
	lines := capture(t)
	func() {
		defer Recover("worker-x")
		panic("kaboom")
	}()
	if len(lines.snapshot()) != 1 || !strings.Contains((lines.snapshot())[0], "goroutine worker-x panic recovered: kaboom") {
		t.Fatalf("unexpected log: %v", lines.snapshot())
	}
}

func TestGoRecoversAndRuns(t *testing.T) {
	lines := capture(t)
	done := make(chan struct{})
	Go("bg", func() {
		defer close(done)
		panic(errors.New("bg boom"))
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("goroutine did not finish")
	}
	// Recover runs after fn returns via panic; give the deferred log a tick.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if len(lines.snapshot()) == 1 && strings.Contains((lines.snapshot())[0], "goroutine bg panic recovered") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("panic not logged: %v", lines.snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
