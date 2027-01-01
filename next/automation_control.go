package next

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrAutomationStopped is returned when the operator's global emergency stop
// is active. It is intentionally distinct from a task cancellation: resuming
// global control must not resurrect a task the operator explicitly cancelled.
var ErrAutomationStopped = errors.New("next: 全局急停已生效，自动执行已停止")

// AutomationControlConfig bounds concurrent autonomous work. Zero disables a
// limit; the server supplies conservative non-zero defaults.
type AutomationControlConfig struct {
	MaxTasks        int
	MaxTools        int
	MinToolInterval time.Duration
}

// AutomationControlSnapshot is safe to expose through the control API.
type AutomationControlSnapshot struct {
	Stopped             bool  `json:"stopped"`
	MaxTasks            int   `json:"max_tasks"`
	ActiveTasks         int   `json:"active_tasks"`
	WaitingTasks        int   `json:"waiting_tasks"`
	MaxTools            int   `json:"max_tools"`
	ActiveTools         int   `json:"active_tools"`
	MinToolIntervalMS   int64 `json:"min_tool_interval_ms"`
	StoppedAtUnixMillis int64 `json:"stopped_at_unix_ms,omitempty"`
}

// AutomationControl is shared by the task runner and ToolSystem. StopAll
// closes the current stop generation, waking every queued task/tool wait and
// every running task is cancelled by TaskAutoRunner.StopAll. ResumeAll opens
// a fresh generation; it never changes task states or revives cancelled work.
type AutomationControl struct {
	mu           sync.Mutex
	cfg          AutomationControlConfig
	stopped      bool
	stoppedAt    time.Time
	stopCh       chan struct{}
	taskSem      chan struct{}
	toolSem      chan struct{}
	waitingTasks int
	nextToolAt   time.Time
}

// AutomationControlFromEnv configures the production gate. Defaults are real
// limits (2 tasks, 4 tools, 100ms spacing); an explicit 0 disables that one
// dimension, while malformed/out-of-range values fall back to the safe default.
func AutomationControlFromEnv(getenv func(string) string) *AutomationControl {
	if getenv == nil {
		getenv = os.Getenv
	}
	read := func(name string, fallback, max int) int {
		raw := strings.TrimSpace(getenv(name))
		if raw == "" {
			return fallback
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > max {
			return fallback
		}
		return n
	}
	return NewAutomationControl(AutomationControlConfig{
		MaxTasks:        read("ARTEX_NEXT_AUTOMATION_MAX_TASKS", 2, 256),
		MaxTools:        read("ARTEX_NEXT_AUTOMATION_MAX_TOOLS", 4, 1024),
		MinToolInterval: time.Duration(read("ARTEX_NEXT_AUTOMATION_MIN_TOOL_INTERVAL_MS", 100, 60000)) * time.Millisecond,
	})
}

func NewAutomationControl(cfg AutomationControlConfig) *AutomationControl {
	if cfg.MaxTasks < 0 {
		cfg.MaxTasks = 0
	}
	if cfg.MaxTools < 0 {
		cfg.MaxTools = 0
	}
	if cfg.MinToolInterval < 0 {
		cfg.MinToolInterval = 0
	}
	c := &AutomationControl{cfg: cfg, stopCh: make(chan struct{})}
	if cfg.MaxTasks > 0 {
		c.taskSem = make(chan struct{}, cfg.MaxTasks)
	}
	if cfg.MaxTools > 0 {
		c.toolSem = make(chan struct{}, cfg.MaxTools)
	}
	return c
}

func (c *AutomationControl) IsStopped() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped
}

func (c *AutomationControl) StopAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stopped {
		c.stopped = true
		c.stoppedAt = time.Now().UTC()
		close(c.stopCh)
	}
}

func (c *AutomationControl) ResumeAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		c.stopped = false
		c.stoppedAt = time.Time{}
		c.stopCh = make(chan struct{})
		c.nextToolAt = time.Time{}
	}
}

// AcquireTask reserves one autonomous task slot and returns its idempotent
// release function. A caller that did not acquire a lease can therefore never
// release somebody else's slot. It waits for capacity and returns promptly on
// cancellation or global stop.
func (c *AutomationControl) AcquireTask(ctx context.Context) (func(), error) {
	if c == nil {
		return func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil, ErrAutomationStopped
	}
	stopCh := c.stopCh
	sem := c.taskSem
	c.waitingTasks++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.waitingTasks--
		c.mu.Unlock()
	}()
	if sem == nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stopCh:
			return nil, ErrAutomationStopped
		default:
			return func() {}, nil
		}
	}
	select {
	case sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-sem
			return nil, err
		}
		// StopAll may have closed stopCh while both cases were ready. A slot
		// obtained after the emergency stop is not a valid lease.
		select {
		case <-stopCh:
			<-sem
			return nil, ErrAutomationStopped
		default:
		}
		var once sync.Once
		return func() { once.Do(func() { <-sem }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-stopCh:
		return nil, ErrAutomationStopped
	}
}

// AcquireTool reserves a tool slot and applies a process-wide minimum start
// interval. The returned release function is idempotent. Waiting for a rate
// token does not hold a tool slot, so bursty tasks cannot starve one another.
func (c *AutomationControl) AcquireTool(ctx context.Context) (func(), error) {
	if c == nil {
		return func() {}, nil
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil, ErrAutomationStopped
	}
	stopCh := c.stopCh
	sem := c.toolSem
	c.mu.Unlock()
	releaseSlot := func() {}
	if sem != nil {
		select {
		case sem <- struct{}{}:
			if err := ctx.Err(); err != nil {
				<-sem
				return nil, err
			}
			releaseSlot = func() {
				select {
				case <-sem:
				default:
				}
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stopCh:
			return nil, ErrAutomationStopped
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			releaseSlot()
			return nil, err
		}
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			releaseSlot()
			return nil, ErrAutomationStopped
		}
		now := time.Now()
		wait := c.cfg.MinToolInterval - now.Sub(c.nextToolAt)
		if wait <= 0 {
			c.nextToolAt = now.Add(c.cfg.MinToolInterval)
			c.mu.Unlock()
			var once sync.Once
			return func() { once.Do(releaseSlot) }, nil
		}
		stop := c.stopCh
		c.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			releaseSlot()
			return nil, ctx.Err()
		case <-stop:
			timer.Stop()
			releaseSlot()
			return nil, ErrAutomationStopped
		}
	}
}

func (c *AutomationControl) Snapshot() AutomationControlSnapshot {
	if c == nil {
		return AutomationControlSnapshot{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := AutomationControlSnapshot{
		Stopped: c.stopped, MaxTasks: c.cfg.MaxTasks, WaitingTasks: c.waitingTasks,
		MaxTools: c.cfg.MaxTools, MinToolIntervalMS: c.cfg.MinToolInterval.Milliseconds(),
	}
	if c.taskSem != nil {
		out.ActiveTasks = len(c.taskSem)
	}
	if c.toolSem != nil {
		out.ActiveTools = len(c.toolSem)
	}
	if !c.stoppedAt.IsZero() {
		out.StoppedAtUnixMillis = c.stoppedAt.UnixMilli()
	}
	return out
}
