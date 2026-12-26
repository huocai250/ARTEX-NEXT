package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	workControlWaitTimeout = 30 * time.Second

	// H4 僵死回收的保守阈值。心跳只在活动记录/工具边界刷新，长工具执行期间
	// 本来就长时间不动（Bash 默认上限 600s），所以阈值必须远大于最长工具
	// 时长：有 run 预算时取「预算 + max(15min, 预算/2)」——SDK 本应在预算
	// 到点时打断并收尾，超过预算+宽限仍零活动才判定挂死；无预算
	// (run_seconds=0) 时取 2 小时。ARTEX_WORKER_STALE_SECONDS 可覆盖
	// （>0 显式秒数，负数关闭回收，0/未设走上述推导）。
	defaultStaleNoBudget = 2 * time.Hour
	staleGraceMin        = 15 * time.Minute
)

// 有界等待/重试的旋钮。做成 var 是为了测试能把它们缩到毫秒级；生产取值
// 见各注释，改动前先想清楚上界。
var (
	// StopTask 等任务例程退出的上界（H4）：一个不响应 ctx 取消的挂死
	// worker 不能无限拖住删除收尾，超时打日志后继续清理。
	stopTaskWaitTimeout = 30 * time.Second
	// 领取路径持 pool 锁做 DB 查询的整体上界（M2）：Frontier+ClaimIntent
	// 共享这一个预算，DB 挂起时扩缩容/删除收尾最多被拖住这么久。
	claimQueryTimeout = 5 * time.Second
	// 领取遇 DB 错误后的退避（M2）：与「无意图」的 800ms 空转区分开，
	// 故障 DB 不被每槽高频打。
	claimErrorBackoff = 3 * time.Second
	// 意图终态落库的有界重试（M1）：总尝试次数与首退避（逐次翻倍，
	// 默认总等待约 1.5s）。CAS 冲突不重试——那是别人已落终态。
	intentStateWriteAttempts = 5
	intentStateWriteBackoff  = 100 * time.Millisecond
	// 僵死看门狗的巡检间隔上界（实际取 min(此值, 阈值/4)）。
	staleWatchdogInterval = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu   sync.Mutex
	runtimes    map[string]*taskRuntime
	workerPools sync.Map // taskID -> *taskWorkerPool; each pool serializes claims with resizing

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// intentBeat is the per-intent heartbeat behind stale-work reaping (H4):
	// intentID -> *intentHeartbeat, refreshed on every activity record and
	// tool boundary of that intent's run. Unlike lastAct (task-level, UI
	// only) this one is consumed by the watchdog in runIntentInner.
	intentBeat sync.Map

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	workerResolve        func(t *Task, slot WorkerSlot) (*agent.Worker, error)
	slotState            sync.Map // task/slot -> slotAvailability
	slotPlans            sync.Map // task -> immutable snapshot of slot name/profile routing
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness    func() bool
	proxyFailure func(taskID string, err error)
}

func (e *Engine) SetProxyFailureHandler(fn func(string, error)) { e.proxyFailure = fn }

type slotAvailability struct {
	available bool
	lastEmit  time.Time
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		mgr.RequestIdleStop(sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: taskID})
	}
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = mgr.Stop(sctx, sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: taskID})
		cancel()
	}
	return true
}
func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

// runTaskRoutine is the last panic boundary for every long-lived task
// goroutine (planner loop, worker loops, deadline coordinator, detached
// intent runs): a panic in one routine must not crash the whole process and
// take every other task down with it. Intent-level panics are settled into a
// failed state by runIntent's own recover before they can reach here; this
// layer only logs (with stack) and lets the routine exit.
func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[engine] task routine panic 已恢复，例程退出: %v\n%s", r, debug.Stack())
			}
		}()
		fn(rt.ctx)
	}()
}

// waitForRoutines blocks until every registered task routine (planner,
// workers, deadline coordinators, detached intent runs) has exited, or the
// timeout elapses. Used by Server.Close so in-flight intents get to settle
// their state (shutdown-cancelled runs return to open) before the DB closes,
// instead of racing process exit. A routine that ignores ctx cancellation
// cannot hang shutdown forever: on timeout it logs and reports false.
func (e *Engine) waitForRoutines(timeout time.Duration) bool {
	e.runtimeMu.Lock()
	rts := make([]*taskRuntime, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		rts = append(rts, rt)
	}
	e.runtimeMu.Unlock()
	if len(rts) == 0 {
		return true
	}
	done := make(chan struct{})
	go func() {
		for _, rt := range rts {
			rt.wg.Wait()
		}
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		log.Printf("[engine] 等待 %d 个任务例程退出超时(%s)，继续关闭（未退出的例程可能仍在跑）", len(rts), timeout)
		return false
	}
}

// waitGroupTimeout waits for wg up to timeout, reporting whether it drained.
// The helper goroutine it spawns exits whenever wg eventually drains; on
// timeout it stays parked on wg.Wait (one goroutine per timed-out wait,
// bounded by the number of StopTask/shutdown calls, not by work volume).
func waitGroupTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil && !waitGroupTimeout(&rt.wg, stopTaskWaitTimeout) {
		// H4: a routine that ignores ctx cancellation (hung worker) must not
		// hang task deletion forever. Its ctx is already cancelled; proceed
		// with cleanup and leave a loud trace instead of blocking the caller.
		log.Printf("[engine] task %s StopTask 等待例程退出超时(%s)，继续清理（挂死例程 ctx 已取消，可能仍在跑）", taskID, stopTaskWaitTimeout)
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.slotPlans.Delete(taskID)
	e.workerPools.Delete(taskID)
	e.slotState.Range(func(key, _ any) bool {
		keyText, ok := key.(string)
		if ok && strings.HasPrefix(keyText, taskID+"/") {
			e.slotState.Delete(key)
		}
		return true
	})
	e.intentBeat.Range(func(key, value any) bool {
		if beat, ok := value.(*intentHeartbeat); ok && beat.taskID == taskID {
			e.intentBeat.Delete(key)
		}
		return true
	})
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = mgr.Remove(rctx, sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: taskID})
		cancel()
	}
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		mgr.ClearIdleStop(sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: t.ID})
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
	if m != nil {
		m.SetWorkerConfigChangedCallback(e.ReconcileDefaultWorkers)
	}
	return e
}

// intentHeartbeat is one running intent's liveness signal (H4). lastAct is
// refreshed on every activity record the run emits and on every tool
// boundary (Pre/PostToolUse), so a healthy run — including one inside a
// long tool call, whose silence is bounded by the tool timeout — keeps it
// moving. Only a run that produces nothing at all for staleAfter is reaped.
type intentHeartbeat struct {
	taskID     string
	name       string // worker slot, for logs
	startedAt  time.Time
	staleAfter time.Duration // 0 = reaping disabled for this run
	lastAct    atomic.Int64  // unix nano of last activity
}

func (b *intentHeartbeat) touch() { b.lastAct.Store(time.Now().UnixNano()) }

func (b *intentHeartbeat) idle(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, b.lastAct.Load()))
}

// resolveStaleThreshold derives the stale-reaping threshold for one run.
// env is ARTEX_WORKER_STALE_SECONDS: empty/0 = derive from the run budget,
// >0 = explicit seconds, <0 = disabled. An unparseable value falls back to
// the derived threshold and reports err so the caller can log it — a typo
// must neither silently disable reaping nor silently shrink the threshold
// into long-tool territory.
func resolveStaleThreshold(runTimeout time.Duration, env string) (threshold time.Duration, enabled bool, err error) {
	derived := defaultStaleNoBudget
	if runTimeout > 0 {
		grace := runTimeout / 2
		if grace < staleGraceMin {
			grace = staleGraceMin
		}
		derived = runTimeout + grace
	}
	env = strings.TrimSpace(env)
	if env == "" {
		return derived, true, nil
	}
	secs, perr := strconv.ParseInt(env, 10, 64)
	if perr != nil {
		return derived, true, fmt.Errorf("ARTEX_WORKER_STALE_SECONDS=%q 不是整数秒，已回退推导阈值 %s", env, derived)
	}
	switch {
	case secs < 0:
		return 0, false, nil
	case secs == 0:
		return derived, true, nil
	default:
		return time.Duration(secs) * time.Second, true, nil
	}
}

// watchStaleWork is the per-intent watchdog goroutine (H4). When the run has
// produced no activity for staleAfter it cancels the work context with
// AbortWorkStaleReaped; runIntentInner's settlement then returns the intent
// to open for re-claim. It deliberately does NOT flip the DB state itself:
// while the old Execute may still be running, requeueing in the DB would
// let a second worker claim the same intent concurrently. If Execute
// ignores cancellation the slot stays occupied, but the watchdog keeps
// logging escalations so the loss is visible instead of silent. Exits when
// done closes (runIntentInner returned, normally or via panic unwind).
func (e *Engine) watchStaleWork(done <-chan struct{}, intentID int64, beat *intentHeartbeat, cancel context.CancelCauseFunc) {
	interval := beat.staleAfter / 4
	if interval > staleWatchdogInterval {
		interval = staleWatchdogInterval
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var reapedAt, nextEscalation time.Time
	for {
		select {
		case <-done:
			return
		case now := <-ticker.C:
			if reapedAt.IsZero() {
				if beat.idle(now) <= beat.staleAfter {
					continue
				}
				reapedAt = now
				esc := beat.staleAfter
				if esc > 5*time.Minute {
					esc = 5 * time.Minute
				}
				nextEscalation = now.Add(esc)
				log.Printf("[worker %s] task %s 意图 #%d 僵死回收: %s 无活动（阈值 %s，run 始于 %s），取消本次运行，收场后退回 open 重领",
					beat.name, beat.taskID, intentID, beat.idle(now).Round(time.Second), beat.staleAfter, beat.startedAt.Format(time.RFC3339))
				cancel(agent.AbortWorkStaleReaped)
				continue
			}
			if !now.Before(nextEscalation) {
				log.Printf("[worker %s] task %s 意图 #%d 僵死回收后 %s 仍未退出（不响应 ctx 取消），槽位仍被占用",
					beat.name, beat.taskID, intentID, now.Sub(reapedAt).Round(time.Second))
				esc := beat.staleAfter
				if esc > 5*time.Minute {
					esc = 5 * time.Minute
				}
				nextEscalation = now.Add(esc)
			}
		}
	}
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.registerWorkTracked(intentID, "", "", 0, cancel)
}

// registerWorkTracked is registerWork plus the per-intent heartbeat the
// stale watchdog consumes. Returns the heartbeat so the caller can start
// the watchdog and touch it on activity.
func (e *Engine) registerWorkTracked(intentID int64, taskID, name string, staleAfter time.Duration, cancel context.CancelCauseFunc) *intentHeartbeat {
	beat := &intentHeartbeat{taskID: taskID, name: name, startedAt: time.Now(), staleAfter: staleAfter}
	beat.touch()
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
	e.intentBeat.Store(intentID, beat)
	return beat
}

// touchIntentBeat refreshes one intent's heartbeat (activity record or tool
// boundary). No-op when the intent has no registered work (already settled).
func (e *Engine) touchIntentBeat(intentID int64) {
	if v, ok := e.intentBeat.Load(intentID); ok {
		v.(*intentHeartbeat).touch()
	}
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.intentBeat.Delete(intentID)
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

// boundedWriteRetry runs one intent state write with bounded retries (M1).
// A transient DB failure used to leave the intent in running for the whole
// process lifetime (only a restart's ResetRunningIntents recovered it);
// now it gets intentStateWriteAttempts tries with doubling backoff. A CAS
// conflict is NOT retried: another path already settled the intent, and
// retrying would only delay the caller. Intermediate failures are logged
// here; the final error is the caller's to log with its context.
func boundedWriteRetry(label string, fn func() error) error {
	backoff := intentStateWriteBackoff
	var err error
	for attempt := 1; attempt <= intentStateWriteAttempts; attempt++ {
		if err = fn(); err == nil {
			if attempt > 1 {
				log.Printf("[engine] %s 第 %d 次尝试落库成功", label, attempt)
			}
			return nil
		}
		if errors.Is(err, db.ErrIntentStateConflict) {
			return err
		}
		if attempt == intentStateWriteAttempts {
			break
		}
		log.Printf("[engine] %s 落库失败（第 %d/%d 次，%s 后重试）: %v", label, attempt, intentStateWriteAttempts, backoff, err)
		time.Sleep(backoff)
		backoff *= 2
	}
	return err
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	return boundedWriteRetry(fmt.Sprintf("意图 #%d 状态 %s->%s", intentID, expected, state), func() error {
		changed, err := store.CompareAndSetIntentState(intentID, expected, state)
		if err != nil {
			return err
		}
		if !changed {
			return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
		}
		return nil
	})
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
	// onActivity refreshes the intent heartbeat at tool boundaries (H4):
	// PreToolUse marks a tool starting, PostToolUse it returning, so the
	// watchdog's silence window for a long tool is exactly its duration.
	onActivity func()
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:534)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.onActivity != nil {
		h.onActivity()
	}
	if msg, ok := h.drain(); ok {
		return true, "【规划者实时纠偏】" + msg +
			"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.onActivity != nil {
		h.onActivity()
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

func (e *Engine) SetWorkerResolver(fn func(t *Task, slot WorkerSlot) (*agent.Worker, error)) {
	e.workerResolve = fn
}

func (e *Engine) reportSlotAvailability(t *Task, slot WorkerSlot, err error) {
	key := t.ID + "/" + slot.Name
	now := time.Now()
	value, loaded := e.slotState.LoadOrStore(key, slotAvailability{available: err == nil, lastEmit: now})
	state := value.(slotAvailability)
	if err == nil {
		if loaded && !state.available {
			e.slotState.Store(key, slotAvailability{available: true, lastEmit: now})
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("%s 绑定的 LLM 配置 #%d 已恢复，可以继续领取任务", slot.Name, slot.ProfileID)})
		}
		return
	}
	if loaded && state.available {
		state.available = false
		state.lastEmit = now
		e.slotState.Store(key, state)
	} else if loaded && now.Sub(state.lastEmit) < 5*time.Minute {
		return
	} else {
		state = slotAvailability{available: false, lastEmit: now}
		e.slotState.Store(key, state)
	}
	summary := fmt.Sprintf("%s 绑定的 LLM 配置 #%d 不可用（已删除或配置无效），该会话暂停领取任务，不会回退到默认模型", slot.Name, slot.ProfileID)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary, Detail: err.Error()})
	log.Printf("[worker %s] task %s pinned profile #%d unavailable: %v", slot.Name, t.ID, slot.ProfileID, err)
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	pool := &taskWorkerPool{runtime: rt, task: t, loops: make(map[string]*workerSlotRuntime)}
	e.workerPools.Store(t.ID, pool)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	e.ReconcileWorkers(t)
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// workerSlotsForTask preserves an explicit task concurrency override. Tasks
// using the global default inherit its model pools and their pinned profiles.
func workerSlotsForTask(t *Task, pools []WorkerPool, global int) ([]WorkerSlot, error) {
	if t != nil && t.lifecycleSnapshot().WorkerCount > 0 {
		return ExpandWorkerSlots(nil, workerCountForTask(t, global))
	}
	return ExpandWorkerSlots(pools, global)
}

func workerCountForTask(t *Task, global int) int {
	if t != nil {
		if count := t.lifecycleSnapshot().WorkerCount; count > 0 {
			if count > db.MaxTaskWorkerCount {
				return db.MaxTaskWorkerCount
			}
			return count
		}
	}
	return global
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。db.CreateTask 已归一
// (低于 600 一律抬到 600);这里再兜一次底,防内存态异常值。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 下限=默认=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return
		}
		// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
		// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
		// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
		// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
				// pause/delete/超时收尾的状态转换。
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
				} else if won {
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "目标已全部达成，直投意图已执行完毕，任务结束"})
				}
			}
			return // goalless 分支永不进入 planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		if err := e.m.StartTaskRunSegment(t.ID); err != nil {
			log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
		}
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		emit := func(r db.Activity) {
			if r.Kind == "tool_result" && r.IsError && e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
				e.proxyFailure(t.ID, errors.New(r.Detail+" "+r.Summary))
			}
			e.emitActivity(t, r)
		}
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		e.EndLLMCall(t.ID)
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
			if e.proxyFailure != nil && isProxyFailure(err) {
				e.proxyFailure(t.ID, err)
			}
		case met:
			log.Printf("[planner] task %s 判定目标达成: %s", t.ID, reason)
			// 所有目标达成 → 持久化任务状态为 done（前端 DTO 会优先展示该终态）。
			if err := e.m.SetTaskStatus(t.ID, "done"); err != nil {
				log.Printf("[planner] task %s 标记完成落库失败: %v", t.ID, err)
			}
			// 任务已判完成 → 立刻取消在跑的 worker：它们手头的意图跑出来也没意义了。
			// 下一轮 worker 循环撞终态门就不再领新意图;被取消的这批走下方"任务已完成"分支
			// 归为 stopped(而非 blocked)。
			e.cancelExec(t.ID, agent.AbortGoalMet)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
		case <-heartbeat.C:
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			runRound("heartbeat")
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:任意规划触发都重算这段静置计时。
		resetPlannerTimer(heartbeat, interval)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, slot WorkerSlot, control *workerSlotRuntime) {
	for !e.workerLoopOnce(ctx, t, slot, control) {
	}
}

// workerLoopOnce runs one claim/execute iteration; it reports true when the
// loop should exit. A panic anywhere in the iteration (resolver, claim,
// availability report — runIntent settles its own panics) is recovered here
// so one bad iteration neither crashes the process nor kills the slot: the
// loop backs off briefly and continues.
func (e *Engine) workerLoopOnce(ctx context.Context, t *Task, slot WorkerSlot, control *workerSlotRuntime) (exit bool) {
	name := slot.Name
	idleCtx := control.idleCtx
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[worker %s] task %s 迭代 panic 已恢复，稍后继续领取: %v\n%s", name, t.ID, r, debug.Stack())
			exit = sleepCtx(idleCtx, 800*time.Millisecond)
		}
	}()
	select {
	case <-idleCtx.Done():
		return true
	default:
	}
	var worker *agent.Worker
	var resolveErr error
	if slot.ProfileID > 0 {
		if e.workerResolve == nil {
			resolveErr = errors.New("pinned worker resolver unavailable")
		} else {
			worker, resolveErr = e.workerResolve(t, slot)
			if worker == nil && resolveErr == nil {
				resolveErr = errors.New("pinned worker resolver returned no worker")
			}
		}
		e.reportSlotAvailability(t, slot, resolveErr)
		if resolveErr != nil {
			worker = nil
		}
	} else {
		_, worker = e.snapshotFor(t)
	}
	if worker == nil {
		return sleepCtx(idleCtx, 1500*time.Millisecond)
	}
	if e.IsPaused(t.ID) {
		return sleepCtx(idleCtx, 1000*time.Millisecond) // user-paused: don't claim/execute intents
	}
	if e.IsDeleting(t.ID) {
		return true
	}
	if e.isSettling(t.ID) {
		return sleepCtx(idleCtx, 1000*time.Millisecond) // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
	}
	if isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return sleepCtx(idleCtx, 1000*time.Millisecond) // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
	}
	if !e.beginTaskOperation(t.ID) {
		return true
	}
	// The admission must be released on every path out of this iteration,
	// including a panic in claim/run — but before the idle sleep below, so an
	// idle slot never counts as in-flight work for the settle drain.
	admitted := true
	release := func() {
		if admitted {
			admitted = false
			e.decInflight(t.ID)
		}
	}
	defer release()
	// A resize and the next claim share the pool lock. Once retirement is
	// requested this loop cannot claim again; execution keeps the task context.
	// The claim queries run under idleCtx (retire/shutdown cancels them) with
	// claimQueryTimeout as the overall bound, so a hung DB cannot wedge the
	// pool lock — and with it resize and delete teardown — indefinitely (M2).
	intent, claimErr := func() (*db.Node, error) {
		control.pool.mu.Lock()
		defer control.pool.mu.Unlock() // a claim panic must not wedge the pool lock
		if idleCtx.Err() != nil {
			return nil, nil
		}
		return e.claimNext(idleCtx, t, name)
	}()
	if intent != nil {
		log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
		e.runIntent(ctx, t, name, worker, intent, "", "")
	}
	release()
	if claimErr != nil {
		if idleCtx.Err() != nil {
			return true // retired/shutting down mid-claim: not a DB fault
		}
		// M2: a DB failure is not "no intents". Log it and back off longer
		// than the idle poll so a faulting DB is not hammered per slot.
		log.Printf("[worker %s] task %s 领取意图失败（DB 错误，%s 后重试）: %v", name, t.ID, claimErrorBackoff, claimErr)
		return sleepCtx(idleCtx, claimErrorBackoff)
	}
	if intent == nil {
		return sleepCtx(idleCtx, 800*time.Millisecond)
	}
	return false
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
// runIntent is the panic boundary for one intent execution: a panic anywhere
// in the run (Execute pre-assembly, hooks, emit, state writes) is recovered
// and settled as an intent failure (running -> blocked, unless a terminal
// state already landed) instead of crashing the process with the intent
// stuck in running. A waiting ControlWork caller is released with the panic
// as its error.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) (result bool) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		result = true
		if t == nil || intent == nil {
			log.Printf("[worker %s] 意图执行 panic 已恢复（无意图上下文）: %v\n%s", name, r, debug.Stack())
			return
		}
		log.Printf("[worker %s] task %s 意图 #%d 执行 panic 已恢复，落 blocked: %v\n%s", name, t.ID, intent.ID, r, debug.Stack())
		_, completeWork := e.detachWork(intent.ID)
		func() {
			// The settle write itself must not re-panic out of the recovery
			// path (e.g. a broken store) and take the process down anyway.
			defer func() {
				if r2 := recover(); r2 != nil {
					log.Printf("[worker %s] task %s 意图 #%d panic 后落 blocked 时再次 panic: %v", name, t.ID, intent.ID, r2)
				}
			}()
			if err := transitionIntentState(t.Store, intent.ID, "running", "blocked"); err != nil {
				if errors.Is(err, db.ErrIntentStateConflict) {
					log.Printf("[worker %s] task %s 意图 #%d panic 时已落终态，不覆盖", name, t.ID, intent.ID)
				} else {
					log.Printf("[worker %s] task %s 意图 #%d panic 后落 blocked 失败: %v", name, t.ID, intent.ID, err)
				}
			}
		}()
		completeWork(fmt.Errorf("worker panic: %v", r))
		e.touch(t.ID)
		func() {
			defer func() { _ = recover() }() // Notify must not re-panic out of the recovery path
			t.NotifyDone(intent.ID)
		}()
	}()
	return e.runIntentInner(ctx, t, name, worker, intent, requestID, message)
}

func (e *Engine) runIntentInner(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	emit := func(r db.Activity) {
		e.touchIntentBeat(intent.ID) // per-intent heartbeat (H4)
		if r.Kind == "tool_result" && r.IsError && e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
			e.proxyFailure(t.ID, errors.New(r.Detail+" "+r.Summary))
		}
		e.emitActivity(t, r)
	}
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	if err := e.m.StartTaskRunSegment(t.ID); err != nil {
		log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	// H4: per-intent heartbeat + stale watchdog. The threshold is derived
	// from this worker's own run budget (see resolveStaleThreshold) so a
	// long tool call — silent by design, bounded by the tool timeout —
	// cannot trip it; only a run silent past budget+grace is reaped.
	staleAfter, staleEnabled, staleErr := resolveStaleThreshold(worker.RunTimeout(), os.Getenv("ARTEX_WORKER_STALE_SECONDS"))
	if staleErr != nil {
		log.Printf("[worker %s] task %s 意图 #%d %v", name, t.ID, intent.ID, staleErr)
	}
	if !staleEnabled {
		staleAfter = 0
	}
	beat := e.registerWorkTracked(intent.ID, t.ID, name, staleAfter, workCancel)
	watchDone := make(chan struct{})
	defer close(watchDone) // stops the watchdog on return and on panic unwind
	if staleEnabled && staleAfter > 0 {
		go e.watchStaleWork(watchDone, intent.ID, beat, workCancel)
	}
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		inner:      t.Guard.Hooks(),
		drain:      func() (string, bool) { return e.drainSteer(iid) },
		nudges:     &atomic.Int64{},
		limit:      e.emptyTurnNudgeLimit(),
		label:      label,
		onActivity: func() { e.touchIntentBeat(iid) },
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	// executeOnce keeps the LLM-call counter balanced even when Execute panics
	// (runIntent's recover settles the intent; a leaked count would pin the
	// task's "LLM active" indicator on forever).
	executeOnce := func() (harness.TerminalReason, agent.WriteCounts, error) {
		e.touchIntentBeat(intent.ID)
		e.BeginLLMCall(t.ID)
		defer e.EndLLMCall(t.ID)
		if hasChatMessage {
			return worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		}
		return worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	reason, wrote, err := executeOnce()
	if err != nil && e.proxyFailure != nil && isProxyFailure(err) {
		e.proxyFailure(t.ID, err)
	}
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 意图 #%d model_error 收场，%v 后重试 (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		reason, wrote, err = executeOnce()
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		} else if rerr := boundedWriteRetry(fmt.Sprintf("意图 #%d exhausted 原因落库", intent.ID), func() error {
			return t.Store.SetIntentExhaustedReason(intent.ID, "task_settling")
		}); rerr != nil {
			log.Printf("[worker %s] task %s 意图 #%d exhausted 原因 task_settling 落库失败: %v", name, t.ID, intent.ID, rerr)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// H4 stale reaping: the watchdog cancelled this run for producing no
	// activity past its threshold. That is not a failure and not a planner
	// kill — return the intent to open so it is re-claimed (transcript
	// resume continues where it left off) instead of stranding it stopped.
	if errors.Is(workCause, agent.AbortWorkStaleReaped) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 僵死回收退回 open 落库失败: %v", name, t.ID, intent.ID, err)
		} else {
			log.Printf("[worker %s] task %s 意图 #%d 僵死回收完成，已退回 open 等待重领", name, t.ID, intent.ID)
		}
		e.touch(t.ID)
		t.Notify()
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	state := "done"
	exhaustReason := ""
	switch {
	case err != nil:
		state = "blocked"
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
		exhaustReason = "max_turns"
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
		exhaustReason = "timeout"
	}
	// M1: terminal writes retry with bounds (transitionIntentState /
	// boundedWriteRetry) and a final failure is reported as such — the
	// closing log must not claim "结束: blocked" when nothing landed.
	var stateWriteErr error
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		stateWriteErr = boundedWriteRetry(fmt.Sprintf("意图 #%d 配额 blocked 落库", intent.ID), func() error {
			return t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
		})
		if stateWriteErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 配额 blocked 落库失败: %v", name, t.ID, intent.ID, stateWriteErr)
		}
	} else {
		stateWriteErr = transitionIntentState(t.Store, intent.ID, "running", state)
		if stateWriteErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateWriteErr)
		} else if exhaustReason != "" {
			if rerr := boundedWriteRetry(fmt.Sprintf("意图 #%d exhausted 原因落库", intent.ID), func() error {
				return t.Store.SetIntentExhaustedReason(intent.ID, exhaustReason)
			}); rerr != nil {
				log.Printf("[worker %s] task %s 意图 #%d exhausted 原因 %s 落库失败: %v", name, t.ID, intent.ID, exhaustReason, rerr)
			}
		}
	}
	if stateWriteErr != nil {
		log.Printf("[worker %s] task %s 意图 #%d 结束: %s（终态落库失败，意图可能仍为 running，写回 %s）", name, t.ID, intent.ID, state, wrote)
	} else {
		log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	}
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	owner := node.Owner
	var worker *agent.Worker
	if value, ok := e.slotPlans.Load(t.ID); ok {
		if plan, ok := value.(map[string]int64); ok {
			if profileID, pinned := plan[owner]; pinned && profileID > 0 {
				if e.workerResolve == nil {
					return fmt.Errorf("意图所属的 LLM 配置 #%d 不可用：pinned worker resolver unavailable", profileID)
				}
				worker, err = e.workerResolve(t, WorkerSlot{Name: owner, ProfileID: profileID})
				if err != nil || worker == nil {
					if err == nil {
						err = errors.New("worker resolver returned no worker")
					}
					return fmt.Errorf("意图所属的 LLM 配置 #%d 不可用：%w", profileID, err)
				}
			}
		}
	}
	if worker == nil {
		_, worker = e.snapshotFor(t)
		if worker == nil {
			return fmt.Errorf("worker 尚未就绪")
		}
	}
	// Register the detached goroutine in the task runtime WaitGroup (under
	// deleteMu.RLock, like every other routine) so StopTask and shutdown
	// actually wait for it instead of it running untracked. If deletion won
	// the race, refuse before touching intent state.
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return fmt.Errorf("task is being deleted")
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	launched := false
	defer func() {
		if !launched {
			rt.wg.Done() // balance the registration on every early return
		}
	}()
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	launched = true
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer e.decInflight(t.ID)
		e.runIntent(loopCtx, t, "chat", worker, node, requestID, agentMessage)
	})
	return nil
}

// taskExecutionPaused reports whether a cancelled run should return its
// intent to open for a later re-claim rather than settle as blocked/stopped.
// Shutdown belongs here: the run did not fail, the process is going away, and
// the intent must be re-runnable after restart (previously it raced between
// blocked and the restart-time running reset).
func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_schedule", "paused_by_user", "paused_by_orchestrator", "paused_by_proxy", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted", "shutdown":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// claimNext claims the highest-priority open intent for slot name. Caller
// holds the pool lock, so both queries share one claimQueryTimeout budget
// derived from ctx (M2). (nil, nil) means the frontier is empty or every
// candidate was claimed by someone else; a non-nil error is a DB failure
// the caller logs and backs off on — the two used to be indistinguishable.
func (e *Engine) claimNext(ctx context.Context, t *Task, name string) (*db.Node, error) {
	cctx, cancel := context.WithTimeout(ctx, claimQueryTimeout)
	defer cancel()
	fr, err := t.Store.FrontierContext(cctx, 20)
	if err != nil {
		return nil, fmt.Errorf("frontier 查询: %w", err)
	}
	for _, in := range fr {
		ok, err := t.Store.ClaimIntentContext(cctx, in.ID, name)
		if err != nil {
			return nil, fmt.Errorf("领取意图 #%d: %w", in.ID, err)
		}
		if ok {
			return in, nil
		}
	}
	return nil, nil
}
