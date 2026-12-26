package server

import (
	"log"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// Broadcaster is a per-task in-process pub/sub for live activity events. The
// engine publishes each appended activity at its single emit point; SSE handlers
// subscribe per task. Storage (activity table) and the live stream come from the
// same Publish call, so they never diverge.
type Broadcaster struct {
	mu            sync.Mutex
	subs          map[string]map[chan db.Activity]struct{} // task id -> set of subscriber channels
	dropped       sseDropCounter                           // slow-consumer drops, all tasks
	droppedByTask map[string]uint64                        // per-task drop count (guarded by mu)
}

func NewBroadcaster() *Broadcaster {
	return &Broadcaster{
		subs:          map[string]map[chan db.Activity]struct{}{},
		droppedByTask: map[string]uint64{},
	}
}

// Subscribe returns a buffered channel of activities for a task plus an
// unsubscribe func the caller must invoke (defer) to release it.
func (b *Broadcaster) Subscribe(task string) (<-chan db.Activity, func()) {
	ch := make(chan db.Activity, 256)
	b.mu.Lock()
	if b.subs[task] == nil {
		b.subs[task] = map[chan db.Activity]struct{}{}
	}
	b.subs[task][ch] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			if m := b.subs[task]; m != nil {
				delete(m, ch)
				if len(m) == 0 {
					delete(b.subs, task)
				}
			}
			b.mu.Unlock()
			close(ch)
		})
	}
}

// Publish fans an activity out to all subscribers of a task. Non-blocking: if a
// subscriber's buffer is full the event is dropped — the client reconnects with
// its last seq cursor and catches up the gap from the DB, so liveness never
// stalls the engine. Drops are counted (Dropped/DroppedFor, surfaced in
// /api/stats as sse_dropped.activity) and alerted throttled via the log, so a
// permanently lagging consumer is visible instead of silently losing the tail.
func (b *Broadcaster) Publish(task string, a db.Activity) {
	b.mu.Lock()
	drops := 0
	for ch := range b.subs[task] {
		select {
		case ch <- a:
		default:
			drops++
		}
	}
	if drops > 0 {
		if b.droppedByTask == nil { // zero-value Broadcaster in tests
			b.droppedByTask = map[string]uint64{}
		}
		b.droppedByTask[task] += uint64(drops)
	}
	b.mu.Unlock()

	for i := 0; i < drops; i++ {
		total, sinceLast, alert := b.dropped.record()
		if alert {
			log.Printf("[sse] activity 流慢消费者丢弃事件 task=%s 本次告警间隔内丢弃=%d 累计丢弃=%d（客户端靠 seq 游标从 DB 补齐；持续出现说明该连接消费太慢）",
				task, sinceLast, total)
		}
	}
}

// Dropped returns the total number of activity events dropped for slow
// consumers since startup.
func (b *Broadcaster) Dropped() uint64 { return b.dropped.count() }

// DroppedFor returns the drop count for one task.
func (b *Broadcaster) DroppedFor(task string) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.droppedByTask[task]
}
