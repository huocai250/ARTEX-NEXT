package server

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestBroadcasterSlowConsumerDropsCounted: a subscriber that never drains its
// 256-buffer must not block Publish, and every overflow drop must be counted
// (globally and per task) instead of vanishing silently.
func TestBroadcasterSlowConsumerDropsCounted(t *testing.T) {
	b := NewBroadcaster()
	_, unsub := b.Subscribe("task-1")
	defer unsub()
	_, unsub2 := b.Subscribe("task-2")
	defer unsub2()

	for i := 0; i < 256; i++ {
		b.Publish("task-1", db.Activity{ID: int64(i + 1)})
	}
	if got := b.Dropped(); got != 0 {
		t.Fatalf("dropped=%d before buffer full, want 0", got)
	}
	for i := 0; i < 10; i++ {
		b.Publish("task-1", db.Activity{ID: int64(1000 + i)})
	}
	b.Publish("task-2", db.Activity{ID: 1}) // healthy consumer: no drop

	if got := b.Dropped(); got != 10 {
		t.Fatalf("Dropped()=%d, want 10", got)
	}
	if got := b.DroppedFor("task-1"); got != 10 {
		t.Fatalf("DroppedFor(task-1)=%d, want 10", got)
	}
	if got := b.DroppedFor("task-2"); got != 0 {
		t.Fatalf("DroppedFor(task-2)=%d, want 0", got)
	}
}

// TestSSEDropCounterAlertThrottling: first drop alerts immediately, drops
// inside the interval are counted but do not re-alert.
func TestSSEDropCounterAlertThrottling(t *testing.T) {
	var c sseDropCounter
	total, since, alert := c.record()
	if !alert || total != 1 || since != 1 {
		t.Fatalf("first record=(%d,%d,%v), want (1,1,true)", total, since, alert)
	}
	for i := 0; i < 5; i++ {
		total, since, alert = c.record()
		if alert {
			t.Fatalf("record %d alerted inside throttle interval", i)
		}
	}
	if total != 6 || c.count() != 6 {
		t.Fatalf("total=%d count=%d, want 6", total, c.count())
	}
	_ = since
}

// TestLogSinkSlowConsumerDropsCounted: log SSE drops are counted and alerted
// to stderr (s.out) without going through the standard logger (which would
// recurse into the sink).
func TestLogSinkSlowConsumerDropsCounted(t *testing.T) {
	var out bytes.Buffer
	s := &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: &out}
	_, unsub := s.subscribe()
	defer unsub()
	for i := 0; i < 260; i++ {
		s.add(LogLine{Text: "line"})
	}
	if got := s.droppedCount(); got != 4 {
		t.Fatalf("droppedCount()=%d, want 4", got)
	}
	if !strings.Contains(out.String(), "日志流慢消费者丢弃") {
		t.Fatalf("expected throttled alert on stderr, got %q", out.String())
	}
	if n := strings.Count(out.String(), "日志流慢消费者丢弃"); n != 1 {
		t.Fatalf("alert emitted %d times, want 1 (throttled)", n)
	}
}

// TestUpdateHubSlowConsumerDropsCounted covers the third SSE fan-out.
func TestUpdateHubSlowConsumerDropsCounted(t *testing.T) {
	h := &updateHub{subs: map[chan updateProgress]struct{}{}}
	_, unsub := h.subscribe()
	defer unsub()
	for i := 0; i < 70; i++ {
		h.publish("download", i, "x")
	}
	if got := h.droppedCount(); got != 6 { // buffer 64
		t.Fatalf("droppedCount()=%d, want 6", got)
	}
}
