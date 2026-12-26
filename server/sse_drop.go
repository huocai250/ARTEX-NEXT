package server

import (
	"sync/atomic"
	"time"
)

// sseDropCounter counts events dropped because an SSE subscriber's buffer was
// full (slow consumer). Dropping is deliberate — a stuck client must never
// stall the engine/log/update producer, and activity clients recover the gap
// from the DB via their seq cursor — but it used to be silent, so a client
// that permanently lags (or a buffer that is simply too small) was invisible.
// Now every drop is counted and an alert is emitted at most once per
// sseDropAlertInterval per stream (the first drop alerts immediately).
type sseDropCounter struct {
	total        atomic.Uint64
	alertedTotal atomic.Uint64 // total as of the last emitted alert
	lastAlert    atomic.Int64  // unix nano of the last emitted alert; 0 = never
}

const sseDropAlertInterval = 30 * time.Second

// record counts one dropped event. It returns the running total and, when an
// alert is due, how many drops happened since the previous alert.
func (c *sseDropCounter) record() (total, sinceLastAlert uint64, alert bool) {
	total = c.total.Add(1)
	now := time.Now().UnixNano()
	for {
		last := c.lastAlert.Load()
		if last != 0 && now-last < int64(sseDropAlertInterval) {
			return total, 0, false
		}
		if c.lastAlert.CompareAndSwap(last, now) {
			prev := c.alertedTotal.Swap(total)
			return total, total - prev, true
		}
	}
}

func (c *sseDropCounter) count() uint64 { return c.total.Load() }
