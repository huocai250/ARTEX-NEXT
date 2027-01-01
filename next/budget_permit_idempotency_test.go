package next

import (
	"math"
	"sync"
	"testing"
	"time"
)

func TestBudgetPermitConcurrentSettleCountsUsageOnce(t *testing.T) {
	m := NewExecutionModeManager(ModeFast)
	p, err := m.BeginTaskCall("concurrent-settle", 100, 50)
	if err != nil {
		t.Fatal(err)
	}
	// Hold the durable persistence gate so every caller passes the old fast-path
	// check before any of them can mark the permit settled.
	m.persistMu.Lock()
	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			p.Settle(BudgetSettlement{InputTokens: 100, OutputTokens: 50, Cost: 0.25, Priced: true})
		}()
	}
	close(start)
	time.Sleep(50 * time.Millisecond)
	m.persistMu.Unlock()
	wg.Wait()

	usage := m.BudgetSnapshot().Usage
	if len(usage) != 1 {
		t.Fatalf("expected one task usage entry, got %+v", usage)
	}
	got := usage[0]
	if got.CompletedCalls != 1 || got.UsedTokens != 150 || got.ReservedTokens != 0 || math.Abs(got.Cost-0.25) > 1e-12 {
		t.Fatalf("concurrent settlement was counted more than once: %+v", got)
	}
	// Settlement is terminal: a later release must not undo it or change usage.
	p.Release()
	if again := m.BudgetSnapshot().Usage[0]; again != got {
		t.Fatalf("release changed an already settled permit: before=%+v after=%+v", got, again)
	}
}
