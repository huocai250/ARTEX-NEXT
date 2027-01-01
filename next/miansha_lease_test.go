package next

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMianshaRedeliversAbandonedLease(t *testing.T) {
	hub := NewMianshaHub()
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	hub.now = func() time.Time { return now }
	agentID, token, err := hub.Register(MianshaRegistration{Name: "lease-lab"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping", TimeoutSec: 10})
	if err != nil {
		t.Fatal(err)
	}
	first, err := hub.Poll(agentID, token)
	if err != nil || len(first) != 1 || first[0].ID != cmd.ID || first[0].Attempts != 1 {
		t.Fatalf("first lease=%+v err=%v", first, err)
	}
	wantDeadline := now.Add(10*time.Second + mianshaLeaseGrace)
	if !first[0].LeaseUntil.Equal(wantDeadline) {
		t.Fatalf("lease deadline=%s want=%s", first[0].LeaseUntil, wantDeadline)
	}
	now = wantDeadline.Add(-time.Second)
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 0 {
		t.Fatalf("active lease was redelivered early: %+v err=%v", leased, err)
	}
	now = wantDeadline
	second, err := hub.Poll(agentID, token)
	if err != nil || len(second) != 1 || second[0].ID != cmd.ID || second[0].Attempts != 2 {
		t.Fatalf("expired lease was not redelivered: %+v err=%v", second, err)
	}
	if !second[0].LeaseUntil.Equal(now.Add(10*time.Second + mianshaLeaseGrace)) {
		t.Fatalf("redelivery did not receive a fresh lease: %+v", second[0])
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: cmd.ID, OK: true, Output: "pong"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 0 {
		t.Fatalf("completed command was redelivered: %+v err=%v", leased, err)
	}
	results, err := hub.Results(agentID)
	if err != nil || len(results) != 1 || !results[0].OK || results[0].Output != "pong" {
		t.Fatalf("completed retry result changed: %+v err=%v", results, err)
	}
}

func TestMianshaReapsCommandAfterMaxLeaseAttempts(t *testing.T) {
	hub := NewMianshaHub()
	now := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	hub.now = func() time.Time { return now }
	agentID, token, err := hub.Register(MianshaRegistration{Name: "lease-lab"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping", TimeoutSec: 1})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= mianshaMaxAttempts; attempt++ {
		leased, err := hub.Poll(agentID, token)
		if err != nil || len(leased) != 1 || leased[0].ID != cmd.ID || leased[0].Attempts != attempt {
			t.Fatalf("attempt %d lease=%+v err=%v", attempt, leased, err)
		}
		now = leased[0].LeaseUntil
	}
	if leased, err := hub.Poll(agentID, token); err != nil || len(leased) != 0 {
		t.Fatalf("exhausted command was redelivered: %+v err=%v", leased, err)
	}
	results, err := hub.Results(agentID)
	if err != nil || len(results) != 1 || results[0].CommandID != cmd.ID || results[0].OK ||
		results[0].Error != "delivery lease expired after 3 attempts" || !results[0].ReceivedAt.Equal(now) {
		t.Fatalf("exhausted command did not produce one failure receipt: %+v err=%v", results, err)
	}
	if view := hub.ListAgents()[0]; view.Pending != 0 || view.Inflight != 0 || view.ResultCount != 1 {
		t.Fatalf("exhausted command remained in queue: %+v", view)
	}
	// A very late receipt cannot overwrite the first stored outcome or create
	// a duplicate; the endpoint sees the same idempotent acceptance contract.
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: cmd.ID, OK: true, Output: "too late"}); err != nil {
		t.Fatal(err)
	}
	if again, err := hub.Poll(agentID, token); err != nil || len(again) != 0 {
		t.Fatalf("late receipt resurrected exhausted command: %+v err=%v", again, err)
	}
	results, _ = hub.Results(agentID)
	if len(results) != 1 || results[0].OK || results[0].Output != "" {
		t.Fatalf("late receipt replaced exhausted failure: %+v", results)
	}
}

func TestPersistentMianshaRetainsLeaseAttemptsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "miansha.json")
	t0 := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	firstHub := mianshaOpenPersistentTest(t, path)
	firstHub.now = func() time.Time { return t0 }
	agentID, token, err := firstHub.Register(MianshaRegistration{Name: "restart-lease"})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := firstHub.Enqueue(agentID, MianshaCommand{Action: "ping", TimeoutSec: 1})
	if err != nil {
		t.Fatal(err)
	}
	first, err := firstHub.Poll(agentID, token)
	if err != nil || len(first) != 1 || first[0].Attempts != 1 {
		t.Fatalf("first attempt=%+v err=%v", first, err)
	}
	now := first[0].LeaseUntil
	for attempt := 2; attempt <= mianshaMaxAttempts; attempt++ {
		restarted := mianshaOpenPersistentTest(t, path)
		restarted.now = func() time.Time { return now }
		leased, err := restarted.Poll(agentID, token)
		if err != nil || len(leased) != 1 || leased[0].ID != cmd.ID || leased[0].Attempts != attempt {
			t.Fatalf("attempt %d after restart=%+v err=%v", attempt, leased, err)
		}
		now = leased[0].LeaseUntil
	}
	final := mianshaOpenPersistentTest(t, path)
	final.now = func() time.Time { return now }
	if leased, err := final.Poll(agentID, token); err != nil || len(leased) != 0 {
		t.Fatalf("restart reset delivery attempts: %+v err=%v", leased, err)
	}
	results, err := final.Results(agentID)
	if err != nil || len(results) != 1 || results[0].OK || results[0].Error != "delivery lease expired after 3 attempts" {
		t.Fatalf("persisted exhaustion receipt=%+v err=%v", results, err)
	}
}

func TestMianshaQueueCapacityIncludesLeasedWork(t *testing.T) {
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "bounded-queue"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < mianshaMaxPending; i++ {
		if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"}); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"}); !errors.Is(err, ErrMianshaBusy) {
		t.Fatalf("pending overflow err=%v, want ErrMianshaBusy", err)
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != mianshaMaxPending {
		t.Fatalf("poll commands=%d err=%v", len(leased), err)
	}
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"}); !errors.Is(err, ErrMianshaBusy) {
		t.Fatalf("leased work was not counted toward queue cap: %v", err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: leased[0].ID, OK: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Enqueue(agentID, MianshaCommand{Action: "ping"}); err != nil {
		t.Fatalf("completed result did not release queue capacity: %v", err)
	}
}
