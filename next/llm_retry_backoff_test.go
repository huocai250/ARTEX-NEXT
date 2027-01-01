package next

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetryBackoffCapsBeforeDurationOverflow(t *testing.T) {
	const retries = 65
	oldSleep := retrySleep
	t.Cleanup(func() { retrySleep = oldSleep })
	var sleeps []time.Duration
	retrySleep = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}
	adapter := &HTTPAdapter{cfg: ProviderConfig{MaxRetries: retries}}
	attempts := 0
	resp, err := adapter.completeWithRetry(context.Background(), Request{}, func(context.Context) (Response, error) {
		attempts++
		if attempts <= retries {
			return Response{}, errors.New("next: provider x HTTP 503: temporarily unavailable")
		}
		return Response{Text: "ok"}, nil
	})
	if err != nil || resp.Text != "ok" || attempts != retries+1 {
		t.Fatalf("retry loop did not complete as expected: attempts=%d resp=%+v err=%v", attempts, resp, err)
	}
	if len(sleeps) != retries {
		t.Fatalf("expected %d backoffs, got %d", retries, len(sleeps))
	}
	for i, d := range sleeps {
		if d <= 0 || d > 5*time.Second {
			t.Fatalf("attempt %d got invalid backoff %v (must be >0 and <=5s)", i+1, d)
		}
	}
	// Verify the intended sequence at the cap boundary rather than only validity.
	want := []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond,
		1600 * time.Millisecond, 3200 * time.Millisecond, 5 * time.Second}
	for i, w := range want {
		if sleeps[i] != w {
			t.Fatalf("backoff %d = %v, want %v", i+1, sleeps[i], w)
		}
	}
	if sleeps[len(sleeps)-1] != 5*time.Second {
		t.Fatalf("late retry lost the 5s cap: %v", sleeps[len(sleeps)-1])
	}
}
