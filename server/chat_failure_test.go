package server

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Regression: POST /api/chat returned 202 and the async turn's error was
// discarded (`_ = err`), so a dead LLM endpoint produced no reply and no
// record the user could see.
func TestChatFailureActivity(t *testing.T) {
	boom := errors.New("dial tcp 127.0.0.1:9: connection refused")

	rec, ok := chatFailureActivity(boom, nil, false)
	if !ok {
		t.Fatal("genuine failure must produce a visible error record")
	}
	if !rec.IsError || rec.Worker != "mainagent" || !strings.Contains(rec.Detail, "connection refused") {
		t.Fatalf("unexpected error record: %+v", rec)
	}
	if _, ok := chatFailureActivity(nil, nil, false); ok {
		t.Fatal("success must not produce an error record")
	}
	if _, ok := chatFailureActivity(boom, context.Canceled, false); ok {
		t.Fatal("manual stop / deletion already explained itself")
	}
	if _, ok := chatFailureActivity(boom, nil, true); ok {
		t.Fatal("capture already emitted an error result; do not duplicate")
	}
}
