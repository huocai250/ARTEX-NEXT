package next

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCompleteJSONKeepsFinalResponseOnExhaustedRetries(t *testing.T) {
	calls := 0
	var seen []Request
	client := FuncClient(func(_ context.Context, req Request) (Response, error) {
		calls++
		seen = append(seen, req)
		return Response{
			Text:     "still not JSON " + strings.Repeat("x", calls),
			Model:    "audit-model",
			Provider: "audit-provider",
			Usage: Usage{
				InputTokens:  10 + calls,
				OutputTokens: 3 + calls,
			},
			Latency:    time.Duration(calls) * time.Millisecond,
			RetryCount: calls - 1,
		}, nil
	})
	req := Request{Messages: []Message{{Role: RoleUser, Content: "return JSON"}}}

	obj, resp, err := CompleteJSON(context.Background(), client, req, 2)
	if err == nil || !strings.Contains(err.Error(), "重试 2 次仍失败") {
		t.Fatalf("expected exhausted retry error, got %v", err)
	}
	if obj != nil {
		t.Fatalf("failed JSON parse must not return an object: %#v", obj)
	}
	if calls != 3 {
		t.Fatalf("expected initial attempt plus two retries, got %d", calls)
	}
	if resp.Text != "still not JSON xxx" || resp.Model != "audit-model" || resp.Provider != "audit-provider" ||
		resp.Usage.InputTokens != 13 || resp.Usage.OutputTokens != 6 || resp.Usage.Total() != 19 ||
		resp.Latency != 3*time.Millisecond || resp.RetryCount != 2 {
		t.Fatalf("final real response metadata was lost: %+v", resp)
	}
	// 重试只向模型追加校正消息，不应改写调用方传入的原始对话。
	if len(req.Messages) != 1 || len(seen[2].Messages) != 3 ||
		!strings.Contains(seen[2].Messages[2].Content, "不是合法 JSON 对象") {
		t.Fatalf("unexpected retry message history: original=%v final=%v", req.Messages, seen[2].Messages)
	}
}
