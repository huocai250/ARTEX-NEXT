package next

import (
	"context"
	"errors"
	"testing"
)

func TestAlignHelpers(t *testing.T) {
	if ClassifyError(errors.New("HTTP 401 unauthorized")) != ErrKindAuth || Retryable(ErrKindAuth) {
		t.Fatal("错误映射失败")
	}
	if _, err := ValidateJSONOutput("```json\n{\"a\":1}\n```"); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateJSONOutput("前缀 {\"a\":2} 后缀"); err != nil {
		t.Fatal(err)
	}
	layers := ContextLayers{Project: []Fact{{Text: "f", Source: "ev1", Confirmed: true}, {Text: "guess", Confirmed: false}}}
	if len(layers.ConfirmedFacts()) != 1 {
		t.Fatal("事实/推测分离失败")
	}
	bg := NewBudgetGuard()
	bg.Set(Budget{Scope: "task:t1", MaxTokens: 10, OnExceed: "pause"})
	if err := bg.Charge("task:t1", UsageRecord{Usage: Usage{InputTokens: 20}}); err != nil {
		t.Fatalf("预算超限也不得报错: %v", err)
	}
	if got := bg.Spent("task:t1").Usage.InputTokens; got != 20 {
		t.Fatalf("超限后仍应记账: %d", got)
	}
	r := TestConnection(context.Background(), "p", FuncClient(func(ctx context.Context, req Request) (Response, error) {
		return Response{}, errors.New("HTTP 429 rate")
	}), "m")
	if r.OK || r.Kind != ErrKindRateLimit {
		t.Fatalf("连接测试应如实失败: %+v", r)
	}
	pm := NewPromptManager()
	loaded, err := LoadPromptDir(pm, "../prompts")
	if err != nil || len(loaded) != 8 {
		t.Fatalf("prompts 加载: %v %v", loaded, err)
	}
}
