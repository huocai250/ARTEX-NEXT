package next

import (
	"context"
	"errors"
	"math"
	"testing"
)

func partialUsageStreamFixture(t *testing.T, usage *UsageTracker, budget *BudgetGuard) *LLMStack {
	t.Helper()
	info := ModelInfo{ID: "m", Provider: "p", UpstreamModel: "upstream-m", Capabilities: []string{"chat"},
		Enabled: true, InputPricePerM: 1, OutputPricePerM: 2}
	reg := NewModelRegistry()
	if err := reg.Register(info); err != nil {
		t.Fatal(err)
	}
	partialErr := errors.New("stream broke after usage chunk")
	router := NewGatewayRouter(reg, map[string]Client{
		"p": streamMockClient{chunks: []StreamChunk{
			{Text: "partial", Usage: &Usage{InputTokens: 100, OutputTokens: 50}},
		}, err: partialErr},
	}, usage)
	return &LLMStack{Config: LLMConfig{DefaultModel: "m"}, Registry: reg, Router: router,
		Assignments: map[AgentKind]AssignmentEntry{}, Budget: budget, Usage: usage}
}

func TestBrokenStreamRetainsReportedUsageAndCost(t *testing.T) {
	const wantCost = 0.0002 // 100 input * $1/M + 50 output * $2/M
	usage := NewUsageTracker()
	stack := partialUsageStreamFixture(t, usage, NewBudgetGuard())
	var got string
	err := stack.AgentClient(AgentAdvisor).(StreamClient).StreamComplete(context.Background(),
		Request{TaskID: "task-partial", Purpose: "advisor", Messages: []Message{{Role: RoleUser, Content: "hi"}}},
		func(c StreamChunk) error { got += c.Text; return nil })
	if err == nil || got != "partial" {
		t.Fatalf("stream error/partial text not preserved: text=%q err=%v", got, err)
	}
	sum := usage.Summary("task-partial")
	if sum.InputTokens != 100 || sum.OutputTokens != 50 || math.Abs(sum.Cost-wantCost) > 1e-12 {
		t.Fatalf("usage summary lost partial stream usage/cost: %+v", sum)
	}
}

func TestBrokenStreamChargesPartialUsageToBudgetScopes(t *testing.T) {
	const wantCost = 0.0002
	usage, budget := NewUsageTracker(), NewBudgetGuard()
	stack := partialUsageStreamFixture(t, usage, budget)
	client := stack.AgentClient(AgentAdvisor).(StreamClient)
	_ = client.StreamComplete(context.Background(),
		Request{TaskID: "task-budget", ProjectID: "project-budget", Messages: []Message{{Role: RoleUser, Content: "hi"}}},
		func(StreamChunk) error { return nil })
	for _, scope := range []string{"agent:advisor", "task:task-budget", "project:project-budget"} {
		spent := budget.Spent(scope)
		if spent.Usage.InputTokens != 100 || spent.Usage.OutputTokens != 50 || math.Abs(spent.Cost-wantCost) > 1e-12 {
			t.Fatalf("budget scope %s lost partial stream usage/cost: %+v", scope, spent)
		}
	}
}
