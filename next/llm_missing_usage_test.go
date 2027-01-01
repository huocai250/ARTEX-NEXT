package next

import (
	"context"
	"math"
	"testing"
)

func missingUsageStack(t *testing.T, provider Client) (*LLMStack, *UsageTracker, *BudgetGuard) {
	t.Helper()
	info := ModelInfo{ID: "m", Provider: "p", UpstreamModel: "upstream-m", Capabilities: []string{"chat"},
		Enabled: true, InputPricePerM: 1, OutputPricePerM: 2}
	reg := NewModelRegistry()
	if err := reg.Register(info); err != nil {
		t.Fatal(err)
	}
	usage, budget := NewUsageTracker(), NewBudgetGuard()
	router := NewGatewayRouter(reg, map[string]Client{"p": provider}, usage)
	return &LLMStack{Config: LLMConfig{DefaultModel: "m"}, Registry: reg, Router: router,
		Assignments: map[AgentKind]AssignmentEntry{}, Budget: budget, Usage: usage}, usage, budget
}

func assertEstimatedUsageAccounted(t *testing.T, stack *LLMStack, usage *UsageTracker, budget *BudgetGuard, taskID, projectID string, resp Response) {
	t.Helper()
	if resp.Usage.InputTokens <= 0 || resp.Usage.OutputTokens <= 0 {
		t.Fatalf("missing provider usage was not estimated: %+v", resp.Usage)
	}
	wantCost := (float64(resp.Usage.InputTokens)*1 + float64(resp.Usage.OutputTokens)*2) / 1e6
	sum := usage.Summary(taskID)
	if sum.InputTokens != resp.Usage.InputTokens || sum.OutputTokens != resp.Usage.OutputTokens || math.Abs(sum.Cost-wantCost) > 1e-12 {
		t.Fatalf("usage tracker did not record estimated usage/cost: got %+v want input=%d output=%d cost=%g", sum, resp.Usage.InputTokens, resp.Usage.OutputTokens, wantCost)
	}
	for _, scope := range []string{"agent:" + string(AgentAdvisor), "task:" + taskID, "project:" + projectID} {
		spent := budget.Spent(scope)
		if spent.Usage.InputTokens != resp.Usage.InputTokens || spent.Usage.OutputTokens != resp.Usage.OutputTokens || math.Abs(spent.Cost-wantCost) > 1e-12 {
			t.Fatalf("budget scope %s did not record estimated usage/cost: %+v", scope, spent)
		}
	}
}

func TestCompleteWithoutProviderUsageIsEstimatedAndCharged(t *testing.T) {
	provider := FuncClient(func(context.Context, Request) (Response, error) {
		return Response{Text: "ok from relay"}, nil
	})
	stack, usage, budget := missingUsageStack(t, provider)
	req := Request{TaskID: "task-complete-est", ProjectID: "project-complete-est", Purpose: "planner",
		Messages: []Message{{Role: RoleUser, Content: "hello"}}}
	resp, err := stack.AgentClient(AgentAdvisor).Complete(context.Background(), req)
	if err != nil || resp.Text == "" {
		t.Fatalf("complete failed: %+v %v", resp, err)
	}
	assertEstimatedUsageAccounted(t, stack, usage, budget, req.TaskID, req.ProjectID, resp)
}

func TestStreamWithoutProviderUsageIsEstimatedAndCharged(t *testing.T) {
	provider := streamMockClient{chunks: []StreamChunk{{Text: "ok from streaming relay"}}}
	stack, usage, budget := missingUsageStack(t, provider)
	req := Request{TaskID: "task-stream-est", ProjectID: "project-stream-est", Purpose: "planner",
		Messages: []Message{{Role: RoleUser, Content: "hello"}}}
	var got string
	err := stack.AgentClient(AgentAdvisor).(StreamClient).StreamComplete(context.Background(), req,
		func(c StreamChunk) error { got += c.Text; return nil })
	if err != nil || got == "" {
		t.Fatalf("stream failed: text=%q err=%v", got, err)
	}
	// StreamComplete returns only an error; verify the usage recorded by the
	// router/budget against the request and delivered text.
	resp := Response{Text: got, Usage: Usage{InputTokens: EstimateNextRequestTokens(req), OutputTokens: EstimateTokens(got)}}
	assertEstimatedUsageAccounted(t, stack, usage, budget, req.TaskID, req.ProjectID, resp)
}

func TestCompleteWithPartialProviderUsageFillsOnlyMissingFields(t *testing.T) {
	for _, tc := range []struct {
		name      string
		usage     Usage
		wantInput int // 0 means estimate from the request
	}{
		{"only input reported", Usage{InputTokens: 120}, 120},
		{"only output reported", Usage{OutputTokens: 40}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "partial usage response with real output"
			provider := FuncClient(func(context.Context, Request) (Response, error) {
				return Response{Text: text, Usage: tc.usage}, nil
			})
			stack, usage, budget := missingUsageStack(t, provider)
			req := Request{TaskID: "task-complete-partial", ProjectID: "project-complete-partial", Purpose: "planner",
				Messages: []Message{{Role: RoleUser, Content: "hello partial usage"}}}
			resp, err := stack.AgentClient(AgentAdvisor).Complete(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			wantIn := tc.wantInput
			if wantIn == 0 {
				wantIn = EstimateNextRequestTokens(req)
			}
			wantOut := tc.usage.OutputTokens
			if wantOut == 0 {
				wantOut = EstimateTokens(text)
			}
			if resp.Usage.InputTokens != wantIn || resp.Usage.OutputTokens != wantOut {
				t.Fatalf("partial usage was not completed correctly: got %+v want input=%d output=%d", resp.Usage, wantIn, wantOut)
			}
			assertEstimatedUsageAccounted(t, stack, usage, budget, req.TaskID, req.ProjectID, resp)
		})
	}
}

func TestStreamWithPartialProviderUsageFillsOnlyMissingFields(t *testing.T) {
	for _, tc := range []struct {
		name      string
		usage     Usage
		wantInput int // 0 means estimate from the request
	}{
		{"only input reported", Usage{InputTokens: 77}, 77},
		{"only output reported", Usage{OutputTokens: 33}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "streamed text with partial usage"
			u := tc.usage
			provider := streamMockClient{chunks: []StreamChunk{{Text: text, Usage: &u}}}
			stack, usage, budget := missingUsageStack(t, provider)
			req := Request{TaskID: "task-stream-partial", ProjectID: "project-stream-partial", Purpose: "planner",
				Messages: []Message{{Role: RoleUser, Content: "hello stream partial"}}}
			var got string
			err := stack.AgentClient(AgentAdvisor).(StreamClient).StreamComplete(context.Background(), req,
				func(c StreamChunk) error { got += c.Text; return nil })
			if err != nil || got != text {
				t.Fatalf("stream failed: text=%q err=%v", got, err)
			}
			wantIn := tc.wantInput
			if wantIn == 0 {
				wantIn = EstimateNextRequestTokens(req)
			}
			wantOut := tc.usage.OutputTokens
			if wantOut == 0 {
				wantOut = EstimateTokens(text)
			}
			resp := Response{Text: got, Usage: Usage{InputTokens: wantIn, OutputTokens: wantOut}}
			assertEstimatedUsageAccounted(t, stack, usage, budget, req.TaskID, req.ProjectID, resp)
		})
	}
}
