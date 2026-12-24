package next

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func newBudgetRemovalTestStack(t *testing.T, baseURL string, usage *UsageTracker) *LLMStack {
	t.Helper()
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "p1", Kind: "openai", BaseURL: baseURL, Enabled: true}},
		Models: []ModelEntry{{ID: "m1", Provider: "p1", UpstreamModel: "m1",
			Capabilities: []string{"chat", "streaming"}, Enabled: true,
			InputPricePerM: 1, OutputPricePerM: 2}},
		Assignments: []AssignmentEntry{{AgentKind: "advisor", ModelID: "m1",
			BudgetTokens: 1, BudgetCost: 0.000001}},
		ProjectBudgets: map[string]BudgetEntry{"proj": {MaxTokens: 1, MaxCost: 0.000001}},
		DefaultModel:   "m1",
	}
	stack, err := BuildLLMStack(cfg, usage, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "t1", ProjectID: "proj",
		Quota: Quota{MaxTokens: 1, MaxCost: 0.000001}}
	stack.TaskResolver = func(id string) (*Task, error) { return task, nil }
	// 三个层级都放已超限的预算配置：旧实现会在 PreCheck 拦下。
	stack.Budget.Set(Budget{Scope: "task:t1", MaxTokens: 1, MaxCost: 0.000001, OnExceed: "pause"})
	return stack
}

func assertBudgetRemovalAccounting(t *testing.T, stack *LLMStack, usage *UsageTracker, calls int) {
	t.Helper()
	for _, scope := range []string{"agent:advisor", "task:t1", "project:proj"} {
		rec := stack.Budget.Spent(scope)
		if rec.Usage.Total() != calls*150 || rec.Cost <= 0 {
			t.Fatalf("scope %s 用量应记账: %+v", scope, rec)
		}
	}
	sum := usage.Summary("")
	if sum.Calls != calls || sum.InputTokens != calls*100 || sum.OutputTokens != calls*50 || sum.Cost <= 0 {
		t.Fatalf("用量/费用报告应累计: %+v", sum)
	}
	if err := stack.Budget.PreCheck("agent:advisor", "task:t1", "project:proj"); err != nil {
		t.Fatalf("超限后 PreCheck 不得拒绝: %v", err)
	}
}

// 超限（Agent/任务/项目三层 Token 与成本）仍可请求，且统计照常累计。
func TestBudgetRemovalOverLimitStillRequestsAndRecords(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}`))
	}))
	defer srv.Close()
	usage := NewUsageTracker()
	stack := newBudgetRemovalTestStack(t, srv.URL, usage)
	client := stack.AgentClient(AgentAdvisor)
	for i := 0; i < 2; i++ {
		resp, err := client.Complete(context.Background(), Request{
			TaskID: "t1", Messages: []Message{{Role: RoleUser, Content: "hi"}},
		})
		if err != nil || resp.Text != "ok" {
			t.Fatalf("第 %d 次超限请求应成功: %v %+v", i+1, err, resp)
		}
	}
	if atomic.LoadInt32(&n) != 2 {
		t.Fatalf("超限后应继续发出请求: %d", n)
	}
	assertBudgetRemovalAccounting(t, stack, usage, 2)
}

// 流式同样不受预算限制，流式用量与费用照常统计。
func TestBudgetRemovalStreamOverLimitStillRequestsAndRecords(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n"+
			"data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n"+
			"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50}}\n\n"+
			"data: [DONE]\n\n")
	}))
	defer srv.Close()
	usage := NewUsageTracker()
	stack := newBudgetRemovalTestStack(t, srv.URL, usage)
	sc, ok := stack.AgentClient(AgentAdvisor).(StreamClient)
	if !ok {
		t.Fatal("AgentClient 应实现 StreamClient")
	}
	for i := 0; i < 2; i++ {
		var got strings.Builder
		err := sc.StreamComplete(context.Background(), Request{
			TaskID: "t1", Messages: []Message{{Role: RoleUser, Content: "hi"}},
		}, func(c StreamChunk) error {
			got.WriteString(c.Text)
			return nil
		})
		if err != nil || got.String() != "Hello" {
			t.Fatalf("第 %d 次超限流式请求应成功: %q %v", i+1, got.String(), err)
		}
	}
	if atomic.LoadInt32(&n) != 2 {
		t.Fatalf("超限后应继续发出流式请求: %d", n)
	}
	assertBudgetRemovalAccounting(t, stack, usage, 2)
}
