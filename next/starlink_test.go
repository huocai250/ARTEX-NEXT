package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitStarLink(t *testing.T, m *StarLink, id string) *StarChain {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ch, err := m.Get(id)
		if err != nil {
			t.Fatalf("get star chain: %v", err)
		}
		if ch.Status != StarLinkRunning {
			return ch
		}
		if time.Now().After(deadline) {
			t.Fatalf("star chain %s did not finish; snapshot=%+v", id, ch)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStarLinkProjectsVerifiedClosedLoop(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	registerLoopTool(t, c, "loop_progress", func(context.Context, map[string]any) (any, []any, error) {
		return map[string]any{"changed": true}, []any{map[string]any{
			"title": "new attack surface", "severity": "info", "evidence": "artifact://step-one",
		}}, nil
	})
	registerLoopTool(t, c, "loop_verify", func(context.Context, map[string]any) (any, []any, error) {
		return map[string]any{
			"control_verified": true, "evidence_refs": []string{"artifact://proof-1"},
		}, nil, nil
	})
	if err := c.Register(AgentFollowup, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := c.Register(AgentAdvisor, func(_ context.Context, _ *Task, _ map[string]any) ([]AgentEvent, error) {
		calls++
		if calls == 1 {
			return []AgentEvent{loopPlanEvent("advice-progress", "loop_progress")}, nil
		}
		if calls == 2 {
			return []AgentEvent{loopPlanEvent("advice-verify", "loop_verify")}, nil
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	stars := NewStarLink(c, c.tasks)
	started, err := stars.Start(task.ID, "verify control with evidence")
	if err != nil {
		t.Fatalf("start star link: %v", err)
	}
	if started.Status != StarLinkRunning || started.TaskID != task.ID || started.Objective != "verify control with evidence" {
		t.Fatalf("unexpected start snapshot: %+v", started)
	}
	ch := waitStarLink(t, stars, started.ID)
	if ch.Status != StarLinkCompleted || ch.Error != "" {
		t.Fatalf("expected completed chain, got status=%s error=%s", ch.Status, ch.Error)
	}
	if !ch.Achieved || ch.StopReason != string(AutomationObjectiveVerified) {
		t.Fatalf("expected verified objective, got achieved=%v reason=%s note=%s", ch.Achieved, ch.StopReason, ch.StopNote)
	}
	if ch.Rounds != 2 || ch.Executed != 2 || ch.Succeeded != 2 || ch.Failed != 0 || ch.Deduped != 0 {
		t.Fatalf("unexpected verified totals: %+v", ch)
	}
	if ch.Findings == 0 || len(ch.VerifiedEvidence) != 1 || ch.VerifiedEvidence[0] != "tool:loop_verify@example.com#artifact://proof-1" {
		t.Fatalf("missing outcome evidence: findings=%v proof=%v", ch.Findings, ch.VerifiedEvidence)
	}
	if ch.CancelRequested || ch.FinishedAt == nil || !ch.FinishedAt.After(ch.CreatedAt.Add(-time.Second)) {
		t.Fatalf("completion metadata was not recorded: %+v", ch)
	}

	var stages, tools []*StarNode
	byID := map[string]*StarNode{}
	for i := range ch.Nodes {
		n := &ch.Nodes[i]
		byID[n.ID] = n
		if n.Status != StarNodeSucceeded || n.FinishedAt == nil || n.DurationMs < 0 {
			t.Fatalf("expected a completed node, got %+v", n)
		}
		if n.Round < 1 || n.StartedAt.IsZero() {
			t.Fatalf("node lacks execution context: %+v", n)
		}
		switch n.Kind {
		case "stage":
			stages = append(stages, n)
		case "tool":
			tools = append(tools, n)
		default:
			t.Fatalf("unknown node kind: %+v", n)
		}
	}
	wantStages := []string{"attack-surface", "advisor", "followup", "advisor", "followup"}
	if len(stages) != len(wantStages) {
		t.Fatalf("expected %d stage nodes, got %d; all nodes: %+v", len(wantStages), len(stages), ch.Nodes)
	}
	for i, want := range wantStages {
		if stages[i].Stage != want {
			t.Fatalf("stage %d: want %s, got %s", i, want, stages[i].Stage)
		}
	}
	if len(tools) != 2 || tools[0].Tool != "loop_progress" || tools[1].Tool != "loop_verify" {
		t.Fatalf("unexpected tool projection: %+v", tools)
	}
	if tools[0].Round != 1 || tools[1].Round != 2 || tools[0].OutputBytes == 0 || tools[0].Findings != 1 {
		t.Fatalf("tool projections lost result facts: %+v %+v", tools[0], tools[1])
	}
	if tools[0].Target != "example.com" || tools[0].ExecutionStatus != "ok" || tools[0].ExitCode != 0 {
		t.Fatalf("tool projection lost execution context: %+v", tools[0])
	}

	// The second advisor decision must receive feedback from both the prior
	// stage and the tool it asked to execute. These edges come from callbacks,
	// not from timestamps or round-number heuristics.
	advisor2 := stages[3]
	if len(ch.Edges) != 2*len(tools)+5 {
		t.Fatalf("expected 9 causal edges, got %d: %+v", len(ch.Edges), ch.Edges)
	}
	wantEdges := map[string]string{
		stages[0].ID + "->" + stages[1].ID: "阶段移交",
		stages[1].ID + "->" + tools[0].ID:  "生成计划",
		stages[1].ID + "->" + stages[2].ID: "阶段移交",
		tools[0].ID + "->" + stages[2].ID:  "上下文反馈",
		tools[0].ID + "->" + advisor2.ID:   "工具反馈",
		stages[2].ID + "->" + advisor2.ID:  "继续推进",
		advisor2.ID + "->" + tools[1].ID:   "生成计划",
		advisor2.ID + "->" + stages[4].ID:  "阶段移交",
		tools[1].ID + "->" + stages[4].ID:  "上下文反馈",
	}
	for _, e := range ch.Edges {
		if want, ok := wantEdges[e.From+"->"+e.To]; ok {
			if e.Label != want {
				t.Fatalf("edge %s->%s: want label %s, got %s", e.From, e.To, want, e.Label)
			}
			delete(wantEdges, e.From+"->"+e.To)
		}
		if e.From == "" || e.To == "" {
			t.Fatalf("empty causal edge: %+v", e)
		}
		if _, ok := byID[e.From]; !ok {
			t.Fatalf("edge has missing source: %+v", e)
		}
		if _, ok := byID[e.To]; !ok {
			t.Fatalf("edge has missing target: %+v", e)
		}
	}
	if len(wantEdges) != 0 {
		t.Fatalf("missing causal edges: %v", wantEdges)
	}
}

func TestStarLinkRecordsFailureWithoutInventingCompletion(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		return nil, errors.New("planner unavailable")
	}); err != nil {
		t.Fatal(err)
	}
	stars := NewStarLink(c, c.tasks)
	started, err := stars.Start(task.ID, "verify failure reporting")
	if err != nil {
		t.Fatal(err)
	}
	ch := waitStarLink(t, stars, started.ID)
	if ch.Status != StarLinkFailed || ch.Error == "" || ch.Achieved || ch.StopReason != string(AutomationStageError) {
		t.Fatalf("failure was misreported: %+v", ch)
	}
	if ch.Executed != 0 || ch.Succeeded != 0 || ch.Rounds != 1 {
		t.Fatalf("failure invented execution totals: %+v", ch)
	}
	failed := 0
	for _, n := range ch.Nodes {
		if n.Status == StarNodeFailed {
			failed++
			if n.Events != 0 || n.Error == "" || n.FinishedAt == nil {
				t.Fatalf("failed node lacks explanation: %+v", n)
			}
		}
		if n.Kind == "tool" {
			t.Fatalf("failed stage must not project fabricated tools: %+v", n)
		}
	}
	if failed != 1 {
		t.Fatalf("expected exactly one failed advisor stage, got %d", failed)
	}
}

func TestStarLinkCancelStopsRealRunAndRejectsDuplicate(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	started := make(chan struct{})
	var once sync.Once
	if err := c.Register(AgentAdvisor, func(ctx context.Context, _ *Task, _ map[string]any) ([]AgentEvent, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return nil, ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	stars := NewStarLink(c, c.tasks)
	chain, err := stars.Start(task.ID, "cancel this real run")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("advisor handler never started")
	}
	if _, err := stars.Start(task.ID, "duplicate"); !errors.Is(err, ErrStarLinkAlreadyRunning) {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}
	cancelSnapshot, err := stars.Cancel(chain.ID)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !cancelSnapshot.CancelRequested {
		t.Fatalf("cancel snapshot did not report the request: %+v", cancelSnapshot)
	}
	ch := waitStarLink(t, stars, chain.ID)
	if ch.Status != StarLinkCancelled || ch.Achieved || ch.Error != "" {
		t.Fatalf("cancel was misreported: %+v", ch)
	}
	var advisor *StarNode
	for i := range ch.Nodes {
		if ch.Nodes[i].Stage == string(AgentAdvisor) && ch.Nodes[i].Kind == "stage" {
			advisor = &ch.Nodes[i]
		}
		if ch.Nodes[i].Status == StarNodeRunning {
			t.Fatalf("cancel left a running node: %+v", ch.Nodes[i])
		}
	}
	if advisor == nil || advisor.Status != StarNodeCancelled {
		t.Fatalf("cancelled stage was not marked cancelled: %+v", advisor)
	}
	if _, err := stars.Cancel(chain.ID); !errors.Is(err, ErrStarLinkNotRunning) {
		t.Fatalf("second cancel: %v", err)
	}
}

type panickingPipelineObserver struct{}

func (panickingPipelineObserver) StageStarted(string, AgentKind) { panic("observer bug") }
func (panickingPipelineObserver) StageFinished(string, AgentKind, []AgentEvent, error) {
	panic("observer bug")
}
func (panickingPipelineObserver) ToolStarted(string, AgentKind, PlanTask) { panic("observer bug") }
func (panickingPipelineObserver) ToolFinished(string, AgentKind, PlanTask, ToolResult, error) {
	panic("observer bug")
}

func TestRunPipelineSurvivesBrokenProgressObserver(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	c.progress = panickingPipelineObserver{}
	registerLoopTool(t, c, "loop_progress", func(context.Context, map[string]any) (any, []any, error) {
		return map[string]any{"changed": true}, nil, nil
	})
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{loopPlanEvent("observed-progress", "loop_progress")}, nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := c.RunPipeline(context.Background(), task.ID, "observer resilience", nil)
	if err != nil || res == nil || len(res.Executions) != 1 || res.Executions[0].ExecutionStatus != "ok" {
		t.Fatalf("observer panic changed real execution: result=%+v err=%v", res, err)
	}
}

func TestStarLinkAPIValidationListAndCompletion(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	stars := NewStarLink(c, c.tasks)
	handler := (&StarLinkAPI{Manager: stars}).Handler()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}
	if rr := do(http.MethodPost, "/api/next/starlink/run", `{"task_id":"","objective":"x"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("empty task should be 400, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(http.MethodPost, "/api/next/starlink/run", `{"task_id":"missing","objective":"x"}`); rr.Code != http.StatusNotFound {
		t.Fatalf("missing task should be 404, got %d", rr.Code)
	}
	pending, err := c.tasks.Create("pending", Scope{Domains: []string{"example.com"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if rr := do(http.MethodPost, "/api/next/starlink/run", `{"task_id":"`+pending.ID+`","objective":"x"}`); rr.Code != http.StatusConflict {
		t.Fatalf("pending task should be 409, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(http.MethodGet, "/api/next/starlink?task_id="+task.ID, ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"chains":[]`) {
		t.Fatalf("empty list: %d %s", rr.Code, rr.Body.String())
	}

	// No advisor is registered: the API must still return the real terminal
	// failure state, and list/get/cancel must reflect that same state.
	rr := do(http.MethodPost, "/api/next/starlink/run", `{"task_id":"`+task.ID+`","objective":"observable failure"}`)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("run should be accepted, got %d %s", rr.Code, rr.Body.String())
	}
	var envelope struct {
		Chain StarChain `json:"chain"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode run response: %v", err)
	}
	if envelope.Chain.ID == "" || envelope.Chain.Status != StarLinkRunning {
		t.Fatalf("unexpected accepted chain: %+v", envelope.Chain)
	}
	ch := waitStarLink(t, stars, envelope.Chain.ID)
	if ch.Status != StarLinkFailed {
		t.Fatalf("missing advisor should report failure, got %+v", ch)
	}
	if rr := do(http.MethodGet, "/api/next/starlink/"+ch.ID, ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"failed"`) {
		t.Fatalf("get terminal chain: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(http.MethodGet, "/api/next/starlink?task_id="+task.ID, ""); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), ch.ID) || !strings.Contains(rr.Body.String(), `"running":0`) {
		t.Fatalf("list terminal chain: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(http.MethodPost, "/api/next/starlink/"+ch.ID+"/cancel", ""); rr.Code != http.StatusConflict {
		t.Fatalf("cancel terminal chain should conflict, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(http.MethodGet, "/api/next/starlink/not-found", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown chain should be 404, got %d", rr.Code)
	}
}
