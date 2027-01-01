package next

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockAdvisorStore struct{ recs []Recommendation }

func (s *mockAdvisorStore) SaveAdvice(ctx context.Context, taskID string, r []Recommendation, at time.Time) error {
	s.recs = r
	return nil
}

func testEntries() []SurfaceEntry {
	return []SurfaceEntry{
		{ID: "surface-t1-1", AssetID: "a2", Category: "auth", Title: "登录入口", Severity: "high", Confidence: ConfSuspected, EvidenceRef: "ev2"},
		{ID: "surface-t1-2", AssetID: "a1", Category: "web", Title: "Web服务", Severity: "low", Confidence: ConfConfirmed, EvidenceRef: "ev1"},
	}
}

func TestAdvisorNormal(t *testing.T) {
	reg := NewToolRegistry()
	_ = reg.Register(ToolSpec{Name: "http-probe", Risk: RiskLow, Run: func(ctx context.Context, args map[string]any) (any, error) { return nil, nil }})
	_ = reg.Register(ToolSpec{Name: "exploit-check", Risk: RiskCritical, Run: func(ctx context.Context, args map[string]any) (any, error) { return nil, nil }})
	store := &mockAdvisorStore{}
	a := &Advisor{
		LLM: mockLLM{text: `{"recommendations":[
		 {"kind":"plan","title":"先识别登录技术栈","rationale":"r","evidence_refs":["surface-t1-1"],"priority":2,"risk_level":"LOW","confidence":"suspected","plan":{"action":"指纹识别","target":"https://www.example.com/login","tool":"http-probe","evidence":["ev2"],"expected_result":"技术栈","next_action":"查认证机制"}},
		 {"kind":"tool","title":"高风险验证须审批","rationale":"r","evidence_refs":["ev2"],"priority":1,"risk_level":"LOW","confidence":"insufficient","plan":{"action":"受控验证","target":"https://www.example.com/login","tool":"exploit-check","evidence":["surface-t1-1"]}},
		 {"kind":"hypothesis","title":"会话机制假设","rationale":"r","evidence_refs":["surface-t1-2"],"priority":3,"risk_level":"MEDIUM","confidence":"insufficient"}
		]}`},
		Tools: reg, Store: store, Quota: &mockQuota{}, QuotaLimit: 2,
	}
	res, err := a.Advise(context.Background(), testTask(), AdvisorInput{Objective: "评估", Entries: testEntries()})
	if err != nil || len(res.Recommendations) != 3 {
		t.Fatalf("正常链失败: %+v err=%v", res, err)
	}
	// priority 1 的 CRITICAL 工具建议：风险以注册表为准，但审批已移除，
	// 计划直接进入 PLANNED，风险只保留为标签。
	top := res.Recommendations[0]
	if top.RiskLevel != "CRITICAL" || top.RequiresApproval || top.Plan.Status != PlanPlanned ||
		!strings.Contains(top.Plan.AuthorizationRequirement, "CRITICAL 风险标注") {
		t.Fatalf("高风险标签或直接计划状态错误: %+v", top)
	}
	if len(store.recs) != 3 || res.Recommendations[1].Plan.TaskID == "" {
		t.Fatalf("落库/计划ID失败: %+v", store)
	}
}

func TestAdvisorNoEvidenceOrScopeGate(t *testing.T) {
	a := &Advisor{LLM: mockLLM{text: `{"recommendations":[
	 {"kind":"plan","title":"无据","rationale":"r","evidence_refs":["nope"],"priority":1,"risk_level":"LOW"},
	 {"kind":"plan","title":"越界","rationale":"r","evidence_refs":["surface-t1-1"],"priority":2,"risk_level":"LOW","plan":{"action":"x","target":"https://evil.test","evidence":["surface-t1-1"]}},
	 {"kind":"risk","title":"有据","rationale":"r","evidence_refs":["ev1"],"priority":3,"risk_level":"LOW","confidence":"suspected"}
	]}`}}
	res, err := a.Advise(context.Background(), testTask(), AdvisorInput{Entries: testEntries()})
	if err != nil || len(res.Recommendations) != 3 || len(res.Rejected) != 0 {
		t.Fatalf("证据/范围不应门控: %+v err=%v", res, err)
	}
	// 无输入、空 Scope 不再拒绝
	if _, err := a.Advise(context.Background(), testTask(), AdvisorInput{}); err != nil {
		t.Fatalf("无输入不应拒: %v", err)
	}
	if _, err := a.Advise(context.Background(), &Task{ID: "t2", State: TaskRunning}, AdvisorInput{Entries: testEntries()}); err != nil {
		t.Fatalf("空 Scope 不应拒: %v", err)
	}
}

func TestAdvisorNoQuotaGate(t *testing.T) {
	a := &Advisor{Quota: &mockQuota{used: 1}, QuotaLimit: 1}
	if _, err := a.Advise(context.Background(), testTask(), AdvisorInput{Entries: testEntries()}); err != nil {
		t.Fatalf("配额不应拒: %v", err)
	}
}

func TestAdvisorDegradeCoordinatorAPI(t *testing.T) {
	a := &Advisor{LLM: mockLLM{err: errors.New("llm down")}}
	in := AdvisorInput{Objective: "评估", Entries: testEntries(),
		Findings: []Finding{{ID: "f1", Title: "疑似弱口令策略", Severity: "medium", Target: "https://www.example.com/login", EvidenceRef: "fev1"}}}
	res, err := a.Advise(context.Background(), testTask(), in)
	if err != nil || !res.Degraded || len(res.Recommendations) != 3 {
		t.Fatalf("降级失败: %+v err=%v", res, err)
	}
	for _, r := range res.Recommendations {
		if r.Confidence != ConfInsufficient || len(r.EvidenceRefs) == 0 {
			t.Fatalf("降级编造/无据: %+v", r)
		}
	}
	tm := NewTaskManager(nil)
	task, _ := tm.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	_ = tm.Transition(task.ID, TaskRunning)
	coord := NewCoordinator(tm)
	_ = coord.Register(AgentAdvisor, a.Handler())
	events, err := coord.Dispatch(context.Background(), task.ID, AgentAdvisor,
		map[string]any{"objective": "评估", "entries": testEntries(), "findings": in.Findings})
	if err != nil || len(events) != 4 {
		t.Fatalf("Coordinator 失败: %v %v", events, err)
	}
	api := &AdvisorAPI{Advisor: a, Tasks: tm}
	body := `{"task_id":"` + task.ID + `","input":{"objective":"评估","entries":[{"id":"surface-t1-1","asset_id":"a2","category":"auth","title":"登录入口","severity":"high","confidence":"suspected","evidence_ref":"ev2"}]}}`
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/advisor", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("API 失败: %d %s", rec.Code, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/next/advisor/health", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("health 失败: %d", rec2.Code)
	}
}
