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

type mockFollowupStore struct{ tasks []FollowupTask }

func (s *mockFollowupStore) SaveFollowups(ctx context.Context, taskID string, t []FollowupTask, at time.Time) error {
	s.tasks = append(s.tasks, t...)
	return nil
}
func (s *mockFollowupStore) LoadChain(ctx context.Context, taskID string) ([]FollowupTask, []string, error) {
	var fps []string
	for _, t := range s.tasks {
		fps = append(fps, t.Fingerprint)
	}
	return s.tasks, fps, nil
}

func followupInput() FollowupInput {
	return FollowupInput{
		Objective: "评估", Depth: 0,
		Results:  []TaskResult{{TaskID: "r1", Title: "指纹识别", Status: "COMPLETED", Summary: "识别出登录框架", Target: "https://www.example.com/login", EvidenceRef: "rev1"}},
		Findings: []Finding{{ID: "f1", Title: "疑似弱口令策略", Severity: "medium", Target: "https://www.example.com/login", EvidenceRef: "fev1"}},
		Advice:   []Recommendation{{ID: "advice-t1-1", Kind: AdvicePlan, Title: "查认证机制", EvidenceRefs: []string{"f1"}}},
	}
}

func TestFollowupNormal(t *testing.T) {
	reg := NewToolRegistry()
	_ = reg.Register(ToolSpec{Name: "http-probe", Risk: RiskLow, Run: func(ctx context.Context, args map[string]any) (any, error) { return nil, nil }})
	_ = reg.Register(ToolSpec{Name: "exploit-check", Risk: RiskCritical, Run: func(ctx context.Context, args map[string]any) (any, error) { return nil, nil }})
	store := &mockFollowupStore{}
	f := &Followup{
		Enabled: true, Tools: reg, Store: store, Quota: &mockQuota{}, QuotaLimit: 3,
		LLM: mockLLM{text: `{"tasks":[
		 {"reason":"finding 需受控验证","evidence_refs":["f1"],"confidence":"suspected","plan":{"action":"受控验证弱口令策略","target":"https://www.example.com/login","tool":"exploit-check","priority":1,"risk_level":"LOW","expected_result":"策略强度","next_action":"评估会话机制"}},
		 {"reason":"承接参谋建议","evidence_refs":["advice-t1-1"],"confidence":"insufficient","plan":{"action":"识别认证机制","target":"https://www.example.com/login","tool":"http-probe","priority":2,"risk_level":"LOW"}}
		]}`},
	}
	res, err := f.Run(context.Background(), testTask(), followupInput())
	if err != nil || len(res.Tasks) != 2 {
		t.Fatalf("正常链失败: %+v err=%v", res, err)
	}
	top := res.Tasks[0]
	// 审批已移除；CRITICAL 风险以注册表为准，计划直接执行并保留风险标注。
	if top.Plan.Status != PlanPlanned || top.RequiresApproval || top.Plan.RiskLevel != "CRITICAL" ||
		!strings.Contains(top.Plan.AuthorizationRequirement, "CRITICAL 风险标注") || top.Depth != 1 || top.Fingerprint == "" {
		t.Fatalf("直接计划/风险标注失败: %+v", top)
	}
	if len(store.tasks) != 2 {
		t.Fatalf("落库失败: %d", len(store.tasks))
	}
	// 中断恢复：读回链与指纹
	chain, fps, err := f.Resume(context.Background(), testTask().ID)
	if err != nil || len(chain) != 2 || len(fps) != 2 {
		t.Fatalf("中断恢复失败: %v %v %v", chain, fps, err)
	}
}

func TestFollowupDisabledEvidenceScope(t *testing.T) {
	// 默认开启（第六轮）；显式关闭拒绝
	f := &Followup{}
	if !f.IsEnabled() {
		t.Fatal("续跳应默认开启（三大 AI 一致）")
	}
	f.SetEnabled(false)
	if _, err := f.Run(context.Background(), testTask(), followupInput()); !errors.Is(err, ErrFollowupDisabled) {
		t.Fatalf("显式关闭未拒: %v", err)
	}
	// 证据/范围不再拒绝
	f2 := &Followup{Enabled: true, LLM: mockLLM{text: `{"tasks":[
	 {"reason":"无据","evidence_refs":["nope"],"plan":{"action":"x","priority":1}},
	 {"reason":"越界","evidence_refs":["f1"],"plan":{"action":"y","target":"https://evil.test","priority":2}},
	 {"reason":"有据","evidence_refs":["rev1"],"confidence":"suspected","plan":{"action":"复核结果","target":"https://www.example.com/login","priority":3}}
	]}`}}
	res, err := f2.Run(context.Background(), testTask(), followupInput())
	if err != nil || len(res.Tasks) != 3 || len(res.Rejected) != 0 {
		t.Fatalf("证据/范围不应门控: %+v err=%v", res, err)
	}
	// 空 Scope / 无输入不再拒绝
	if _, err := f2.Run(context.Background(), &Task{ID: "t2", State: TaskRunning}, followupInput()); err != nil {
		t.Fatalf("空 Scope 不应拒: %v", err)
	}
	if _, err := f2.Run(context.Background(), testTask(), FollowupInput{}); err != nil {
		t.Fatalf("无输入不应拒: %v", err)
	}
}

func TestFollowupQuotaDepthDedup(t *testing.T) {
	// 配额不再拒绝
	f := &Followup{Enabled: true, Quota: &mockQuota{used: 1}, QuotaLimit: 1}
	if _, err := f.Run(context.Background(), testTask(), followupInput()); err != nil {
		t.Fatalf("配额不应拒: %v", err)
	}
	// MaxDepth 仅保留兼容，不再作为停机上限；输入 depth=3 仍生成下一层。
	f2 := &Followup{Enabled: true, MaxDepth: 3}
	in := followupInput()
	in.Depth = 3
	res, err := f2.Run(context.Background(), testTask(), in)
	if err != nil || len(res.Tasks) == 0 || res.StopReason != "" {
		t.Fatalf("MaxDepth 不应截断执行: %+v err=%v", res, err)
	}
	for _, task := range res.Tasks {
		if task.Depth != 4 {
			t.Fatalf("续跳深度应继续递增，期望 4 得 %d", task.Depth)
		}
	}
	// 去重防循环：同输入跑两轮，第二轮全重复
	f3 := &Followup{Enabled: true, LLM: mockLLM{err: errors.New("llm down")}}
	r1, err := f3.Run(context.Background(), testTask(), followupInput())
	if err != nil || len(r1.Tasks) == 0 {
		t.Fatalf("首轮失败: %+v err=%v", r1, err)
	}
	r2, err := f3.Run(context.Background(), testTask(), followupInput())
	if err != nil || len(r2.Tasks) != 0 || len(r2.Rejected) == 0 {
		t.Fatalf("去重防循环失败: %+v err=%v", r2, err)
	}
	// 跨进程指纹回填去重
	f4 := &Followup{Enabled: true, LLM: mockLLM{err: errors.New("llm down")}}
	in4 := followupInput()
	for _, tk := range r1.Tasks {
		in4.SeenFingerprints = append(in4.SeenFingerprints, tk.Fingerprint)
	}
	r4, err := f4.Run(context.Background(), testTask(), in4)
	if err != nil || len(r4.Tasks) != 0 {
		t.Fatalf("指纹回填去重失败: %+v err=%v", r4, err)
	}
}

func TestFollowupDegradeCoordinatorAPI(t *testing.T) {
	f := &Followup{Enabled: true, LLM: mockLLM{err: errors.New("llm down")}, Store: &mockFollowupStore{}}
	res, err := f.Run(context.Background(), testTask(), followupInput())
	if err != nil || !res.Degraded || len(res.Tasks) != 1 {
		t.Fatalf("降级失败: %+v err=%v", res, err)
	}
	// 降级 MEDIUM 复核任务为 PLANNED 自动执行（H2），置信度仍 insufficient 不编造。
	if res.Tasks[0].Confidence != ConfInsufficient || res.Tasks[0].Plan.Status != PlanPlanned || res.Tasks[0].RequiresApproval {
		t.Fatalf("降级编造/状态错误: %+v", res.Tasks[0])
	}
	tm := NewTaskManager(nil)
	task, _ := tm.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	_ = tm.Transition(task.ID, TaskRunning)
	coord := NewCoordinator(tm)
	f2 := &Followup{Enabled: true, LLM: mockLLM{err: errors.New("llm down")}}
	_ = coord.Register(AgentFollowup, f2.Handler())
	in := followupInput()
	events, err := coord.Dispatch(context.Background(), task.ID, AgentFollowup, map[string]any{
		"objective": "评估", "depth": 0, "results": in.Results, "findings": in.Findings, "advice": in.Advice,
	})
	if err != nil || len(events) != 2 {
		t.Fatalf("Coordinator 失败: %v %v", events, err)
	}
	// API：正常 200；显式关闭 409；health
	api := &FollowupAPI{Followup: f2, Tasks: tm}
	body := `{"task_id":"` + task.ID + `","input":{"objective":"评估","depth":1,"findings":[{"id":"f9","title":"x","severity":"low","target":"https://www.example.com/a","evidence_ref":"fev9"}]}}`
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/followup", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("API 失败: %d %s", rec.Code, rec.Body.String())
	}
	offF := &Followup{}
	offF.SetEnabled(false)
	off := &FollowupAPI{Followup: offF, Tasks: tm}
	rec2 := httptest.NewRecorder()
	off.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/next/followup", strings.NewReader(body)))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("显式关闭 API 应 409: %d", rec2.Code)
	}
	rec3 := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/next/followup/health", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("health 失败: %d", rec3.Code)
	}
}
