package next

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScopeAllows(t *testing.T) {
	s := Scope{Hosts: []string{"10.0.0.5"}, Domains: []string{"example.com"}, CIDRs: []string{"192.168.1.0/24"}}
	cases := map[string]bool{
		"https://example.com/a": true, "https://sub.example.com": true,
		"https://evil-example.com": false, "http://10.0.0.5:8080/x": true,
		"192.168.1.9": true, "192.168.2.9": false, "https://other.com": false, "": false,
	}
	for target, want := range cases {
		if got := s.Allows(target); got != want {
			t.Errorf("Allows(%q)=%v want %v", target, got, want)
		}
	}
	if (Scope{}).Allows("example.com") {
		t.Error("空 Scope 必须拒绝一切")
	}
}

func TestToolRegistryGates(t *testing.T) {
	reg := NewToolRegistry()
	ran := false
	_ = reg.Register(ToolSpec{Name: "probe", Risk: RiskLow,
		Targets: func(a map[string]any) []string { return []string{a["url"].(string)} },
		Run:     func(ctx context.Context, a map[string]any) (any, error) { ran = true; return "ok", nil }})
	_ = reg.Register(ToolSpec{Name: "boom", Risk: RiskCritical,
		Run: func(ctx context.Context, a map[string]any) (any, error) { return "x", nil }})
	_ = reg.Register(ToolSpec{Name: "risky", Risk: RiskHigh,
		Run: func(ctx context.Context, a map[string]any) (any, error) { return "x", nil }})
	scope := Scope{Domains: []string{"example.com"}}
	if _, err := reg.Execute(context.Background(), scope, "probe", map[string]any{"url": "https://other.com"}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("越界应拒绝: %v", err)
	}
	if ran {
		t.Error("越界工具不应运行")
	}
	if _, err := reg.Execute(context.Background(), scope, "probe", map[string]any{"url": "https://a.example.com"}); err != nil {
		t.Errorf("范围内应执行: %v", err)
	}
	if _, err := reg.Execute(context.Background(), scope, "boom", nil); !errors.Is(err, ErrCriticalOff) {
		t.Errorf("CRITICAL 默认关: %v", err)
	}
	if _, err := reg.Execute(context.Background(), scope, "risky", nil); !errors.Is(err, ErrNotApproved) {
		t.Errorf("HIGH 无审批器应拒绝: %v", err)
	}
	reg.Approver = func(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
		return true, nil
	}
	if _, err := reg.Execute(context.Background(), scope, "risky", nil); err != nil {
		t.Errorf("审批通过应执行: %v", err)
	}
}

func TestGatewayFailoverAndUsage(t *testing.T) {
	reg := NewModelRegistry()
	_ = reg.Register(ModelInfo{ID: "m1", Provider: "p1", UpstreamModel: "u1", Priority: 10, Enabled: true, InputPricePerM: 1, OutputPricePerM: 2})
	_ = reg.Register(ModelInfo{ID: "m2", Provider: "p2", UpstreamModel: "u2", Priority: 1, Enabled: true})
	usage := NewUsageTracker()
	gw := NewGatewayRouter(reg, map[string]Client{
		"p1": FuncClient(func(ctx context.Context, r Request) (Response, error) { return Response{}, errors.New("429") }),
		"p2": FuncClient(func(ctx context.Context, r Request) (Response, error) {
			return Response{Text: "hi", Usage: Usage{InputTokens: 100, OutputTokens: 50}}, nil
		}),
	}, usage)
	resp, err := gw.Complete(context.Background(), RouteRequest{}, Request{TaskID: "t1", Purpose: "advisor"})
	if err != nil || resp.Text != "hi" || resp.Model != "m2" {
		t.Fatalf("故障转移失败: %+v %v", resp, err)
	}
	sum := usage.Summary("t1")
	// 失败调用也记账（9.2 Request Status），故 Calls=2（1 失败+1 成功）。
	if sum.Calls != 2 || sum.InputTokens != 100 || sum.ByPurpose["advisor"] == nil {
		t.Fatalf("统计错误: %+v", sum)
	}
	// m1 已熔断，候选只剩 m2
	if c := gw.Candidates(RouteRequest{}); len(c) != 1 || c[0].ID != "m2" {
		t.Fatalf("熔断未生效: %+v", c)
	}
}

func TestHTTPAdapterOpenAI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("鉴权头错误")
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer srv.Close()
	t.Setenv("NEXT_TEST_KEY", "test-key")
	a, err := NewHTTPAdapter(ProviderConfig{Name: "gw", Kind: "openai", BaseURL: srv.URL, APIKeyEnv: "NEXT_TEST_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Complete(context.Background(), Request{Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil || resp.Text != "ok" || resp.Usage.Total() != 5 {
		t.Fatalf("adapter 失败: %+v %v", resp, err)
	}
}

func TestPromptAndContext(t *testing.T) {
	pm := NewPromptManager()
	_, _ = pm.Register("advisor", "任务 {{.Title}}")
	_, _ = pm.Register("advisor", "任务2 {{.Title}}")
	out, err := pm.Render("advisor", 0, map[string]any{"Title": "x"})
	if err != nil || out != "任务2 x" {
		t.Fatalf("最新版渲染: %q %v", out, err)
	}
	out, _ = pm.Render("advisor", 1, map[string]any{"Title": "x"})
	if out != "任务 x" {
		t.Fatalf("指定版渲染: %q", out)
	}
	cm := ContextManager{BudgetTokens: 10}
	msgs := cm.Build("sys", []Message{
		{Role: RoleUser, Content: strings.Repeat("a", 100)},
		{Role: RoleUser, Content: "new"},
	})
	if msgs[0].Role != RoleSystem || msgs[len(msgs)-1].Content != "new" {
		t.Fatalf("上下文裁剪错误: %+v", msgs)
	}
}

func TestTaskAndCoordinator(t *testing.T) {
	tm := NewTaskManager(nil)
	if _, err := tm.Create("x", Scope{}, Quota{}); err == nil {
		t.Fatal("无 Scope 任务应拒绝")
	}
	task, err := tm.Create("x", Scope{Domains: []string{"example.com"}}, Quota{MaxRounds: 1})
	if err != nil {
		t.Fatal(err)
	}
	coord := NewCoordinator(tm)
	_ = coord.Register(AgentFollowup, func(ctx context.Context, tk *Task, in map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{
			{Type: "intent", EvidenceRef: "finding-1"},
			{Type: "intent", EvidenceRef: "finding-1"}, // 重复，应去重
		}, nil
	})
	if _, err := coord.Dispatch(context.Background(), task.ID, AgentFollowup, nil); err == nil {
		t.Fatal("未 running 不可调度")
	}
	_ = tm.Transition(task.ID, TaskRunning)
	evs, err := coord.Dispatch(context.Background(), task.ID, AgentFollowup, nil)
	if err != nil || len(evs) != 1 {
		t.Fatalf("调度/去重失败: %+v %v", evs, err)
	}
	_ = coord.Register(AgentAdvisor, func(ctx context.Context, tk *Task, in map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{{Type: "hypothesis"}}, nil // 无证据锚定
	})
	if _, err := coord.Dispatch(context.Background(), task.ID, AgentAdvisor, nil); err == nil {
		t.Fatal("无证据事件应拒绝")
	}
	if err := tm.Charge(task.ID, 10, 0); err == nil {
		t.Fatal("配额耗尽应报错")
	}
	if err := tm.Transition(task.ID, TaskPending); err == nil {
		t.Fatal("非法状态迁移应拒绝")
	}
}

type fakeDB struct{ applied map[int]string }

func (f *fakeDB) Exec(ctx context.Context, sql string, args ...any) error {
	if strings.Contains(sql, "INSERT INTO next_schema_migrations") {
		f.applied[args[0].(int)] = args[2].(string)
	}
	return nil
}
func (f *fakeDB) Applied(ctx context.Context) (map[int]string, error) { return f.applied, nil }

func TestMigrations(t *testing.T) {
	all, err := LoadMigrations()
	if err != nil || len(all) == 0 || all[0].Version != 1 {
		t.Fatalf("迁移加载失败: %+v %v", all, err)
	}
	db := &fakeDB{applied: map[int]string{}}
	done, err := Apply(context.Background(), db)
	if err != nil || len(done) != len(all) {
		t.Fatalf("首次应用失败: %v %v", done, err)
	}
	done, err = Apply(context.Background(), db)
	if err != nil || len(done) != 0 {
		t.Fatalf("重复应用应为空: %v %v", done, err)
	}
	db.applied[1] = "tampered"
	if _, err := Apply(context.Background(), db); err == nil {
		t.Fatal("校验和不符应拒绝")
	}
}

func TestRedact(t *testing.T) {
	if strings.Contains(Redact("api_key=abc123 token: xyz"), "abc123") {
		t.Fatal("脱敏失败")
	}
}
